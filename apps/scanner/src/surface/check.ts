// The `surface.check` job: what a domain an administrator added shows the internet. Per check:
// - its addresses (refused when any is private, loopback or link-local: the scanner never connects
//   into a private network on a name's say-so; each redirect's host is resolved and judged again);
// - one GET of https://<name>/ with a plain user agent, connected to the address just judged (so a
//   second lookup cannot point it elsewhere), following at most 3 redirects and only to https on the
//   same registrable name and expected port; the body is never read, the headers are bounded;
// - the certificate the name itself presents, checked against the trusted authorities;
// - one GET of http://<name>/, not followed, to see whether plain http redirects to https;
// - three DNS answers: DMARC at _dmarc.<name> (or at the registrable name when the name has none),
//   SPF at the name, CAA at the name.
// rules.ts judges the reading. Failed rules are filed (source posture, `domain:<name>`), passed
// ones close their open findings by exact fingerprint, and rules whose input could not be read are
// left alone.

import { type LookupAddress, promises as dnsPromises } from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import tls, { type TLSSocket } from 'node:tls';
import { domainNameSchema, fileFinding } from '@panoptes/capabilities';
import { fingerprint } from '@panoptes/core';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import type { JobHandler } from '../loop.js';
import { isPrivateAddress, pinnedLookup } from '../net.js';
import { readPayload } from '../payload.js';

export { isPrivateAddress };
import {
  type HttpReading,
  type HttpsReading,
  judgeSurface,
  registrableName,
  sameSiteHttps,
} from './rules.js';

/** The user agent of every request: what it is, naming no person or address. */
export const SURFACE_USER_AGENT = 'panoptes-surface-check/1 (security posture check)';
const MAX_REDIRECTS = 3;
const MAX_HEADER_BYTES = 32 * 1024;
const POLICY_MAX = 2_000;
const HEADER_NAMES_MAX = 60;

export interface Resolver {
  lookup: (name: string) => Promise<{ address: string; family: number }[]>;
  resolveTxt: (name: string) => Promise<string[][]>;
  resolveCaa: (name: string) => Promise<unknown[]>;
  resolveMx: (name: string) => Promise<unknown[]>;
}

export interface SurfaceConfig {
  resolver?: Resolver;
  /** The ports to connect to; 443 and 80 unless a test says otherwise. */
  ports?: { https: number; http: number };
  /** Extra certificate authorities to trust (tests only), beside the usual ones. */
  ca?: readonly string[];
  /** Connect to private addresses: only for tests. */
  allowPrivateAddresses?: boolean;
  /** Override the single-request transport (tests only). */
  request?: (options: RequestOptions) => Promise<Answer>;
  timeoutMs?: number;
  now?: () => Date;
}

const systemResolver: Resolver = {
  lookup: (name) => dnsPromises.lookup(name, { all: true, verbatim: true }),
  resolveTxt: (name) => dnsPromises.resolveTxt(name),
  resolveCaa: (name) => dnsPromises.resolveCaa(name),
  resolveMx: (name) => dnsPromises.resolveMx(name),
};

const payloadSchema = z.object({ domain: domainNameSchema });

class NotRead extends Error {}

export interface Answer {
  status: number;
  headers: Record<string, string>;
  location: string | null;
  /** When the certificate this https answer came over ends. */
  certNotAfter: Date | null;
}

export interface RequestOptions {
  secure: boolean;
  host: string;
  address: string;
  /** Full validated address list for pinned multi-address (IPv6 + IPv4) fallback. */
  addresses?: readonly LookupAddress[];
  port: number;
  path: string;
  ca: readonly string[] | undefined;
  timeoutMs: number;
  signal: AbortSignal;
}

function headersOf(raw: http.IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(raw)) {
    if (value === undefined) continue;
    out[name.toLowerCase()] = Array.isArray(value) ? value.join(', ') : value;
  }
  return out;
}

/** One GET of `path` on `host`, connected via pinned validated address(es), without reading the body. */
function getOnce(options: RequestOptions): Promise<Answer> {
  return new Promise((resolve, reject) => {
    const usePinned = options.addresses !== undefined && options.addresses.length > 0;
    const common = {
      ...(usePinned
        ? { hostname: options.host, lookup: pinnedLookup(options.addresses!) }
        : { host: options.address }),
      port: options.port,
      path: options.path,
      method: 'GET',
      headers: { host: options.host, 'user-agent': SURFACE_USER_AGENT, accept: 'text/html' },
      maxHeaderSize: MAX_HEADER_BYTES,
      timeout: options.timeoutMs,
      signal: options.signal,
      agent: false as const,
    };
    const onResponse = (res: http.IncomingMessage): void => {
      const answer: Answer = {
        status: res.statusCode ?? 0,
        headers: headersOf(res.headers),
        location: typeof res.headers.location === 'string' ? res.headers.location : null,
        // Read before the socket goes.
        certNotAfter: options.secure ? certificateEnd(res.socket as TLSSocket) : null,
      };
      // The body is never read.
      res.destroy();
      resolve(answer);
    };
    const request = options.secure
      ? https.request(
          {
            ...common,
            servername: options.host,
            // The certificate is checked for the name as a browser would; a refused one ends the
            // request with its error code, which becomes the cert-invalid finding.
            rejectUnauthorized: true,
            ...(options.ca === undefined || options.ca.length === 0
              ? {}
              : { ca: [...tls.rootCertificates, ...options.ca] }),
          },
          onResponse
        )
      : http.request(common, onResponse);
    request.on('timeout', () => request.destroy(new Error('timed out')));
    request.on('error', reject);
    request.end();
  });
}

/** When the certificate the connection checked ends, or null when it cannot be read. */
function certificateEnd(socket: TLSSocket): Date | null {
  const peer = socket.getPeerCertificate() as { valid_to?: string } | null;
  const end = peer?.valid_to === undefined ? null : new Date(peer.valid_to);
  return end === null || Number.isNaN(end.getTime()) ? null : end;
}

/** TLS error codes a refused certificate ends a request with (Node and OpenSSL names). */
const TLS_ERROR = /^(ERR_TLS_|CERT_|DEPTH_ZERO_|SELF_SIGNED_|UNABLE_TO_|HOSTNAME_)/;

/** TXT strings at `name` ([] when it has none), or null when the answer could not be read. */
async function txtAt(resolver: Resolver, name: string): Promise<string[] | null> {
  try {
    return (await resolver.resolveTxt(name)).map((chunks) => chunks.join(''));
  } catch (error) {
    const code = (error as { code?: unknown }).code;
    return code === 'ENODATA' || code === 'ENOTFOUND' ? [] : null;
  }
}

/** How many records of a kind `name` has: [] answers count 0, a failed lookup null. */
async function countAt(
  lookup: (name: string) => Promise<unknown[]>,
  name: string
): Promise<number | null> {
  try {
    return (await lookup(name)).length;
  } catch (error) {
    const code = (error as { code?: unknown }).code;
    return code === 'ENODATA' || code === 'ENOTFOUND' ? 0 : null;
  }
}

/** The DNS records of one check that decide its mail and CAA rules. */
export interface MailRecords {
  top?: string;
  dmarc: string[] | null;
  dmarcOwn?: boolean;
  spf: string[] | null;
  mx?: number | null;
  caa: number | null;
  caaAt?: string;
}

/**
 * The mail and CAA records of `name`, read where each applies. There is no public suffix list
 * here, so a watched name sits under another watched name when that one is its suffix (`top`, the
 * shortest such): its DMARC is its own record if it publishes one, else its top's policy applies
 * (judged on the top); its SPF matters only with an MX record. CAA climbs from the name towards
 * the root, label by label, to the closest name that has any (a failed lookup on the way leaves
 * it unread). A top name keeps the earlier reading: DMARC at the name, else at the registrable
 * name.
 */
export async function readMailRecords(
  resolver: Resolver,
  name: string,
  watched: readonly string[]
): Promise<MailRecords> {
  const top = watched
    .filter((other) => other !== name && name.endsWith(`.${other}`))
    .sort((a, b) => a.length - b.length)[0];
  const spf = await txtAt(resolver, name);
  const labels = name.split('.');
  let caa: number | null = 0;
  let caaAt: string | undefined;
  for (let at = 0; at < labels.length; at += 1) {
    const here = labels.slice(at).join('.');
    const count = await countAt((one) => resolver.resolveCaa(one), here);
    if (count === null) {
      caa = null;
      break;
    }
    if (count > 0) {
      caa = count;
      if (here !== name) caaAt = here;
      break;
    }
  }
  const caaPart = caaAt === undefined ? { caa } : { caa, caaAt };
  const own = await txtAt(resolver, `_dmarc.${name}`);
  if (top === undefined) {
    let dmarc = own;
    const site = registrableName(name);
    if (dmarc !== null && dmarc.length === 0 && site !== name) {
      dmarc = await txtAt(resolver, `_dmarc.${site}`);
    }
    return { dmarc, spf, ...caaPart };
  }
  const dmarcOwn = own?.some((text) => /^v\s*=\s*DMARC1\b/i.test(text.trim())) === true;
  const mx = await countAt((one) => resolver.resolveMx(one), name);
  return { top, dmarc: own, dmarcOwn, spf, mx, ...caaPart };
}

export function surfaceCheck(config: SurfaceConfig = {}): JobHandler {
  const resolver = config.resolver ?? systemResolver;
  const requestOnce = config.request ?? getOnce;
  const ports = config.ports ?? { https: 443, http: 80 };
  const timeoutMs = config.timeoutMs ?? 15_000;
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    const { domain: name } = readPayload(job.payload.text, payloadSchema);
    const found = await ctx.db`select id from domains where name = ${name}`;
    if (found[0] === undefined) return { skipped: 1 };

    /** The addresses of `host`, refused when any of them is private. */
    const addressesOf = async (host: string): Promise<LookupAddress[]> => {
      let resolved: { address: string; family: number }[];
      try {
        resolved = await resolver.lookup(host);
      } catch (error) {
        if (ctx.signal.aborted) throw error;
        throw new NotRead('the name does not resolve');
      }
      if (resolved.length === 0) throw new NotRead('the name does not resolve');
      if (!config.allowPrivateAddresses && resolved.some((one) => isPrivateAddress(one.address))) {
        throw new NotRead('the name resolves to a private address');
      }
      return resolved;
    };

    let page: HttpsReading | null = null;
    let certNotAfter: Date | null = null;
    let tlsVerified = false;
    let tlsError: string | null = null;
    let notRead: string | null = null;
    let finalUrl: string | null = null;
    let plain: HttpReading = { kind: 'unread' };
    try {
      const addresses = await addressesOf(name);
      // Plain http: one request, not followed.
      try {
        const answer = await requestOnce({
          secure: false,
          host: name,
          address: addresses[0]?.address ?? '',
          addresses,
          port: ports.http,
          path: '/',
          ca: config.ca,
          timeoutMs,
          signal: ctx.signal,
        });
        plain = { kind: 'answered', status: answer.status, location: answer.location };
      } catch (error) {
        if (ctx.signal.aborted) throw error;
        const code = (error as { code?: unknown }).code;
        plain = code === 'ECONNREFUSED' ? { kind: 'refused' } : { kind: 'unread' };
      }
      // https, following redirects on the same site; re-resolves and checks SSRF on every hop.
      let url = new URL(`https://${name}/`);
      let initialCertCaptured = false;
      for (let hop = 0; ; hop += 1) {
        const hostAddresses = url.hostname === name ? addresses : await addressesOf(url.hostname);
        const targetPort = url.port === '' ? ports.https : Number(url.port);
        if (targetPort !== ports.https) throw new NotRead('redirected to another port');
        const answer = await requestOnce({
          secure: true,
          host: url.hostname,
          address: hostAddresses[0]?.address ?? '',
          addresses: hostAddresses,
          port: targetPort,
          path: `${url.pathname}${url.search}`,
          ca: config.ca,
          timeoutMs,
          signal: ctx.signal,
        }).catch((error: unknown) => {
          if (ctx.signal.aborted) throw error;
          const raw = (error as { code?: unknown }).code;
          const code = cutText(typeof raw === 'string' ? raw : 'error', 60);
          if (TLS_ERROR.test(code)) {
            tlsError = code;
            throw new NotRead('the certificate was refused');
          }
          throw new NotRead(`the https request failed (${code})`);
        });
        // Preserve the certificate the domain itself presented even if a subsequent redirect stops page reading.
        if (!initialCertCaptured) {
          initialCertCaptured = true;
          tlsVerified = true;
          certNotAfter = answer.certNotAfter;
        }
        if (answer.status >= 300 && answer.status < 400 && answer.location !== null) {
          let next: URL;
          try {
            next = new URL(answer.location, url);
          } catch {
            throw new NotRead('the redirect address is not a URL');
          }
          if (!sameSiteHttps(next.href, name)) throw new NotRead('redirected to another site');
          if (next.port !== '' && Number(next.port) !== ports.https) {
            throw new NotRead('redirected to another port');
          }
          if (hop + 1 > MAX_REDIRECTS) throw new NotRead('more than 3 redirects');
          url = next;
          continue;
        }
        finalUrl = `${url.origin}${url.pathname}`;
        page = {
          status: answer.status,
          headers: answer.headers,
          certNotAfter,
        };
        break;
      }
    } catch (error) {
      if (ctx.signal.aborted) throw error;
      if (!(error instanceof NotRead)) throw error;
      notRead = error.message;
    }

    if (ctx.signal.aborted) throw ctx.signal.reason ?? new Error('surface check aborted');

    // DNS: DMARC, SPF and CAA, each read where it applies among the watched names.
    const watched = (await ctx.db<{ name: string }[]>`select name from domains`).map(
      (row) => row.name
    );
    const records = await readMailRecords(resolver, name, watched);

    const at = now();
    const outcomes = judgeSurface(
      {
        name,
        https: page,
        certNotAfter,
        tlsVerified,
        tlsError,
        http: plain,
        ...records,
      },
      at
    );
    const assetKey = `domain:${name}`;
    const counts = {
      checks_passed: 0,
      checks_failed: 0,
      checks_not_run: 0,
      findings_created: 0,
      findings_closed: 0,
      not_read: notRead === null ? 0 : 1,
    };
    const stored = await ctx.db.begin(async (tx) => {
      await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:surface.check:${name}`}::text, 0))`;
      const live = await tx`select id from domains where name = ${name} for share`;
      if (live[0] === undefined) return false;
      await tx`
        insert into assets as a (kind, key, name, first_seen_at, last_seen_at)
        values ('domain', ${assetKey}, ${name}, ${at}, ${at})
        on conflict (key) do update set last_seen_at = excluded.last_seen_at, retired_at = null`;
      for (const outcome of outcomes) {
        if (outcome.result === 'failed') {
          counts.checks_failed += 1;
          const filed = await fileFinding(
            tx,
            at,
            {
              source: 'posture',
              rule_id: outcome.rule,
              asset_key: assetKey,
              title: cutText(outcome.title, 500),
              severity: outcome.severity,
              anchor: name,
              location: { domain: name },
              evidence: { check: outcome.rule, ...outcome.evidence },
              description: cutText(outcome.description, 10_000),
              remediation: cutText(outcome.remediation, 10_000),
            },
            true
          );
          if (filed.filed.created) counts.findings_created += 1;
        } else if (outcome.result === 'passed') {
          counts.checks_passed += 1;
          const ownKey = fingerprint({
            source: 'posture',
            ruleId: outcome.rule,
            assetKey,
            anchor: name,
          });
          const open = await tx<{ id: string }[]>`
            select id from findings
            where fingerprint = ${ownKey} and status in ('open', 'awaiting_promotion')`;
          for (const { id } of open) {
            if (
              await closeFinding(
                tx,
                id,
                at,
                outcome.closeNote ?? 'Closed as fixed by the platform: the website check passed.'
              )
            ) {
              counts.findings_closed += 1;
            }
          }
        } else {
          counts.checks_not_run += 1;
        }
      }
      const headers = page?.headers ?? {};
      const state = {
        checked_at: at.toISOString(),
        not_read: notRead,
        final_url: finalUrl === null ? null : cutText(finalUrl, 500),
        status: page?.status ?? null,
        header_names: Object.keys(headers)
          .sort()
          .slice(0, HEADER_NAMES_MAX)
          .map((key) => cutText(key, 100)),
        csp:
          headers['content-security-policy'] === undefined
            ? null
            : cutText(headers['content-security-policy'], POLICY_MAX),
        csp_report_only:
          headers['content-security-policy-report-only'] === undefined
            ? null
            : cutText(headers['content-security-policy-report-only'], POLICY_MAX),
        cert_not_after: (page?.certNotAfter ?? certNotAfter)?.toISOString() ?? null,
        checks_failed: counts.checks_failed,
      };
      await tx`update domains set check_state = ${tx.json(state)} where name = ${name}`;
      return true;
    });
    if (!stored) return { skipped: 1 };
    return counts;
  };
}
