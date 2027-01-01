// Shared SSRF guard, IPv4/IPv6 private-range blocklist, DNS-pinned HTTPS transport,
// and bounded response reader for all outbound Panoptes alert and ticketing sinks.
import type { LookupAddress } from 'node:dns';
import { lookup } from 'node:dns/promises';
import { request as httpsRequest } from 'node:https';
import { BlockList, type LookupFunction, isIP } from 'node:net';

const PRIVATE_V4 = new BlockList();
for (const [network, prefix] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
] as const) {
  PRIVATE_V4.addSubnet(network, prefix, 'ipv4');
}

// Separate IPv6 BlockList so ::ffff:0:0/96 never shadows IPv4 checks.
const PRIVATE_V6 = new BlockList();
for (const [network, prefix] of [
  ['::', 96],
  ['::ffff:0:0', 96],
  ['::ffff:0:0:0', 96],
  ['64:ff9b::', 96],
  ['64:ff9b:1::', 48],
  ['100::', 64],
  ['2001::', 23],
  ['2001:db8::', 32],
  ['2002::', 16],
  ['3fff::', 20],
  ['5f00::', 16],
  ['fc00::', 7],
  ['fe80::', 10],
  ['fec0::', 10],
  ['ff00::', 8],
] as const) {
  PRIVATE_V6.addSubnet(network, prefix, 'ipv6');
}

export class SinkSsrfError extends Error {
  constructor(
    readonly code: string,
    message: string
  ) {
    super(message);
    this.name = 'SinkSsrfError';
  }
}

/** The connection failed before it could carry a request. The original error is the `cause`. */
export class SinkNotConnectedError extends Error {
  constructor(cause: unknown) {
    super('the connection to the sink did not open', { cause });
    this.name = 'SinkNotConnectedError';
  }
}

/** A request that failed before any byte of it went out, so sending it again can't repeat it. */
export function neverSent(error: unknown): boolean {
  if (error instanceof SinkSsrfError || error instanceof SinkNotConnectedError) return true;
  // A host with several addresses fails with one error for each.
  if (error instanceof AggregateError) {
    return error.errors.length > 0 && error.errors.every(neverSent);
  }
  if (typeof error !== 'object' || error === null || !('syscall' in error)) return false;
  return error.syscall === 'connect' || error.syscall === 'getaddrinfo';
}

export type ResolveHostFn = (hostname: string) => Promise<readonly string[]>;

/** Whether an IPv4 or IPv6 literal is private, loopback, link-local, metadata, transition, or reserved. */
export function isPrivateIpAddress(address: string): boolean {
  const clean = address.trim().replace(/^\[|\]$/g, '');
  if (clean === '' || clean.includes('%')) return true;
  const family = isIP(clean);
  if (family === 4) return PRIVATE_V4.check(clean, 'ipv4');
  if (family === 6) return PRIVATE_V6.check(clean, 'ipv6');
  return true;
}

const HOST_ALLOWLIST_PATTERN =
  /^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/** Parses a comma-separated host allowlist (exact or `*.suffix`), rejecting IP literals and local names. */
export function parseSinkHostAllowlist(raw: string | undefined): string[] {
  if (!raw || raw.trim() === '') return [];
  const hosts: string[] = [];
  for (const part of raw.split(',')) {
    const entry = part.trim().toLowerCase().replace(/\.$/, '');
    if (entry === '') continue;
    const bare = entry.startsWith('*.') ? entry.slice(2) : entry;
    if (
      !HOST_ALLOWLIST_PATTERN.test(entry) ||
      isIP(bare) !== 0 ||
      bare === 'localhost' ||
      bare.endsWith('.localhost') ||
      bare.endsWith('.local') ||
      bare.endsWith('.internal')
    ) {
      throw new SinkSsrfError('invalid_allowlist', 'sink host allowlist contains an invalid entry');
    }
    if (!hosts.includes(entry)) hosts.push(entry);
  }
  return hosts;
}

export function hostMatchesPatterns(hostname: string, patterns: readonly string[]): boolean {
  const normalized = hostname.toLowerCase().replace(/\.$/, '');
  for (const entry of patterns) {
    const lower = entry.toLowerCase().replace(/\.$/, '');
    if (lower.startsWith('*.')) {
      const suffix = lower.slice(1);
      if (normalized.endsWith(suffix) && normalized.length > suffix.length) return true;
    } else if (lower.startsWith('.')) {
      if (normalized.endsWith(lower) && normalized.length > lower.length) return true;
    } else if (normalized === lower) {
      return true;
    }
  }
  return false;
}

async function defaultResolveHost(hostname: string): Promise<readonly string[]> {
  const rows = await lookup(hostname, { all: true, verbatim: true });
  return rows.map((row) => row.address);
}

export interface ValidatedSinkTarget {
  readonly url: URL;
  readonly hostname: string;
  readonly addresses: readonly LookupAddress[];
}

export async function validateSinkUrl(
  rawUrl: string,
  options: {
    readonly allowedHosts?: readonly string[];
    readonly resolve?: ResolveHostFn;
  } = {}
): Promise<ValidatedSinkTarget> {
  const trimmed = rawUrl.trim();
  if (trimmed === '' || trimmed.length > 2048 || trimmed.includes('\0') || trimmed.includes('#')) {
    throw new SinkSsrfError('invalid_url', 'sink URL is invalid');
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new SinkSsrfError('invalid_url', 'sink URL could not be parsed');
  }
  if (url.protocol !== 'https:') {
    throw new SinkSsrfError('non_https', 'only HTTPS URLs are permitted for alert sinks');
  }
  if (url.port !== '' && url.port !== '443') {
    throw new SinkSsrfError('non_standard_port', 'only standard HTTPS port 443 is permitted');
  }
  if (url.username !== '' || url.password !== '') {
    throw new SinkSsrfError('embedded_credentials', 'sink URL must not contain credentials');
  }
  if (url.hash !== '') {
    throw new SinkSsrfError('url_fragment', 'sink URL must not contain a fragment');
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (bare === '' || isIP(bare) !== 0) {
    throw new SinkSsrfError('ip_literal', 'IP literal URLs are refused for alert sinks');
  }
  if (
    !bare.includes('.') ||
    bare === 'localhost' ||
    bare.endsWith('.localhost') ||
    bare.endsWith('.local') ||
    bare.endsWith('.internal') ||
    bare.endsWith('.lan')
  ) {
    throw new SinkSsrfError('local_host', 'local and internal hostnames are refused');
  }
  if (options.allowedHosts !== undefined && options.allowedHosts.length > 0) {
    if (!hostMatchesPatterns(bare, options.allowedHosts)) {
      throw new SinkSsrfError('host_not_allowlisted', 'sink hostname is not allowlisted');
    }
  }
  const resolve = options.resolve ?? defaultResolveHost;
  let resolved: readonly string[];
  try {
    resolved = await resolve(bare);
  } catch {
    throw new SinkSsrfError('dns_failed', 'sink hostname could not be resolved');
  }
  if (resolved.length === 0) {
    throw new SinkSsrfError('dns_empty', 'sink hostname resolved to no addresses');
  }
  const verified: LookupAddress[] = [];
  for (const addr of resolved) {
    const family = isIP(addr);
    if (family === 0 || isPrivateIpAddress(addr)) {
      throw new SinkSsrfError('private_ip', 'sink hostname resolved to a private or reserved IP');
    }
    verified.push({ address: addr, family });
  }
  return { url, hostname: bare, addresses: verified };
}

function pinnedLookup(addresses: readonly LookupAddress[]): LookupFunction {
  return function lookupPinned(_hostname, options, callback): void {
    const wantAll = options.all === true;
    const requestedFamily = typeof options.family === 'number' ? options.family : 0;
    const chosen =
      requestedFamily === 4 || requestedFamily === 6
        ? addresses.filter((entry) => entry.family === requestedFamily)
        : addresses;
    if (chosen.length === 0) {
      const err = Object.assign(new Error('no validated public address available'), {
        code: 'ENOTFOUND',
      });
      if (wantAll) {
        (callback as (e: NodeJS.ErrnoException | null, a: LookupAddress[]) => void)(err, []);
      } else {
        (callback as (e: NodeJS.ErrnoException | null, a: string, f: number) => void)(err, '', 4);
      }
      return;
    }
    if (wantAll) {
      (callback as (e: NodeJS.ErrnoException | null, a: LookupAddress[]) => void)(null, [
        ...chosen,
      ]);
      return;
    }
    const first = chosen[0]!;
    (callback as (e: NodeJS.ErrnoException | null, a: string, f: number) => void)(
      null,
      first.address,
      first.family
    );
  };
}

export interface PinnedPostResult {
  readonly status: number;
  readonly headers: Headers;
  readonly body: string;
  readonly truncated?: boolean;
}

const MAX_RETRY_MS = 3_600_000;

export function parseRetryAfterMs(headers: Headers, nowMs: number): number | null {
  const raw = headers.get('retry-after');
  if (raw === null) return null;
  const trimmed = raw.trim();
  const ms = /^\d{1,6}$/.test(trimmed) ? Number(trimmed) * 1000 : Date.parse(trimmed) - nowMs;
  return Number.isFinite(ms) && ms > 0 ? Math.min(ms, MAX_RETRY_MS) : null;
}

/**
 * Executes an HTTPS GET, POST, or PUT to a validated, DNS-pinned target without following
 * redirects. Supports string or Buffer bodies (for example multipart CSV attachments).
 */
export async function pinnedSinkRequest(
  target: ValidatedSinkTarget,
  options: {
    readonly method: 'GET' | 'POST' | 'PUT';
    readonly headers: Readonly<Record<string, string>>;
    readonly body?: string | Buffer;
    readonly timeoutMs?: number;
    readonly maxResponseBytes?: number;
    readonly signal?: AbortSignal;
    readonly fetcher?: typeof fetch;
  }
): Promise<PinnedPostResult> {
  const timeoutMs = options.timeoutMs ?? 5_000;
  const maxBytes = options.maxResponseBytes ?? 32 * 1024;
  const deadline = AbortSignal.timeout(timeoutMs);
  const signal = options.signal ? AbortSignal.any([deadline, options.signal]) : deadline;
  if (options.fetcher !== undefined) {
    const response = await options.fetcher(target.url.toString(), {
      method: options.method,
      headers: {
        'User-Agent': 'panoptes-notifier/1',
        ...options.headers,
      },
      ...(options.body !== undefined
        ? { body: typeof options.body === 'string' ? options.body : new Uint8Array(options.body) }
        : {}),
      redirect: 'manual',
      signal,
    });
    const { body: text, truncated } = await readBoundedResponseBody(response, maxBytes);
    return { status: response.status, headers: response.headers, body: text, truncated };
  }

  const bodyBuf =
    typeof options.body === 'string' ? Buffer.from(options.body, 'utf8') : options.body;
  return new Promise<PinnedPostResult>((resolvePromise, rejectPromise) => {
    const req = httpsRequest(
      {
        protocol: 'https:',
        hostname: target.hostname,
        servername: target.hostname,
        port: 443,
        path: `${target.url.pathname}${target.url.search}`,
        method: options.method,
        agent: false,
        rejectUnauthorized: true,
        lookup: pinnedLookup(target.addresses),
        signal,
        headers: {
          host: target.hostname,
          'user-agent': 'panoptes-notifier/1',
          ...(bodyBuf !== undefined ? { 'content-length': String(bodyBuf.byteLength) } : {}),
          ...options.headers,
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const headers = new Headers();
        for (const [k, v] of Object.entries(res.headers)) {
          if (v === undefined) continue;
          if (Array.isArray(v)) {
            for (const item of v) headers.append(k, item);
          } else {
            headers.set(k, v);
          }
        }
        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;
        let settled = false;
        const finish = () => {
          if (settled) return;
          settled = true;
          resolvePromise({
            status,
            headers,
            body: Buffer.concat(chunks).toString('utf8'),
            truncated,
          });
        };
        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          if (total + chunk.length > maxBytes) {
            truncated = true;
            const rem = maxBytes - total;
            if (rem > 0) chunks.push(chunk.subarray(0, rem));
            res.destroy();
            finish();
            return;
          }
          chunks.push(chunk);
          total += chunk.length;
        });
        res.on('end', finish);
        res.on('error', (err) => {
          if (!settled) {
            settled = true;
            rejectPromise(err);
          }
        });
      }
    );
    // Node holds the request back until the handshake is done and the certificate is accepted.
    let connected = false;
    req.on('socket', (socket) => {
      socket.once('secureConnect', () => {
        connected = true;
      });
    });
    req.on('error', (error) => {
      rejectPromise(connected ? error : new SinkNotConnectedError(error));
    });
    req.end(bodyBuf);
  });
}

/**
 * Executes an HTTPS POST to a validated, DNS-pinned target without following redirects.
 * When `fetcher` is supplied by tests, uses `fetcher` with `redirect: 'manual'` after SSRF checks.
 */
export async function pinnedSinkPost(
  target: ValidatedSinkTarget,
  options: {
    readonly headers: Readonly<Record<string, string>>;
    readonly body: string;
    readonly timeoutMs?: number;
    readonly maxResponseBytes?: number;
    readonly signal?: AbortSignal;
    readonly fetcher?: typeof fetch;
  }
): Promise<PinnedPostResult> {
  return pinnedSinkRequest(target, { ...options, method: 'POST' });
}

async function readBoundedResponseBody(
  response: Response,
  maxBytes: number
): Promise<{ readonly body: string; readonly truncated: boolean }> {
  if (!response.body) return { body: '', truncated: false };
  const reader: ReadableStreamDefaultReader<Uint8Array> = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      const chunk = next.value;
      if (total + chunk.byteLength > maxBytes) {
        truncated = true;
        const rem = maxBytes - total;
        if (rem > 0) chunks.push(chunk.subarray(0, rem));
        break;
      }
      chunks.push(chunk);
      total += chunk.byteLength;
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  return { body: Buffer.concat(chunks).toString('utf8'), truncated };
}
