// Shared SSRF and host-allowlist guard for all opt-in outbound scanner engines
// (function probes, hosted drift checks, active crawl and secret liveness).
// Every outbound request must use HTTPS on port 443, have no credentials or
// fragment, match an explicit operator allowlist, avoid IP literals and
// local/internal names, resolve only to public IPs, pin the socket directly to
// the validated IP(s) to prevent DNS rebinding TOCTOU, and read bounded
// responses with automatic redirects disabled.

import type { LookupAddress } from 'node:dns';
import { lookup } from 'node:dns/promises';
import { request as httpsRequest } from 'node:https';
import { isIP } from 'node:net';
import { isPrivateAddress, pinnedLookup } from '../net.js';

export { pinnedLookup };

export type FetchFn = typeof fetch;
export type ResolveHost = (hostname: string) => Promise<readonly string[]>;

export class SsrfRefusedError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'SsrfRefusedError';
    this.code = code;
  }
}

const HOST_PATTERN =
  /^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

/**
 * Parses a comma-separated host allowlist from environment configuration.
 * Rejects IP literals, local/internal names and malformed entries.
 */
export function parseHostAllowlist(raw: string | undefined, settingName: string): string[] {
  if (raw === undefined || raw.trim() === '') return [];
  const result: string[] = [];
  for (const part of raw.split(',')) {
    const host = part.trim().toLowerCase().replace(/\.$/, '');
    if (host === '') continue;
    const bare = host.startsWith('*.') ? host.slice(2) : host;
    if (
      !HOST_PATTERN.test(host) ||
      isIP(bare) !== 0 ||
      bare === 'localhost' ||
      bare.endsWith('.localhost') ||
      bare.endsWith('.local') ||
      bare.endsWith('.internal')
    ) {
      throw new Error(`${settingName} must list public hostnames or *.domain patterns`);
    }
    if (!result.includes(host)) result.push(host);
  }
  return result;
}

/** Whether `hostname` matches an exact entry or `*.suffix` wildcard in `allowlist`. */
export function hostMatchesAllowlist(hostname: string, allowlist: readonly string[]): boolean {
  const normalized = hostname.toLowerCase().replace(/\.$/, '');
  for (const entry of allowlist) {
    if (entry.startsWith('*.')) {
      const suffix = entry.slice(1); // includes leading dot
      if (normalized.endsWith(suffix) && normalized.length > suffix.length) return true;
    } else if (normalized === entry) {
      return true;
    }
  }
  return false;
}

/** Whether an IPv4 or IPv6 address is private, loopback, link-local, metadata, or non-routable. */
export function isPrivateIp(address: string): boolean {
  return isPrivateAddress(address);
}

async function defaultResolveHost(hostname: string): Promise<readonly string[]> {
  const entries = await lookup(hostname, { all: true, verbatim: true });
  return entries.map((entry) => entry.address);
}

export interface ValidatedExternalTarget {
  url: URL;
  addresses: readonly LookupAddress[];
}

/**
 * Validates `rawUrl` and resolves its DNS records once, returning both the
 * validated URL and its verified public IP addresses for socket pinning.
 */
export async function validateExternalUrl(
  rawUrl: string,
  allowlist: readonly string[],
  resolve: ResolveHost = defaultResolveHost
): Promise<ValidatedExternalTarget> {
  if (allowlist.length === 0) {
    throw new SsrfRefusedError(
      'allowlist_empty',
      'no outbound hosts are allowlisted for this engine'
    );
  }
  let url: URL;
  try {
    url = new URL(rawUrl);
  } catch {
    throw new SsrfRefusedError('invalid_url', 'target URL is not a valid URL');
  }
  if (url.protocol !== 'https:') {
    throw new SsrfRefusedError('non_https', 'only https URLs are permitted');
  }
  if (url.port !== '' && url.port !== '443') {
    throw new SsrfRefusedError('non_standard_port', 'only standard HTTPS port 443 is permitted');
  }
  if (url.username !== '' || url.password !== '') {
    throw new SsrfRefusedError('embedded_credentials', 'target URL must not contain credentials');
  }
  if (url.hash !== '') {
    throw new SsrfRefusedError('url_fragment', 'target URL must not include a fragment');
  }
  const hostname = url.hostname.toLowerCase().replace(/\.$/, '');
  const bare =
    hostname.startsWith('[') && hostname.endsWith(']') ? hostname.slice(1, -1) : hostname;
  if (bare === '' || isIP(bare) !== 0) {
    throw new SsrfRefusedError('ip_literal', 'IP literal URLs are refused');
  }
  if (
    !bare.includes('.') ||
    bare === 'localhost' ||
    bare.endsWith('.localhost') ||
    bare.endsWith('.local') ||
    bare.endsWith('.internal')
  ) {
    throw new SsrfRefusedError('local_host', 'local and internal hostnames are refused');
  }
  if (!hostMatchesAllowlist(bare, allowlist)) {
    throw new SsrfRefusedError(
      'host_not_allowlisted',
      'target hostname is not in the engine allowlist'
    );
  }
  let rawAddresses: readonly string[];
  try {
    rawAddresses = await resolve(bare);
  } catch {
    throw new SsrfRefusedError('dns_failed', 'target hostname could not be resolved');
  }
  if (rawAddresses.length === 0) {
    throw new SsrfRefusedError('dns_empty', 'target hostname resolved to no addresses');
  }
  const verified: LookupAddress[] = [];
  for (const addr of rawAddresses) {
    const family = isIP(addr);
    if (family === 0 || isPrivateIp(addr)) {
      throw new SsrfRefusedError(
        'private_ip',
        'target hostname resolved to a private or reserved address'
      );
    }
    verified.push({ address: addr, family });
  }
  return { url, addresses: verified };
}

/**
 * Validates that `rawUrl` is safe for an opt-in outbound scanner check.
 */
export async function assertSafeExternalUrl(
  rawUrl: string,
  allowlist: readonly string[],
  resolve: ResolveHost = defaultResolveHost
): Promise<URL> {
  return (await validateExternalUrl(rawUrl, allowlist, resolve)).url;
}

/** Reads up to `maxBytes` from a Response body without buffering unbounded payloads. */
export async function readBoundedText(
  response: Response,
  maxBytes: number
): Promise<{ text: string; bytes: number; truncated: boolean }> {
  if (response.body === null) {
    const raw = await response.text();
    const buf = Buffer.from(raw, 'utf8');
    if (buf.length > maxBytes) {
      return { text: buf.subarray(0, maxBytes).toString('utf8'), bytes: maxBytes, truncated: true };
    }
    return { text: raw, bytes: buf.length, truncated: false };
  }
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let total = 0;
  let truncated = false;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      const value: unknown = next.value;
      if (!(value instanceof Uint8Array)) continue;
      const chunk = Buffer.from(value.buffer, value.byteOffset, value.byteLength);
      if (total + chunk.length > maxBytes) {
        const remaining = maxBytes - total;
        if (remaining > 0) chunks.push(chunk.subarray(0, remaining));
        total = maxBytes;
        truncated = true;
        await reader.cancel();
        break;
      }
      chunks.push(chunk);
      total += chunk.length;
    }
  } finally {
    reader.releaseLock();
  }
  return { text: Buffer.concat(chunks).toString('utf8'), bytes: total, truncated };
}

export interface SafeFetchOptions {
  allowlist: readonly string[];
  method: 'GET' | 'OPTIONS' | 'HEAD';
  headers?: Record<string, string>;
  signal: AbortSignal;
  timeoutMs?: number;
  maxBytes?: number;
  fetch?: FetchFn;
  resolve?: ResolveHost;
}

export interface SafeFetchResult {
  url: URL;
  status: number;
  headers: Headers;
  text: string;
  bytes: number;
  truncated: boolean;
}

/**
 * Performs an HTTPS request pinned directly to the validated IP addresses via
 * `node:https` with TLS SNI (`servername`) and strict byte/timeout bounds.
 * Never performs a second unpinned DNS lookup and never follows redirects.
 */
function pinnedHttpsRequest(
  target: ValidatedExternalTarget,
  options: {
    method: 'GET' | 'OPTIONS' | 'HEAD';
    headers: Record<string, string>;
    signal: AbortSignal;
    maxBytes: number;
  }
): Promise<SafeFetchResult> {
  const bareHost = target.url.hostname.toLowerCase().replace(/\.$/, '');
  return new Promise((resolvePromise, rejectPromise) => {
    const req = httpsRequest(
      {
        protocol: 'https:',
        hostname: bareHost,
        port: 443,
        path: `${target.url.pathname}${target.url.search}`,
        method: options.method,
        headers: options.headers,
        agent: false,
        servername: bareHost,
        lookup: pinnedLookup(target.addresses),
        signal: options.signal,
      },
      (res) => {
        const headers = new Headers();
        for (const [key, value] of Object.entries(res.headers)) {
          if (value === undefined) continue;
          if (Array.isArray(value)) {
            for (const item of value) headers.append(key, item);
          } else {
            headers.set(key, value);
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
            url: target.url,
            status: res.statusCode ?? 0,
            headers,
            text: Buffer.concat(chunks).toString('utf8'),
            bytes: total,
            truncated,
          });
        };
        const fail = (err: unknown) => {
          if (settled) return;
          settled = true;
          rejectPromise(err instanceof Error ? err : new Error(String(err)));
        };
        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          if (total + chunk.length > options.maxBytes) {
            const remaining = options.maxBytes - total;
            if (remaining > 0) chunks.push(chunk.subarray(0, remaining));
            total = options.maxBytes;
            truncated = true;
            res.destroy();
            finish();
            return;
          }
          chunks.push(chunk);
          total += chunk.length;
        });
        res.on('end', finish);
        res.on('close', () => {
          if (settled) return;
          if (options.signal.aborted) {
            fail(options.signal.reason ?? new Error('request aborted'));
          } else if (!res.complete) {
            fail(new Error('response stream closed prematurely'));
          } else {
            finish();
          }
        });
        res.on('error', fail);
      }
    );
    req.on('error', (err) => rejectPromise(err));
    req.end();
  });
}

export async function safeFetch(
  rawUrl: string,
  options: SafeFetchOptions
): Promise<SafeFetchResult> {
  const validated = await validateExternalUrl(rawUrl, options.allowlist, options.resolve);
  const timeoutMs = options.timeoutMs ?? 10_000;
  const maxBytes = options.maxBytes ?? 64 * 1024;
  const combinedSignal = AbortSignal.any([options.signal, AbortSignal.timeout(timeoutMs)]);
  const headers = {
    'User-Agent': 'panoptes-scanner',
    ...options.headers,
  };
  if (options.fetch !== undefined) {
    const response = await options.fetch(validated.url.toString(), {
      method: options.method,
      headers,
      redirect: 'manual',
      signal: combinedSignal,
    });
    const body = await readBoundedText(response, maxBytes);
    return {
      url: validated.url,
      status: response.status,
      headers: response.headers,
      text: body.text,
      bytes: body.bytes,
      truncated: body.truncated,
    };
  }
  return pinnedHttpsRequest(validated, {
    method: options.method,
    headers,
    signal: combinedSignal,
    maxBytes,
  });
}
