// Shared SSRF validation, DNS-rebind verification, and DNS-pinned HTTP/HTTPS transport
// for local/self-hosted OpenAI-compatible model servers (Ollama and llama.cpp).
// Enforces zero cloud egress by default: loopback only unless private LAN or remote HTTPS
// is explicitly opted in, with unconditional blocking of link-local, metadata, and reserved IPs.
import type { LookupAddress } from 'node:dns';
import { lookup } from 'node:dns/promises';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { BlockList, isIP, type LookupFunction } from 'node:net';
import { BodyError } from './http-common.js';

// Unconditionally blocked ranges: metadata, link-local, unspecified, CGNAT, multicast, broadcast,
// documentation, benchmarking, and transition prefixes.
const ALWAYS_BLOCKED_V4 = new BlockList();
for (const [network, prefix] of [
  ['0.0.0.0', 8],
  ['100.64.0.0', 10],
  ['169.254.0.0', 16],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
] as const) {
  ALWAYS_BLOCKED_V4.addSubnet(network, prefix, 'ipv4');
}

const LOOPBACK_V4 = new BlockList();
LOOPBACK_V4.addSubnet('127.0.0.0', 8, 'ipv4');

const PRIVATE_LAN_V4 = new BlockList();
for (const [network, prefix] of [
  ['10.0.0.0', 8],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
] as const) {
  PRIVATE_LAN_V4.addSubnet(network, prefix, 'ipv4');
}

const LOOPBACK_V6 = new BlockList();
LOOPBACK_V6.addAddress('::1', 'ipv6');

const ALWAYS_BLOCKED_V6 = new BlockList();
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
  // AWS IPv6 IMDS (fd00:ec2::254) and EC2 internal ULA block must be blocked before PRIVATE_LAN_V6.
  ['fd00:ec2::254', 128],
  ['fd00:ec2::', 32],
  ['fe80::', 10],
  ['fec0::', 10],
  ['ff00::', 8],
] as const) {
  ALWAYS_BLOCKED_V6.addSubnet(network, prefix, 'ipv6');
}

const PRIVATE_LAN_V6 = new BlockList();
PRIVATE_LAN_V6.addSubnet('fc00::', 7, 'ipv6');

export function bareHost(url: URL): string {
  const lower = url.hostname.toLowerCase().replace(/\.$/, '');
  return lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
}

export function isLoopbackHost(host: string): boolean {
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

export function isLoopbackIp(ip: string): boolean {
  const clean = ip.trim().replace(/^\[|\]$/g, '');
  if (clean === '' || clean.includes('%')) return false;
  const family = isIP(clean);
  if (family === 4) return LOOPBACK_V4.check(clean, 'ipv4');
  if (family === 6) return LOOPBACK_V6.check(clean, 'ipv6');
  return false;
}

export function isAlwaysBlockedIp(ip: string): boolean {
  const clean = ip.trim().replace(/^\[|\]$/g, '');
  if (clean === '' || clean.includes('%')) return true;
  const family = isIP(clean);
  if (family === 4) return ALWAYS_BLOCKED_V4.check(clean, 'ipv4');
  if (family === 6) {
    if (LOOPBACK_V6.check(clean, 'ipv6')) return false;
    return ALWAYS_BLOCKED_V6.check(clean, 'ipv6');
  }
  return true;
}

export function isPrivateLanIp(ip: string): boolean {
  const clean = ip.trim().replace(/^\[|\]$/g, '');
  const family = isIP(clean);
  if (family === 4) return PRIVATE_LAN_V4.check(clean, 'ipv4');
  if (family === 6) return PRIVATE_LAN_V6.check(clean, 'ipv6');
  return false;
}

export interface LocalEndpointPolicy {
  /** Permit explicit RFC1918 / ULA private LAN hosts (admin opt-in). Default false (loopback only). */
  readonly allowPrivateHost?: boolean;
  /** Permit explicit public HTTPS endpoints (admin opt-in). Default false. */
  readonly allowRemoteHttps?: boolean;
  /** Optional explicit host allowlist (exact lowercase hostnames). */
  readonly allowedHosts?: readonly string[];
}

/**
 * Validates a local/self-hosted OpenAI-compatible endpoint URL strictly against SSRF rules.
 * - Default policy allows loopback (`127.0.0.1`, `[::1]`, `localhost`) over HTTP/HTTPS.
 * - Link-local, cloud metadata (`169.254.169.254`), `0.0.0.0/8`, CGNAT, IPv4-mapped IPv6,
 *   AWS IPv6 IMDS (`fd00:ec2::/32`), and multicast addresses are ALWAYS refused.
 * - Private LAN RFC1918/ULA hosts require explicit `allowPrivateHost: true`.
 * - Non-private remote hosts require HTTPS AND explicit `allowRemoteHttps: true`.
 * - Normalizes `/`, `/v1`, and `/v1/` to `url.origin`; rejects query, fragment, and other paths.
 */
export function validateLocalEndpointUrl(
  raw: string | undefined,
  defaultBaseUrl: string,
  policy: LocalEndpointPolicy = {}
): string | null {
  const value = raw === undefined || raw.trim() === '' ? defaultBaseUrl : raw.trim();
  if (value.length > 500 || value.includes('\0') || value.includes('#')) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  if (!['/', '/v1', '/v1/'].includes(url.pathname)) return null;

  const host = bareHost(url);
  if (host === '') return null;
  if (policy.allowedHosts !== undefined && policy.allowedHosts.length > 0) {
    const normalizedAllowed = new Set(policy.allowedHosts.map((h) => h.trim().toLowerCase()));
    if (!normalizedAllowed.has(host)) return null;
  }

  if (isLoopbackHost(host)) {
    return url.origin;
  }

  const family = isIP(host);
  if (family !== 0) {
    if (isAlwaysBlockedIp(host) || isLoopbackIp(host)) return null;
    if (isPrivateLanIp(host)) {
      return policy.allowPrivateHost === true ? url.origin : null;
    }
    return url.protocol === 'https:' && policy.allowRemoteHttps === true ? url.origin : null;
  }

  const isLocalName =
    !host.includes('.') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.lan');
  if (isLocalName) {
    return policy.allowPrivateHost === true ? url.origin : null;
  }
  return url.protocol === 'https:' && policy.allowRemoteHttps === true ? url.origin : null;
}

/**
 * Resolves DNS for a local/self-hosted model endpoint, verifies every resolved IP against SSRF
 * policy, and returns exact validated addresses for DNS-pinned socket connection (preventing
 * TOCTOU DNS rebinding). Returns null if resolution fails or any address violates policy.
 */
export async function resolveAndVerifyLocalHost(
  endpointOrigin: string,
  policy: LocalEndpointPolicy = {},
  resolveHost: (hostname: string) => Promise<readonly string[]> = async (hostname) =>
    (await lookup(hostname, { all: true, verbatim: true })).map((entry) => entry.address)
): Promise<readonly LookupAddress[] | null> {
  const parsed = new URL(endpointOrigin);
  const host = bareHost(parsed);
  const literalFamily = isIP(host);
  if (literalFamily === 4 || literalFamily === 6) {
    if (isLoopbackHost(host)) {
      return [{ address: host, family: literalFamily }];
    }
    if (isAlwaysBlockedIp(host) || isLoopbackIp(host)) return null;
    if (isPrivateLanIp(host)) {
      return policy.allowPrivateHost === true ? [{ address: host, family: literalFamily }] : null;
    }
    return parsed.protocol === 'https:' && policy.allowRemoteHttps === true
      ? [{ address: host, family: literalFamily }]
      : null;
  }
  if (host === 'localhost') {
    try {
      const resolved = await resolveHost(host);
      const loopbackAddrs: LookupAddress[] = [];
      for (const addr of resolved) {
        const fam = isIP(addr);
        if ((fam === 4 || fam === 6) && isLoopbackIp(addr)) {
          loopbackAddrs.push({ address: addr, family: fam });
        }
      }
      return loopbackAddrs.length > 0 ? loopbackAddrs : [{ address: '127.0.0.1', family: 4 }];
    } catch {
      return [{ address: '127.0.0.1', family: 4 }];
    }
  }
  let addresses: readonly string[];
  try {
    addresses = await resolveHost(host);
  } catch {
    return null;
  }
  if (addresses.length === 0) return null;
  const validated: LookupAddress[] = [];
  for (const addr of addresses) {
    const family = isIP(addr);
    if ((family !== 4 && family !== 6) || isAlwaysBlockedIp(addr) || isLoopbackIp(addr)) {
      return null;
    }
    if (isPrivateLanIp(addr)) {
      if (policy.allowPrivateHost !== true) return null;
      validated.push({ address: addr, family });
      continue;
    }
    // Non-private public IP resolution requires HTTPS and explicit remote opt-in.
    if (parsed.protocol !== 'https:' || policy.allowRemoteHttps !== true) return null;
    validated.push({ address: addr, family });
  }
  return validated;
}

function pinnedLookup(addresses: readonly LookupAddress[], label: string): LookupFunction {
  return function lookupPinned(_hostname, options, callback): void {
    const wantAll = options.all === true;
    const requestedFamily = typeof options.family === 'number' ? options.family : 0;
    const chosen =
      requestedFamily === 4 || requestedFamily === 6
        ? addresses.filter((entry) => entry.family === requestedFamily)
        : addresses;
    if (chosen.length === 0) {
      const err = Object.assign(new Error(`no validated ${label} address available`), {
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

export function pinnedLocalRequest(
  rawUrl: string,
  addresses: readonly LookupAddress[],
  label: string,
  init: {
    readonly method: 'GET' | 'POST';
    readonly headers: Readonly<Record<string, string>>;
    readonly body?: string;
    readonly signal: AbortSignal;
    readonly maxBytes: number;
  }
): Promise<Response> {
  const url = new URL(rawUrl);
  const host = bareHost(url);
  const isHttps = url.protocol === 'https:';
  const defaultPort = isHttps ? 443 : 80;
  const port = url.port !== '' ? Number(url.port) : defaultPort;
  const bodyBuf = init.body !== undefined ? Buffer.from(init.body, 'utf8') : undefined;
  const reqHeaders: Record<string, string> = {
    host: url.host,
    ...init.headers,
    ...(bodyBuf !== undefined ? { 'content-length': String(bodyBuf.byteLength) } : {}),
  };

  return new Promise<Response>((resolvePromise, rejectPromise) => {
    const onResponse = (res: import('node:http').IncomingMessage) => {
      const status = res.statusCode ?? 0;
      const respHeaders = new Headers();
      for (const [k, v] of Object.entries(res.headers)) {
        if (typeof v === 'string') respHeaders.append(k, v);
        else if (Array.isArray(v)) {
          for (const item of v) respHeaders.append(k, item);
        }
      }
      if (status >= 300 && status < 400) {
        res.destroy();
        resolvePromise(new Response(null, { status, headers: respHeaders }));
        return;
      }
      const clHeader = respHeaders.get('content-length');
      if (clHeader !== null && Number(clHeader) > init.maxBytes) {
        res.destroy();
        rejectPromise(new BodyError('too_large'));
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      let settled = false;
      const fail = (err: unknown) => {
        if (settled) return;
        settled = true;
        rejectPromise(err instanceof Error ? err : new Error(`${label} response failed`));
      };
      res.on('data', (chunk: Buffer) => {
        if (settled) return;
        total += chunk.length;
        if (total > init.maxBytes) {
          res.destroy();
          fail(new BodyError('too_large'));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        if (settled) return;
        settled = true;
        const payload = Buffer.concat(chunks);
        const allowBody = status >= 200 && status !== 204 && status !== 304;
        resolvePromise(
          new Response(allowBody ? payload : null, {
            status: status >= 200 && status <= 599 ? status : 502,
            headers: respHeaders,
          })
        );
      });
      res.on('error', fail);
    };

    const baseOpts = {
      hostname: host,
      port,
      path: `${url.pathname}${url.search}`,
      method: init.method,
      headers: reqHeaders,
      agent: false,
      lookup: pinnedLookup(addresses, label),
      signal: init.signal,
    };

    const req = isHttps
      ? httpsRequest(
          {
            ...baseOpts,
            protocol: 'https:',
            ...(isIP(host) === 0 ? { servername: host } : {}),
            rejectUnauthorized: true,
          },
          onResponse
        )
      : httpRequest(
          {
            ...baseOpts,
            protocol: 'http:',
          },
          onResponse
        );

    req.on('error', (error) => rejectPromise(error));
    if (bodyBuf !== undefined) {
      req.write(bodyBuf);
    }
    req.end();
  });
}
