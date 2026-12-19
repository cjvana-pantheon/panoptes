// Network address classification, DNS-pinned lookup, and SSRF-guarded manual HTTPS redirect
// helpers shared by all outbound scanner clients (feeds, eol, addresses, exploits, surface,
// container image registries, and parity engines).

import type { LookupAddress } from 'node:dns';
import { lookup } from 'node:dns/promises';
import { request as httpsRequest } from 'node:https';
import { BlockList, type LookupFunction, isIP } from 'node:net';
import { Readable } from 'node:stream';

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

// Separate BlockList for IPv6 so `::ffff:0:0/96` never shadows IPv4 lookups (Node's BlockList
// maps IPv4 addresses into `::ffff:0:0/96` internally when checking a shared instance).
// Full IANA IPv6 special-purpose and transition ranges (unspecified, loopback, IPv4-compatible,
// IPv4-mapped, SIIT IPv4-translated, NAT64 well-known & local-use, discard, IETF protocol/Teredo,
// documentation, 6to4, SRv6, ULA, link-local, deprecated site-local, and multicast).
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

/** Whether connecting to `address` would reach a private, loopback, link-local, transition, or reserved host. */
export function isPrivateAddress(address: string): boolean {
  const clean = address.trim().replace(/^\[|\]$/g, '');
  if (clean === '' || clean.includes('%')) return true;
  const family = isIP(clean);
  if (family === 4) return PRIVATE_V4.check(clean, 'ipv4');
  if (family === 6) return PRIVATE_V6.check(clean, 'ipv6');
  return true;
}

/**
 * Builds a Node `net.Socket` / `https.request` `lookup` callback pinned strictly
 * to the pre-validated IP addresses, eliminating DNS rebinding TOCTOU while
 * preserving multi-address (IPv6 + IPv4) fallback.
 */
export function pinnedLookup(addresses: readonly LookupAddress[]): LookupFunction {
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

export class SafeRedirectError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = 'SafeRedirectError';
    this.code = code;
  }
}

export type ResolveAddresses = (hostname: string) => Promise<readonly LookupAddress[]>;

export interface SafeRedirectFetchOptions {
  maxRedirects?: number;
  resolve?: ResolveAddresses;
  /**
   * Optional allowlist of bare lowercase hostnames permitted on every request and redirect hop.
   * Enforced before DNS resolution so callers can pin redirect hosts without passing a custom
   * `resolve` wrapper (preserving socket-level DNS pinning for `globalThis.fetch`).
   */
  allowedHosts?: ReadonlySet<string>;
  /**
   * Permit an explicitly operator-configured initial local/loopback HTTP(S) URL (used by tests
   * and local Docker stand-ins). Redirect hops NEVER inherit this exception.
   */
  allowLocalInitial?: boolean;
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const NULL_BODY_STATUSES = new Set([204, 205, 304]);
const SENSITIVE_REDIRECT_HEADERS = new Set(['authorization', 'cookie', 'proxy-authorization']);

function bareHostname(url: URL): string {
  const lower = url.hostname.toLowerCase().replace(/\.$/, '');
  return lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
}

function isLocalConfiguredHost(url: URL): boolean {
  if (url.username !== '' || url.password !== '') return false;
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return false;
  const bare = bareHostname(url);
  return bare === 'localhost' || bare === '127.0.0.1' || bare === '::1' || !bare.includes('.');
}

async function defaultResolveAddresses(hostname: string): Promise<readonly LookupAddress[]> {
  return lookup(hostname, { all: true, verbatim: true });
}

async function validatePublicHttpsUrl(
  url: URL,
  checkDns: boolean,
  resolve: ResolveAddresses,
  allowedHosts: ReadonlySet<string> | undefined
): Promise<{ bare: string; addresses: readonly LookupAddress[] }> {
  if (url.protocol !== 'https:') {
    throw new SafeRedirectError('non_https', 'only https URLs are permitted');
  }
  if (url.port !== '' && url.port !== '443') {
    throw new SafeRedirectError('non_standard_port', 'only standard HTTPS port 443 is permitted');
  }
  if (url.username !== '' || url.password !== '') {
    throw new SafeRedirectError('embedded_credentials', 'URL must not contain credentials');
  }
  const bare = bareHostname(url);
  if (bare === '' || isIP(bare) !== 0) {
    throw new SafeRedirectError('ip_literal', 'IP literal URLs are refused');
  }
  if (
    !bare.includes('.') ||
    bare === 'localhost' ||
    bare.endsWith('.localhost') ||
    bare.endsWith('.local') ||
    bare.endsWith('.internal')
  ) {
    throw new SafeRedirectError('local_host', 'local and internal hostnames are refused');
  }
  if (allowedHosts !== undefined && !allowedHosts.has(bare)) {
    throw new SafeRedirectError(
      'redirect_host_refused',
      `redirect to unpinned host ${bare} refused`
    );
  }
  if (!checkDns) return { bare, addresses: [] };
  let resolved: readonly LookupAddress[];
  try {
    resolved = await resolve(bare);
  } catch {
    throw new SafeRedirectError('dns_failed', 'target hostname could not be resolved');
  }
  if (resolved.length === 0) {
    throw new SafeRedirectError('dns_empty', 'target hostname resolved to no addresses');
  }
  for (const entry of resolved) {
    if (isPrivateAddress(entry.address)) {
      throw new SafeRedirectError('private_ip', 'target hostname resolved to a private address');
    }
  }
  return { bare, addresses: resolved };
}

function serializeHeaders(
  initHeaders: NonNullable<RequestInit['headers']> | undefined
): Record<string, string> {
  const out: Record<string, string> = {};
  if (initHeaders === undefined) return out;
  const h = new Headers(initHeaders);
  h.forEach((value, key) => {
    out[key] = value;
  });
  return out;
}

function stripCrossOriginHeaders(headers: Headers): void {
  for (const name of SENSITIVE_REDIRECT_HEADERS) {
    headers.delete(name);
  }
}

function pinnedHttpsWebResponse(
  url: URL,
  bareHost: string,
  addresses: readonly LookupAddress[],
  init: RequestInit
): Promise<Response> {
  return new Promise((resolvePromise, rejectPromise) => {
    const method = (init.method ?? 'GET').toUpperCase();
    const headers = serializeHeaders(init.headers);
    const bodyText =
      typeof init.body === 'string'
        ? init.body
        : init.body instanceof Uint8Array
          ? Buffer.from(init.body)
          : init.body instanceof ArrayBuffer
            ? Buffer.from(init.body)
            : undefined;
    if (bodyText !== undefined && headers['content-length'] === undefined) {
      headers['content-length'] = String(Buffer.byteLength(bodyText));
    }
    const req = httpsRequest(
      {
        protocol: 'https:',
        hostname: bareHost,
        port: 443,
        path: `${url.pathname}${url.search}`,
        method,
        headers,
        agent: false,
        servername: bareHost,
        lookup: pinnedLookup(addresses),
        ...(init.signal == null ? {} : { signal: init.signal }),
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if (status < 200 || status > 599) {
          res.destroy();
          rejectPromise(new Error(`unexpected HTTP status ${status}`));
          return;
        }
        const responseHeaders = new Headers();
        for (const [key, value] of Object.entries(res.headers)) {
          if (value === undefined) continue;
          if (Array.isArray(value)) {
            for (const item of value) responseHeaders.append(key, item);
          } else {
            responseHeaders.set(key, value);
          }
        }
        if (method === 'HEAD' || NULL_BODY_STATUSES.has(status) || REDIRECT_STATUSES.has(status)) {
          res.destroy();
          resolvePromise(new Response(null, { status, headers: responseHeaders }));
          return;
        }
        const webBody = Readable.toWeb(res) as ReadableStream<Uint8Array>;
        resolvePromise(new Response(webBody, { status, headers: responseHeaders }));
      }
    );
    req.on('error', rejectPromise);
    if (bodyText !== undefined) req.write(bodyText);
    req.end();
  });
}

/**
 * Fetches `rawUrl` with manual redirects (at most `maxRedirects`, default 3). Every redirect hop
 * must be HTTPS on port 443 without credentials, IP literals, local names, or private/special IPs.
 * When using the global `fetch` against a public HTTPS endpoint, connects via a DNS-pinned HTTPS
 * request so DNS rebinding cannot redirect the socket to a private network.
 */
export async function fetchWithSafeRedirects(
  fetcher: (url: string, init: RequestInit) => Promise<Response>,
  rawUrl: string,
  init: RequestInit,
  options: SafeRedirectFetchOptions = {}
): Promise<Response> {
  const maxRedirects = options.maxRedirects ?? 3;
  const allowLocalInitial = options.allowLocalInitial ?? true;
  const usingGlobalFetch = fetcher === globalThis.fetch;
  const checkDns = usingGlobalFetch || options.resolve !== undefined;
  const resolve = options.resolve ?? defaultResolveAddresses;
  const allowedHosts =
    options.allowedHosts === undefined
      ? undefined
      : new Set(
          [...options.allowedHosts].map((host) => {
            const lower = host.trim().toLowerCase().replace(/\.$/, '');
            return lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
          })
        );

  let currentUrl: URL;
  try {
    currentUrl = new URL(rawUrl);
  } catch {
    throw new SafeRedirectError('invalid_url', 'target URL is not a valid URL');
  }

  let method = (init.method ?? 'GET').toUpperCase();
  let body = init.body;
  const headers = new Headers(init.headers);

  for (let hop = 0; ; hop += 1) {
    const localInitial = hop === 0 && allowLocalInitial && isLocalConfiguredHost(currentUrl);
    let response: Response;
    if (localInitial) {
      const bare = bareHostname(currentUrl);
      if (allowedHosts !== undefined && !allowedHosts.has(bare)) {
        throw new SafeRedirectError(
          'redirect_host_refused',
          `redirect to unpinned host ${bare} refused`
        );
      }
      response = await fetcher(currentUrl.toString(), {
        ...init,
        method,
        headers,
        ...(body === undefined ? {} : { body }),
        redirect: 'manual',
      });
    } else {
      const { bare, addresses } = await validatePublicHttpsUrl(
        currentUrl,
        checkDns,
        resolve,
        allowedHosts
      );
      const reqInit: RequestInit = {
        ...init,
        method,
        headers,
        ...(body === undefined ? {} : { body }),
        redirect: 'manual',
      };
      response =
        usingGlobalFetch && options.resolve === undefined
          ? await pinnedHttpsWebResponse(currentUrl, bare, addresses, reqInit)
          : await fetcher(currentUrl.toString(), reqInit);
    }

    if (!REDIRECT_STATUSES.has(response.status)) {
      return response;
    }

    const location = response.headers.get('location');
    if (location === null || location.trim() === '') {
      return response;
    }
    await response.body?.cancel().catch(() => undefined);

    if (hop >= maxRedirects) {
      throw new SafeRedirectError('too_many_redirects', `more than ${maxRedirects} redirects`);
    }

    let nextUrl: URL;
    try {
      nextUrl = new URL(location, currentUrl);
    } catch {
      throw new SafeRedirectError('invalid_redirect', 'redirect target is not a valid URL');
    }

    if (nextUrl.origin !== currentUrl.origin) {
      stripCrossOriginHeaders(headers);
    }
    if (
      response.status === 303 ||
      ((response.status === 301 || response.status === 302) &&
        method !== 'GET' &&
        method !== 'HEAD')
    ) {
      method = 'GET';
      body = undefined;
      headers.delete('content-type');
    }

    currentUrl = nextUrl;
  }
}
