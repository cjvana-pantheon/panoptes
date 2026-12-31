// Standard OpenID Connect (OIDC) SSO with PKCE S256, AES-256-GCM sealed state cookies,
// SSRF-guarded discovery/token/JWKS fetches, and pure Node.js node:crypto RS256/ES256/EdDSA
// signature verification with JWKS caching and key-rotation refresh.

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPublicKey,
  hkdfSync,
  type JsonWebKey,
  randomBytes,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';
import type { LookupAddress } from 'node:dns';
import { lookup } from 'node:dns/promises';
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readFileSync,
  readlinkSync,
  realpathSync,
} from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { BlockList, isIP, type LookupFunction } from 'node:net';
import path from 'node:path';
import { OIDC_TRUST_MODES, type AccountRole, type OidcTrustMode } from '@panoptes/core';
import { z } from 'zod';

export { OIDC_TRUST_MODES, type OidcTrustMode };

export const OIDC_STATE_COOKIE = 'panoptes_oidc_state';
export const OIDC_STATE_TTL_SECONDS = 600;
const OIDC_STATE_AAD = Buffer.from('panoptes-oidc-state-v1', 'ascii');
const DEFAULT_LABEL = 'SSO';
const DEFAULT_SCOPES = 'openid email profile';
const DISCOVERY_CACHE_MS = 10 * 60_000;
const JWKS_CACHE_MS = 10 * 60_000;
const JWKS_REFRESH_COOLDOWN_MS = 30_000;
const HTTP_TIMEOUT_MS = 10_000;
const MAX_JSON_BYTES = 256 * 1024;
const MAX_ID_TOKEN_LENGTH = 16_384;
const MAX_SECRET_FILE_BYTES = 4096;
const IAT_FUTURE_SKEW_SECONDS = 60;

// Separate IPv4 and IPv6 blocklists so ::ffff:0:0/96 never shadows IPv4 checks.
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

/** Whether an IPv4 or IPv6 literal is private, loopback, link-local, metadata, or reserved. */
export function isPrivateOidcIp(address: string): boolean {
  const clean = address.trim().replace(/^\[|\]$/g, '');
  if (clean === '' || clean.includes('%')) return true;
  const family = isIP(clean);
  if (family === 4) return PRIVATE_V4.check(clean, 'ipv4');
  if (family === 6) return PRIVATE_V6.check(clean, 'ipv6');
  return true;
}

export class OidcUnavailableError extends Error {
  constructor() {
    super('OIDC identity provider unavailable');
    this.name = 'OidcUnavailableError';
  }
}

export const OIDC_REFUSALS = [
  'oidc_error',
  'missing_code',
  'missing_state',
  'missing_cookie',
  'cookie_invalid',
  'cookie_expired',
  'state_mismatch',
  'token_exchange_failed',
  'missing_id_token',
  'malformed',
  'alg',
  'typ',
  'no_key',
  'many_keys',
  'signature',
  'claim_iss',
  'claim_aud',
  'claim_azp',
  'claim_exp',
  'claim_iat',
  'claim_nbf',
  'claim_nonce',
  'claim_sub',
  'claim_email',
  'email_unverified',
  'not_allowed',
  'account_disabled',
  'other',
] as const;
export type OidcRefusal = (typeof OIDC_REFUSALS)[number];

export interface OidcIdentity {
  email: string;
  displayName: string;
  subject: string;
  /** Defined only when PANOPTES_OIDC_ADMIN_GROUPS is configured. */
  role: AccountRole | undefined;
  /** False in existing_accounts trust mode: never auto-provision unknown emails. */
  autoProvision?: boolean | undefined;
  /** Whether the ID token carried a groups list, even an empty one. */
  hasGroupsClaim?: boolean | undefined;
}

export type OidcDecision =
  | { identity: OidcIdentity; refused?: never; forbidden?: never }
  | { refused: OidcRefusal; forbidden?: boolean; identity?: never };

export interface OidcProviderSummary {
  readonly clientId: string;
  readonly trustMode: OidcTrustMode;
  readonly allowedDomains: readonly string[];
  readonly allowedEmails: readonly string[];
  readonly allowedGroups: readonly string[];
  readonly adminGroups: readonly string[];
  readonly scopes: string;
  readonly hasClientSecret: boolean;
}

export interface OidcProvider {
  readonly label: string;
  readonly issuer: string;
  readonly summary?: OidcProviderSummary;
  startAuthorization(now: Date): Promise<{ authorizeUrl: string; cookieValue: string }>;
  completeCallback(params: {
    code: string | undefined;
    state: string | undefined;
    error: string | undefined;
    cookieValue: string | undefined;
    now: Date;
  }): Promise<OidcDecision>;
}

export type OidcService = OidcProvider;

export interface OidcConfigInput {
  readonly issuer: string;
  readonly clientId: string;
  /** Present for confidential clients; omit for public PKCE S256 clients. */
  readonly clientSecret?: string | (() => string) | undefined;
  /** Pre-derived 32-byte AES-256-GCM state cookie key (derived from clientSecret when omitted). */
  readonly stateCookieKey?: Buffer | undefined;
  readonly label?: string | undefined;
  readonly trustMode?: OidcTrustMode | undefined;
  readonly allowedDomains: readonly string[];
  readonly allowedEmails: readonly string[];
  readonly allowedGroups?: readonly string[] | undefined;
  readonly adminGroups?: readonly string[] | undefined;
  readonly scopes?: string | undefined;
  readonly publicUrl: string;
}

export interface OidcDiscoveryTestResult {
  readonly ok: boolean;
  readonly issuer?: string;
  readonly authorization_endpoint?: string;
  readonly token_endpoint?: string;
  readonly jwks_uri?: string;
  readonly error?: string;
}

export type ResolveHostFn = (hostname: string) => Promise<readonly string[]>;

export interface OidcConfigOptions {
  /** Explicit test-only override allowing loopback HTTP IdPs (127.0.0.1 / [::1] / localhost). */
  allowInsecureLoopback?: boolean;
  resolveHost?: ResolveHostFn;
  fetcher?: typeof fetch;
  jwksRefreshCooldownMs?: number;
}

const DOMAIN_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const SCOPE_TOKEN_PATTERN = /^[A-Za-z0-9._:/-]+$/;
const LABEL_PATTERN = /^[\x20-\x7e]{1,48}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const ALLOWED_ALGS = ['RS256', 'ES256', 'EdDSA'] as const;
type AllowedAlg = (typeof ALLOWED_ALGS)[number];

const emailSchema = z.email().max(254).toLowerCase();
const timestampSchema = z.int().positive().max(8_640_000_000_000);

const discoverySchema = z.object({
  issuer: z.string().min(1).max(2048),
  authorization_endpoint: z.string().min(1).max(2048),
  token_endpoint: z.string().min(1).max(2048),
  jwks_uri: z.string().min(1).max(2048),
});

const jwkSchema = z
  .object({
    kty: z.enum(['RSA', 'EC', 'OKP']),
    kid: z.string().min(1).max(256).optional(),
    use: z.string().optional(),
    key_ops: z.array(z.string()).optional(),
    alg: z.string().optional(),
    crv: z.string().optional(),
    n: z.string().optional(),
    e: z.string().optional(),
    x: z.string().optional(),
    y: z.string().optional(),
  })
  .loose();
type ParsedJwk = z.infer<typeof jwkSchema>;

const jwksSchema = z.object({
  keys: z.array(z.unknown()).max(200),
});

const tokenResponseSchema = z.object({
  id_token: z.string().min(1).max(MAX_ID_TOKEN_LENGTH),
});

const stateCookiePayloadSchema = z.strictObject({
  state: z.string().regex(/^[A-Za-z0-9_-]{32,128}$/),
  nonce: z.string().regex(/^[A-Za-z0-9_-]{32,128}$/),
  code_verifier: z.string().regex(/^[A-Za-z0-9_-]{43,128}$/),
  exp: z.int().positive(),
});

const jwtHeaderSchema = z.object({
  alg: z.string(),
  kid: z.string().min(1).max(256).optional(),
  typ: z.string().optional(),
});

function isLoopbackHost(hostname: string): boolean {
  const bare = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return bare === 'localhost' || bare === '127.0.0.1' || bare === '::1';
}

function validateUrlSyntax(
  raw: string,
  allowInsecureLoopback: boolean,
  label: string
): { url: URL; bareHost: string } {
  const trimmed = raw.trim();
  if (
    trimmed === '' ||
    trimmed.length > 2048 ||
    trimmed.includes('\0') ||
    trimmed.includes('#') ||
    trimmed !== raw
  ) {
    throw new Error(`Invalid OIDC ${label} URL.`);
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new Error(`Invalid OIDC ${label} URL.`);
  }
  if (url.username !== '' || url.password !== '' || url.hash !== '') {
    throw new Error(`OIDC ${label} URL must not contain credentials or fragments.`);
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (bare === '') throw new Error(`Invalid OIDC ${label} host.`);

  if (allowInsecureLoopback) {
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new Error(`OIDC ${label} URL must use HTTP or HTTPS.`);
    }
    if (url.protocol === 'http:' && !isLoopbackHost(bare)) {
      throw new Error(`OIDC ${label} URL requires HTTPS outside loopback tests.`);
    }
    if (!isLoopbackHost(bare) && isIP(bare) !== 0 && isPrivateOidcIp(bare)) {
      throw new Error(`OIDC ${label} URL must not target a private address.`);
    }
    return { url, bareHost: bare };
  }

  if (url.protocol !== 'https:') {
    throw new Error(`OIDC ${label} URL must use HTTPS.`);
  }
  if (isIP(bare) !== 0) {
    throw new Error(`OIDC ${label} URL must not use an IP literal.`);
  }
  if (
    !bare.includes('.') ||
    bare === 'localhost' ||
    bare.endsWith('.localhost') ||
    bare.endsWith('.local') ||
    bare.endsWith('.internal') ||
    bare.endsWith('.lan') ||
    bare.endsWith('.home.arpa')
  ) {
    throw new Error(`OIDC ${label} URL must use a public hostname.`);
  }
  return { url, bareHost: bare };
}

function validatePublicRedirectOrigin(publicUrl: string, allowInsecureLoopback: boolean): string {
  const parsed = URL.parse(publicUrl);
  if (
    !parsed ||
    !['http:', 'https:'].includes(parsed.protocol) ||
    parsed.origin !== publicUrl ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    throw new Error('Check PANOPTES_PUBLIC_URL for OIDC SSO.');
  }
  if (parsed.protocol === 'http:' && !allowInsecureLoopback && !isLoopbackHost(parsed.hostname)) {
    throw new Error('OIDC SSO requires an HTTPS PANOPTES_PUBLIC_URL for non-loopback hosts.');
  }
  return parsed.origin;
}

const K8S_DATA_LINK_PATTERN = /^\.\.data\/([^/\\\0]+)$/;
const K8S_DATA_DIR_PATTERN = /^\.\.[A-Za-z0-9._-]+$/;

/**
 * Opens a secret file without following arbitrary symlinks, while allowing Kubernetes
 * Secret projected volume same-directory `..data/<key>` symlinks and mode 0400/0440
 * (rejecting world-readable and group-writable permissions).
 */
export function readSecretFileBytesSync(
  filePath: string,
  maxBytes: number,
  envName: string
): Buffer {
  if (!filePath || filePath.includes('\0') || !path.isAbsolute(filePath)) {
    throw new Error(`${envName} must be an absolute path.`);
  }
  let fd: number | undefined;
  try {
    try {
      fd = openSync(filePath, constants.O_RDONLY | constants.O_NOFOLLOW);
    } catch (openError) {
      const code = (openError as NodeJS.ErrnoException | undefined)?.code;
      if (code !== 'ELOOP' && code !== 'EMLINK') throw openError;
      const linkStat = lstatSync(filePath);
      if (!linkStat.isSymbolicLink()) throw openError;
      const linkTarget = readlinkSync(filePath);
      const match = K8S_DATA_LINK_PATTERN.exec(linkTarget);
      const keyName = match?.[1];
      if (!keyName || keyName === '.' || keyName === '..') throw openError;
      const dir = path.dirname(filePath);
      const dataLink = path.join(dir, '..data');
      const dataStat = lstatSync(dataLink);
      let targetDir: string;
      if (dataStat.isSymbolicLink()) {
        const dataTarget = readlinkSync(dataLink);
        if (dataTarget === '..' || !K8S_DATA_DIR_PATTERN.test(dataTarget)) throw openError;
        targetDir = path.join(dir, dataTarget);
      } else if (dataStat.isDirectory()) {
        targetDir = dataLink;
      } else {
        throw openError;
      }
      const candidate = path.join(targetDir, keyName);
      const realDir = realpathSync(dir);
      const realCandidate = realpathSync(candidate);
      const rel = path.relative(realDir, realCandidate);
      if (path.isAbsolute(rel) || rel === '' || rel === '..' || rel.startsWith('..' + path.sep)) {
        throw openError;
      }
      fd = openSync(candidate, constants.O_RDONLY | constants.O_NOFOLLOW);
    }
    const stats = fstatSync(fd);
    if (!stats.isFile() || stats.size === 0 || stats.size > maxBytes) {
      throw new Error(`${envName} must be a non-empty regular file.`);
    }
    if (process.platform !== 'win32' && (stats.mode & 0o027) !== 0) {
      throw new Error(`${envName} must have restricted permissions (0400 or 0440).`);
    }
    return readFileSync(fd);
  } catch (error) {
    if (error instanceof Error && error.message.startsWith(envName)) {
      throw error;
    }
    throw new Error(`${envName} could not be read.`, { cause: error });
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close errors.
      }
    }
  }
}

/** Reads an OIDC client secret from a restricted (0400/0440) absolute file without following arbitrary symlinks. */
export function readOidcSecretFile(filePath: string): string {
  const raw = readSecretFileBytesSync(
    filePath,
    MAX_SECRET_FILE_BYTES,
    'PANOPTES_OIDC_CLIENT_SECRET_FILE'
  )
    .toString('utf8')
    .replace(/\r?\n$/, '');
  if (raw.length === 0 || raw.length > 2048 || /[\r\n\0]/.test(raw)) {
    throw new Error('PANOPTES_OIDC_CLIENT_SECRET_FILE contains an invalid secret value.');
  }
  return raw;
}

async function defaultResolveHost(hostname: string): Promise<readonly string[]> {
  const rows = await lookup(hostname, { all: true, verbatim: true });
  return rows.map((row) => row.address);
}

async function resolveAndCheckOutboundUrl(
  rawUrl: string,
  allowInsecureLoopback: boolean,
  resolveHost: ResolveHostFn
): Promise<{ url: URL; hostname: string; addresses: readonly LookupAddress[] }> {
  const { url, bareHost } = validateUrlSyntax(rawUrl, allowInsecureLoopback, 'endpoint');
  if (allowInsecureLoopback && isLoopbackHost(bareHost)) {
    const family = isIP(bareHost);
    const addresses: LookupAddress[] =
      family === 4 || family === 6
        ? [{ address: bareHost, family }]
        : [{ address: '127.0.0.1', family: 4 }];
    return { url, hostname: bareHost, addresses };
  }
  let resolved: readonly string[];
  try {
    resolved = await resolveHost(bareHost);
  } catch {
    throw new OidcUnavailableError();
  }
  if (resolved.length === 0) throw new OidcUnavailableError();
  const addresses: LookupAddress[] = [];
  for (const addr of resolved) {
    const family = isIP(addr);
    if (family === 0 || isPrivateOidcIp(addr)) {
      throw new OidcUnavailableError();
    }
    addresses.push({ address: addr, family });
  }
  return { url, hostname: bareHost, addresses };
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

async function readBoundedFetchBody(response: Response, maxBytes: number): Promise<string> {
  const lengthHeader = response.headers.get('content-length');
  if (lengthHeader !== null && Number(lengthHeader) > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    throw new OidcUnavailableError();
  }
  if (!response.body) return '';
  const reader: ReadableStreamDefaultReader<Uint8Array> = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      total += next.value.byteLength;
      if (total > maxBytes) throw new OidcUnavailableError();
      chunks.push(next.value);
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function fetchJsonGuarded(
  rawUrl: string,
  options: {
    method: 'GET' | 'POST';
    headers?: Record<string, string>;
    body?: string;
    allowInsecureLoopback: boolean;
    resolveHost: ResolveHostFn;
    fetcher?: typeof fetch | undefined;
  }
): Promise<{ status: number; json: unknown }> {
  const target = await resolveAndCheckOutboundUrl(
    rawUrl,
    options.allowInsecureLoopback,
    options.resolveHost
  );
  const signal = AbortSignal.timeout(HTTP_TIMEOUT_MS);

  // Use fetch when explicitly injected or for loopback test servers; use DNS-pinned HTTPS
  // for production remote IdPs to prevent DNS rebinding between lookup and connect.
  if (
    options.fetcher !== undefined ||
    (options.allowInsecureLoopback && target.url.protocol === 'http:')
  ) {
    const runFetch = options.fetcher ?? fetch;
    let response: Response;
    try {
      response = await runFetch(target.url.toString(), {
        method: options.method,
        headers: {
          Accept: 'application/json',
          'User-Agent': 'panoptes-oidc/1',
          ...options.headers,
        },
        ...(options.body !== undefined ? { body: options.body } : {}),
        redirect: 'manual',
        signal,
      });
    } catch {
      throw new OidcUnavailableError();
    }
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel().catch(() => undefined);
      throw new OidcUnavailableError();
    }
    const text = await readBoundedFetchBody(response, MAX_JSON_BYTES);
    let parsed: unknown;
    try {
      parsed = text.length > 0 ? (JSON.parse(text) as unknown) : null;
    } catch {
      parsed = null;
    }
    return { status: response.status, json: parsed };
  }

  return new Promise<{ status: number; json: unknown }>((resolvePromise, rejectPromise) => {
    const bodyBuf = options.body !== undefined ? Buffer.from(options.body, 'utf8') : undefined;
    const req = httpsRequest(
      {
        protocol: 'https:',
        hostname: target.hostname,
        servername: target.hostname,
        port: target.url.port ? Number(target.url.port) : 443,
        path: `${target.url.pathname}${target.url.search}`,
        method: options.method,
        agent: false,
        rejectUnauthorized: true,
        lookup: pinnedLookup(target.addresses),
        signal,
        headers: {
          host: target.url.host,
          accept: 'application/json',
          'user-agent': 'panoptes-oidc/1',
          ...(bodyBuf !== undefined ? { 'content-length': String(bodyBuf.byteLength) } : {}),
          ...options.headers,
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          res.destroy();
          rejectPromise(new OidcUnavailableError());
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        let settled = false;
        const fail = () => {
          if (settled) return;
          settled = true;
          rejectPromise(new OidcUnavailableError());
        };
        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          total += chunk.length;
          if (total > MAX_JSON_BYTES) {
            res.destroy();
            fail();
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (settled) return;
          settled = true;
          const text = Buffer.concat(chunks).toString('utf8');
          let parsed: unknown;
          try {
            parsed = text.length > 0 ? (JSON.parse(text) as unknown) : null;
          } catch {
            parsed = null;
          }
          resolvePromise({ status, json: parsed });
        });
        res.on('error', fail);
      }
    );
    req.on('error', () => rejectPromise(new OidcUnavailableError()));
    if (bodyBuf !== undefined) req.end(bodyBuf);
    else req.end();
  });
}

function constantTimeEqualString(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function deriveCookieKey(secret: string, issuer: string, clientId: string): Buffer {
  const raw = hkdfSync(
    'sha256',
    Buffer.from(secret, 'utf8'),
    Buffer.from('panoptes-oidc-cookie-salt-v1', 'ascii'),
    Buffer.from(`panoptes-oidc-state:${issuer}:${clientId}`, 'utf8'),
    32
  );
  return Buffer.from(raw);
}

function sealStateCookie(key: Buffer, payload: z.infer<typeof stateCookiePayloadSchema>): string {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(OIDC_STATE_AAD);
  const ciphertext = Buffer.concat([
    cipher.update(JSON.stringify(payload), 'utf8'),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return `${iv.toString('base64url')}.${tag.toString('base64url')}.${ciphertext.toString('base64url')}`;
}

function openStateCookie(
  key: Buffer,
  rawCookie: string
): z.infer<typeof stateCookiePayloadSchema> | null {
  if (rawCookie.length === 0 || rawCookie.length > 4096) return null;
  const parts = rawCookie.split('.');
  if (parts.length !== 3) return null;
  const [ivB64, tagB64, dataB64] = parts as [string, string, string];
  if (
    !BASE64URL_PATTERN.test(ivB64) ||
    !BASE64URL_PATTERN.test(tagB64) ||
    !BASE64URL_PATTERN.test(dataB64)
  ) {
    return null;
  }
  const iv = Buffer.from(ivB64, 'base64url');
  const tag = Buffer.from(tagB64, 'base64url');
  const data = Buffer.from(dataB64, 'base64url');
  if (iv.length !== 12 || tag.length !== 16 || data.length === 0) return null;
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAAD(OIDC_STATE_AAD);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
    const parsed = stateCookiePayloadSchema.safeParse(JSON.parse(plaintext));
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  }
}

function decodeBase64UrlJson(segment: string): unknown {
  if (!BASE64URL_PATTERN.test(segment)) return undefined;
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(
      Buffer.from(segment, 'base64url')
    );
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

function jwkMatchesAlg(jwk: ParsedJwk, alg: AllowedAlg): boolean {
  if (jwk.use !== undefined && jwk.use !== 'sig') return false;
  if (jwk.key_ops !== undefined && !jwk.key_ops.includes('verify')) return false;
  if (jwk.alg !== undefined && jwk.alg !== alg) return false;
  if (alg === 'RS256')
    return jwk.kty === 'RSA' && typeof jwk.n === 'string' && typeof jwk.e === 'string';
  if (alg === 'ES256') {
    return (
      jwk.kty === 'EC' &&
      jwk.crv === 'P-256' &&
      typeof jwk.x === 'string' &&
      typeof jwk.y === 'string'
    );
  }
  return (
    jwk.kty === 'OKP' && (jwk.crv === 'Ed25519' || jwk.crv === 'Ed448') && typeof jwk.x === 'string'
  );
}

function verifyJwsWithJwk(
  signingInput: string,
  signature: Buffer,
  alg: AllowedAlg,
  jwk: ParsedJwk
): boolean {
  try {
    const publicKey = createPublicKey({
      key: jwk as unknown as JsonWebKey,
      format: 'jwk',
    });
    const data = Buffer.from(signingInput, 'ascii');
    if (alg === 'RS256') {
      if (publicKey.asymmetricKeyType !== 'rsa') return false;
      if ((publicKey.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) return false;
      return cryptoVerify('sha256', data, publicKey, signature);
    }
    if (alg === 'ES256') {
      if (
        publicKey.asymmetricKeyType !== 'ec' ||
        publicKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1'
      ) {
        return false;
      }
      if (signature.length !== 64) return false;
      return cryptoVerify('sha256', data, { key: publicKey, dsaEncoding: 'ieee-p1363' }, signature);
    }
    if (publicKey.asymmetricKeyType !== 'ed25519' && publicKey.asymmetricKeyType !== 'ed448') {
      return false;
    }
    return cryptoVerify(null, data, publicKey, signature);
  } catch {
    return false;
  }
}

function parseCommaList(raw: string | undefined): string[] {
  if (!raw || raw.trim() === '') return [];
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function sanitizeDisplayName(rawName: unknown, rawPreferred: unknown, email: string): string {
  for (const candidate of [rawName, rawPreferred]) {
    if (typeof candidate === 'string') {
      const cleaned = candidate.replace(/[\r\n\t\0]+/g, ' ').trim();
      if (cleaned.length >= 1 && cleaned.length <= 120) return cleaned;
      if (cleaned.length > 120) return cleaned.slice(0, 120).trim();
    }
  }
  const local = email.split('@')[0]?.trim() || 'User';
  return local.slice(0, 120);
}

const OIDC_ENV_KEYS = [
  'PANOPTES_OIDC_ISSUER',
  'PANOPTES_OIDC_CLIENT_ID',
  'PANOPTES_OIDC_CLIENT_SECRET_FILE',
  'PANOPTES_OIDC_CLIENT_SECRET',
  'PANOPTES_OIDC_LABEL',
  'PANOPTES_OIDC_TRUST_MODE',
  'PANOPTES_OIDC_ALLOWED_DOMAINS',
  'PANOPTES_OIDC_ALLOWED_EMAILS',
  'PANOPTES_OIDC_ALLOWED_GROUPS',
  'PANOPTES_OIDC_ADMIN_GROUPS',
  'PANOPTES_OIDC_SCOPES',
] as const;

function parseOidcTrustMode(raw: string | undefined): OidcTrustMode {
  const trimmed = raw?.trim().toLowerCase();
  if (!trimmed) return 'allowlist';
  if ((OIDC_TRUST_MODES as readonly string[]).includes(trimmed)) {
    return trimmed as OidcTrustMode;
  }
  throw new Error(`Set PANOPTES_OIDC_TRUST_MODE to one of: ${OIDC_TRUST_MODES.join(', ')}.`);
}

export function createOidcServiceFromConfig(
  config: OidcConfigInput,
  options: OidcConfigOptions = {}
): OidcService {
  const allowInsecureLoopback = options.allowInsecureLoopback === true;
  const resolveHost = options.resolveHost ?? defaultResolveHost;
  const jwksCooldownMs = options.jwksRefreshCooldownMs ?? JWKS_REFRESH_COOLDOWN_MS;

  const rawIssuer = config.issuer.trim();
  if (!rawIssuer) throw new Error('Set PANOPTES_OIDC_ISSUER to enable OIDC SSO.');
  const { url: issuerUrl } = validateUrlSyntax(rawIssuer, allowInsecureLoopback, 'issuer');
  if (issuerUrl.search !== '') {
    throw new Error('PANOPTES_OIDC_ISSUER must not contain query parameters.');
  }
  const issuer = rawIssuer;

  const clientId = config.clientId.trim();
  if (!clientId || clientId.length > 256 || /\s/.test(clientId)) {
    throw new Error('Set a valid PANOPTES_OIDC_CLIENT_ID to enable OIDC SSO.');
  }

  const label = (config.label?.trim() || DEFAULT_LABEL).trim();
  if (!LABEL_PATTERN.test(label) || /[<>]/.test(label)) {
    throw new Error('PANOPTES_OIDC_LABEL must be 1 to 48 printable ASCII characters.');
  }

  const trustMode: OidcTrustMode = parseOidcTrustMode(config.trustMode);

  const allowedDomains = new Set<string>();
  for (const rawDomain of config.allowedDomains) {
    const domain = rawDomain.trim().toLowerCase();
    if (!DOMAIN_PATTERN.test(domain) || isIP(domain) !== 0) {
      throw new Error('PANOPTES_OIDC_ALLOWED_DOMAINS contains an invalid domain.');
    }
    allowedDomains.add(domain);
  }

  const allowedEmails = new Set<string>();
  for (const rawEmail of config.allowedEmails) {
    const parsed = emailSchema.safeParse(rawEmail.trim());
    if (!parsed.success) {
      throw new Error('PANOPTES_OIDC_ALLOWED_EMAILS contains an invalid email address.');
    }
    allowedEmails.add(parsed.data);
  }

  const allowedGroups = new Set<string>();
  for (const rawGroup of config.allowedGroups ?? []) {
    const group = rawGroup.trim();
    if (group.length === 0 || group.length > 128 || /[\r\n\0]/.test(group)) {
      throw new Error('PANOPTES_OIDC_ALLOWED_GROUPS contains an invalid group name.');
    }
    allowedGroups.add(group);
  }
  if (allowedGroups.size > 100) {
    throw new Error('PANOPTES_OIDC_ALLOWED_GROUPS exceeds the maximum of 100 entries.');
  }

  const adminGroups = new Set<string>();
  for (const rawGroup of config.adminGroups ?? []) {
    const group = rawGroup.trim();
    if (group.length === 0 || group.length > 128 || /[\r\n\0]/.test(group)) {
      throw new Error('PANOPTES_OIDC_ADMIN_GROUPS contains an invalid group name.');
    }
    adminGroups.add(group);
  }
  if (adminGroups.size > 100) {
    throw new Error('PANOPTES_OIDC_ADMIN_GROUPS exceeds the maximum of 100 entries.');
  }

  if (trustMode === 'allowlist' && allowedDomains.size === 0 && allowedEmails.size === 0) {
    throw new Error(
      'Configure PANOPTES_OIDC_ALLOWED_DOMAINS or PANOPTES_OIDC_ALLOWED_EMAILS for OIDC SSO.'
    );
  }
  if (trustMode === 'idp_groups' && allowedGroups.size === 0 && adminGroups.size === 0) {
    throw new Error(
      'Configure PANOPTES_OIDC_ALLOWED_GROUPS or PANOPTES_OIDC_ADMIN_GROUPS when PANOPTES_OIDC_TRUST_MODE=idp_groups.'
    );
  }

  const rawScopes = config.scopes?.trim() || DEFAULT_SCOPES;
  const scopeList = rawScopes.split(/\s+/).filter(Boolean);
  if (
    scopeList.length === 0 ||
    scopeList.length > 20 ||
    !scopeList.includes('openid') ||
    scopeList.some((s) => !SCOPE_TOKEN_PATTERN.test(s))
  ) {
    throw new Error('PANOPTES_OIDC_SCOPES must include openid and valid scope tokens.');
  }
  const scopes = scopeList.join(' ');

  if (config.stateCookieKey !== undefined && config.stateCookieKey.byteLength !== 32) {
    throw new Error('Invalid OIDC state cookie key.');
  }
  if (config.stateCookieKey === undefined && config.clientSecret === undefined) {
    throw new Error('OIDC SSO requires a client secret or state cookie key.');
  }

  const staticStateCookieKey =
    config.stateCookieKey !== undefined ? Buffer.from(config.stateCookieKey) : undefined;
  const clientSecretSource = config.clientSecret;

  const redirectOrigin = validatePublicRedirectOrigin(config.publicUrl, allowInsecureLoopback);
  const redirectUri = `${redirectOrigin}/auth/oidc/callback`;
  const discoveryUrl = `${issuer.replace(/\/+$/, '')}/.well-known/openid-configuration`;

  let cachedDiscovery: { doc: z.infer<typeof discoverySchema>; fetchedAt: number } | null = null;
  let pendingDiscovery: Promise<z.infer<typeof discoverySchema>> | null = null;

  let cachedJwks: { keys: ParsedJwk[]; fetchedAt: number; uri: string } | null = null;
  let pendingJwks: Promise<ParsedJwk[]> | null = null;

  async function getDiscovery(nowMs: number): Promise<z.infer<typeof discoverySchema>> {
    if (cachedDiscovery && nowMs - cachedDiscovery.fetchedAt < DISCOVERY_CACHE_MS) {
      return cachedDiscovery.doc;
    }
    if (pendingDiscovery) return pendingDiscovery;
    pendingDiscovery = (async () => {
      try {
        const res = await fetchJsonGuarded(discoveryUrl, {
          method: 'GET',
          allowInsecureLoopback,
          resolveHost,
          fetcher: options.fetcher,
        });
        if (res.status !== 200) throw new OidcUnavailableError();
        const parsed = discoverySchema.safeParse(res.json);
        if (!parsed.success) throw new OidcUnavailableError();
        if (parsed.data.issuer !== issuer) throw new OidcUnavailableError();
        // Validate every discovered URL against SSRF / HTTPS policy.
        validateUrlSyntax(
          parsed.data.authorization_endpoint,
          allowInsecureLoopback,
          'authorization_endpoint'
        );
        validateUrlSyntax(parsed.data.token_endpoint, allowInsecureLoopback, 'token_endpoint');
        validateUrlSyntax(parsed.data.jwks_uri, allowInsecureLoopback, 'jwks_uri');
        cachedDiscovery = { doc: parsed.data, fetchedAt: nowMs };
        return parsed.data;
      } catch (error) {
        if (error instanceof OidcUnavailableError) throw error;
        throw new OidcUnavailableError();
      } finally {
        pendingDiscovery = null;
      }
    })();
    return pendingDiscovery;
  }

  async function getJwks(uri: string, nowMs: number, forceRefresh: boolean): Promise<ParsedJwk[]> {
    if (
      !forceRefresh &&
      cachedJwks &&
      cachedJwks.uri === uri &&
      nowMs - cachedJwks.fetchedAt < JWKS_CACHE_MS
    ) {
      return cachedJwks.keys;
    }
    if (
      forceRefresh &&
      cachedJwks &&
      cachedJwks.uri === uri &&
      nowMs - cachedJwks.fetchedAt < jwksCooldownMs
    ) {
      return cachedJwks.keys;
    }
    if (pendingJwks) return pendingJwks;
    pendingJwks = (async () => {
      try {
        const res = await fetchJsonGuarded(uri, {
          method: 'GET',
          allowInsecureLoopback,
          resolveHost,
          fetcher: options.fetcher,
        });
        if (res.status !== 200) throw new OidcUnavailableError();
        const parsed = jwksSchema.safeParse(res.json);
        if (!parsed.success) throw new OidcUnavailableError();
        const keys: ParsedJwk[] = [];
        for (const item of parsed.data.keys) {
          const checked = jwkSchema.safeParse(item);
          if (checked.success) keys.push(checked.data);
        }
        cachedJwks = { keys, fetchedAt: nowMs, uri };
        return keys;
      } catch (error) {
        if (error instanceof OidcUnavailableError) throw error;
        throw new OidcUnavailableError();
      } finally {
        pendingJwks = null;
      }
    })();
    return pendingJwks;
  }

  function findSigningKey(
    keys: readonly ParsedJwk[],
    alg: AllowedAlg,
    kid: string | undefined
  ): { key: ParsedJwk } | { error: 'no_key' | 'many_keys' } {
    const compatible = keys.filter((k) => {
      if (!jwkMatchesAlg(k, alg)) return false;
      if (kid !== undefined) return k.kid === kid;
      return true;
    });
    if (compatible.length === 0) return { error: 'no_key' };
    if (compatible.length > 1) return { error: 'many_keys' };
    return { key: compatible[0]! };
  }

  function loadClientSecret(): string | undefined {
    if (clientSecretSource === undefined) return undefined;
    if (typeof clientSecretSource === 'string') return clientSecretSource;
    try {
      return clientSecretSource();
    } catch {
      throw new OidcUnavailableError();
    }
  }

  function resolveStateCookieKey(secret: string | undefined): Buffer {
    if (staticStateCookieKey !== undefined) return staticStateCookieKey;
    if (secret === undefined) throw new OidcUnavailableError();
    return deriveCookieKey(secret, issuer, clientId);
  }

  return {
    label,
    issuer,
    summary: Object.freeze({
      clientId,
      trustMode,
      allowedDomains: [...allowedDomains],
      allowedEmails: [...allowedEmails],
      allowedGroups: [...allowedGroups],
      adminGroups: [...adminGroups],
      scopes,
      hasClientSecret: clientSecretSource !== undefined,
    }),

    async startAuthorization(now: Date) {
      const discovery = await getDiscovery(now.getTime());
      const secret = loadClientSecret();
      const state = randomBytes(32).toString('base64url');
      const nonce = randomBytes(32).toString('base64url');
      const codeVerifier = randomBytes(32).toString('base64url');
      const codeChallenge = createHash('sha256').update(codeVerifier).digest('base64url');

      const cookieKey = resolveStateCookieKey(secret);
      const cookieValue = sealStateCookie(cookieKey, {
        state,
        nonce,
        code_verifier: codeVerifier,
        exp: now.getTime() + OIDC_STATE_TTL_SECONDS * 1000,
      });

      const authorize = new URL(discovery.authorization_endpoint);
      authorize.searchParams.set('response_type', 'code');
      authorize.searchParams.set('client_id', clientId);
      authorize.searchParams.set('redirect_uri', redirectUri);
      authorize.searchParams.set('scope', scopes);
      authorize.searchParams.set('state', state);
      authorize.searchParams.set('nonce', nonce);
      authorize.searchParams.set('code_challenge', codeChallenge);
      authorize.searchParams.set('code_challenge_method', 'S256');
      return { authorizeUrl: authorize.toString(), cookieValue };
    },

    async completeCallback({ code, state, error, cookieValue, now }): Promise<OidcDecision> {
      if (error !== undefined && error.trim() !== '') {
        return { refused: 'oidc_error' };
      }
      if (!code || code.length > 4096) {
        return { refused: 'missing_code' };
      }
      if (!state || state.length > 512) {
        return { refused: 'missing_state' };
      }
      if (!cookieValue) {
        return { refused: 'missing_cookie' };
      }

      const secret = loadClientSecret();
      const cookieKey = resolveStateCookieKey(secret);
      const saved = openStateCookie(cookieKey, cookieValue);
      if (!saved) {
        return { refused: 'cookie_invalid' };
      }
      if (saved.exp <= now.getTime()) {
        return { refused: 'cookie_expired' };
      }
      if (!constantTimeEqualString(state, saved.state)) {
        return { refused: 'state_mismatch' };
      }

      const discovery = await getDiscovery(now.getTime());

      const form = new URLSearchParams({
        grant_type: 'authorization_code',
        code,
        redirect_uri: redirectUri,
        client_id: clientId,
        code_verifier: saved.code_verifier,
      });
      if (secret !== undefined) {
        form.set('client_secret', secret);
      }

      const tokenRes = await fetchJsonGuarded(discovery.token_endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: form.toString(),
        allowInsecureLoopback,
        resolveHost,
        fetcher: options.fetcher,
      });
      if (tokenRes.status !== 200) {
        return { refused: 'token_exchange_failed' };
      }
      const parsedToken = tokenResponseSchema.safeParse(tokenRes.json);
      if (!parsedToken.success) {
        return { refused: 'missing_id_token' };
      }
      const idToken = parsedToken.data.id_token;
      if (
        idToken.length > MAX_ID_TOKEN_LENGTH ||
        !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(idToken)
      ) {
        return { refused: 'malformed' };
      }

      const parts = idToken.split('.');
      const [headerSeg, payloadSeg, sigSeg] = parts as [string, string, string];
      const headerObj = decodeBase64UrlJson(headerSeg);
      const payloadObj = decodeBase64UrlJson(payloadSeg);
      if (
        !headerObj ||
        typeof headerObj !== 'object' ||
        Array.isArray(headerObj) ||
        !payloadObj ||
        typeof payloadObj !== 'object' ||
        Array.isArray(payloadObj)
      ) {
        return { refused: 'malformed' };
      }

      const parsedHeader = jwtHeaderSchema.safeParse(headerObj);
      if (!parsedHeader.success) return { refused: 'malformed' };
      const { alg, kid, typ } = parsedHeader.data;
      if (!ALLOWED_ALGS.includes(alg as AllowedAlg)) {
        return { refused: 'alg' };
      }
      if (typ !== undefined && !/^(?:application\/)?jwt$/i.test(typ.trim())) {
        return { refused: 'typ' };
      }
      const allowedAlg = alg as AllowedAlg;

      let jwks = await getJwks(discovery.jwks_uri, now.getTime(), false);
      let match = findSigningKey(jwks, allowedAlg, kid);
      if ('error' in match && match.error === 'no_key') {
        jwks = await getJwks(discovery.jwks_uri, now.getTime(), true);
        match = findSigningKey(jwks, allowedAlg, kid);
      }
      if ('error' in match) {
        return { refused: match.error };
      }

      const sigBuf = Buffer.from(sigSeg, 'base64url');
      if (!verifyJwsWithJwk(`${headerSeg}.${payloadSeg}`, sigBuf, allowedAlg, match.key)) {
        return { refused: 'signature' };
      }

      const claims = payloadObj as Record<string, unknown>;
      if (claims.iss !== issuer) return { refused: 'claim_iss' };

      const aud = claims.aud;
      const audList =
        typeof aud === 'string'
          ? [aud]
          : Array.isArray(aud) && aud.every((entry): entry is string => typeof entry === 'string')
            ? aud
            : null;
      if (!audList || !audList.includes(clientId)) {
        return { refused: 'claim_aud' };
      }
      if ((audList.length > 1 || claims.azp !== undefined) && claims.azp !== clientId) {
        return { refused: 'claim_azp' };
      }

      const expParsed = timestampSchema.safeParse(claims.exp);
      if (!expParsed.success) return { refused: 'claim_exp' };
      const nowSec = Math.floor(now.getTime() / 1000);
      if (expParsed.data <= nowSec) return { refused: 'claim_exp' };

      const iatParsed = timestampSchema.safeParse(claims.iat);
      if (!iatParsed.success || iatParsed.data > nowSec + IAT_FUTURE_SKEW_SECONDS) {
        return { refused: 'claim_iat' };
      }

      if (claims.nbf !== undefined) {
        const nbfParsed = timestampSchema.safeParse(claims.nbf);
        if (!nbfParsed.success || nbfParsed.data > nowSec + IAT_FUTURE_SKEW_SECONDS) {
          return { refused: 'claim_nbf' };
        }
      }

      if (typeof claims.nonce !== 'string' || !constantTimeEqualString(claims.nonce, saved.nonce)) {
        return { refused: 'claim_nonce' };
      }

      if (typeof claims.sub !== 'string' || claims.sub.length < 1 || claims.sub.length > 255) {
        return { refused: 'claim_sub' };
      }

      const parsedEmail = emailSchema.safeParse(claims.email);
      if (!parsedEmail.success) return { refused: 'claim_email' };
      if (claims.email_verified !== true) return { refused: 'email_unverified' };

      const email = parsedEmail.data;
      const domain = email.split('@')[1]?.toLowerCase() ?? '';
      const groups = Array.isArray(claims.groups)
        ? claims.groups.filter((item): item is string => typeof item === 'string')
        : [];
      const inAdminGroup = adminGroups.size > 0 && groups.some((group) => adminGroups.has(group));
      const inAllowedGroup =
        allowedGroups.size > 0 && groups.some((group) => allowedGroups.has(group));

      if (trustMode === 'allowlist') {
        if (!allowedEmails.has(email) && !allowedDomains.has(domain)) {
          return { refused: 'not_allowed', forbidden: true };
        }
      } else if (trustMode === 'existing_accounts') {
        if (
          (allowedEmails.size > 0 || allowedDomains.size > 0) &&
          !allowedEmails.has(email) &&
          !allowedDomains.has(domain)
        ) {
          return { refused: 'not_allowed', forbidden: true };
        }
      } else if (trustMode === 'idp_groups') {
        if (!inAdminGroup && !inAllowedGroup) {
          return { refused: 'not_allowed', forbidden: true };
        }
      }

      let role: AccountRole | undefined;
      if (adminGroups.size > 0) {
        role = inAdminGroup ? 'admin' : 'member';
      }

      return {
        identity: {
          email,
          displayName: sanitizeDisplayName(claims.name, claims.preferred_username, email),
          subject: claims.sub,
          role,
          autoProvision: trustMode !== 'existing_accounts',
          hasGroupsClaim: Array.isArray(claims.groups),
        },
      };
    },
  };
}

/**
 * Tests OIDC discovery (`/.well-known/openid-configuration`) for the given issuer URL using the
 * exact SSRF-guarded, DNS-pinned HTTPS engine without leaking raw network or internal host details.
 */
export async function testOidcDiscovery(
  issuer: string,
  options: OidcConfigOptions = {}
): Promise<OidcDiscoveryTestResult> {
  const allowInsecureLoopback = options.allowInsecureLoopback === true;
  const resolveHost = options.resolveHost ?? defaultResolveHost;

  const trimmed = issuer.trim();
  let issuerUrl: URL;
  try {
    ({ url: issuerUrl } = validateUrlSyntax(trimmed, allowInsecureLoopback, 'issuer'));
  } catch (error) {
    return {
      ok: false,
      error: error instanceof Error ? error.message : 'Invalid OIDC issuer URL.',
    };
  }
  if (issuerUrl.search !== '') {
    return { ok: false, error: 'OIDC issuer URL must not contain query parameters.' };
  }

  const discoveryUrl = `${trimmed.replace(/\/+$/, '')}/.well-known/openid-configuration`;
  let res: { status: number; json: unknown };
  try {
    res = await fetchJsonGuarded(discoveryUrl, {
      method: 'GET',
      allowInsecureLoopback,
      resolveHost,
      fetcher: options.fetcher,
    });
  } catch (error) {
    if (error instanceof OidcUnavailableError) {
      return {
        ok: false,
        error:
          'OIDC discovery endpoint could not be reached or was blocked by network safety policy.',
      };
    }
    return {
      ok: false,
      error: error instanceof Error ? error.message : 'OIDC discovery request failed.',
    };
  }

  if (res.status !== 200) {
    return { ok: false, error: `OIDC discovery endpoint returned HTTP ${res.status}.` };
  }
  const parsed = discoverySchema.safeParse(res.json);
  if (!parsed.success) {
    return { ok: false, error: 'OIDC discovery document is missing required endpoints.' };
  }
  if (parsed.data.issuer !== trimmed) {
    return {
      ok: false,
      error: 'OIDC discovery document issuer does not match the configured issuer URL.',
    };
  }

  try {
    validateUrlSyntax(
      parsed.data.authorization_endpoint,
      allowInsecureLoopback,
      'authorization_endpoint'
    );
    validateUrlSyntax(parsed.data.token_endpoint, allowInsecureLoopback, 'token_endpoint');
    validateUrlSyntax(parsed.data.jwks_uri, allowInsecureLoopback, 'jwks_uri');
    await resolveAndCheckOutboundUrl(
      parsed.data.token_endpoint,
      allowInsecureLoopback,
      resolveHost
    );
    await resolveAndCheckOutboundUrl(parsed.data.jwks_uri, allowInsecureLoopback, resolveHost);
  } catch (error) {
    if (error instanceof OidcUnavailableError) {
      return {
        ok: false,
        error: 'OIDC discovery document references an endpoint blocked by network safety policy.',
      };
    }
    return {
      ok: false,
      error: error instanceof Error ? error.message : 'OIDC discovery document has invalid URLs.',
    };
  }

  return {
    ok: true,
    issuer: parsed.data.issuer,
    authorization_endpoint: parsed.data.authorization_endpoint,
    token_endpoint: parsed.data.token_endpoint,
    jwks_uri: parsed.data.jwks_uri,
  };
}

export function readOidcConfig(
  env: Readonly<Record<string, string | undefined>>,
  publicUrl: string,
  options: OidcConfigOptions = {}
): OidcProvider | undefined {
  const anySet = OIDC_ENV_KEYS.some((key) => {
    const value = env[key];
    return value !== undefined && value.trim() !== '';
  });
  if (!anySet) return undefined;

  if (
    env.PANOPTES_OIDC_CLIENT_SECRET !== undefined &&
    env.PANOPTES_OIDC_CLIENT_SECRET.trim() !== ''
  ) {
    throw new Error(
      'PANOPTES_OIDC_CLIENT_SECRET is not supported; use PANOPTES_OIDC_CLIENT_SECRET_FILE with mode 0400.'
    );
  }

  const rawIssuer = env.PANOPTES_OIDC_ISSUER?.trim();
  if (!rawIssuer) throw new Error('Set PANOPTES_OIDC_ISSUER to enable OIDC SSO.');

  const clientId = env.PANOPTES_OIDC_CLIENT_ID?.trim();
  if (!clientId || clientId.length > 256 || /\s/.test(clientId)) {
    throw new Error('Set a valid PANOPTES_OIDC_CLIENT_ID to enable OIDC SSO.');
  }

  const secretFile = env.PANOPTES_OIDC_CLIENT_SECRET_FILE?.trim();
  if (!secretFile) {
    throw new Error('Set PANOPTES_OIDC_CLIENT_SECRET_FILE to enable OIDC SSO.');
  }
  // Fail-fast on startup if the secret file is missing, symlinked, or over-permissioned.
  readOidcSecretFile(secretFile);

  return createOidcServiceFromConfig(
    {
      issuer: rawIssuer,
      clientId,
      clientSecret: () => readOidcSecretFile(secretFile),
      label: env.PANOPTES_OIDC_LABEL,
      trustMode: parseOidcTrustMode(env.PANOPTES_OIDC_TRUST_MODE),
      allowedDomains: parseCommaList(env.PANOPTES_OIDC_ALLOWED_DOMAINS),
      allowedEmails: parseCommaList(env.PANOPTES_OIDC_ALLOWED_EMAILS),
      allowedGroups: parseCommaList(env.PANOPTES_OIDC_ALLOWED_GROUPS),
      adminGroups: parseCommaList(env.PANOPTES_OIDC_ADMIN_GROUPS),
      scopes: env.PANOPTES_OIDC_SCOPES,
      publicUrl,
    },
    options
  );
}
