// Universal zero-trust access gateway authentication primitives:
// 1. Trusted Forward-Auth / Identity Header Proxy (Tailscale, Authelia, Authentik, oauth2-proxy, Pangolin, custom)
// 2. Cloud & Zero-Trust Gateway JWT Verifier (Pomerium, Google Cloud IAP, AWS ALB OIDC, custom-jwt)
//
// All paths are strictly fail-closed:
// - Trusted proxy verifies real TCP peer IP against a strict IPv4/IPv6 CIDR allowlist
//   (never X-Forwarded-For), optional 0400 shared proxy secret in constant time, header injection
//   checks, and explicit email/domain/group allowlists.
// - Gateway JWT verifies cryptographic signatures via node:crypto with strict algorithm allowlists
//   (never none or HS*), bounded JWKS/PEM caches with rotation cooldown, SSRF-hardened DNS-pinned
//   HTTPS fetches, strict exp/nbf/iat checks, and explicit email/domain allowlists.

import {
  createHash,
  createPublicKey,
  type JsonWebKey,
  type KeyObject,
  timingSafeEqual,
  verify as cryptoVerify,
} from 'node:crypto';
import type { LookupAddress } from 'node:dns';
import { lookup } from 'node:dns/promises';
import { request as httpsRequest } from 'node:https';
import { isIP, type LookupFunction } from 'node:net';
import { z } from 'zod';
import {
  AccessKeysUnavailable,
  type AccessIdentity,
  type AccessRefusal,
} from './cloudflare-access.js';
import { isPrivateOidcIp, readSecretFileBytesSync, type ResolveHostFn } from './oidc.js';

export interface AccessGatewayMeta {
  readonly kind: 'cloudflare' | 'trusted-proxy' | 'gateway-jwt';
  readonly providerName: string;
  readonly logoutUrl?: string | undefined;
  readonly logoutNote?: string | undefined;
}

export const CLOUDFLARE_GATEWAY_META: AccessGatewayMeta = {
  kind: 'cloudflare',
  providerName: 'Cloudflare Access',
  logoutUrl: '/cdn-cgi/access/logout',
  logoutNote: 'Signing out also ends your Cloudflare Access sessions for other apps.',
};

export const GATEWAY_REFUSALS = [
  'untrusted_peer',
  'missing_secret',
  'invalid_secret',
  'missing_header',
  'duplicate_header',
  'invalid_header',
  'invalid_email',
  'not_allowed',
  'missing_group',
  'missing',
  'malformed',
  'alg',
  'typ',
  'kid',
  'signer',
  'no_key',
  'many_keys',
  'signature',
  'claim_iss',
  'claim_aud',
  'claim_exp',
  'claim_iat',
  'claim_nbf',
  'claim_sub',
  'claim_email',
  'issued_ahead',
  'expired',
  'other',
] as const;
export type GatewayRefusal = (typeof GATEWAY_REFUSALS)[number];

export type GatewayDecision =
  | { identity: AccessIdentity; refused?: never }
  | { refused: AccessRefusal | GatewayRefusal; identity?: never };

export interface GatewayRequestInfo {
  readonly remoteAddress: string | undefined;
  readonly getHeader: (name: string) => string | undefined;
  /** Un-coalesced wire header values when available (from IncomingMessage.rawHeaders). */
  readonly getRawHeaderValues?: ((name: string) => readonly string[]) | undefined;
}

export interface AccessGateway {
  readonly meta: AccessGatewayMeta;
  /** Lowercased assertion header names blocked on the private clientsOnly listener. */
  readonly assertionHeaders: readonly string[];
  /** Configured trusted proxy peer CIDRs when peer pinning is active. */
  readonly trustedProxyCidrs?: readonly CidrEntry[] | undefined;
  decide: (req: GatewayRequestInfo, now: Date) => Promise<GatewayDecision>;
  verify: (req: GatewayRequestInfo, now: Date) => Promise<AccessIdentity | null>;
}

export const TRUSTED_PROXY_PRESETS = [
  'tailscale',
  'authelia',
  'authentik',
  'oauth2-proxy',
  'pangolin',
  'custom',
] as const;
export type TrustedProxyPreset = (typeof TRUSTED_PROXY_PRESETS)[number];

export const GATEWAY_JWT_PROVIDERS = ['pomerium', 'google-iap', 'aws-alb', 'custom-jwt'] as const;
export type GatewayJwtProvider = (typeof GATEWAY_JWT_PROVIDERS)[number];

export interface TrustedProxyConfigOptions {
  allowInsecureLoopback?: boolean | undefined;
}

export interface GatewayJwtConfigOptions {
  allowInsecureLoopback?: boolean | undefined;
  resolveHost?: ResolveHostFn | undefined;
  fetcher?: typeof fetch | undefined;
  jwksRefreshCooldownMs?: number | undefined;
  clockSkewSeconds?: number | undefined;
  /** Test-only override for fixed upstream key URLs (Google IAP / AWS ALB). */
  jwksUrlOverride?: string | undefined;
  awsKeyBaseUrlOverride?: string | undefined;
}

const MAX_IDENTITY_HEADER_BYTES = 512;
const MAX_JWT_LENGTH = 16_384;
const MAX_SECRET_FILE_BYTES = 4096;
const MAX_JSON_BYTES = 256 * 1024;
const MAX_PEM_BYTES = 16 * 1024;
const HTTP_TIMEOUT_MS = 5_000;
const JWKS_CACHE_MS = 10 * 60_000;
const DEFAULT_JWKS_COOLDOWN_MS = 30_000;
const DEFAULT_CLOCK_SKEW_SECONDS = 30;
const PROXY_SESSION_LIFETIME_MS = 12 * 60 * 60 * 1000;
const AWS_ALB_MAX_SESSION_MS = 7 * 24 * 60 * 60 * 1000;
const MAX_AWS_KEY_CACHE = 64;
const MAX_AWS_NEGATIVE_KEY_CACHE = 256;
const MAX_AWS_PENDING_KEYS = 8;
const MAX_AWS_KEY_FETCHES_PER_WINDOW = 10;
const MAX_AWS_PEER_FETCHES_PER_WINDOW = 3;
const MAX_AWS_PEER_BUCKETS = 256;

const HEADER_NAME_PATTERN = /^[a-z0-9-]{1,64}$/i;
const RESERVED_HEADERS = new Set([
  'host',
  'authorization',
  'cookie',
  'content-type',
  'content-length',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'forwarded',
]);
const DOMAIN_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const LABEL_PATTERN = /^[\x20-\x7e]{1,48}$/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_PATTERN = /[\x00-\x1f\x7f]/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const JWT_COMPACT_PATTERN = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const AWS_REGION_PATTERN = /^[a-z]{2}-[a-z]+-[0-9]$/;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const AWS_ALB_ARN_PATTERN =
  /^arn:aws[a-z-]*:elasticloadbalancing:[a-z]{2}-[a-z]+-[0-9]:[0-9]{12}:loadbalancer\/app\/[A-Za-z0-9-]{1,32}\/[0-9a-f]{16}$/;
const GOOGLE_IAP_AUD_PATTERNS = [
  /^\/projects\/[0-9]{1,20}\/global\/backendServices\/[0-9]{1,20}$/,
  /^\/projects\/[0-9]{1,20}\/regions\/[a-z0-9-]{2,32}\/backendServices\/[0-9]{1,20}$/,
  /^\/projects\/[0-9]{1,20}\/apps\/[a-z0-9-]{4,64}$/,
];
const GOOGLE_IAP_ISSUER = 'https://cloud.google.com/iap';
const GOOGLE_IAP_JWKS_URL = 'https://www.gstatic.com/iap/verify/public_key-jwk';

const IPV4_PATTERN = /^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/;
const HEX16_PATTERN = /^[0-9a-fA-F]{1,4}$/;
const PREFIX_PATTERN = /^(?:0|[1-9][0-9]{0,2})$/;

const emailSchema = z.email().max(254).toLowerCase();
const timestampSchema = z.int().positive().max(8_640_000_000_000);

type AllowedJwtAlg = 'RS256' | 'ES256' | 'EdDSA';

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

const jwtHeaderSchema = z.object({
  alg: z.string(),
  kid: z.string().min(1).max(256).optional(),
  typ: z.string().optional(),
  signer: z.string().optional(),
});

// --- Strict zero-dep IPv4 & IPv6 CIDR parsing and bitwise matching ---

export interface ParsedIp {
  readonly family: 4 | 6;
  readonly value: bigint;
}

export interface CidrEntry {
  readonly family: 4 | 6;
  readonly network: bigint;
  readonly mask: bigint;
  readonly prefix: number;
}

function parseIpv4Bits(addr: string): bigint | null {
  if (!IPV4_PATTERN.test(addr)) return null;
  const parts = addr.split('.');
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    const octet = Number.parseInt(part, 10);
    if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
    value = (value << 8n) | BigInt(octet);
  }
  return value;
}

function parseIpv6Bits(addr: string): bigint | null {
  if (addr.includes('%') || addr.includes('[') || addr.includes(']')) return null;
  if (isIP(addr) !== 6) return null;

  let working = addr;
  // Convert trailing IPv4 dotted quad (e.g. ::ffff:127.0.0.1) into two 16-bit hex groups.
  const lastColon = working.lastIndexOf(':');
  if (lastColon !== -1 && working.slice(lastColon + 1).includes('.')) {
    const v4 = parseIpv4Bits(working.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = working.split('::');
  if (halves.length > 2) return null;

  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  let groups: string[];
  if (halves.length === 2) {
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array<string>(missing).fill('0'), ...right];
  } else {
    if (left.length !== 8) return null;
    groups = left;
  }

  let value = 0n;
  for (const group of groups) {
    if (!HEX16_PATTERN.test(group)) return null;
    value = (value << 16n) | BigInt(Number.parseInt(group, 16));
  }
  return value;
}

/**
 * Parses an IPv4 or IPv6 literal and normalizes IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
 * into canonical IPv4 so dual-stack Node sockets match IPv4 allowlists seamlessly.
 */
export function normalizeIpAddress(raw: string): ParsedIp | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (trimmed === '' || trimmed.length > 64 || CONTROL_CHAR_PATTERN.test(trimmed)) return null;
  const v4 = parseIpv4Bits(trimmed);
  if (v4 !== null) return { family: 4, value: v4 };
  const v6 = parseIpv6Bits(trimmed);
  if (v6 === null) return null;
  // IPv4-mapped IPv6 range ::ffff:0:0/96 -> upper 96 bits equal 0x0000...ffff.
  if (v6 >> 32n === 0xffffn) {
    return { family: 4, value: v6 & 0xffffffffn };
  }
  return { family: 6, value: v6 };
}

function makeBitMask(bits: 32 | 128, prefix: number): bigint {
  const total = BigInt(bits);
  const full = (1n << total) - 1n;
  const hostBits = total - BigInt(prefix);
  const hostMask = (1n << hostBits) - 1n;
  return full ^ hostMask;
}

/**
 * Parses a comma-separated IPv4/IPv6 IP or CIDR allowlist.
 * Defaults to strict loopback (`127.0.0.1,::1`) when unset/empty.
 * Hard-refuses wildcards (`*`, `0.0.0.0/0`, `::/0`, `::ffff:0:0/96`), unspecified
 * zero addresses (`0.0.0.0`, `::`), or malformed CIDRs.
 */
export function parseCidrAllowlist(
  raw: string | undefined,
  envName = 'PANOPTES_TRUSTED_PROXY_IPS'
): readonly CidrEntry[] {
  const source = raw === undefined || raw.trim() === '' ? '127.0.0.1,::1' : raw;
  const parts = source.split(',');
  const entries: CidrEntry[] = [];

  for (const part of parts) {
    const token = part.trim();
    if (token === '' || token === '*' || token.toLowerCase() === 'any') {
      throw new Error(`${envName} contains an empty or wildcard entry.`);
    }
    const slashParts = token.split('/');
    if (slashParts.length > 2) {
      throw new Error(`${envName} contains an invalid CIDR entry.`);
    }
    const ipStr = slashParts[0]!;
    const prefixStr = slashParts[1];

    const v4Raw = parseIpv4Bits(ipStr);
    if (v4Raw !== null) {
      const prefix = prefixStr === undefined ? 32 : parseStrictPrefix(prefixStr, 32, envName);
      if (prefix === 0) {
        throw new Error(`${envName} refuses wildcard 0.0.0.0/0 CIDR.`);
      }
      if (prefix === 32 && v4Raw === 0n) {
        throw new Error(`${envName} refuses unspecified 0.0.0.0 address.`);
      }
      const mask = makeBitMask(32, prefix);
      entries.push({ family: 4, network: v4Raw & mask, mask, prefix });
      continue;
    }

    const v6Raw = parseIpv6Bits(ipStr);
    if (v6Raw !== null) {
      const prefix = prefixStr === undefined ? 128 : parseStrictPrefix(prefixStr, 128, envName);
      if (prefix === 0) {
        throw new Error(`${envName} refuses wildcard ::/0 CIDR.`);
      }
      if (prefix === 128 && v6Raw === 0n) {
        throw new Error(`${envName} refuses unspecified :: address.`);
      }
      // Normalize ::ffff:0:0/96 mapped IPv4 prefixes into IPv4 entries; reject prefix < 96
      // which would otherwise silently mask down to an overly broad IPv6 prefix like ::/80.
      if (v6Raw >> 32n === 0xffffn) {
        if (prefix < 96) {
          throw new Error(`${envName} refuses IPv4-mapped IPv6 CIDR with prefix length < 96.`);
        }
        const mappedPrefix = prefix - 96;
        if (mappedPrefix === 0) {
          throw new Error(`${envName} refuses wildcard ::ffff:0:0/96 CIDR.`);
        }
        const mappedV4 = v6Raw & 0xffffffffn;
        if (mappedPrefix === 32 && mappedV4 === 0n) {
          throw new Error(`${envName} refuses unspecified ::ffff:0.0.0.0 address.`);
        }
        const mask = makeBitMask(32, mappedPrefix);
        entries.push({ family: 4, network: mappedV4 & mask, mask, prefix: mappedPrefix });
        continue;
      }
      const mask = makeBitMask(128, prefix);
      entries.push({ family: 6, network: v6Raw & mask, mask, prefix });
      continue;
    }

    throw new Error(`${envName} contains an invalid IP or CIDR address.`);
  }

  if (entries.length === 0) {
    throw new Error(`${envName} must contain at least one valid IP or CIDR entry.`);
  }
  return entries;
}

function parseStrictPrefix(raw: string, max: 32 | 128, envName: string): number {
  if (!PREFIX_PATTERN.test(raw)) {
    throw new Error(`${envName} contains an invalid CIDR prefix length.`);
  }
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isInteger(parsed) || parsed < 0 || parsed > max) {
    throw new Error(`${envName} contains an out-of-range CIDR prefix length.`);
  }
  return parsed;
}

export function isIpInCidrAllowlist(
  remoteAddress: string | undefined,
  allowlist: readonly CidrEntry[]
): boolean {
  if (!remoteAddress) return false;
  const parsed = normalizeIpAddress(remoteAddress);
  if (!parsed) return false;
  for (const entry of allowlist) {
    if (entry.family === parsed.family && (parsed.value & entry.mask) === entry.network) {
      return true;
    }
  }
  return false;
}

// --- Shared helpers (secret files, headers, origins, URLs, SSRF-guarded fetch) ---

function constantTimeEqualString(a: string, b: string): boolean {
  const hashA = createHash('sha256').update(a, 'utf8').digest();
  const hashB = createHash('sha256').update(b, 'utf8').digest();
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  const digestMatch = timingSafeEqual(hashA, hashB);
  const exactMatch = bufA.length === bufB.length && timingSafeEqual(bufA, bufB);
  return digestMatch && exactMatch;
}

/** Reads a trusted-proxy shared secret from a restricted (0400/0440) file without following arbitrary symlinks. */
export function readTrustedProxySecretFile(filePath: string): string {
  const raw = readSecretFileBytesSync(
    filePath,
    MAX_SECRET_FILE_BYTES,
    'PANOPTES_TRUSTED_PROXY_SECRET_FILE'
  )
    .toString('utf8')
    .replace(/\r?\n$/, '');
  if (
    raw.length === 0 ||
    raw.length > MAX_IDENTITY_HEADER_BYTES ||
    CONTROL_CHAR_PATTERN.test(raw) ||
    raw.includes(',')
  ) {
    throw new Error('PANOPTES_TRUSTED_PROXY_SECRET_FILE contains an invalid secret value.');
  }
  return raw;
}

function parseCommaList(raw: string | undefined): string[] {
  if (!raw || raw.trim() === '') return [];
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function validateHeaderName(raw: string, envName: string): string {
  const trimmed = raw.trim().toLowerCase();
  if (!HEADER_NAME_PATTERN.test(trimmed) || RESERVED_HEADERS.has(trimmed)) {
    throw new Error(`${envName} must be a valid non-reserved HTTP header name.`);
  }
  return trimmed;
}

function validateLabel(raw: string | undefined, fallback: string, envName: string): string {
  const trimmed = (raw?.trim() || fallback).trim();
  if (!LABEL_PATTERN.test(trimmed) || /[<>]/.test(trimmed)) {
    throw new Error(
      `${envName} must be 1 to 48 printable ASCII characters without angle brackets.`
    );
  }
  return trimmed;
}

function validateOptionalLogoutUrl(raw: string | undefined, envName: string): string | undefined {
  if (!raw || raw.trim() === '') return undefined;
  const trimmed = raw.trim();
  if (trimmed.length > 512 || CONTROL_CHAR_PATTERN.test(trimmed) || /[<>"'\s]/.test(trimmed)) {
    throw new Error(`${envName} contains an invalid logout URL.`);
  }
  if (trimmed.startsWith('/')) {
    if (trimmed.startsWith('//')) {
      throw new Error(`${envName} must not be a protocol-relative URL.`);
    }
    return trimmed;
  }
  const parsed = URL.parse(trimmed);
  if (!parsed || parsed.protocol !== 'https:' || parsed.username !== '' || parsed.password !== '') {
    throw new Error(`${envName} must be a relative path or an HTTPS URL without credentials.`);
  }
  return parsed.toString();
}

function isLoopbackHost(hostname: string): boolean {
  const bare = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return bare === 'localhost' || bare === '127.0.0.1' || bare === '::1';
}

function validateGatewayPublicUrl(
  publicUrl: string,
  allowInsecureLoopback: boolean,
  label: string
): void {
  const parsed = URL.parse(publicUrl);
  if (
    !parsed ||
    !['http:', 'https:'].includes(parsed.protocol) ||
    parsed.origin !== publicUrl ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    throw new Error(`Check PANOPTES_PUBLIC_URL for ${label}.`);
  }
  if (parsed.protocol === 'http:' && !allowInsecureLoopback && !isLoopbackHost(parsed.hostname)) {
    throw new Error(`${label} requires an HTTPS PANOPTES_PUBLIC_URL for non-loopback hosts.`);
  }
}

function parseEmailAllowlist(raw: string | undefined, envName: string): Set<string> {
  const allowed = new Set<string>();
  for (const item of parseCommaList(raw)) {
    const parsed = emailSchema.safeParse(item);
    if (!parsed.success) {
      throw new Error(`${envName} contains an invalid email address.`);
    }
    allowed.add(parsed.data);
  }
  return allowed;
}

function parseDomainAllowlist(raw: string | undefined, envName: string): Set<string> {
  const allowed = new Set<string>();
  for (const item of parseCommaList(raw)) {
    const domain = item.toLowerCase();
    if (!DOMAIN_PATTERN.test(domain) || isIP(domain) !== 0) {
      throw new Error(`${envName} contains an invalid domain.`);
    }
    allowed.add(domain);
  }
  return allowed;
}

type SingleHeaderResult =
  | { ok: true; value: string | undefined }
  | { ok: false; refused: 'duplicate_header' | 'invalid_header' };

function readCheckedHeader(
  req: GatewayRequestInfo,
  headerName: string,
  options: { allowComma?: boolean; maxBytes?: number } = {}
): SingleHeaderResult {
  const maxBytes = options.maxBytes ?? MAX_IDENTITY_HEADER_BYTES;
  const rawValues = req.getRawHeaderValues?.(headerName);
  if (rawValues !== undefined) {
    if (rawValues.length > 1) return { ok: false, refused: 'duplicate_header' };
    const value = rawValues[0];
    if (value === undefined) return { ok: true, value: undefined };
    if (Buffer.byteLength(value, 'utf8') > maxBytes || CONTROL_CHAR_PATTERN.test(value)) {
      return { ok: false, refused: 'invalid_header' };
    }
    if (!options.allowComma && value.includes(',')) {
      return { ok: false, refused: 'duplicate_header' };
    }
    return { ok: true, value };
  }

  const value = req.getHeader(headerName);
  if (value === undefined) return { ok: true, value: undefined };
  if (Buffer.byteLength(value, 'utf8') > maxBytes || CONTROL_CHAR_PATTERN.test(value)) {
    return { ok: false, refused: 'invalid_header' };
  }
  if (!options.allowComma && value.includes(',')) {
    return { ok: false, refused: 'duplicate_header' };
  }
  return { ok: true, value };
}

// --- 1. Trusted Forward-Auth / Identity Header Proxy ---

const TRUSTED_PROXY_ENV_KEYS = [
  'PANOPTES_TRUSTED_PROXY_PRESET',
  'PANOPTES_TRUSTED_PROXY_IPS',
  'PANOPTES_TRUSTED_PROXY_SECRET_FILE',
  'PANOPTES_TRUSTED_PROXY_SECRET',
  'PANOPTES_TRUSTED_PROXY_SECRET_HEADER',
  'PANOPTES_TRUSTED_PROXY_EMAILS',
  'PANOPTES_TRUSTED_PROXY_DOMAINS',
  'PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP',
  'PANOPTES_TRUSTED_PROXY_EMAIL_HEADER',
  'PANOPTES_TRUSTED_PROXY_NAME_HEADER',
  'PANOPTES_TRUSTED_PROXY_USER_HEADER',
  'PANOPTES_TRUSTED_PROXY_GROUPS_HEADER',
  'PANOPTES_TRUSTED_PROXY_LABEL',
  'PANOPTES_TRUSTED_PROXY_LOGOUT_URL',
] as const;

interface PresetSpec {
  readonly emailHeader: string;
  readonly fallbackEmailHeader?: string;
  readonly nameHeader?: string;
  readonly userHeader?: string;
  readonly groupsHeader?: string;
  readonly defaultLabel: string;
  readonly defaultLogoutUrl?: string;
  readonly defaultLogoutNote: string;
}

const PRESET_SPECS: Readonly<Record<Exclude<TrustedProxyPreset, 'custom'>, PresetSpec>> = {
  tailscale: {
    emailHeader: 'tailscale-user-login',
    nameHeader: 'tailscale-user-name',
    userHeader: 'tailscale-user-login',
    defaultLabel: 'Tailscale',
    defaultLogoutNote: 'Identity is managed by your Tailscale client and tailnet ACL policy.',
  },
  authelia: {
    emailHeader: 'remote-email',
    nameHeader: 'remote-name',
    userHeader: 'remote-user',
    groupsHeader: 'remote-groups',
    defaultLabel: 'Authelia',
    defaultLogoutNote: 'Sign out in your Authelia portal to end sessions for other apps.',
  },
  authentik: {
    emailHeader: 'x-authentik-email',
    nameHeader: 'x-authentik-name',
    userHeader: 'x-authentik-username',
    groupsHeader: 'x-authentik-groups',
    defaultLabel: 'Authentik',
    defaultLogoutUrl: '/outpost.goauthentik.io/sign_out',
    defaultLogoutNote: 'Signing out ends your Authentik session across connected apps.',
  },
  'oauth2-proxy': {
    emailHeader: 'x-auth-request-email',
    fallbackEmailHeader: 'x-forwarded-email',
    userHeader: 'x-auth-request-user',
    groupsHeader: 'x-auth-request-groups',
    defaultLabel: 'oauth2-proxy',
    defaultLogoutUrl: '/oauth2/sign_out',
    defaultLogoutNote: 'Signing out ends your oauth2-proxy session.',
  },
  pangolin: {
    emailHeader: 'remote-email',
    nameHeader: 'remote-name',
    userHeader: 'remote-user',
    groupsHeader: 'remote-role',
    defaultLabel: 'Pangolin',
    defaultLogoutNote: 'Sign out of Pangolin to end your upstream proxy session.',
  },
};

export function readTrustedProxyConfig(
  env: Readonly<Record<string, string | undefined>>,
  publicUrl: string,
  options: TrustedProxyConfigOptions = {}
): AccessGateway | undefined {
  const anySet = TRUSTED_PROXY_ENV_KEYS.some((key) => {
    const val = env[key];
    return val !== undefined && val.trim() !== '';
  });
  if (!anySet) return undefined;

  if (
    env.PANOPTES_TRUSTED_PROXY_SECRET !== undefined &&
    env.PANOPTES_TRUSTED_PROXY_SECRET.trim() !== ''
  ) {
    throw new Error(
      'PANOPTES_TRUSTED_PROXY_SECRET is not supported; use PANOPTES_TRUSTED_PROXY_SECRET_FILE with mode 0400.'
    );
  }

  const rawPreset = env.PANOPTES_TRUSTED_PROXY_PRESET?.trim().toLowerCase();
  if (!rawPreset || !TRUSTED_PROXY_PRESETS.includes(rawPreset as TrustedProxyPreset)) {
    throw new Error(
      `Set PANOPTES_TRUSTED_PROXY_PRESET to one of: ${TRUSTED_PROXY_PRESETS.join(', ')}.`
    );
  }
  const preset = rawPreset as TrustedProxyPreset;

  validateGatewayPublicUrl(publicUrl, options.allowInsecureLoopback === true, 'Trusted Proxy');

  const trustedCidrs = parseCidrAllowlist(
    env.PANOPTES_TRUSTED_PROXY_IPS,
    'PANOPTES_TRUSTED_PROXY_IPS'
  );

  const secretFile = env.PANOPTES_TRUSTED_PROXY_SECRET_FILE?.trim();
  const sharedSecret = secretFile ? readTrustedProxySecretFile(secretFile) : undefined;
  const secretHeader = env.PANOPTES_TRUSTED_PROXY_SECRET_HEADER?.trim()
    ? validateHeaderName(
        env.PANOPTES_TRUSTED_PROXY_SECRET_HEADER,
        'PANOPTES_TRUSTED_PROXY_SECRET_HEADER'
      )
    : 'x-panoptes-proxy-secret';

  let emailHeader: string;
  let fallbackEmailHeader: string | undefined;
  let nameHeader: string | undefined;
  let userHeader: string | undefined;
  let groupsHeader: string | undefined;
  let defaultLabel: string;
  let defaultLogoutUrl: string | undefined;
  let defaultLogoutNote: string;

  if (preset === 'custom') {
    const rawEmailHeader = env.PANOPTES_TRUSTED_PROXY_EMAIL_HEADER?.trim();
    if (!rawEmailHeader) {
      throw new Error(
        'PANOPTES_TRUSTED_PROXY_EMAIL_HEADER is required when PANOPTES_TRUSTED_PROXY_PRESET=custom.'
      );
    }
    emailHeader = validateHeaderName(rawEmailHeader, 'PANOPTES_TRUSTED_PROXY_EMAIL_HEADER');
    nameHeader = env.PANOPTES_TRUSTED_PROXY_NAME_HEADER?.trim()
      ? validateHeaderName(
          env.PANOPTES_TRUSTED_PROXY_NAME_HEADER,
          'PANOPTES_TRUSTED_PROXY_NAME_HEADER'
        )
      : undefined;
    userHeader = env.PANOPTES_TRUSTED_PROXY_USER_HEADER?.trim()
      ? validateHeaderName(
          env.PANOPTES_TRUSTED_PROXY_USER_HEADER,
          'PANOPTES_TRUSTED_PROXY_USER_HEADER'
        )
      : undefined;
    groupsHeader = env.PANOPTES_TRUSTED_PROXY_GROUPS_HEADER?.trim()
      ? validateHeaderName(
          env.PANOPTES_TRUSTED_PROXY_GROUPS_HEADER,
          'PANOPTES_TRUSTED_PROXY_GROUPS_HEADER'
        )
      : undefined;
    defaultLabel = 'Access Proxy';
    defaultLogoutNote = 'Contact your administrator if your proxy identity is not authorized.';
  } else {
    const spec = PRESET_SPECS[preset];
    emailHeader = env.PANOPTES_TRUSTED_PROXY_EMAIL_HEADER?.trim()
      ? validateHeaderName(
          env.PANOPTES_TRUSTED_PROXY_EMAIL_HEADER,
          'PANOPTES_TRUSTED_PROXY_EMAIL_HEADER'
        )
      : spec.emailHeader;
    fallbackEmailHeader = env.PANOPTES_TRUSTED_PROXY_EMAIL_HEADER?.trim()
      ? undefined
      : spec.fallbackEmailHeader;
    nameHeader = env.PANOPTES_TRUSTED_PROXY_NAME_HEADER?.trim()
      ? validateHeaderName(
          env.PANOPTES_TRUSTED_PROXY_NAME_HEADER,
          'PANOPTES_TRUSTED_PROXY_NAME_HEADER'
        )
      : spec.nameHeader;
    userHeader = env.PANOPTES_TRUSTED_PROXY_USER_HEADER?.trim()
      ? validateHeaderName(
          env.PANOPTES_TRUSTED_PROXY_USER_HEADER,
          'PANOPTES_TRUSTED_PROXY_USER_HEADER'
        )
      : spec.userHeader;
    groupsHeader = env.PANOPTES_TRUSTED_PROXY_GROUPS_HEADER?.trim()
      ? validateHeaderName(
          env.PANOPTES_TRUSTED_PROXY_GROUPS_HEADER,
          'PANOPTES_TRUSTED_PROXY_GROUPS_HEADER'
        )
      : spec.groupsHeader;
    defaultLabel = spec.defaultLabel;
    defaultLogoutUrl = spec.defaultLogoutUrl;
    defaultLogoutNote = spec.defaultLogoutNote;
  }

  const allowedEmails = parseEmailAllowlist(
    env.PANOPTES_TRUSTED_PROXY_EMAILS,
    'PANOPTES_TRUSTED_PROXY_EMAILS'
  );
  const allowedDomains = parseDomainAllowlist(
    env.PANOPTES_TRUSTED_PROXY_DOMAINS,
    'PANOPTES_TRUSTED_PROXY_DOMAINS'
  );
  const requiredGroupRaw = env.PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP?.trim();
  let requiredGroup: string | undefined;
  if (requiredGroupRaw) {
    if (
      requiredGroupRaw.length > 128 ||
      CONTROL_CHAR_PATTERN.test(requiredGroupRaw) ||
      /[,|]/.test(requiredGroupRaw)
    ) {
      throw new Error('PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP contains an invalid group name.');
    }
    if (!groupsHeader) {
      throw new Error(
        'PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP requires a groups header (configure PANOPTES_TRUSTED_PROXY_GROUPS_HEADER or use authelia/authentik/oauth2-proxy/pangolin).'
      );
    }
    requiredGroup = requiredGroupRaw;
  }

  if (allowedEmails.size === 0 && allowedDomains.size === 0 && requiredGroup === undefined) {
    throw new Error(
      'Configure at least one of PANOPTES_TRUSTED_PROXY_EMAILS, PANOPTES_TRUSTED_PROXY_DOMAINS, or PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP.'
    );
  }

  const providerName = validateLabel(
    env.PANOPTES_TRUSTED_PROXY_LABEL,
    defaultLabel,
    'PANOPTES_TRUSTED_PROXY_LABEL'
  );
  const logoutUrl =
    validateOptionalLogoutUrl(
      env.PANOPTES_TRUSTED_PROXY_LOGOUT_URL,
      'PANOPTES_TRUSTED_PROXY_LOGOUT_URL'
    ) ?? defaultLogoutUrl;

  const assertionHeaders = Array.from(
    new Set(
      [emailHeader, fallbackEmailHeader, nameHeader, userHeader, groupsHeader, secretHeader].filter(
        (h): h is string => h !== undefined
      )
    )
  );

  const decide = (req: GatewayRequestInfo, now: Date): Promise<GatewayDecision> => {
    // 1. Real TCP peer IP check FIRST (never X-Forwarded-For).
    if (!isIpInCidrAllowlist(req.remoteAddress, trustedCidrs)) {
      return Promise.resolve({ refused: 'untrusted_peer' });
    }

    // 2. Optional constant-time shared proxy secret check SECOND.
    if (sharedSecret !== undefined) {
      const checkedSecret = readCheckedHeader(req, secretHeader);
      if (!checkedSecret.ok) {
        return Promise.resolve({
          refused:
            checkedSecret.refused === 'duplicate_header' ? 'duplicate_header' : 'invalid_secret',
        });
      }
      if (!checkedSecret.value) {
        return Promise.resolve({ refused: 'missing_secret' });
      }
      if (!constantTimeEqualString(checkedSecret.value, sharedSecret)) {
        return Promise.resolve({ refused: 'invalid_secret' });
      }
    }

    // 3. Extract and harden identity headers.
    const primaryEmail = readCheckedHeader(req, emailHeader);
    if (!primaryEmail.ok) return Promise.resolve({ refused: primaryEmail.refused });

    let rawEmail = primaryEmail.value;
    if (fallbackEmailHeader !== undefined) {
      const fallbackEmail = readCheckedHeader(req, fallbackEmailHeader);
      if (!fallbackEmail.ok) return Promise.resolve({ refused: fallbackEmail.refused });
      if (rawEmail && fallbackEmail.value) {
        if (rawEmail.trim().toLowerCase() !== fallbackEmail.value.trim().toLowerCase()) {
          return Promise.resolve({ refused: 'duplicate_header' });
        }
      } else if (!rawEmail && fallbackEmail.value) {
        rawEmail = fallbackEmail.value;
      }
    }

    if (!rawEmail || rawEmail.trim() === '') {
      return Promise.resolve({ refused: 'missing_header' });
    }
    if (rawEmail !== rawEmail.trim() || rawEmail.includes(';')) {
      return Promise.resolve({ refused: 'invalid_email' });
    }
    const parsedEmail = emailSchema.safeParse(rawEmail);
    if (!parsedEmail.success) {
      return Promise.resolve({ refused: 'invalid_email' });
    }
    const email = parsedEmail.data;

    // Validate optional name and user headers if present (blocks control chars / oversize / duplicates).
    if (nameHeader !== undefined) {
      const checkedName = readCheckedHeader(req, nameHeader, { allowComma: true });
      if (!checkedName.ok) return Promise.resolve({ refused: checkedName.refused });
    }

    let subjectSeed = email;
    if (userHeader !== undefined && userHeader !== emailHeader) {
      const checkedUser = readCheckedHeader(req, userHeader);
      if (!checkedUser.ok) return Promise.resolve({ refused: checkedUser.refused });
      if (checkedUser.value && checkedUser.value.trim() !== '') {
        subjectSeed = checkedUser.value.trim().toLowerCase();
      }
    }

    // 4. Enforce email/domain allowlist when configured.
    if (allowedEmails.size > 0 || allowedDomains.size > 0) {
      const domain = email.split('@')[1]?.toLowerCase() ?? '';
      if (!allowedEmails.has(email) && !allowedDomains.has(domain)) {
        return Promise.resolve({ refused: 'not_allowed' });
      }
    }

    // 5. Enforce required group when configured (supports comma and pipe delimiters).
    if (requiredGroup !== undefined && groupsHeader !== undefined) {
      const checkedGroups = readCheckedHeader(req, groupsHeader, { allowComma: true });
      if (!checkedGroups.ok) return Promise.resolve({ refused: checkedGroups.refused });
      if (!checkedGroups.value || checkedGroups.value.trim() === '') {
        return Promise.resolve({ refused: 'missing_group' });
      }
      const groups = checkedGroups.value
        .split(/[,|]/)
        .map((g) => g.trim())
        .filter((g) => g.length > 0);
      if (!groups.includes(requiredGroup)) {
        return Promise.resolve({ refused: 'missing_group' });
      }
    }

    const prefix = `proxy:${preset}:`;
    const subject = `${prefix}${subjectSeed}`.slice(0, 255);
    return Promise.resolve({
      identity: {
        email,
        subject,
        issuedAt: now,
        expiresAt: new Date(now.getTime() + PROXY_SESSION_LIFETIME_MS),
      },
    });
  };

  return {
    meta: {
      kind: 'trusted-proxy',
      providerName,
      logoutUrl,
      logoutNote: defaultLogoutNote,
    },
    assertionHeaders,
    trustedProxyCidrs: trustedCidrs,
    decide,
    async verify(req, now) {
      return (await decide(req, now)).identity ?? null;
    },
  };
}

// --- 2. Cloud & Zero-Trust Gateway JWT Verifier ---

const GATEWAY_JWT_ENV_KEYS = [
  'PANOPTES_GATEWAY_JWT_PROVIDER',
  'PANOPTES_GATEWAY_JWT_HEADER',
  'PANOPTES_GATEWAY_JWT_JWKS_URL',
  'PANOPTES_GATEWAY_JWT_ISSUER',
  'PANOPTES_GATEWAY_JWT_AUDIENCE',
  'PANOPTES_GATEWAY_JWT_AWS_REGION',
  'PANOPTES_GATEWAY_JWT_AWS_SIGNER',
  'PANOPTES_GATEWAY_JWT_EMAILS',
  'PANOPTES_GATEWAY_JWT_DOMAINS',
  'PANOPTES_GATEWAY_JWT_TRUSTED_IPS',
  'PANOPTES_GATEWAY_JWT_LABEL',
  'PANOPTES_GATEWAY_JWT_LOGOUT_URL',
] as const;

function validateRemoteKeyUrl(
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
    throw new Error(`Invalid Gateway JWT ${label} URL.`);
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new Error(`Invalid Gateway JWT ${label} URL.`);
  }
  if (url.username !== '' || url.password !== '' || url.hash !== '') {
    throw new Error(`Gateway JWT ${label} URL must not contain credentials or fragments.`);
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (bare === '') throw new Error(`Invalid Gateway JWT ${label} host.`);

  if (allowInsecureLoopback) {
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      throw new Error(`Gateway JWT ${label} URL must use HTTP or HTTPS.`);
    }
    if (url.protocol === 'http:' && !isLoopbackHost(bare)) {
      throw new Error(`Gateway JWT ${label} URL requires HTTPS outside loopback tests.`);
    }
    if (!isLoopbackHost(bare) && isIP(bare) !== 0 && isPrivateOidcIp(bare)) {
      throw new Error(`Gateway JWT ${label} URL must not target a private address.`);
    }
    return { url, bareHost: bare };
  }

  if (url.protocol !== 'https:') {
    throw new Error(`Gateway JWT ${label} URL must use HTTPS.`);
  }
  if (isIP(bare) !== 0) {
    throw new Error(`Gateway JWT ${label} URL must not use an IP literal.`);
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
    throw new Error(`Gateway JWT ${label} URL must use a public hostname.`);
  }
  return { url, bareHost: bare };
}

async function defaultResolveHost(hostname: string): Promise<readonly string[]> {
  const rows = await lookup(hostname, { all: true, verbatim: true });
  return rows.map((row) => row.address);
}

async function resolveAndCheckKeyUrl(
  rawUrl: string,
  allowInsecureLoopback: boolean,
  resolveHost: ResolveHostFn
): Promise<{ url: URL; hostname: string; addresses: readonly LookupAddress[] }> {
  const { url, bareHost } = validateRemoteKeyUrl(rawUrl, allowInsecureLoopback, 'key');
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
    throw new AccessKeysUnavailable();
  }
  if (resolved.length === 0) throw new AccessKeysUnavailable();
  const addresses: LookupAddress[] = [];
  for (const addr of resolved) {
    const family = isIP(addr);
    if (family === 0 || isPrivateOidcIp(addr)) {
      throw new AccessKeysUnavailable();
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

async function readBoundedResponseText(response: Response, maxBytes: number): Promise<string> {
  const lengthHeader = response.headers.get('content-length');
  if (lengthHeader !== null && Number(lengthHeader) > maxBytes) {
    await response.body?.cancel().catch(() => undefined);
    throw new AccessKeysUnavailable();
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
      if (total > maxBytes) throw new AccessKeysUnavailable();
      chunks.push(next.value);
    }
  } finally {
    await reader.cancel().catch(() => undefined);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function fetchTextGuarded(
  rawUrl: string,
  options: {
    accept: string;
    maxBytes: number;
    allowInsecureLoopback: boolean;
    resolveHost: ResolveHostFn;
    fetcher?: typeof fetch | undefined;
  }
): Promise<{ status: number; text: string }> {
  const target = await resolveAndCheckKeyUrl(
    rawUrl,
    options.allowInsecureLoopback,
    options.resolveHost
  );
  const signal = AbortSignal.timeout(HTTP_TIMEOUT_MS);

  if (
    options.fetcher !== undefined ||
    (options.allowInsecureLoopback && target.url.protocol === 'http:')
  ) {
    const runFetch = options.fetcher ?? fetch;
    let response: Response;
    try {
      response = await runFetch(target.url.toString(), {
        method: 'GET',
        headers: {
          Accept: options.accept,
          'User-Agent': 'panoptes-gateway-jwt/1',
        },
        redirect: 'manual',
        signal,
      });
    } catch {
      throw new AccessKeysUnavailable();
    }
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel().catch(() => undefined);
      throw new AccessKeysUnavailable();
    }
    const text = await readBoundedResponseText(response, options.maxBytes);
    return { status: response.status, text };
  }

  return new Promise<{ status: number; text: string }>((resolvePromise, rejectPromise) => {
    const req = httpsRequest(
      {
        protocol: 'https:',
        hostname: target.hostname,
        servername: target.hostname,
        port: target.url.port ? Number(target.url.port) : 443,
        path: `${target.url.pathname}${target.url.search}`,
        method: 'GET',
        agent: false,
        rejectUnauthorized: true,
        lookup: pinnedLookup(target.addresses),
        signal,
        headers: {
          host: target.url.host,
          accept: options.accept,
          'user-agent': 'panoptes-gateway-jwt/1',
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        if (status >= 300 && status < 400) {
          res.destroy();
          rejectPromise(new AccessKeysUnavailable());
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        let settled = false;
        const fail = () => {
          if (settled) return;
          settled = true;
          rejectPromise(new AccessKeysUnavailable());
        };
        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          total += chunk.length;
          if (total > options.maxBytes) {
            res.destroy();
            fail();
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => {
          if (settled) return;
          settled = true;
          resolvePromise({ status, text: Buffer.concat(chunks).toString('utf8') });
        });
        res.on('error', fail);
      }
    );
    req.on('error', () => rejectPromise(new AccessKeysUnavailable()));
    req.end();
  });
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

function jwkMatchesAlg(jwk: ParsedJwk, alg: AllowedJwtAlg): boolean {
  if (jwk.use !== undefined && jwk.use !== 'sig') return false;
  if (jwk.key_ops !== undefined && !jwk.key_ops.includes('verify')) return false;
  if (jwk.alg !== undefined && jwk.alg !== alg) return false;
  if (alg === 'RS256') {
    return jwk.kty === 'RSA' && typeof jwk.n === 'string' && typeof jwk.e === 'string';
  }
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

function verifyJwsWithPublicKey(
  signingInput: string,
  signature: Buffer,
  alg: AllowedJwtAlg,
  publicKey: KeyObject
): boolean {
  try {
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

function verifyJwsWithJwk(
  signingInput: string,
  signature: Buffer,
  alg: AllowedJwtAlg,
  jwk: ParsedJwk
): boolean {
  try {
    const publicKey = createPublicKey({
      key: jwk as unknown as JsonWebKey,
      format: 'jwk',
    });
    return verifyJwsWithPublicKey(signingInput, signature, alg, publicKey);
  } catch {
    return false;
  }
}

export function readGatewayJwtConfig(
  env: Readonly<Record<string, string | undefined>>,
  publicUrl: string,
  options: GatewayJwtConfigOptions = {}
): AccessGateway | undefined {
  const anySet = GATEWAY_JWT_ENV_KEYS.some((key) => {
    const val = env[key];
    return val !== undefined && val.trim() !== '';
  });
  if (!anySet) return undefined;

  const rawProvider = env.PANOPTES_GATEWAY_JWT_PROVIDER?.trim().toLowerCase();
  if (!rawProvider || !GATEWAY_JWT_PROVIDERS.includes(rawProvider as GatewayJwtProvider)) {
    throw new Error(
      `Set PANOPTES_GATEWAY_JWT_PROVIDER to one of: ${GATEWAY_JWT_PROVIDERS.join(', ')}.`
    );
  }
  const provider = rawProvider as GatewayJwtProvider;
  const allowInsecureLoopback = options.allowInsecureLoopback === true;
  const resolveHost = options.resolveHost ?? defaultResolveHost;
  const jwksCooldownMs = options.jwksRefreshCooldownMs ?? DEFAULT_JWKS_COOLDOWN_MS;
  const clockSkewSeconds = options.clockSkewSeconds ?? DEFAULT_CLOCK_SKEW_SECONDS;

  validateGatewayPublicUrl(publicUrl, allowInsecureLoopback, 'Gateway JWT');

  const allowedEmails = parseEmailAllowlist(
    env.PANOPTES_GATEWAY_JWT_EMAILS,
    'PANOPTES_GATEWAY_JWT_EMAILS'
  );
  const allowedDomains = parseDomainAllowlist(
    env.PANOPTES_GATEWAY_JWT_DOMAINS,
    'PANOPTES_GATEWAY_JWT_DOMAINS'
  );
  if (allowedEmails.size === 0 && allowedDomains.size === 0) {
    throw new Error(
      'Configure PANOPTES_GATEWAY_JWT_EMAILS or PANOPTES_GATEWAY_JWT_DOMAINS for Gateway JWT.'
    );
  }

  const trustedIps = env.PANOPTES_GATEWAY_JWT_TRUSTED_IPS?.trim()
    ? parseCidrAllowlist(env.PANOPTES_GATEWAY_JWT_TRUSTED_IPS, 'PANOPTES_GATEWAY_JWT_TRUSTED_IPS')
    : undefined;

  let headerName: string;
  let allowedAlgs: readonly AllowedJwtAlg[];
  let jwksUrl: string | undefined;
  let expectedIssuer: string | undefined;
  let expectedAudience: string | undefined;
  let awsRegion: string | undefined;
  let awsSigner: string | undefined;
  let defaultLabel: string;
  let defaultLogoutUrl: string | undefined;
  let defaultLogoutNote: string;

  if (provider === 'pomerium') {
    headerName = env.PANOPTES_GATEWAY_JWT_HEADER?.trim()
      ? validateHeaderName(env.PANOPTES_GATEWAY_JWT_HEADER, 'PANOPTES_GATEWAY_JWT_HEADER')
      : 'x-pomerium-jwt-assertion';
    allowedAlgs = ['ES256', 'RS256', 'EdDSA'];
    const rawIssuer = env.PANOPTES_GATEWAY_JWT_ISSUER?.trim();
    const rawAudience = env.PANOPTES_GATEWAY_JWT_AUDIENCE?.trim();
    if (!rawIssuer || !rawAudience) {
      throw new Error(
        'Pomerium Gateway JWT requires PANOPTES_GATEWAY_JWT_ISSUER and PANOPTES_GATEWAY_JWT_AUDIENCE.'
      );
    }
    expectedIssuer = rawIssuer;
    expectedAudience = rawAudience;
    const explicitJwks = env.PANOPTES_GATEWAY_JWT_JWKS_URL?.trim();
    const defaultPomeriumJwks = /^https?:\/\//i.test(rawIssuer)
      ? `${rawIssuer.replace(/\/+$/, '')}/.well-known/pomerium/jwks.json`
      : `https://${rawIssuer.replace(/\/+$/, '')}/.well-known/pomerium/jwks.json`;
    const rawJwks = options.jwksUrlOverride || explicitJwks || defaultPomeriumJwks;
    validateRemoteKeyUrl(rawJwks, allowInsecureLoopback, 'JWKS');
    jwksUrl = rawJwks;
    defaultLabel = 'Pomerium';
    defaultLogoutUrl = '/.pomerium/sign_out';
    defaultLogoutNote = 'Signing out ends your Pomerium session across protected routes.';
  } else if (provider === 'google-iap') {
    headerName = env.PANOPTES_GATEWAY_JWT_HEADER?.trim()
      ? validateHeaderName(env.PANOPTES_GATEWAY_JWT_HEADER, 'PANOPTES_GATEWAY_JWT_HEADER')
      : 'x-goog-iap-jwt-assertion';
    allowedAlgs = ['ES256'];
    expectedIssuer = GOOGLE_IAP_ISSUER;
    const rawAudience = env.PANOPTES_GATEWAY_JWT_AUDIENCE?.trim();
    if (!rawAudience || !GOOGLE_IAP_AUD_PATTERNS.some((re) => re.test(rawAudience))) {
      throw new Error(
        'Google Cloud IAP requires a valid PANOPTES_GATEWAY_JWT_AUDIENCE (/projects/<number>/global/backendServices/<id> or /projects/<number>/apps/<app-id>).'
      );
    }
    expectedAudience = rawAudience;
    jwksUrl = options.jwksUrlOverride ?? GOOGLE_IAP_JWKS_URL;
    validateRemoteKeyUrl(jwksUrl, allowInsecureLoopback, 'JWKS');
    defaultLabel = 'Google Cloud IAP';
    defaultLogoutUrl = '/_gcp_iap/clear_login_cookie';
    defaultLogoutNote = 'Clearing the IAP cookie prompts Google Cloud IAP to re-authenticate.';
  } else if (provider === 'aws-alb') {
    headerName = env.PANOPTES_GATEWAY_JWT_HEADER?.trim()
      ? validateHeaderName(env.PANOPTES_GATEWAY_JWT_HEADER, 'PANOPTES_GATEWAY_JWT_HEADER')
      : 'x-amzn-oidc-data';
    allowedAlgs = ['ES256'];
    const region = env.PANOPTES_GATEWAY_JWT_AWS_REGION?.trim();
    if (!region || !AWS_REGION_PATTERN.test(region)) {
      throw new Error(
        'AWS ALB Gateway JWT requires PANOPTES_GATEWAY_JWT_AWS_REGION matching ^[a-z]{2}-[a-z]+-[0-9]$.'
      );
    }
    awsRegion = region;
    const signer = env.PANOPTES_GATEWAY_JWT_AWS_SIGNER?.trim();
    if (!signer || !AWS_ALB_ARN_PATTERN.test(signer)) {
      throw new Error(
        'AWS ALB Gateway JWT requires PANOPTES_GATEWAY_JWT_AWS_SIGNER matching a valid AWS ALB ARN.'
      );
    }
    awsSigner = signer;
    expectedIssuer = env.PANOPTES_GATEWAY_JWT_ISSUER?.trim() || undefined;
    expectedAudience = env.PANOPTES_GATEWAY_JWT_AUDIENCE?.trim() || undefined;
    defaultLabel = 'AWS ALB OIDC';
    defaultLogoutNote = 'Identity is managed by your AWS Application Load Balancer OIDC session.';
  } else {
    // custom-jwt
    const rawHeader = env.PANOPTES_GATEWAY_JWT_HEADER?.trim();
    const rawJwks = options.jwksUrlOverride ?? env.PANOPTES_GATEWAY_JWT_JWKS_URL?.trim();
    const rawIssuer = env.PANOPTES_GATEWAY_JWT_ISSUER?.trim();
    const rawAudience = env.PANOPTES_GATEWAY_JWT_AUDIENCE?.trim();
    if (!rawHeader || !rawJwks || !rawIssuer || !rawAudience) {
      throw new Error(
        'custom-jwt requires PANOPTES_GATEWAY_JWT_HEADER, PANOPTES_GATEWAY_JWT_JWKS_URL, PANOPTES_GATEWAY_JWT_ISSUER, and PANOPTES_GATEWAY_JWT_AUDIENCE.'
      );
    }
    headerName = validateHeaderName(rawHeader, 'PANOPTES_GATEWAY_JWT_HEADER');
    validateRemoteKeyUrl(rawJwks, allowInsecureLoopback, 'JWKS');
    jwksUrl = rawJwks;
    expectedIssuer = rawIssuer;
    expectedAudience = rawAudience;
    allowedAlgs = ['RS256', 'ES256', 'EdDSA'];
    defaultLabel = 'Access Gateway';
    defaultLogoutNote = 'Contact your administrator if your gateway assertion is not authorized.';
  }

  const providerName = validateLabel(
    env.PANOPTES_GATEWAY_JWT_LABEL,
    defaultLabel,
    'PANOPTES_GATEWAY_JWT_LABEL'
  );
  const logoutUrl =
    validateOptionalLogoutUrl(
      env.PANOPTES_GATEWAY_JWT_LOGOUT_URL,
      'PANOPTES_GATEWAY_JWT_LOGOUT_URL'
    ) ?? defaultLogoutUrl;

  // Bounded JWKS cache with cooldown (for pomerium, google-iap, custom-jwt).
  let cachedJwks: { keys: ParsedJwk[]; fetchedAt: number } | null = null;
  let pendingJwks: Promise<ParsedJwk[]> | null = null;

  async function getJwks(nowMs: number, forceRefresh: boolean): Promise<ParsedJwk[]> {
    if (!jwksUrl) throw new AccessKeysUnavailable();
    if (!forceRefresh && cachedJwks && nowMs - cachedJwks.fetchedAt < JWKS_CACHE_MS) {
      return cachedJwks.keys;
    }
    if (forceRefresh && cachedJwks && nowMs - cachedJwks.fetchedAt < jwksCooldownMs) {
      return cachedJwks.keys;
    }
    if (pendingJwks) return pendingJwks;
    pendingJwks = (async () => {
      try {
        const res = await fetchTextGuarded(jwksUrl, {
          accept: 'application/json',
          maxBytes: MAX_JSON_BYTES,
          allowInsecureLoopback,
          resolveHost,
          fetcher: options.fetcher,
        });
        if (res.status !== 200) throw new AccessKeysUnavailable();
        let parsedJson: unknown;
        try {
          parsedJson = JSON.parse(res.text) as unknown;
        } catch {
          throw new AccessKeysUnavailable();
        }
        const parsed = jwksSchema.safeParse(parsedJson);
        if (!parsed.success) throw new AccessKeysUnavailable();
        const keys: ParsedJwk[] = [];
        for (const item of parsed.data.keys) {
          const checked = jwkSchema.safeParse(item);
          if (checked.success) keys.push(checked.data);
        }
        cachedJwks = { keys, fetchedAt: nowMs };
        return keys;
      } catch (error) {
        if (error instanceof AccessKeysUnavailable) throw error;
        throw new AccessKeysUnavailable();
      } finally {
        pendingJwks = null;
      }
    })();
    return pendingJwks;
  }

  function findSigningKey(
    keys: readonly ParsedJwk[],
    alg: AllowedJwtAlg,
    kid: string
  ): { key: ParsedJwk } | { error: 'no_key' | 'many_keys' } {
    const compatible = keys.filter((k) => k.kid === kid && jwkMatchesAlg(k, alg));
    if (compatible.length === 0) return { error: 'no_key' };
    if (compatible.length > 1) return { error: 'many_keys' };
    return { key: compatible[0]! };
  }

  // Separate bounded positive & negative caches for AWS ALB PEM keys (keyed by validated UUID kid)
  // so attacker-chosen unknown kids can never evict genuine signing keys or amplify outbound fetches.
  const awsKeyCache = new Map<string, { key: KeyObject; fetchedAt: number }>();
  const awsNegativeKeyCache = new Map<string, number>();
  const awsPendingKeys = new Map<string, Promise<KeyObject | null>>();
  const awsGlobalFetchTimes: number[] = [];
  const awsPeerFetchTimes = new Map<string, number[]>();
  const awsFetchWindowMs = Math.max(1, jwksCooldownMs);

  function pruneWindow(times: number[], nowMs: number): number[] {
    const cutoff = nowMs - awsFetchWindowMs;
    let firstValid = 0;
    while (firstValid < times.length && times[firstValid]! <= cutoff) {
      firstValid += 1;
    }
    return firstValid > 0 ? times.slice(firstValid) : times;
  }

  function reserveAwsKeyFetchSlot(peerKey: string, nowMs: number): boolean {
    const cutoff = nowMs - awsFetchWindowMs;
    while (awsGlobalFetchTimes.length > 0 && awsGlobalFetchTimes[0]! <= cutoff) {
      awsGlobalFetchTimes.shift();
    }
    if (awsGlobalFetchTimes.length >= MAX_AWS_KEY_FETCHES_PER_WINDOW) {
      return false;
    }
    const existingPeer = awsPeerFetchTimes.get(peerKey);
    const peerTimes = existingPeer ? pruneWindow(existingPeer, nowMs) : [];
    if (peerTimes.length >= MAX_AWS_PEER_FETCHES_PER_WINDOW) {
      awsPeerFetchTimes.delete(peerKey);
      awsPeerFetchTimes.set(peerKey, peerTimes);
      return false;
    }
    peerTimes.push(nowMs);
    awsPeerFetchTimes.delete(peerKey);
    awsPeerFetchTimes.set(peerKey, peerTimes);
    if (awsPeerFetchTimes.size > MAX_AWS_PEER_BUCKETS) {
      const oldestPeer = awsPeerFetchTimes.keys().next().value;
      if (oldestPeer !== undefined) awsPeerFetchTimes.delete(oldestPeer);
    }
    awsGlobalFetchTimes.push(nowMs);
    return true;
  }

  function cacheAwsKey(kid: string, key: KeyObject, fetchedAt: number): void {
    awsNegativeKeyCache.delete(kid);
    awsKeyCache.delete(kid);
    awsKeyCache.set(kid, { key, fetchedAt });
    if (awsKeyCache.size > MAX_AWS_KEY_CACHE) {
      const oldest = awsKeyCache.keys().next().value;
      if (oldest !== undefined) awsKeyCache.delete(oldest);
    }
  }

  function cacheAwsNegativeKey(kid: string, fetchedAt: number): void {
    awsNegativeKeyCache.delete(kid);
    awsNegativeKeyCache.set(kid, fetchedAt);
    if (awsNegativeKeyCache.size > MAX_AWS_NEGATIVE_KEY_CACHE) {
      const oldest = awsNegativeKeyCache.keys().next().value;
      if (oldest !== undefined) awsNegativeKeyCache.delete(oldest);
    }
  }

  async function getAwsAlbPublicKey(
    kid: string,
    nowMs: number,
    peerKey: string
  ): Promise<KeyObject | null> {
    const cached = awsKeyCache.get(kid);
    if (cached) {
      if (nowMs - cached.fetchedAt < JWKS_CACHE_MS) {
        return cached.key;
      }
      awsKeyCache.delete(kid);
    }
    const negFetchedAt = awsNegativeKeyCache.get(kid);
    if (negFetchedAt !== undefined) {
      if (nowMs - negFetchedAt < jwksCooldownMs) {
        return null;
      }
      awsNegativeKeyCache.delete(kid);
    }
    const pending = awsPendingKeys.get(kid);
    if (pending) return pending;

    if (awsPendingKeys.size >= MAX_AWS_PENDING_KEYS) {
      return null;
    }
    if (!reserveAwsKeyFetchSlot(peerKey, nowMs)) {
      return null;
    }

    const baseUrl =
      options.awsKeyBaseUrlOverride ?? `https://public-keys.auth.elb.${awsRegion}.amazonaws.com`;
    const keyUrl = `${baseUrl.replace(/\/+$/, '')}/${kid}`;

    const fetchPromise = (async () => {
      try {
        const res = await fetchTextGuarded(keyUrl, {
          accept: 'text/plain, application/x-pem-file',
          maxBytes: MAX_PEM_BYTES,
          allowInsecureLoopback,
          resolveHost,
          fetcher: options.fetcher,
        });
        if (res.status === 404 || res.status === 403) {
          cacheAwsNegativeKey(kid, nowMs);
          return null;
        }
        if (res.status !== 200) throw new AccessKeysUnavailable();
        if (!res.text.includes('-----BEGIN PUBLIC KEY-----')) {
          throw new AccessKeysUnavailable();
        }
        let pubKey: KeyObject;
        try {
          pubKey = createPublicKey({ key: res.text, format: 'pem' });
        } catch {
          throw new AccessKeysUnavailable();
        }
        if (
          pubKey.asymmetricKeyType !== 'ec' ||
          pubKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1'
        ) {
          throw new AccessKeysUnavailable();
        }
        cacheAwsKey(kid, pubKey, nowMs);
        return pubKey;
      } catch (error) {
        if (error instanceof AccessKeysUnavailable) throw error;
        throw new AccessKeysUnavailable();
      } finally {
        awsPendingKeys.delete(kid);
      }
    })();

    awsPendingKeys.set(kid, fetchPromise);
    return fetchPromise;
  }

  const decide = async (req: GatewayRequestInfo, now: Date): Promise<GatewayDecision> => {
    // Optional peer IP check if configured.
    if (trustedIps !== undefined && !isIpInCidrAllowlist(req.remoteAddress, trustedIps)) {
      return { refused: 'untrusted_peer' };
    }

    const rawValues = req.getRawHeaderValues?.(headerName);
    if (rawValues !== undefined && rawValues.length > 1) {
      return { refused: 'malformed' };
    }
    const token = rawValues !== undefined ? rawValues[0] : req.getHeader(headerName);
    if (!token) return { refused: 'missing' };
    if (token.length > MAX_JWT_LENGTH || !JWT_COMPACT_PATTERN.test(token)) {
      return { refused: 'malformed' };
    }

    const parts = token.split('.');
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
    const { alg, kid, typ, signer } = parsedHeader.data;
    if (!allowedAlgs.includes(alg as AllowedJwtAlg)) {
      return { refused: 'alg' };
    }
    if (typ !== undefined && !/^(?:application\/)?jwt$/i.test(typ.trim())) {
      return { refused: 'typ' };
    }
    if (!kid || !kid.trim()) {
      return { refused: 'kid' };
    }
    if (provider === 'aws-alb') {
      if (!UUID_PATTERN.test(kid)) {
        return { refused: 'kid' };
      }
      if (!awsSigner || signer !== awsSigner) {
        return { refused: 'signer' };
      }
    }

    const allowedAlg = alg as AllowedJwtAlg;
    const sigBuf = Buffer.from(sigSeg, 'base64url');
    const signingInput = `${headerSeg}.${payloadSeg}`;

    if (provider === 'aws-alb') {
      const peerKey = req.remoteAddress?.trim() || 'unknown';
      const pubKey = await getAwsAlbPublicKey(kid, now.getTime(), peerKey);
      if (!pubKey) return { refused: 'no_key' };
      if (!verifyJwsWithPublicKey(signingInput, sigBuf, allowedAlg, pubKey)) {
        return { refused: 'signature' };
      }
    } else {
      let jwks = await getJwks(now.getTime(), false);
      let match = findSigningKey(jwks, allowedAlg, kid);
      if ('error' in match && match.error === 'no_key') {
        jwks = await getJwks(now.getTime(), true);
        match = findSigningKey(jwks, allowedAlg, kid);
      }
      if ('error' in match) {
        return { refused: match.error };
      }
      if (!verifyJwsWithJwk(signingInput, sigBuf, allowedAlg, match.key)) {
        return { refused: 'signature' };
      }
    }

    const claims = payloadObj as Record<string, unknown>;

    if (expectedIssuer !== undefined && claims.iss !== expectedIssuer) {
      return { refused: 'claim_iss' };
    }

    if (expectedAudience !== undefined) {
      const aud = claims.aud;
      const audList =
        typeof aud === 'string'
          ? [aud]
          : Array.isArray(aud) && aud.every((entry): entry is string => typeof entry === 'string')
            ? aud
            : null;
      if (!audList || !audList.includes(expectedAudience)) {
        return { refused: 'claim_aud' };
      }
    }

    const nowSec = Math.floor(now.getTime() / 1000);
    const expParsed = timestampSchema.safeParse(claims.exp);
    if (!expParsed.success || expParsed.data <= nowSec) {
      return { refused: 'claim_exp' };
    }

    if (claims.nbf !== undefined) {
      const nbfParsed = timestampSchema.safeParse(claims.nbf);
      if (!nbfParsed.success || nbfParsed.data > nowSec + clockSkewSeconds) {
        return { refused: 'claim_nbf' };
      }
    }

    let issuedAt: Date;
    let hasIssuedAt = true;
    if (claims.iat !== undefined) {
      const iatParsed = timestampSchema.safeParse(claims.iat);
      if (!iatParsed.success) return { refused: 'claim_iat' };
      if (iatParsed.data > nowSec + clockSkewSeconds) {
        return { refused: 'issued_ahead' };
      }
      issuedAt = new Date(Math.min(iatParsed.data * 1000, now.getTime()));
    } else if (provider === 'aws-alb') {
      // AWS ALB OIDC assertions frequently omit iat and include only exp.
      // Never synthesize issuedAt = now (which would bypass access_valid_after revocation):
      // derive a conservative lower bound AND mark hasIssuedAt = false so session.ts fails closed
      // whenever accounts.access_valid_after is set.
      hasIssuedAt = false;
      issuedAt = new Date(
        Math.max(0, Math.min(now.getTime(), expParsed.data * 1000 - AWS_ALB_MAX_SESSION_MS))
      );
    } else {
      return { refused: 'claim_iat' };
    }

    if (
      typeof claims.sub !== 'string' ||
      claims.sub.length < 1 ||
      claims.sub.length > 255 ||
      CONTROL_CHAR_PATTERN.test(claims.sub)
    ) {
      return { refused: 'claim_sub' };
    }

    if (claims.email_verified === false) {
      return { refused: 'claim_email' };
    }

    const parsedEmail = emailSchema.safeParse(claims.email);
    if (!parsedEmail.success) {
      return { refused: 'claim_email' };
    }
    const email = parsedEmail.data;
    const domain = email.split('@')[1]?.toLowerCase() ?? '';
    if (!allowedEmails.has(email) && !allowedDomains.has(domain)) {
      return { refused: 'not_allowed' };
    }

    return {
      identity: {
        email,
        subject: claims.sub,
        issuedAt,
        expiresAt: new Date(expParsed.data * 1000),
        ...(hasIssuedAt ? {} : { hasIssuedAt: false }),
      },
    };
  };

  return {
    meta: {
      kind: 'gateway-jwt',
      providerName,
      logoutUrl,
      logoutNote: defaultLogoutNote,
    },
    assertionHeaders: [headerName],
    ...(trustedIps !== undefined ? { trustedProxyCidrs: trustedIps } : {}),
    decide,
    async verify(req, now) {
      return (await decide(req, now)).identity ?? null;
    },
  };
}
