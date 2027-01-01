// Pure deterministic eBPF Kernel EDR detection, multi-producer normalization,
// process lineage reconstruction, runtime-to-finding correlation, and DB record contracts.
// Zero database, filesystem, or network side effects. Pure ASCII. Zero ReDoS.

import { createHash } from 'node:crypto';
import { z } from 'zod';
import { SEVERITIES, type Severity } from './enums.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const EDR_PRODUCERS = ['panoptes_ebpf', 'tetragon', 'falco', 'auditd', 'osquery'] as const;
export type EdrProducer = (typeof EDR_PRODUCERS)[number];

export const EDR_EVENT_KINDS = [
  'process_exec',
  'file_access',
  'network_connect',
  'ptrace',
  'namespace_escape',
  'mount_op',
  'memfd_exec',
  'kernel_module',
  'privilege_change',
  'container_drift',
  'bpf_load',
  'io_uring_setup',
  'userfaultfd',
] as const;
export type EdrEventKind = (typeof EDR_EVENT_KINDS)[number];

export const EDR_SENSOR_STATUSES = ['online', 'degraded', 'offline', 'retired'] as const;
export type EdrSensorStatus = (typeof EDR_SENSOR_STATUSES)[number];

export const EDR_SENSOR_ARCHS = ['amd64', 'arm64', 'x86_64', 'aarch64', 'unknown'] as const;
export type EdrSensorArch = (typeof EDR_SENSOR_ARCHS)[number];

export const EDR_DETECTION_STATUSES = [
  'open',
  'investigating',
  'mitigated',
  'resolved',
  'false_positive',
] as const;
export type EdrDetectionStatus = (typeof EDR_DETECTION_STATUSES)[number];

export const EDR_PROTOCOLS = ['tcp', 'udp', 'icmp', 'unix', 'raw', 'unknown'] as const;
export type EdrProtocol = (typeof EDR_PROTOCOLS)[number];

export const EDR_MAX_BATCH_EVENTS = 10_000;
export const EDR_MAX_LINEAGE_DEPTH = 64;
export const EDR_MAX_RAW_DIGESTS_PER_DETECTION = 25;

export const EDR_WAF_DISCLAIMER =
  'A WAF rule is a temporary perimeter mitigation only. It does not fix the underlying application or host vulnerability, does not close open findings, and must be paired with root-cause remediation.';

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const SEQUENCE_PATTERN = /^[0-9]+$/;

// ---------------------------------------------------------------------------
// 1. Pure Linear-Time Sanitization, Secret Scrubbing, and IP/CIDR Math
// ---------------------------------------------------------------------------

/**
 * Strips ASCII control characters, Unicode bidi/zero-width format chars,
 * and unpaired surrogates in O(n) linear time with optional length bound.
 */
export function stripControlChars(value: string, maxLength?: number): string {
  const safe = value.isWellFormed() ? value : value.toWellFormed();
  const limit = maxLength !== undefined && maxLength >= 0 ? maxLength : safe.length;
  let out = '';
  for (let i = 0; i < safe.length && out.length < limit; i += 1) {
    const code = safe.charCodeAt(i);
    if (
      code < 0x20 ||
      code === 0x7f ||
      (code >= 0x80 && code <= 0x9f) ||
      (code >= 0x200b && code <= 0x200f) ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069) ||
      code === 0xfeff
    ) {
      if (code === 0x09 || code === 0x0a || code === 0x0d) {
        if (out.length > 0 && out.charCodeAt(out.length - 1) !== 0x20) out += ' ';
      }
      continue;
    }
    out += safe[i] ?? '';
  }
  // The length bound can fall inside a surrogate pair. PostgreSQL rejects half a pair in JSON.
  const last = out.charCodeAt(out.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) out = out.slice(0, -1);
  return out.trim();
}

function isTokenChar(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x2d ||
    code === 0x5f ||
    code === 0x2e ||
    code === 0x2b ||
    code === 0x2f ||
    code === 0x3d
  );
}

function isBoundaryBefore(str: string, index: number): boolean {
  if (index <= 0) return true;
  const prev = str.charCodeAt(index - 1);
  return !(
    (prev >= 0x30 && prev <= 0x39) ||
    (prev >= 0x41 && prev <= 0x5a) ||
    (prev >= 0x61 && prev <= 0x7a) ||
    prev === 0x5f
  );
}

const SECRET_PREFIX_TOKENS: readonly string[] = [
  'github_pat_',
  'panoptes_',
  'pansl_',
  'whsec_',
  'hvs.',
  'hvb.',
  'hvr.',
  'sk_live_',
  'sk_test_',
  'pk_live_',
  'pk_test_',
  'rk_live_',
  'rk_test_',
  'sk-proj-',
  'sk-ant-',
  'sk-or-v1-',
  'ghp_',
  'gho_',
  'ghu_',
  'ghs_',
  'ghr_',
  'xoxb-',
  'xoxp-',
  'xoxa-',
  'xoxr-',
  'xoxs-',
  'AKIA',
  'ASIA',
  'AIza',
  'eyJ',
];

const SECRET_KV_KEYS: readonly string[] = [
  'authorization',
  'proxy-authorization',
  'x-api-key',
  'access_token',
  'refresh_token',
  'id_token',
  'client_secret',
  'api_key',
  'apikey',
  'api-key',
  'password',
  'passwd',
  'passphrase',
  'secret_key',
  'private_key',
  'session_id',
  'session_token',
  'cookie',
  'set-cookie',
  'token',
  'secret',
  'pwd',
];

const AUTH_SCHEMES: readonly string[] = ['bearer ', 'basic ', 'token '];

/**
 * Linear-time O(n) secret scrubber for untrusted command lines, URLs, and log messages.
 * Zero backtracking regexes. Redacts PEM keys, JWTs, known API key prefixes, Bearer/Basic
 * auth values, and key=value / key:value credential assignments.
 */
export function scrubTelemetrySecrets(input: string): string {
  const cleaned = stripControlChars(input);
  if (cleaned.length === 0) return '';

  const lower = cleaned.toLowerCase();
  if (lower.includes('-----begin ') && lower.includes('private key-----')) {
    return '[redacted-pem-key]';
  }

  let out = '';
  let i = 0;
  const n = cleaned.length;
  let tokenRunEnd = 0;
  let tokenRunLastDot = -1;

  while (i < n) {
    let matched = false;

    // 1. Authorization schemes: Bearer <val>, Basic <val>, Token <val>
    if (isBoundaryBefore(cleaned, i)) {
      for (const scheme of AUTH_SCHEMES) {
        if (lower.startsWith(scheme, i)) {
          const valStart = i + scheme.length;
          let j = valStart;
          while (j < n && cleaned.charCodeAt(j) === 0x20) j += 1;
          const tokenStart = j;
          while (j < n && isTokenChar(cleaned.charCodeAt(j))) j += 1;
          if (j - tokenStart >= 8) {
            out += cleaned.slice(i, tokenStart) + '[redacted]';
            i = j;
            matched = true;
            break;
          }
        }
      }
      if (matched) continue;
    }

    // 2. Credential key=value or key: value assignments
    if (isBoundaryBefore(cleaned, i)) {
      for (const key of SECRET_KV_KEYS) {
        if (lower.startsWith(key, i)) {
          const afterKey = i + key.length;
          if (afterKey < n) {
            const sep = cleaned.charCodeAt(afterKey);
            if (sep === 0x3d || sep === 0x3a) {
              // '=' or ':'
              let j = afterKey + 1;
              while (
                j < n &&
                (cleaned.charCodeAt(j) === 0x20 ||
                  cleaned.charCodeAt(j) === 0x22 ||
                  cleaned.charCodeAt(j) === 0x27)
              ) {
                j += 1;
              }
              const valStart = j;
              while (j < n) {
                const c = cleaned.charCodeAt(j);
                if (
                  c === 0x20 ||
                  c === 0x26 ||
                  c === 0x3b ||
                  c === 0x2c ||
                  c === 0x22 ||
                  c === 0x27 ||
                  c === 0x7d ||
                  c === 0x5d ||
                  c === 0x29
                ) {
                  break;
                }
                j += 1;
              }
              if (j > valStart) {
                const candidate = cleaned.slice(valStart, j);
                const candLower = candidate.toLowerCase();
                if (
                  candLower === 'bearer' ||
                  candLower === 'basic' ||
                  candLower === 'token' ||
                  candLower === 'digest' ||
                  candLower === 'apikey' ||
                  candLower === 'ntlm' ||
                  candLower === 'negotiate'
                ) {
                  let k = j;
                  while (k < n && cleaned.charCodeAt(k) === 0x20) k += 1;
                  const nextStart = k;
                  while (k < n) {
                    const c = cleaned.charCodeAt(k);
                    if (
                      c === 0x20 ||
                      c === 0x26 ||
                      c === 0x3b ||
                      c === 0x2c ||
                      c === 0x22 ||
                      c === 0x27 ||
                      c === 0x7d ||
                      c === 0x5d ||
                      c === 0x29
                    ) {
                      break;
                    }
                    k += 1;
                  }
                  if (k > nextStart) j = k;
                }
                if (candidate !== '[redacted]') {
                  out += cleaned.slice(i, valStart) + '[redacted]';
                  i = j;
                  matched = true;
                  break;
                }
              }
            }
          }
        }
      }
      if (matched) continue;
    }

    // 3. Known API key prefixes and JWTs
    if (isBoundaryBefore(cleaned, i)) {
      for (const prefix of SECRET_PREFIX_TOKENS) {
        const matchCase =
          prefix === 'AKIA' || prefix === 'ASIA' || prefix === 'AIza' || prefix === 'eyJ';
        const hit = matchCase ? cleaned.startsWith(prefix, i) : lower.startsWith(prefix, i);
        if (hit) {
          if (i >= tokenRunEnd) {
            let k = i;
            let lastDot = -1;
            while (k < n) {
              const code = cleaned.charCodeAt(k);
              if (!isTokenChar(code)) break;
              if (code === 0x2e) lastDot = k;
              k += 1;
            }
            tokenRunEnd = k;
            tokenRunLastDot = lastDot;
          }
          const j = tokenRunEnd;
          const totalLen = j - i;
          const isJwt = prefix === 'eyJ' && totalLen >= 24 && tokenRunLastDot >= i;
          const isAws = (prefix === 'AKIA' || prefix === 'ASIA') && totalLen >= 16;
          const isOther =
            prefix !== 'eyJ' &&
            prefix !== 'AKIA' &&
            prefix !== 'ASIA' &&
            totalLen >= prefix.length + 8;
          if (isJwt || isAws || isOther) {
            out += '[redacted]';
            i = j;
            matched = true;
            break;
          }
        }
      }
      if (matched) continue;
    }

    out += cleaned[i] ?? '';
    i += 1;
  }

  return out;
}

/** Deterministic SHA-256 hex digest with explicit 4-byte length framing per part. */
export function sha256LengthPrefixed(parts: readonly string[]): string {
  const digest = createHash('sha256');
  const size = Buffer.alloc(4);
  for (const part of parts) {
    size.writeUInt32BE(Buffer.byteLength(part, 'utf8'));
    digest.update(size).update(part, 'utf8');
  }
  return digest.digest('hex');
}

/** Parses a strict dotted-decimal IPv4 string into an unsigned 32-bit integer. */
export function parseIpv4ToUint32(input: string): number | null {
  if (input.length < 7 || input.length > 15) return null;
  const parts = input.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (part.length === 0 || part.length > 3) return null;
    if (part.length > 1 && part.charCodeAt(0) === 0x30) return null;
    let octet = 0;
    for (let i = 0; i < part.length; i += 1) {
      const code = part.charCodeAt(i);
      if (code < 0x30 || code > 0x39) return null;
      octet = octet * 10 + (code - 0x30);
    }
    if (octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value >>> 0;
}

function formatIpv4FromUint32(value: number): string {
  return `${(value >>> 24) & 0xff}.${(value >>> 16) & 0xff}.${(value >>> 8) & 0xff}.${value & 0xff}`;
}

function parseHexGroup(group: string): number | null {
  if (group.length === 0 || group.length > 4) return null;
  let val = 0;
  for (let i = 0; i < group.length; i += 1) {
    const c = group.charCodeAt(i);
    let nibble = -1;
    if (c >= 0x30 && c <= 0x39) nibble = c - 0x30;
    else if (c >= 0x41 && c <= 0x46) nibble = c - 0x41 + 10;
    else if (c >= 0x61 && c <= 0x66) nibble = c - 0x61 + 10;
    if (nibble < 0) return null;
    val = (val << 4) | nibble;
  }
  return val;
}

/** Parses an IPv6 string (including compressed :: and IPv4-embedded suffix) into 128-bit BigInt. */
export function parseIpv6ToBigInt(input: string): bigint | null {
  let raw = input.trim();
  if (raw.startsWith('[') && raw.endsWith(']')) raw = raw.slice(1, -1);
  if (raw.length < 2 || raw.length > 45 || !raw.includes(':')) return null;

  const doubleColonIndex = raw.indexOf('::');
  if (doubleColonIndex !== -1 && raw.indexOf('::', doubleColonIndex + 2) !== -1) {
    return null;
  }

  const parseSegmentList = (segment: string, allowEmbeddedV4: boolean): number[] | null => {
    if (segment.length === 0) return [];
    const tokens = segment.split(':');
    const groups: number[] = [];
    for (let idx = 0; idx < tokens.length; idx += 1) {
      const token = tokens[idx] ?? '';
      if (allowEmbeddedV4 && idx === tokens.length - 1 && token.includes('.')) {
        const v4 = parseIpv4ToUint32(token);
        if (v4 === null) return null;
        groups.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
      } else {
        const parsed = parseHexGroup(token);
        if (parsed === null) return null;
        groups.push(parsed);
      }
    }
    return groups;
  };

  let groups: number[];
  if (doubleColonIndex === -1) {
    const parsed = parseSegmentList(raw, true);
    if (parsed === null || parsed.length !== 8) return null;
    groups = parsed;
  } else {
    const leftRaw = raw.slice(0, doubleColonIndex);
    const rightRaw = raw.slice(doubleColonIndex + 2);
    const left = parseSegmentList(leftRaw, false);
    const right = parseSegmentList(rightRaw, true);
    if (left === null || right === null) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  }

  let acc = 0n;
  for (const g of groups) {
    acc = (acc << 16n) | BigInt(g);
  }
  return acc;
}

function formatIpv6FromBigInt(value: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i -= 1) {
    groups.push(Number((value >> BigInt(i * 16)) & 0xffffn));
  }
  // RFC 5952 longest run of >= 2 zero groups
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i += 1) {
    if (groups[i] === 0) {
      if (curStart === -1) curStart = i;
      curLen += 1;
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(':');
  }
  const left = groups
    .slice(0, bestStart)
    .map((g) => g.toString(16))
    .join(':');
  const right = groups
    .slice(bestStart + bestLen)
    .map((g) => g.toString(16))
    .join(':');
  return `${left}::${right}`;
}

/** Normalizes an IPv4 or IPv6 address (unwrapping IPv4-mapped ::ffff:a.b.c.d to IPv4). */
export function normalizeIpAddress(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 64) return null;
  const v4 = parseIpv4ToUint32(trimmed);
  if (v4 !== null) return formatIpv4FromUint32(v4);
  const v6 = parseIpv6ToBigInt(trimmed);
  if (v6 === null) return null;
  // Unwrap IPv4-mapped IPv6 ::ffff:0:0/96
  if (v6 >> 32n === 0xffffn) {
    return formatIpv4FromUint32(Number(v6 & 0xffffffffn));
  }
  return formatIpv6FromBigInt(v6);
}

export function isValidIpAddress(raw: string): boolean {
  return normalizeIpAddress(raw) !== null;
}

export function isLoopbackIp(raw: string): boolean {
  const normalized = normalizeIpAddress(raw);
  if (!normalized) return false;
  const v4 = parseIpv4ToUint32(normalized);
  if (v4 !== null) return ((v4 >>> 24) & 0xff) === 127;
  const v6 = parseIpv6ToBigInt(normalized);
  return v6 === 1n;
}

export interface ParsedCidr {
  readonly version: 4 | 6;
  readonly prefix: number;
  readonly networkV4?: number;
  readonly maskV4?: number;
  readonly networkV6?: bigint;
  readonly maskV6?: bigint;
  readonly canonical: string;
}

const IPV6_ALL_ONES = (1n << 128n) - 1n;

export function parseCidr(raw: string): ParsedCidr | null {
  const trimmed = raw.trim();
  const slash = trimmed.indexOf('/');
  if (slash <= 0 || slash === trimmed.length - 1 || trimmed.indexOf('/', slash + 1) !== -1) {
    return null;
  }
  const addrPart = trimmed.slice(0, slash);
  const prefixPart = trimmed.slice(slash + 1);
  if (!/^[0-9]{1,3}$/.test(prefixPart)) return null;
  const prefix = Number.parseInt(prefixPart, 10);

  const v4 = parseIpv4ToUint32(addrPart);
  if (v4 !== null) {
    if (prefix < 0 || prefix > 32) return null;
    const maskV4 = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    const networkV4 = (v4 & maskV4) >>> 0;
    return {
      version: 4,
      prefix,
      networkV4,
      maskV4,
      canonical: `${formatIpv4FromUint32(networkV4)}/${prefix}`,
    };
  }

  const v6 = parseIpv6ToBigInt(addrPart);
  if (v6 !== null) {
    if (prefix < 0 || prefix > 128) return null;
    // Normalize IPv4-mapped IPv6 CIDRs (::ffff:0:0/96 with prefix >= 96) to IPv4
    if (prefix >= 96 && v6 >> 32n === 0xffffn) {
      const v4Prefix = prefix - 96;
      const v4Addr = Number(v6 & 0xffffffffn);
      const maskV4 = v4Prefix === 0 ? 0 : (0xffffffff << (32 - v4Prefix)) >>> 0;
      const networkV4 = (v4Addr & maskV4) >>> 0;
      return {
        version: 4,
        prefix: v4Prefix,
        networkV4,
        maskV4,
        canonical: `${formatIpv4FromUint32(networkV4)}/${v4Prefix}`,
      };
    }
    const maskV6 = prefix === 0 ? 0n : IPV6_ALL_ONES ^ ((1n << BigInt(128 - prefix)) - 1n);
    const networkV6 = v6 & maskV6;
    return {
      version: 6,
      prefix,
      networkV6,
      maskV6,
      canonical: `${formatIpv6FromBigInt(networkV6)}/${prefix}`,
    };
  }
  return null;
}

export function ipMatchesCidr(ip: string, cidr: ParsedCidr): boolean {
  const normalized = normalizeIpAddress(ip);
  if (!normalized) return false;
  if (cidr.version === 4) {
    const v4 = parseIpv4ToUint32(normalized);
    if (v4 === null || cidr.maskV4 === undefined || cidr.networkV4 === undefined) return false;
    return (v4 & cidr.maskV4) >>> 0 === cidr.networkV4;
  }
  const v6 = parseIpv6ToBigInt(normalized);
  if (v6 === null || cidr.maskV6 === undefined || cidr.networkV6 === undefined) return false;
  return (v6 & cidr.maskV6) === cidr.networkV6;
}

/** Parses ISO strings, Date instances, or epoch seconds/milliseconds/nanoseconds into UTC ISO-8601. */
export function parseTimestampIso(value: unknown): string | null {
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? null : value.toISOString();
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    let ms: number;
    if (value > 1e15)
      ms = Math.floor(value / 1e6); // nanoseconds
    else if (value > 1e12)
      ms = Math.floor(value); // milliseconds
    else if (value > 1e9)
      ms = Math.floor(value * 1000); // seconds
    else return null;
    const d = new Date(ms);
    return Number.isNaN(d.getTime()) ? null : d.toISOString();
  }
  if (typeof value === 'string') {
    const cleaned = stripControlChars(value, 64);
    if (cleaned.length === 0) return null;
    if (/^[0-9]{10,19}(?:\.[0-9]{1,9})?$/.test(cleaned)) {
      return parseTimestampIso(Number(cleaned));
    }
    const ms = Date.parse(cleaned);
    if (Number.isNaN(ms)) return null;
    return new Date(ms).toISOString();
  }
  return null;
}

// ---------------------------------------------------------------------------
// 2. Canonical Normalized Runtime Kernel Event Schema
// ---------------------------------------------------------------------------

const noControlText = (min: number, max: number) =>
  z
    .string()
    .transform((v) => stripControlChars(v, max))
    .refine((v) => v.length >= min && v.length <= max, `Expected ${min}..${max} characters.`);

export const edrEventInputSchema = z.object({
  producer: z.enum(EDR_PRODUCERS),
  event_kind: z.enum(EDR_EVENT_KINDS),
  host: noControlText(1, 255),
  sensor_id: noControlText(1, 200).optional(),
  observed_at: z.string().refine((v) => !Number.isNaN(Date.parse(v)), 'Invalid ISO timestamp.'),
  severity: z.enum(SEVERITIES).default('info'),
  pid: z.int().min(0).max(2_147_483_647),
  ppid: z.int().min(0).max(2_147_483_647).default(0),
  uid: z.int().min(0).max(2_147_483_647).default(0),
  gid: z.int().min(0).max(2_147_483_647).default(0),
  comm: noControlText(1, 128),
  exe: noControlText(0, 1024).optional(),
  cmdline: z
    .string()
    .transform((v) => scrubTelemetrySecrets(stripControlChars(v, 4096)).slice(0, 4096))
    .optional(),
  cwd: noControlText(0, 1024).optional(),
  sha256: z
    .string()
    .transform((v) => v.trim().toLowerCase())
    .refine((v) => SHA256_HEX_PATTERN.test(v), 'Expected 64-character lowercase SHA-256 hex.')
    .optional(),
  cgroup_id: noControlText(0, 256).optional(),
  container_id: noControlText(0, 128).optional(),
  container_name: noControlText(0, 256).optional(),
  image_digest: noControlText(0, 256).optional(),
  k8s_namespace: noControlText(0, 128).optional(),
  k8s_pod: noControlText(0, 256).optional(),
  target_path: noControlText(0, 1024).optional(),
  dest_ip: z
    .string()
    .max(64)
    .transform((v) => normalizeIpAddress(v) ?? '')
    .refine((v) => v.length > 0, 'Invalid destination IP address.')
    .optional(),
  dest_port: z.int().min(0).max(65535).optional(),
  protocol: z.enum(EDR_PROTOCOLS).optional(),
  syscall: noControlText(0, 64).optional(),
  flags: z.array(noControlText(1, 64)).max(32).optional(),
  raw_digest: z.string().regex(SHA256_HEX_PATTERN).optional(),
  attrs: z.record(z.string().max(64), z.unknown()).optional(),
});

export type EdrEventParsed = z.output<typeof edrEventInputSchema>;

export interface EdrEventInput extends Omit<EdrEventParsed, 'raw_digest'> {
  raw_digest: string;
}

export function computeEdrRawDigest(event: {
  producer: EdrProducer;
  event_kind: EdrEventKind;
  host: string;
  observed_at: string;
  pid: number;
  ppid: number;
  uid: number;
  comm: string;
  exe?: string | undefined;
  cmdline?: string | undefined;
  container_id?: string | undefined;
  target_path?: string | undefined;
  dest_ip?: string | undefined;
  dest_port?: number | undefined;
  syscall?: string | undefined;
}): string {
  return sha256LengthPrefixed([
    event.producer,
    event.event_kind,
    event.host.toLowerCase(),
    event.observed_at,
    String(event.pid),
    String(event.ppid),
    String(event.uid),
    event.comm,
    event.exe ?? '',
    event.cmdline ?? '',
    event.container_id ?? '',
    event.target_path ?? '',
    event.dest_ip ?? '',
    event.dest_port !== undefined ? String(event.dest_port) : '',
    event.syscall ?? '',
  ]);
}

function finalizeEdrEvent(candidate: Record<string, unknown>): EdrEventInput | null {
  const parsed = edrEventInputSchema.safeParse(candidate);
  if (!parsed.success) return null;
  const data = parsed.data;
  const iso = parseTimestampIso(data.observed_at);
  if (!iso) return null;
  const normalized: Omit<EdrEventInput, 'raw_digest'> = {
    ...data,
    observed_at: iso,
  };
  const digest = data.raw_digest ?? computeEdrRawDigest(normalized);
  return {
    ...normalized,
    raw_digest: digest,
  };
}

// ---------------------------------------------------------------------------
// 3. Multi-Producer Normalizers (Panoptes eBPF, Tetragon, Falco, auditd, osquery)
// ---------------------------------------------------------------------------

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asString(v: unknown): string | undefined {
  if (typeof v !== 'string') return undefined;
  const trimmed = stripControlChars(v);
  return trimmed.length > 0 ? trimmed : undefined;
}

function asNonNegInt(v: unknown): number | undefined {
  if (typeof v === 'number' && Number.isInteger(v) && v >= 0 && v <= 2_147_483_647) return v;
  if (typeof v === 'string' && /^[0-9]{1,10}$/.test(v.trim())) {
    const parsed = Number.parseInt(v.trim(), 10);
    if (Number.isSafeInteger(parsed) && parsed >= 0 && parsed <= 2_147_483_647) return parsed;
  }
  return undefined;
}

function asPort(v: unknown): number | undefined {
  const num = asNonNegInt(v);
  return num !== undefined && num <= 65535 ? num : undefined;
}

function basenameOf(path: string): string {
  const trimmed = path.trim();
  const slash = trimmed.lastIndexOf('/');
  const base = slash >= 0 ? trimmed.slice(slash + 1) : trimmed;
  return base.slice(0, 128) || 'unknown';
}

function normalizeProtocol(raw: unknown): EdrProtocol | undefined {
  const s = asString(raw)?.toLowerCase();
  if (!s) return undefined;
  if (s === 'tcp' || s === 'ipproto_tcp' || s === '6') return 'tcp';
  if (s === 'udp' || s === 'ipproto_udp' || s === '17') return 'udp';
  if (s === 'icmp' || s === 'icmpv6' || s === '1') return 'icmp';
  if (s === 'unix' || s === 'local') return 'unix';
  if (s === 'raw') return 'raw';
  return 'unknown';
}

const LINUX_O_ACCMODE = 0x3;
const LINUX_O_WRONLY = 0x1;
const LINUX_O_RDWR = 0x2;
const LINUX_O_CREAT = 0x40;
const LINUX_O_TRUNC = 0x200;
const LINUX_O_APPEND = 0x400;

const FILE_OPEN_SYSCALLS = new Set([
  'open',
  'openat',
  'openat2',
  'creat',
  'security_file_open',
  'file_open',
  'file_write',
]);

function normalizeSyscallName(syscall?: string): string {
  if (!syscall) return '';
  return syscall
    .toLowerCase()
    .replace(/^__x64_sys_/, '')
    .replace(/^__arm64_sys_/, '')
    .replace(/^sys_enter_/, '')
    .replace(/^sys_/, '');
}

function isFileOpenContext(eventKind: EdrEventKind, syscall?: string): boolean {
  if (eventKind === 'file_access') return true;
  if (
    eventKind === 'bpf_load' ||
    eventKind === 'io_uring_setup' ||
    eventKind === 'userfaultfd' ||
    eventKind === 'mount_op' ||
    eventKind === 'namespace_escape' ||
    eventKind === 'ptrace' ||
    eventKind === 'network_connect' ||
    eventKind === 'kernel_module'
  ) {
    return false;
  }
  return FILE_OPEN_SYSCALLS.has(normalizeSyscallName(syscall));
}

function parseNumericFlagMask(raw: unknown): number | null {
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0 || raw > 0xffffffff) return null;
    return raw;
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (/^0x[0-9a-fA-F]{1,8}$/.test(trimmed)) {
      const parsed = Number.parseInt(trimmed.slice(2), 16);
      return Number.isSafeInteger(parsed) && parsed >= 0 && parsed <= 0xffffffff ? parsed : null;
    }
    if (/^[0-9]{1,10}$/.test(trimmed)) {
      const parsed = Number.parseInt(trimmed, 10);
      return Number.isSafeInteger(parsed) && parsed >= 0 && parsed <= 0xffffffff ? parsed : null;
    }
  }
  return null;
}

function decodeLinuxOpenFlags(mask: number): string[] {
  const flags: string[] = [];
  const accMode = mask & LINUX_O_ACCMODE;
  if (accMode === LINUX_O_WRONLY) flags.push('O_WRONLY');
  else if (accMode === LINUX_O_RDWR) flags.push('O_RDWR');
  else if (accMode === 0) flags.push('O_RDONLY');
  if ((mask & LINUX_O_CREAT) !== 0) flags.push('O_CREAT');
  if ((mask & LINUX_O_TRUNC) !== 0) flags.push('O_TRUNC');
  if ((mask & LINUX_O_APPEND) !== 0) flags.push('O_APPEND');
  return flags;
}

function normalizeFlags(
  raw: unknown,
  options?: { readonly decodeNumericOpenFlags?: boolean }
): string[] | undefined {
  const decodeNumeric = options?.decodeNumericOpenFlags === true;
  if (typeof raw === 'number') {
    if (!decodeNumeric) return undefined;
    const mask = parseNumericFlagMask(raw);
    return mask !== null ? decodeLinuxOpenFlags(mask) : undefined;
  }
  const tokens: string[] = [];
  const seen = new Set<string>();
  const pushFlag = (flag: string): void => {
    const cleaned = stripControlChars(flag, 64);
    if (cleaned.length === 0 || seen.has(cleaned) || tokens.length >= 32) return;
    seen.add(cleaned);
    tokens.push(cleaned);
  };
  if (Array.isArray(raw)) {
    for (const item of raw) {
      if (typeof item === 'number') {
        if (!decodeNumeric) continue;
        const mask = parseNumericFlagMask(item);
        if (mask !== null) {
          for (const decoded of decodeLinuxOpenFlags(mask)) pushFlag(decoded);
        }
        continue;
      }
      if (typeof item !== 'string') continue;
      if (decodeNumeric) {
        const mask = parseNumericFlagMask(item);
        if (mask !== null) {
          for (const decoded of decodeLinuxOpenFlags(mask)) pushFlag(decoded);
          continue;
        }
      }
      pushFlag(item);
    }
    return tokens.length > 0 ? tokens : undefined;
  }
  if (typeof raw === 'string') {
    for (const part of raw.split(/[|,\s]+/)) {
      if (part.length === 0) continue;
      if (decodeNumeric) {
        const mask = parseNumericFlagMask(part);
        if (mask !== null) {
          for (const decoded of decodeLinuxOpenFlags(mask)) pushFlag(decoded);
          continue;
        }
      }
      pushFlag(part);
    }
    return tokens.length > 0 ? tokens : undefined;
  }
  return undefined;
}

const SYSCALL_TO_EVENT_KIND: Record<string, EdrEventKind> = {
  execve: 'process_exec',
  execveat: 'process_exec',
  sched_process_exec: 'process_exec',
  open: 'file_access',
  openat: 'file_access',
  openat2: 'file_access',
  creat: 'file_access',
  unlink: 'file_access',
  unlinkat: 'file_access',
  truncate: 'file_access',
  ftruncate: 'file_access',
  security_file_open: 'file_access',
  file_open: 'file_access',
  file_write: 'file_access',
  connect: 'network_connect',
  tcp_connect: 'network_connect',
  tcp_v4_connect: 'network_connect',
  tcp_v6_connect: 'network_connect',
  udp_sendmsg: 'network_connect',
  ptrace: 'ptrace',
  process_vm_writev: 'ptrace',
  process_vm_readv: 'ptrace',
  setns: 'namespace_escape',
  unshare: 'namespace_escape',
  mount: 'mount_op',
  mount2: 'mount_op',
  memfd_create: 'memfd_exec',
  init_module: 'kernel_module',
  finit_module: 'kernel_module',
  delete_module: 'kernel_module',
  setuid: 'privilege_change',
  setreuid: 'privilege_change',
  setresuid: 'privilege_change',
  commit_creds: 'privilege_change',
  bpf: 'bpf_load',
  io_uring_setup: 'io_uring_setup',
  io_uring_enter: 'io_uring_setup',
  userfaultfd: 'userfaultfd',
};

const X86_64_SYSCALL_NUMBERS: Record<string, string> = {
  '2': 'open',
  '42': 'connect',
  '59': 'execve',
  '101': 'ptrace',
  '105': 'setuid',
  '117': 'setresuid',
  '165': 'mount',
  '175': 'init_module',
  '257': 'openat',
  '272': 'unshare',
  '308': 'setns',
  '313': 'finit_module',
  '319': 'memfd_create',
  '321': 'bpf',
  '322': 'execveat',
  '323': 'userfaultfd',
  '425': 'io_uring_setup',
};

function inferEventKindFromSyscall(
  syscall?: string,
  fallback: EdrEventKind = 'process_exec'
): EdrEventKind {
  if (!syscall) return fallback;
  const clean = syscall
    .toLowerCase()
    .replace(/^__x64_sys_/, '')
    .replace(/^__arm64_sys_/, '')
    .replace(/^sys_enter_/, '')
    .replace(/^sys_/, '');
  return SYSCALL_TO_EVENT_KIND[clean] ?? fallback;
}

const EBPF_NUMERIC_EVENT_KIND: Record<number, EdrEventKind> = {
  1: 'process_exec',
  2: 'file_access',
  3: 'network_connect',
  4: 'ptrace',
  5: 'namespace_escape',
  6: 'mount_op',
  7: 'memfd_exec',
  8: 'kernel_module',
  9: 'privilege_change',
  10: 'container_drift',
  11: 'bpf_load',
  12: 'io_uring_setup',
  13: 'userfaultfd',
};

/** Normalizes Panoptes native eBPF ring-buffer / collector JSON into canonical EdrEventInput. */
export function normalizePanoptesEbpfEvent(raw: unknown): EdrEventInput | null {
  if (!isRecord(raw)) return null;
  const host = asString(raw.host) ?? asString(raw.hostname) ?? asString(raw.node_name);
  const observedAt =
    parseTimestampIso(raw.observed_at) ??
    parseTimestampIso(raw.timestamp) ??
    parseTimestampIso(raw.ts_ns) ??
    parseTimestampIso(raw.time);
  if (!host || !observedAt) return null;

  const pid = asNonNegInt(raw.pid) ?? 0;
  const ppid = asNonNegInt(raw.ppid) ?? 0;
  const uid = asNonNegInt(raw.uid) ?? 0;
  const gid = asNonNegInt(raw.gid) ?? 0;
  const exe = asString(raw.exe) ?? asString(raw.filename) ?? asString(raw.binary);
  const comm = asString(raw.comm) ?? (exe ? basenameOf(exe) : undefined);
  if (!comm) return null;

  const syscall = asString(raw.syscall);
  let eventKind: EdrEventKind | undefined;
  const rawKind = raw.event_kind ?? raw.kind;
  if (typeof rawKind === 'string' && (EDR_EVENT_KINDS as readonly string[]).includes(rawKind)) {
    eventKind = rawKind as EdrEventKind;
  } else if (rawKind === 'file_open' || rawKind === 'file_write') {
    eventKind = 'file_access';
  } else if (typeof rawKind === 'number' && EBPF_NUMERIC_EVENT_KIND[rawKind]) {
    eventKind = EBPF_NUMERIC_EVENT_KIND[rawKind];
  } else {
    eventKind = inferEventKindFromSyscall(syscall, 'process_exec');
  }

  const destIpRaw = asString(raw.dest_ip) ?? asString(raw.daddr);
  const destIp = destIpRaw ? (normalizeIpAddress(destIpRaw) ?? undefined) : undefined;
  const destPort = asPort(raw.dest_port ?? raw.dport);
  const sha = asString(raw.sha256)?.toLowerCase();
  const rawDigest = asString(raw.raw_digest)?.toLowerCase();
  const severityRaw = asString(raw.severity)?.toLowerCase();
  const severity: Severity =
    severityRaw && (SEVERITIES as readonly string[]).includes(severityRaw)
      ? (severityRaw as Severity)
      : 'info';

  const attrs: Record<string, unknown> = isRecord(raw.attrs) ? { ...raw.attrs } : {};
  if (asString(raw.parent_comm)) attrs.parent_comm = asString(raw.parent_comm);
  if (asString(raw.parent_exe)) attrs.parent_exe = asString(raw.parent_exe);
  if (asNonNegInt(raw.parent_uid) !== undefined) attrs.parent_uid = asNonNegInt(raw.parent_uid);
  if (asNonNegInt(raw.target_pid) !== undefined) attrs.target_pid = asNonNegInt(raw.target_pid);
  if (asString(raw.route)) attrs.route = asString(raw.route);
  if (asNonNegInt(raw.bpf_cmd) !== undefined) attrs.bpf_cmd = asNonNegInt(raw.bpf_cmd);
  if (asNonNegInt(raw.entries) !== undefined) attrs.entries = asNonNegInt(raw.entries);
  if (asNonNegInt(raw.watch_mask) !== undefined) attrs.watch_mask = asNonNegInt(raw.watch_mask);
  if (asString(raw.process_instance_id))
    attrs.process_instance_id = asString(raw.process_instance_id);
  if (asString(raw.instance_id)) attrs.instance_id = asString(raw.instance_id);
  if (asString(raw.parent_instance_id)) attrs.parent_instance_id = asString(raw.parent_instance_id);
  if (asString(raw.start_time) ?? asString(raw.process_start_time)) {
    attrs.process_start_time = asString(raw.process_start_time) ?? asString(raw.start_time);
  } else if (typeof raw.start_time === 'number' && Number.isFinite(raw.start_time)) {
    attrs.process_start_time = raw.start_time;
  } else if (
    typeof raw.process_start_time === 'number' &&
    Number.isFinite(raw.process_start_time)
  ) {
    attrs.process_start_time = raw.process_start_time;
  }
  const numericFlags =
    typeof raw.flags === 'number' && Number.isFinite(raw.flags) ? raw.flags : undefined;
  if (numericFlags !== undefined) {
    attrs.raw_flags = numericFlags;
    if (eventKind === 'bpf_load' && attrs.bpf_cmd === undefined) attrs.bpf_cmd = numericFlags;
    if (eventKind === 'io_uring_setup' && attrs.entries === undefined) attrs.entries = numericFlags;
    if (eventKind === 'userfaultfd' && attrs.userfaultfd_flags === undefined) {
      attrs.userfaultfd_flags = numericFlags;
    }
  }
  const fileOpenCtx = isFileOpenContext(eventKind, syscall);
  const normalizedFlags =
    normalizeFlags(raw.flags, { decodeNumericOpenFlags: fileOpenCtx }) ??
    (eventKind === 'bpf_load' && attrs.bpf_cmd === 5 ? ['BPF_PROG_LOAD'] : undefined);

  return finalizeEdrEvent({
    producer: 'panoptes_ebpf',
    event_kind: eventKind,
    host,
    sensor_id: asString(raw.sensor_id) ?? asString(raw.sensor_key),
    observed_at: observedAt,
    severity,
    pid,
    ppid,
    uid,
    gid,
    comm,
    exe,
    cmdline: asString(raw.cmdline) ?? asString(raw.args),
    cwd: asString(raw.cwd),
    sha256: sha && SHA256_HEX_PATTERN.test(sha) ? sha : undefined,
    cgroup_id:
      asString(raw.cgroup_id) ??
      (typeof raw.cgroup_id === 'number' && Number.isFinite(raw.cgroup_id)
        ? String(raw.cgroup_id)
        : undefined),
    container_id: asString(raw.container_id),
    container_name: asString(raw.container_name),
    image_digest: asString(raw.image_digest),
    k8s_namespace: asString(raw.k8s_namespace),
    k8s_pod: asString(raw.k8s_pod),
    target_path: asString(raw.target_path) ?? asString(raw.path),
    dest_ip: destIp,
    dest_port: destPort,
    protocol: normalizeProtocol(raw.protocol ?? raw.proto),
    syscall,
    flags: normalizedFlags,
    raw_digest: rawDigest && SHA256_HEX_PATTERN.test(rawDigest) ? rawDigest : undefined,
    attrs: Object.keys(attrs).length > 0 ? attrs : undefined,
  });
}

/** Normalizes Cilium Tetragon JSON events (`process_exec`, `process_kprobe`, `process_connect`, `process_lsm`). */
export function normalizeTetragonEvent(raw: unknown): EdrEventInput | null {
  if (!isRecord(raw)) return null;
  const body =
    (isRecord(raw.process_exec) && raw.process_exec) ||
    (isRecord(raw.process_kprobe) && raw.process_kprobe) ||
    (isRecord(raw.process_connect) && raw.process_connect) ||
    (isRecord(raw.process_lsm) && raw.process_lsm) ||
    (isRecord(raw.process_loader) && raw.process_loader);
  if (!body) return null;

  const proc = isRecord(body.process) ? body.process : undefined;
  const parent = isRecord(body.parent) ? body.parent : undefined;
  if (!proc) return null;

  const host = asString(raw.node_name) ?? asString(body.node_name) ?? 'unknown-node';
  const observedAt =
    parseTimestampIso(raw.time) ??
    parseTimestampIso(proc.start_time) ??
    parseTimestampIso(body.time);
  if (!observedAt) return null;

  const pid = asNonNegInt(proc.pid) ?? 0;
  const ppid = asNonNegInt(parent?.pid) ?? asNonNegInt(proc.parent_exec_id) ?? 0;
  const uid = asNonNegInt(proc.uid) ?? 0;
  const gid = asNonNegInt(proc.gid) ?? 0;
  const exe = asString(proc.binary);
  const args = asString(proc.arguments);
  const comm = asString(proc.comm) ?? (exe ? basenameOf(exe) : undefined);
  if (!comm) return null;

  const cmdline = exe && args ? `${exe} ${args}` : (args ?? exe);
  const pod = isRecord(proc.pod) ? proc.pod : undefined;
  const container = pod && isRecord(pod.container) ? pod.container : undefined;
  const image = container && isRecord(container.image) ? container.image : undefined;

  let containerId = asString(container?.id) ?? asString(proc.docker);
  if (containerId) {
    const sep = containerId.indexOf('://');
    if (sep >= 0) containerId = containerId.slice(sep + 3);
    containerId = containerId.slice(0, 128);
  }

  let syscall = asString(body.function_name) ?? asString(body.action);
  let eventKind: EdrEventKind = 'process_exec';
  let targetPath: string | undefined;
  let destIp: string | undefined;
  let destPort: number | undefined;
  let protocol: EdrProtocol | undefined;
  const flags: string[] = [];
  const attrs: Record<string, unknown> = {};

  if (isRecord(raw.process_connect)) {
    eventKind = 'network_connect';
    syscall = syscall ?? 'connect';
    destIp = normalizeIpAddress(asString(body.destination_ip) ?? '') ?? undefined;
    destPort = asPort(body.destination_port);
    protocol = normalizeProtocol(body.protocol);
  } else if (isRecord(raw.process_kprobe) || isRecord(raw.process_lsm)) {
    eventKind = inferEventKindFromSyscall(syscall, 'file_access');
    if (Array.isArray(body.args)) {
      for (const arg of body.args) {
        if (!isRecord(arg)) continue;
        if (isRecord(arg.file_arg) && asString(arg.file_arg.path)) {
          targetPath = targetPath ?? asString(arg.file_arg.path);
        }
        if (asString(arg.string_arg)) {
          const s = asString(arg.string_arg);
          if (s && s.startsWith('/')) targetPath = targetPath ?? s;
        }
        if (isRecord(arg.sock_arg)) {
          const daddr = asString(arg.sock_arg.daddr);
          if (daddr) destIp = destIp ?? normalizeIpAddress(daddr) ?? undefined;
          destPort = destPort ?? asPort(arg.sock_arg.dport);
          protocol = protocol ?? normalizeProtocol(arg.sock_arg.protocol);
          eventKind = 'network_connect';
        }
        if (asString(arg.flags_arg)) flags.push(asString(arg.flags_arg) ?? '');
        else if (typeof arg.flags_arg === 'number' && Number.isFinite(arg.flags_arg)) {
          flags.push(String(arg.flags_arg));
        }
        if (asNonNegInt(arg.int_arg) !== undefined && eventKind === 'ptrace') {
          attrs.target_pid = asNonNegInt(arg.int_arg);
        }
      }
    }
  } else if (isRecord(raw.process_exec)) {
    eventKind = 'process_exec';
    syscall = 'execve';
  }

  if (asString(proc.exec_id)) attrs.exec_id = asString(proc.exec_id);
  if (asString(proc.start_time)) attrs.process_start_time = asString(proc.start_time);
  if (parent) {
    const parentBin = asString(parent.binary);
    if (parentBin) {
      attrs.parent_exe = parentBin;
      attrs.parent_comm = basenameOf(parentBin);
    }
    if (asNonNegInt(parent.uid) !== undefined) attrs.parent_uid = asNonNegInt(parent.uid);
    if (asString(parent.exec_id)) attrs.parent_exec_id = asString(parent.exec_id);
    if (asString(parent.start_time)) attrs.parent_start_time = asString(parent.start_time);
  }

  return finalizeEdrEvent({
    producer: 'tetragon',
    event_kind: eventKind,
    host,
    observed_at: observedAt,
    severity: 'info',
    pid,
    ppid,
    uid,
    gid,
    comm,
    exe,
    cmdline,
    cwd: asString(proc.cwd),
    container_id: containerId,
    container_name: asString(container?.name),
    image_digest: asString(image?.id) ?? asString(image?.name),
    k8s_namespace: asString(pod?.namespace),
    k8s_pod: asString(pod?.name),
    target_path: targetPath,
    dest_ip: destIp,
    dest_port: destPort,
    protocol,
    syscall,
    flags: normalizeFlags(flags, { decodeNumericOpenFlags: isFileOpenContext(eventKind, syscall) }),
    attrs: Object.keys(attrs).length > 0 ? attrs : undefined,
  });
}

function mapFalcoPriority(priority: string | undefined): Severity {
  switch (priority?.toLowerCase()) {
    case 'emergency':
    case 'alert':
    case 'critical':
      return 'critical';
    case 'error':
      return 'high';
    case 'warning':
      return 'medium';
    case 'notice':
      return 'low';
    default:
      return 'info';
  }
}

/** Normalizes Falco JSON alerts/events into canonical EdrEventInput. */
export function normalizeFalcoEvent(raw: unknown): EdrEventInput | null {
  if (!isRecord(raw)) return null;
  const fields = isRecord(raw.output_fields) ? raw.output_fields : undefined;
  if (!fields && !asString(raw.rule)) return null;

  const host =
    asString(raw.hostname) ??
    asString(fields?.['evt.hostname']) ??
    asString(fields?.['k8s.node.name']) ??
    'unknown-host';
  const observedAt =
    parseTimestampIso(raw.time) ??
    parseTimestampIso(fields?.['evt.time']) ??
    parseTimestampIso(raw.timestamp);
  if (!observedAt) return null;

  const pid = asNonNegInt(fields?.['proc.pid']) ?? 0;
  const ppid = asNonNegInt(fields?.['proc.ppid']) ?? 0;
  const uid = asNonNegInt(fields?.['user.uid']) ?? 0;
  const gid = asNonNegInt(fields?.['group.gid']) ?? 0;
  const exe = asString(fields?.['proc.exepath']) ?? asString(fields?.['proc.exe']);
  const comm = asString(fields?.['proc.name']) ?? (exe ? basenameOf(exe) : undefined);
  if (!comm) return null;

  const syscall = asString(fields?.['evt.type']);
  const ruleName = asString(raw.rule) ?? '';
  const ruleLower = ruleName.toLowerCase();
  let eventKind = inferEventKindFromSyscall(syscall, 'process_exec');
  if (ruleLower.includes('memfd')) eventKind = 'memfd_exec';
  else if (ruleLower.includes('ptrace')) eventKind = 'ptrace';
  else if (ruleLower.includes('mount')) eventKind = 'mount_op';
  else if (ruleLower.includes('namespace') || ruleLower.includes('setns'))
    eventKind = 'namespace_escape';
  else if (ruleLower.includes('kernel module') || ruleLower.includes('insmod'))
    eventKind = 'kernel_module';
  else if (ruleLower.includes('io_uring')) eventKind = 'io_uring_setup';
  else if (ruleLower.includes('userfaultfd')) eventKind = 'userfaultfd';
  else if (ruleLower.includes('bpf_prog_load') || ruleLower.includes('ebpf program'))
    eventKind = 'bpf_load';
  else if (ruleLower.includes('container drift')) eventKind = 'container_drift';

  const containerIdRaw = asString(fields?.['container.id']);
  const containerId = containerIdRaw && containerIdRaw !== 'host' ? containerIdRaw : undefined;
  const destIpRaw = asString(fields?.['fd.rip']) ?? asString(fields?.['fd.sip']);
  const destIp = destIpRaw ? (normalizeIpAddress(destIpRaw) ?? undefined) : undefined;
  const destPort = asPort(fields?.['fd.rport']);
  const fdName = asString(fields?.['fd.name']);
  const targetPath = fdName && fdName.startsWith('/') ? fdName : undefined;
  if (destIp && eventKind === 'process_exec') eventKind = 'network_connect';
  else if (targetPath && eventKind === 'process_exec' && syscall?.startsWith('open')) {
    eventKind = 'file_access';
  }

  const attrs: Record<string, unknown> = {};
  if (ruleName) attrs.falco_rule = ruleName;
  if (asString(fields?.['proc.pname'])) attrs.parent_comm = asString(fields?.['proc.pname']);
  if (asString(fields?.['proc.pexepath'])) attrs.parent_exe = asString(fields?.['proc.pexepath']);

  return finalizeEdrEvent({
    producer: 'falco',
    event_kind: eventKind,
    host,
    observed_at: observedAt,
    severity: mapFalcoPriority(asString(raw.priority)),
    pid,
    ppid,
    uid,
    gid,
    comm,
    exe,
    cmdline: asString(fields?.['proc.cmdline']) ?? asString(raw.output),
    cwd: asString(fields?.['proc.cwd']),
    container_id: containerId,
    container_name: asString(fields?.['container.name']),
    image_digest:
      asString(fields?.['container.image.digest']) ??
      asString(fields?.['container.image.repository']),
    k8s_namespace: asString(fields?.['k8s.ns.name']),
    k8s_pod: asString(fields?.['k8s.pod.name']),
    target_path: targetPath,
    dest_ip: destIp,
    dest_port: destPort,
    protocol: normalizeProtocol(fields?.['fd.l4proto']),
    syscall,
    flags: normalizeFlags(fields?.['evt.arg.flags'], {
      decodeNumericOpenFlags: isFileOpenContext(eventKind, syscall),
    }),
    attrs: Object.keys(attrs).length > 0 ? attrs : undefined,
  });
}

function decodeHexProctitle(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length === 0 || trimmed.length > 8192 || trimmed.length % 2 !== 0) return trimmed;
  if (!/^[0-9a-fA-F]+$/.test(trimmed)) return trimmed;
  let out = '';
  for (let i = 0; i < trimmed.length; i += 2) {
    const byte = Number.parseInt(trimmed.slice(i, i + 2), 16);
    if (byte === 0) out += ' ';
    else if (byte >= 0x20 && byte <= 0x7e) out += String.fromCharCode(byte);
  }
  return out.trim() || trimmed;
}

/** Normalizes Linux auditd structured JSON (audisp-json / go-audit / Panoptes auditd) into canonical EdrEventInput. */
export function normalizeAuditdEvent(raw: unknown): EdrEventInput | null {
  if (!isRecord(raw)) return null;
  const host = asString(raw.host) ?? asString(raw.hostname) ?? asString(raw.node);
  const observedAt =
    parseTimestampIso(raw.timestamp) ??
    parseTimestampIso(raw.observed_at) ??
    parseTimestampIso(raw.time);
  if (!host || !observedAt) return null;

  const pid = asNonNegInt(raw.pid) ?? 0;
  const ppid = asNonNegInt(raw.ppid) ?? 0;
  const uid = asNonNegInt(raw.euid) ?? asNonNegInt(raw.uid) ?? 0;
  const gid = asNonNegInt(raw.egid) ?? asNonNegInt(raw.gid) ?? 0;
  const exe = asString(raw.exe);
  const comm = asString(raw.comm) ?? (exe ? basenameOf(exe) : undefined);
  if (!comm) return null;

  let syscall = asString(raw.syscall);
  if (syscall && X86_64_SYSCALL_NUMBERS[syscall]) {
    syscall = X86_64_SYSCALL_NUMBERS[syscall];
  } else if (typeof raw.syscall === 'number' && X86_64_SYSCALL_NUMBERS[String(raw.syscall)]) {
    syscall = X86_64_SYSCALL_NUMBERS[String(raw.syscall)];
  }

  let cmdline = asString(raw.cmdline);
  if (!cmdline && Array.isArray(raw.argv)) {
    cmdline = raw.argv
      .filter((x): x is string => typeof x === 'string')
      .map((x) => stripControlChars(x, 512))
      .join(' ');
  }
  if (!cmdline && typeof raw.proctitle === 'string') {
    cmdline = decodeHexProctitle(raw.proctitle);
  }

  const auditType = asString(raw.type)?.toUpperCase();
  let eventKind = inferEventKindFromSyscall(syscall, 'process_exec');
  if (auditType === 'EXECVE') eventKind = 'process_exec';
  else if (auditType === 'PATH' && !syscall) eventKind = 'file_access';
  else if (auditType === 'SOCKADDR' && !syscall) eventKind = 'network_connect';

  const destIpRaw = asString(raw.dest_ip) ?? asString(raw.addr) ?? asString(raw.saddr_ip);
  const destIp = destIpRaw ? (normalizeIpAddress(destIpRaw) ?? undefined) : undefined;
  const destPort = asPort(raw.dest_port ?? raw.port);
  const targetPath = asString(raw.target_path) ?? asString(raw.path) ?? asString(raw.name);

  const attrs: Record<string, unknown> = {};
  if (auditType) attrs.audit_type = auditType;
  if (asNonNegInt(raw.auid) !== undefined) attrs.auid = asNonNegInt(raw.auid);
  if (asString(raw.key)) attrs.audit_key = asString(raw.key);

  return finalizeEdrEvent({
    producer: 'auditd',
    event_kind: eventKind,
    host,
    observed_at: observedAt,
    severity: 'info',
    pid,
    ppid,
    uid,
    gid,
    comm,
    exe,
    cmdline,
    cwd: asString(raw.cwd),
    container_id: asString(raw.container_id),
    target_path: targetPath,
    dest_ip: destIp,
    dest_port: destPort,
    protocol: normalizeProtocol(raw.protocol),
    syscall,
    flags: normalizeFlags(raw.flags, {
      decodeNumericOpenFlags: isFileOpenContext(eventKind, syscall),
    }),
    attrs: Object.keys(attrs).length > 0 ? attrs : undefined,
  });
}

/** Normalizes osquery JSON log events into canonical EdrEventInput. */
export function normalizeOsqueryEvent(raw: unknown): EdrEventInput | null {
  if (!isRecord(raw) || !isRecord(raw.columns)) return null;
  const cols = raw.columns;
  const host = asString(raw.hostIdentifier) ?? asString(raw.host) ?? 'unknown-host';
  const observedAt =
    parseTimestampIso(raw.unixTime) ??
    parseTimestampIso(raw.calendarTime) ??
    parseTimestampIso(cols.time);
  if (!observedAt) return null;

  const exe = asString(cols.path) ?? asString(cols.exe);
  const comm = asString(cols.name) ?? asString(cols.comm) ?? (exe ? basenameOf(exe) : undefined);
  if (!comm) return null;

  const queryName = asString(raw.name)?.toLowerCase() ?? '';
  let eventKind: EdrEventKind = 'process_exec';
  if (queryName.includes('socket') || asString(cols.remote_address)) eventKind = 'network_connect';
  else if (queryName.includes('file') || asString(cols.target_path)) eventKind = 'file_access';

  const destIpRaw = asString(cols.remote_address);
  const destIp = destIpRaw ? (normalizeIpAddress(destIpRaw) ?? undefined) : undefined;
  const sha = asString(cols.sha256)?.toLowerCase();

  return finalizeEdrEvent({
    producer: 'osquery',
    event_kind: eventKind,
    host,
    observed_at: observedAt,
    severity: 'info',
    pid: asNonNegInt(cols.pid) ?? 0,
    ppid: asNonNegInt(cols.parent) ?? asNonNegInt(cols.ppid) ?? 0,
    uid: asNonNegInt(cols.uid) ?? 0,
    gid: asNonNegInt(cols.gid) ?? 0,
    comm,
    exe,
    cmdline: asString(cols.cmdline),
    cwd: asString(cols.cwd),
    sha256: sha && SHA256_HEX_PATTERN.test(sha) ? sha : undefined,
    target_path: asString(cols.target_path),
    dest_ip: destIp,
    dest_port: asPort(cols.remote_port),
    protocol: normalizeProtocol(cols.protocol),
  });
}

export function detectEdrProducer(raw: unknown): EdrProducer | null {
  if (!isRecord(raw)) return null;
  const declared = asString(raw.producer);
  if (declared && (EDR_PRODUCERS as readonly string[]).includes(declared)) {
    return declared as EdrProducer;
  }
  if (
    isRecord(raw.process_exec) ||
    isRecord(raw.process_kprobe) ||
    isRecord(raw.process_connect) ||
    isRecord(raw.process_lsm)
  ) {
    return 'tetragon';
  }
  if (isRecord(raw.output_fields) && typeof raw.rule === 'string') {
    return 'falco';
  }
  if (isRecord(raw.columns) && typeof raw.hostIdentifier === 'string') {
    return 'osquery';
  }
  if (
    typeof raw.type === 'string' &&
    ['EXECVE', 'SYSCALL', 'PATH', 'SOCKADDR', 'PROCTITLE'].includes(raw.type.toUpperCase())
  ) {
    return 'auditd';
  }
  if (raw.event_kind !== undefined || raw.kind !== undefined || raw.comm !== undefined) {
    return 'panoptes_ebpf';
  }
  return null;
}

export type EdrNormalizeResult =
  | { readonly ok: true; readonly event: EdrEventInput }
  | { readonly ok: false; readonly error: string };

export function normalizeEdrEvent(raw: unknown, producerHint?: EdrProducer): EdrNormalizeResult {
  let payload = raw;
  if (typeof raw === 'string') {
    if (raw.length > 65_536) return { ok: false, error: 'EDR event payload exceeds 64 KiB limit.' };
    try {
      payload = JSON.parse(raw);
    } catch {
      return { ok: false, error: 'Malformed JSON in EDR event payload.' };
    }
  }
  const producer = producerHint ?? detectEdrProducer(payload);
  if (!producer) return { ok: false, error: 'Unable to determine EDR event producer.' };

  let normalized: EdrEventInput | null = null;
  switch (producer) {
    case 'panoptes_ebpf':
      normalized = normalizePanoptesEbpfEvent(payload);
      break;
    case 'tetragon':
      normalized = normalizeTetragonEvent(payload);
      break;
    case 'falco':
      normalized = normalizeFalcoEvent(payload);
      break;
    case 'auditd':
      normalized = normalizeAuditdEvent(payload);
      break;
    case 'osquery':
      normalized = normalizeOsqueryEvent(payload);
      break;
  }
  if (!normalized) {
    return { ok: false, error: `Invalid ${producer} EDR event fields.` };
  }
  return { ok: true, event: normalized };
}

export interface EdrBatchNormalizeResult {
  readonly events: EdrEventInput[];
  readonly rejected: { readonly index: number; readonly error: string }[];
  readonly duplicate_count: number;
}

export function normalizeEdrBatch(
  rawItems: readonly unknown[],
  options?: { producerHint?: EdrProducer; maxEvents?: number }
): EdrBatchNormalizeResult {
  const maxEvents = Math.min(options?.maxEvents ?? EDR_MAX_BATCH_EVENTS, EDR_MAX_BATCH_EVENTS);
  const events: EdrEventInput[] = [];
  const rejected: { index: number; error: string }[] = [];
  const seen = new Set<string>();
  let duplicateCount = 0;

  const limit = Math.min(rawItems.length, maxEvents);
  for (let i = 0; i < limit; i += 1) {
    const res = normalizeEdrEvent(rawItems[i], options?.producerHint);
    if (!res.ok) {
      rejected.push({ index: i, error: res.error });
      continue;
    }
    const dedupeKey = `${res.event.observed_at}:${res.event.raw_digest}`;
    if (seen.has(dedupeKey)) {
      duplicateCount += 1;
      continue;
    }
    seen.add(dedupeKey);
    events.push(res.event);
  }
  if (rawItems.length > limit) {
    rejected.push({
      index: limit,
      error: `Batch exceeded maximum of ${maxEvents} EDR events; remaining items dropped.`,
    });
  }
  return { events, rejected, duplicate_count: duplicateCount };
}

// ---------------------------------------------------------------------------
// 4. Process Lineage Tree Reconstruction (Cycle-Safe per (host, container_id))
// ---------------------------------------------------------------------------

export interface ProcessLineageStep {
  readonly pid: number;
  readonly ppid: number;
  readonly uid: number;
  readonly comm: string;
  readonly exe?: string | undefined;
  readonly cmdline?: string | undefined;
  readonly observed_at: string;
  readonly inferred?: boolean | undefined;
}

export interface ProcessLineageNode extends ProcessLineageStep {
  readonly children: number[];
  readonly event_kinds: EdrEventKind[];
  readonly event_count: number;
  readonly first_seen_at: string;
  readonly last_seen_at: string;
}

export interface ProcessLineageScope {
  readonly host: string;
  readonly container_id: string | null;
  readonly nodes: Map<number, ProcessLineageNode>;
  readonly roots: number[];
  readonly cycles_broken: number;
}

export interface ProcessLineageTree {
  readonly scopes: Map<string, ProcessLineageScope>;
  readonly total_processes: number;
  readonly total_cycles_broken: number;
}

function lineageScopeKey(host: string, containerId?: string | null): string {
  return `${host.toLowerCase()}\u0000${(containerId ?? '').toLowerCase()}`;
}

export function buildProcessLineageTree(events: readonly EdrEventInput[]): ProcessLineageTree {
  const sorted = [...events].sort((a, b) => a.observed_at.localeCompare(b.observed_at));
  const scopes = new Map<string, ProcessLineageScope>();

  for (const event of sorted) {
    const scopeKey = lineageScopeKey(event.host, event.container_id);
    let scope = scopes.get(scopeKey);
    if (!scope) {
      scope = {
        host: event.host,
        container_id: event.container_id ?? null,
        nodes: new Map<number, ProcessLineageNode>(),
        roots: [],
        cycles_broken: 0,
      };
      scopes.set(scopeKey, scope);
    }

    // Synthesize inferred parent node when producer provides parent metadata (e.g. Tetragon/Falco)
    if (event.ppid > 0 && event.ppid !== event.pid && !scope.nodes.has(event.ppid)) {
      const parentComm = isRecord(event.attrs) ? asString(event.attrs.parent_comm) : undefined;
      const parentExe = isRecord(event.attrs) ? asString(event.attrs.parent_exe) : undefined;
      const parentUid = isRecord(event.attrs) ? asNonNegInt(event.attrs.parent_uid) : undefined;
      if (parentComm || parentExe) {
        scope.nodes.set(event.ppid, {
          pid: event.ppid,
          ppid: 0,
          uid: parentUid ?? event.uid,
          comm: parentComm ?? basenameOf(parentExe ?? 'unknown'),
          exe: parentExe,
          observed_at: event.observed_at,
          inferred: true,
          children: [],
          event_kinds: [],
          event_count: 0,
          first_seen_at: event.observed_at,
          last_seen_at: event.observed_at,
        });
      }
    }

    const existing = scope.nodes.get(event.pid);
    if (!existing) {
      scope.nodes.set(event.pid, {
        pid: event.pid,
        ppid: event.ppid,
        uid: event.uid,
        comm: event.comm,
        exe: event.exe,
        cmdline: event.cmdline,
        observed_at: event.observed_at,
        children: [],
        event_kinds: [event.event_kind],
        event_count: 1,
        first_seen_at: event.observed_at,
        last_seen_at: event.observed_at,
      });
    } else {
      const preferNew = existing.inferred === true || event.event_kind === 'process_exec';
      const updatedKinds = existing.event_kinds.includes(event.event_kind)
        ? existing.event_kinds
        : [...existing.event_kinds, event.event_kind];
      scope.nodes.set(event.pid, {
        ...existing,
        ppid: preferNew && event.ppid > 0 ? event.ppid : existing.ppid || event.ppid,
        uid: preferNew ? event.uid : existing.uid,
        comm: preferNew ? event.comm : existing.comm,
        exe: event.exe ?? existing.exe,
        cmdline: event.cmdline ?? existing.cmdline,
        inferred: false,
        event_kinds: updatedKinds,
        event_count: existing.event_count + 1,
        last_seen_at:
          event.observed_at > existing.last_seen_at ? event.observed_at : existing.last_seen_at,
      });
    }
  }

  let totalProcesses = 0;
  let totalCyclesBroken = 0;

  for (const [key, scope] of scopes) {
    totalProcesses += scope.nodes.size;
    const roots: number[] = [];
    const childSets = new Map<number, Set<number>>();
    let cyclesBroken = 0;

    // Detect and break cycles cleanly before linking children
    const brokenCyclePids = new Set<number>();
    for (const [pid] of scope.nodes) {
      const visited = new Set<number>([pid]);
      let cur = scope.nodes.get(pid);
      let depth = 0;
      while (cur && cur.ppid > 0 && depth < EDR_MAX_LINEAGE_DEPTH) {
        if (cur.ppid === cur.pid) {
          cyclesBroken += 1;
          brokenCyclePids.add(cur.pid);
          break;
        }
        if (visited.has(cur.ppid)) {
          cyclesBroken += 1;
          brokenCyclePids.add(cur.pid);
          break;
        }
        const parent = scope.nodes.get(cur.ppid);
        if (!parent) break;
        visited.add(parent.pid);
        cur = parent;
        depth += 1;
      }
    }

    for (const [pid, node] of scope.nodes) {
      const hasValidParent =
        !brokenCyclePids.has(pid) &&
        node.ppid > 0 &&
        node.ppid !== pid &&
        scope.nodes.has(node.ppid);
      if (hasValidParent) {
        let set = childSets.get(node.ppid);
        if (!set) {
          set = new Set<number>();
          childSets.set(node.ppid, set);
        }
        set.add(pid);
      } else {
        roots.push(pid);
      }
    }

    for (const [parentPid, children] of childSets) {
      const parent = scope.nodes.get(parentPid);
      if (parent) {
        parent.children.push(...[...children].sort((a, b) => a - b));
      }
    }
    roots.sort((a, b) => a - b);
    totalCyclesBroken += cyclesBroken;
    scopes.set(key, {
      ...scope,
      roots,
      cycles_broken: cyclesBroken,
    });
  }

  return {
    scopes,
    total_processes: totalProcesses,
    total_cycles_broken: totalCyclesBroken,
  };
}

/** Returns root-to-target ancestor chain for `(host, pid, containerId)` with strict cycle protection. */
export function getAncestorChain(
  tree: ProcessLineageTree,
  host: string,
  pid: number,
  containerId?: string | null
): ProcessLineageStep[] {
  const scope = tree.scopes.get(lineageScopeKey(host, containerId));
  if (!scope) return [];

  const chain: ProcessLineageStep[] = [];
  const visited = new Set<number>();
  let curPid: number | undefined = pid;

  while (curPid !== undefined && chain.length < EDR_MAX_LINEAGE_DEPTH) {
    if (visited.has(curPid)) break;
    const node = scope.nodes.get(curPid);
    if (!node) break;
    visited.add(curPid);
    chain.push({
      pid: node.pid,
      ppid: node.ppid,
      uid: node.uid,
      comm: node.comm,
      exe: node.exe,
      cmdline: node.cmdline,
      observed_at: node.observed_at,
      inferred: node.inferred,
    });
    if (node.ppid <= 0 || node.ppid === node.pid) break;
    curPid = node.ppid;
  }

  return chain.reverse();
}

/** Formats a process ancestor chain cleanly for summaries and investigation timelines. */
export function formatProcessChain(chain: readonly ProcessLineageStep[]): string {
  if (chain.length === 0) return '';
  return chain
    .map((step) => {
      if (
        step.exe &&
        (step.exe.startsWith('/tmp/') ||
          step.exe.startsWith('/dev/shm/') ||
          step.exe.startsWith('/var/tmp/'))
      ) {
        return step.exe;
      }
      return step.comm;
    })
    .join(' -> ');
}

// ---------------------------------------------------------------------------
// 5. 22 Deterministic Kernel/Container EDR Behavioral Rules
// ---------------------------------------------------------------------------

export interface EdrRuleMetadata {
  readonly rule_id: string;
  readonly title: string;
  readonly default_severity: Severity;
  readonly mitre_techniques: readonly string[];
  readonly description: string;
}

export const EDR_BUILTIN_RULES: readonly EdrRuleMetadata[] = [
  {
    rule_id: 'edr:container_escape_ns_mount',
    title: 'Container namespace or mount escape attempt',
    default_severity: 'critical',
    mitre_techniques: ['T1611'],
    description:
      'Detects setns, unshare, nsenter, mount operations, or host proc/cgroup release_agent access from inside a container.',
  },
  {
    rule_id: 'edr:docker_socket_access',
    title: 'Container runtime socket access',
    default_severity: 'critical',
    mitre_techniques: ['T1611', 'T1610'],
    description:
      'Detects container or non-daemon process access to docker.sock, containerd.sock, crio.sock, or podman.sock.',
  },
  {
    rule_id: 'edr:fileless_memfd_exec',
    title: 'Fileless in-memory execution via memfd',
    default_severity: 'critical',
    mitre_techniques: ['T1620', 'T1055'],
    description:
      'Detects memfd_create syscalls and execution directly from /proc/self/fd or anonymous memory descriptors.',
  },
  {
    rule_id: 'edr:k8s_serviceaccount_token_theft',
    title: 'Kubernetes ServiceAccount token read by shell or tool',
    default_severity: 'high',
    mitre_techniques: ['T1552.007'],
    description:
      'Detects non-system shells, downloaders, or script interpreters reading the mounted Kubernetes ServiceAccount token.',
  },
  {
    rule_id: 'edr:credential_file_access',
    title: 'Sensitive host credential file access',
    default_severity: 'high',
    mitre_techniques: ['T1552.001', 'T1003.008'],
    description:
      'Detects unexpected processes reading /etc/shadow, /etc/sudoers, SSH private keys, or cloud credential files.',
  },
  {
    rule_id: 'edr:web_or_db_spawns_shell',
    title: 'Web, application, or database service spawned a shell or downloader',
    default_severity: 'critical',
    mitre_techniques: ['T1190', 'T1059.004'],
    description:
      'Detects web servers, app runtimes, or databases spawning interactive shells or network transfer tools.',
  },
  {
    rule_id: 'edr:reverse_shell_network_pattern',
    title: 'Reverse shell network connection pattern',
    default_severity: 'critical',
    mitre_techniques: ['T1059.004', 'T1071'],
    description:
      'Detects shells or interpreters establishing outbound connections to non-standard ports or interactive shell redirects.',
  },
  {
    rule_id: 'edr:cloud_imds_metadata_access',
    title: 'Cloud instance metadata service (IMDS) access',
    default_severity: 'critical',
    mitre_techniques: ['T1552.005'],
    description:
      'Detects application or shell processes connecting to cloud metadata endpoints (169.254.169.254, fd00:ec2::254).',
  },
  {
    rule_id: 'edr:ptrace_process_injection',
    title: 'Cross-process ptrace or memory inspection',
    default_severity: 'critical',
    mitre_techniques: ['T1055.008'],
    description:
      'Detects ptrace syscalls against another PID, process_vm_writev, or /proc/<pid>/mem access.',
  },
  {
    rule_id: 'edr:kernel_module_load',
    title: 'Unexpected Linux kernel module load',
    default_severity: 'critical',
    mitre_techniques: ['T1547.006', 'T1014'],
    description:
      'Detects init_module/finit_module syscalls or insmod/modprobe execution from containers or writable paths.',
  },
  {
    rule_id: 'edr:tmp_or_shm_binary_exec',
    title: 'Executable launched from temporary or shared-memory directory',
    default_severity: 'high',
    mitre_techniques: ['T1059', 'T1204.002'],
    description: 'Detects container drift or binary execution from /tmp, /dev/shm, or /var/tmp.',
  },
  {
    rule_id: 'edr:privilege_escalation_uid0',
    title: 'Unexpected privilege escalation to root (uid 0)',
    default_severity: 'critical',
    mitre_techniques: ['T1548', 'T1068'],
    description:
      'Detects non-root parents spawning unexpected uid 0 processes, privilege transitions, or sudoers/setuid tampering.',
  },
  {
    rule_id: 'edr:persistence_cron_or_systemd',
    title: 'Host persistence via cron, systemd, SSH keys, or ld.so.preload',
    default_severity: 'high',
    mitre_techniques: ['T1053.003', 'T1543.002', 'T1098.004', 'T1574.006'],
    description:
      'Detects modifications to cron jobs, systemd units, authorized_keys, or /etc/ld.so.preload.',
  },
  {
    rule_id: 'edr:cryptominer_stratum_activity',
    title: 'Cryptocurrency miner or Stratum pool activity',
    default_severity: 'high',
    mitre_techniques: ['T1496'],
    description:
      'Detects outbound Stratum mining pool ports or known cryptominer command-line flags.',
  },
  {
    rule_id: 'edr:defense_evasion_log_tamper',
    title: 'Log tampering, history clearing, or audit/firewall disabling',
    default_severity: 'high',
    mitre_techniques: ['T1070.002', 'T1070.003', 'T1562.001'],
    description:
      'Detects truncation or deletion of /var/log files, shell history wiping, or stopping auditd/firewall controls.',
  },
  {
    rule_id: 'edr:sensitive_env_harvest',
    title: 'Process environment variable harvesting via /proc/*/environ',
    default_severity: 'high',
    mitre_techniques: ['T1552.001'],
    description:
      'Detects cross-process reads of /proc/<pid>/environ to harvest in-memory secrets and tokens.',
  },
  {
    rule_id: 'edr:rogue_bpf_program_load',
    title: 'Unauthorized eBPF program load or attach attempt',
    default_severity: 'critical',
    mitre_techniques: ['T1014'],
    description:
      'Detects non-allowlisted processes issuing bpf(BPF_PROG_LOAD) or attaching unauthorized eBPF rootkits/sensors.',
  },
  {
    rule_id: 'edr:io_uring_evasion_channel',
    title: 'Unexpected io_uring_setup syscall evasion channel',
    default_severity: 'high',
    mitre_techniques: ['T1562.001'],
    description:
      'Detects unexpected container, shell, or scripting processes initializing io_uring rings to bypass syscall monitoring.',
  },
  {
    rule_id: 'edr:userfaultfd_kernel_exploit_primitive',
    title: 'Suspicious userfaultfd kernel race exploitation primitive',
    default_severity: 'critical',
    mitre_techniques: ['T1068'],
    description:
      'Detects unprivileged or container processes invoking userfaultfd to stall kernel page faults during race/heap-spray exploits.',
  },
  {
    rule_id: 'edr:cloud_imds_v1_credential_theft',
    title: 'Cloud IMDSv1 HTTP metadata credential theft attempt',
    default_severity: 'critical',
    mitre_techniques: ['T1552.005'],
    description:
      'Detects non-cloud-agent processes connecting to 169.254.169.254, 100.100.100.200, or fd00:ec2::254 on port 80.',
  },
  {
    rule_id: 'edr:ld_preload_hijack',
    title: 'Dynamic linker hijacking via /etc/ld.so.preload or LD_PRELOAD',
    default_severity: 'critical',
    mitre_techniques: ['T1574.006'],
    description:
      'Detects writes to /etc/ld.so.preload or LD_PRELOAD pointing to shared objects in /tmp, /dev/shm, or /var/tmp.',
  },
  {
    rule_id: 'edr:crypto_miner_stratum_behavior',
    title: 'Cryptocurrency miner CLI or Stratum pool behavior',
    default_severity: 'high',
    mitre_techniques: ['T1496'],
    description:
      'Detects Stratum mining URIs/ports (3333, 4444, 14444) or miner command-line indicators (--donate-level, xmrig, stratum+tcp://).',
  },
] as const;

export interface EdrWafMitigationHint {
  readonly classification: 'temporary_mitigation';
  readonly is_remediation: false;
  readonly remediation_required: true;
  readonly attack_class: 'command_injection_rce' | 'ssrf' | 'path_traversal';
  readonly route_hint?: string | undefined;
  readonly rationale: string;
  readonly disclaimer: string;
}

export interface EdrRuntimeEvidence {
  readonly producer: EdrProducer;
  readonly event_kind: EdrEventKind;
  readonly pid: number;
  readonly ppid: number;
  readonly uid: number;
  readonly comm: string;
  readonly exe?: string | undefined;
  readonly cmdline?: string | undefined;
  readonly target_path?: string | undefined;
  readonly dest_ip?: string | undefined;
  readonly dest_port?: number | undefined;
  readonly syscall?: string | undefined;
  readonly k8s_namespace?: string | undefined;
  readonly k8s_pod?: string | undefined;
  readonly matched_signals: readonly string[];
  readonly raw_digests: readonly string[];
  readonly event_count: number;
  readonly first_seen_at: string;
  readonly last_seen_at: string;
}

export interface EdrDetection {
  readonly fingerprint: string;
  readonly rule_id: string;
  readonly severity: Severity;
  readonly mitre_techniques: readonly string[];
  readonly title: string;
  readonly summary: string;
  readonly host: string;
  readonly sensor_id?: string | undefined;
  readonly container_id?: string | undefined;
  readonly image_digest?: string | undefined;
  readonly k8s_namespace?: string | undefined;
  readonly k8s_pod?: string | undefined;
  readonly process_chain: readonly ProcessLineageStep[];
  readonly process_chain_text: string;
  readonly waf_mitigation_hint: EdrWafMitigationHint | null;
  readonly runtime_evidence: EdrRuntimeEvidence;
  readonly event_count: number;
  readonly first_seen_at: string;
  readonly last_seen_at: string;
}

const WEB_APP_DB_COMMS = new Set([
  'nginx',
  'apache2',
  'httpd',
  'caddy',
  'envoy',
  'haproxy',
  'traefik',
  'node',
  'nodejs',
  'deno',
  'bun',
  'python',
  'python3',
  'gunicorn',
  'uvicorn',
  'java',
  'tomcat',
  'php',
  'php-fpm',
  'ruby',
  'puma',
  'postgres',
  'postmaster',
  'mysqld',
  'mariadbd',
  'mongod',
  'redis-server',
  'redis',
]);

const SHELL_OR_DOWNLOADER_COMMS = new Set([
  'sh',
  'bash',
  'dash',
  'zsh',
  'ash',
  'ksh',
  'csh',
  'nc',
  'ncat',
  'netcat',
  'socat',
  'curl',
  'wget',
  'tftp',
  'ftp',
]);

const SHELL_ONLY_COMMS = new Set(['sh', 'bash', 'dash', 'zsh', 'ash', 'ksh', 'csh']);

const REVERSE_SHELL_INTERPRETERS = new Set([
  'sh',
  'bash',
  'dash',
  'zsh',
  'ash',
  'nc',
  'ncat',
  'netcat',
  'socat',
  'python',
  'python3',
  'perl',
  'ruby',
  'php',
  'lua',
  'awk',
  'openssl',
]);

const RUNTIME_DAEMON_COMMS = new Set([
  'dockerd',
  'containerd',
  'containerd-shim',
  'crio',
  'kubelet',
  'podman',
  'conmon',
]);

const AUTH_SYSTEM_COMMS = new Set([
  'sshd',
  'sudo',
  'su',
  'passwd',
  'chpasswd',
  'login',
  'systemd-logind',
  'unix_chkpwd',
  'useradd',
  'usermod',
  'groupadd',
  'visudo',
  'pkexec',
  'cron',
  'crond',
  'systemd',
]);

const CLOUD_AGENT_COMMS = new Set([
  'cloud-init',
  'waagent',
  'google_guest_agent',
  'amazon-ssm-agent',
  'ec2-instance-connect',
]);

const K8S_TOKEN_SUSPICIOUS_COMMS = new Set([
  'sh',
  'bash',
  'dash',
  'zsh',
  'ash',
  'curl',
  'wget',
  'python',
  'python3',
  'perl',
  'ruby',
  'nc',
  'ncat',
  'cat',
  'head',
  'tail',
  'base64',
  'kubectl',
  'awk',
  'sed',
  'grep',
]);

const K8S_SYSTEM_DAEMONS = new Set([
  'kube-proxy',
  'coredns',
  'cilium-agent',
  'calico-node',
  'fluent-bit',
  'otelcol',
]);

const CONTAINER_RUNTIME_SOCKETS: readonly string[] = [
  '/var/run/docker.sock',
  '/run/docker.sock',
  '/run/containerd/containerd.sock',
  '/var/run/containerd/containerd.sock',
  '/run/crio/crio.sock',
  '/var/run/crio/crio.sock',
  '/var/run/dockershim.sock',
  '/run/podman/podman.sock',
];

const IMDS_IPS = new Set(['169.254.169.254', '169.254.170.2', '100.100.100.200', 'fd00:ec2::254']);
const IMDS_V1_IPS = new Set(['169.254.169.254', '100.100.100.200', 'fd00:ec2::254']);
const STRATUM_PORTS = new Set([3333, 4444, 5555, 7777, 14433, 14444, 45700]);
const MINER_PRIMARY_STRATUM_PORTS = new Set([3333, 4444, 14444]);
const STANDARD_EGRESS_PORTS = new Set([53, 80, 443, 123]);

const ALLOWED_BPF_LOADER_COMMS = new Set([
  'panoptes-ebpf-loader',
  'panoptes-edr',
  'cilium-agent',
  'cilium',
  'tetragon',
  'falco',
  'systemd',
  'systemd-journald',
  'systemd-udevd',
  'kube-proxy',
  'calico-node',
  'ebpf_exporter',
  'tracee',
]);

const ALLOWED_IO_URING_COMMS = new Set([
  'qemu-system-x86_64',
  'qemu-system-aarch64',
  'qemu-kvm',
  'ceph-osd',
  'rocksdb',
  'scylla',
  'scylladb',
  'clickhouse-server',
  'redpanda',
  'postgres',
  'postmaster',
  'mysqld',
  'mariadbd',
  'mongod',
  'envoy',
  'nginx',
  'haproxy',
  'systemd',
]);

const ALLOWED_USERFAULTFD_COMMS = new Set([
  'qemu-system-x86_64',
  'qemu-system-aarch64',
  'qemu-kvm',
  'criu',
  'firecracker',
  'cloud-hypervisor',
  'virtiofsd',
]);

/** Linear-time check for LD_PRELOAD=... pointing into writable temp/shm paths (zero ReDoS). */
function hasSuspiciousLdPreload(text: string): boolean {
  const lower = text.toLowerCase();
  let searchFrom = 0;
  while (searchFrom < lower.length) {
    const idx = lower.indexOf('ld_preload=', searchFrom);
    if (idx < 0) return false;
    let valStart = idx + 'ld_preload='.length;
    const quote = lower[valStart];
    const hasQuote = quote === '"' || quote === "'";
    if (hasQuote) valStart += 1;
    let valEnd = valStart;
    while (valEnd < lower.length) {
      const ch = lower[valEnd];
      if (hasQuote) {
        if (ch === quote) break;
      } else if (ch === ' ' || ch === '\t' || ch === ';' || ch === '&' || ch === '|') {
        break;
      }
      valEnd += 1;
    }
    const val = lower.slice(valStart, valEnd);
    for (const part of val.split(':')) {
      const p = part.trim();
      if (
        p.startsWith('/tmp/') ||
        p.startsWith('/dev/shm/') ||
        p.startsWith('/var/tmp/') ||
        p.startsWith('/run/shm/')
      ) {
        return true;
      }
    }
    searchFrom = valEnd + 1;
  }
  return false;
}

const WRITE_FLAGS = new Set([
  'O_WRONLY',
  'O_RDWR',
  'O_CREAT',
  'O_TRUNC',
  'O_APPEND',
  'WRITE',
  'CREATE',
  'TRUNCATE',
  'MODIFY',
]);

function isContainerContext(event: EdrEventInput): boolean {
  if (event.container_id || event.k8s_pod || event.k8s_namespace) return true;
  const cg = event.cgroup_id?.toLowerCase() ?? '';
  return (
    cg.includes('docker') ||
    cg.includes('containerd') ||
    cg.includes('kubepods') ||
    cg.includes('crio')
  );
}

function hasWriteFlag(event: EdrEventInput): boolean {
  const fileOpenCtx = isFileOpenContext(event.event_kind, event.syscall);
  if (event.flags && event.flags.length > 0) {
    for (const flag of event.flags) {
      if (WRITE_FLAGS.has(flag.toUpperCase())) return true;
      if (fileOpenCtx) {
        const mask = parseNumericFlagMask(flag);
        if (mask !== null && decodeLinuxOpenFlags(mask).some((f) => WRITE_FLAGS.has(f))) {
          return true;
        }
      }
    }
  }
  if (fileOpenCtx && isRecord(event.attrs) && event.attrs.raw_flags !== undefined) {
    const mask = parseNumericFlagMask(event.attrs.raw_flags);
    if (mask !== null && decodeLinuxOpenFlags(mask).some((f) => WRITE_FLAGS.has(f))) {
      return true;
    }
  }
  return false;
}

function hasWebAppDbAncestor(
  chain: readonly ProcessLineageStep[],
  excludeSelf = true
): ProcessLineageStep | null {
  const end = excludeSelf ? Math.max(0, chain.length - 1) : chain.length;
  for (let i = 0; i < end; i += 1) {
    const step = chain[i];
    if (step && WEB_APP_DB_COMMS.has(step.comm.toLowerCase())) {
      return step;
    }
  }
  return null;
}

function extractRouteHint(event: EdrEventInput): string | undefined {
  if (!isRecord(event.attrs)) return undefined;
  const route = asString(event.attrs.route);
  if (route && route.startsWith('/') && route.length <= 256) return route;
  return undefined;
}

function makeWafHint(
  attackClass: 'command_injection_rce' | 'ssrf' | 'path_traversal',
  rationale: string,
  routeHint?: string
): EdrWafMitigationHint {
  return {
    classification: 'temporary_mitigation',
    is_remediation: false,
    remediation_required: true,
    attack_class: attackClass,
    route_hint: routeHint,
    rationale,
    disclaimer: EDR_WAF_DISCLAIMER,
  };
}

function isTempExecPath(path: string | undefined): boolean {
  if (!path) return false;
  return (
    path.startsWith('/tmp/') ||
    path.startsWith('/dev/shm/') ||
    path.startsWith('/var/tmp/') ||
    path.startsWith('/run/shm/')
  );
}

function parseProcPidPath(path: string, suffix: string): number | null {
  if (!path.startsWith('/proc/') || !path.endsWith(suffix)) return null;
  const middle = path.slice('/proc/'.length, path.length - suffix.length);
  if (middle === 'self') return -1;
  if (!/^[0-9]{1,10}$/.test(middle)) return null;
  return Number.parseInt(middle, 10);
}

interface RawRuleHit {
  readonly rule_id: string;
  readonly severity: Severity;
  readonly mitre_techniques: readonly string[];
  readonly title: string;
  readonly summary: string;
  readonly anchor: string;
  readonly signals: readonly string[];
  readonly waf_mitigation_hint: EdrWafMitigationHint | null;
}

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

interface ProcessInstanceNode {
  readonly instanceId: string;
  readonly pid: number;
  ppid: number;
  uid: number;
  comm: string;
  exe?: string | undefined;
  cmdline?: string | undefined;
  readonly observed_at: string;
  inferred: boolean;
  parentInstanceId: string | null;
  explicitKey?: string | undefined;
}

interface IncrementalLineageScope {
  readonly instances: Map<string, ProcessInstanceNode>;
  readonly activeByPid: Map<number, ProcessInstanceNode>;
  readonly byExplicitKey: Map<string, ProcessInstanceNode>;
  seq: number;
}

function extractProcessInstanceKey(event: EdrEventInput): string | undefined {
  if (!isRecord(event.attrs)) return undefined;
  const direct =
    asString(event.attrs.process_instance_id) ??
    asString(event.attrs.instance_id) ??
    asString(event.attrs.exec_id);
  if (direct) return direct;
  const startStr = asString(event.attrs.process_start_time) ?? asString(event.attrs.start_time);
  if (startStr) return `start:${startStr}`;
  if (
    typeof event.attrs.process_start_time === 'number' &&
    Number.isFinite(event.attrs.process_start_time)
  ) {
    return `start:${event.attrs.process_start_time}`;
  }
  if (typeof event.attrs.start_time === 'number' && Number.isFinite(event.attrs.start_time)) {
    return `start:${event.attrs.start_time}`;
  }
  return undefined;
}

function extractParentInstanceKey(event: EdrEventInput): string | undefined {
  if (!isRecord(event.attrs)) return undefined;
  const direct = asString(event.attrs.parent_instance_id) ?? asString(event.attrs.parent_exec_id);
  if (direct) return direct;
  const startStr = asString(event.attrs.parent_start_time);
  if (startStr) return `start:${startStr}`;
  if (
    typeof event.attrs.parent_start_time === 'number' &&
    Number.isFinite(event.attrs.parent_start_time)
  ) {
    return `start:${event.attrs.parent_start_time}`;
  }
  return undefined;
}

function observeIncrementalLineageEvent(
  scopes: Map<string, IncrementalLineageScope>,
  event: EdrEventInput
): { readonly instance: ProcessInstanceNode; readonly chain: ProcessLineageStep[] } {
  const scopeKey = lineageScopeKey(event.host, event.container_id);
  let scope = scopes.get(scopeKey);
  if (!scope) {
    scope = {
      instances: new Map<string, ProcessInstanceNode>(),
      activeByPid: new Map<number, ProcessInstanceNode>(),
      byExplicitKey: new Map<string, ProcessInstanceNode>(),
      seq: 0,
    };
    scopes.set(scopeKey, scope);
  }

  const resolveOrInferParent = (): ProcessInstanceNode | null => {
    if (event.ppid <= 0 || event.ppid === event.pid) return null;
    const parentExplicitKey = extractParentInstanceKey(event);
    if (parentExplicitKey) {
      const exactParent = scope.byExplicitKey.get(`${event.ppid}\u0000${parentExplicitKey}`);
      if (exactParent) return exactParent;
    }
    const activeParent = scope.activeByPid.get(event.ppid);
    if (activeParent) return activeParent;

    const parentComm = isRecord(event.attrs) ? asString(event.attrs.parent_comm) : undefined;
    const parentExe = isRecord(event.attrs) ? asString(event.attrs.parent_exe) : undefined;
    const parentUid = isRecord(event.attrs) ? asNonNegInt(event.attrs.parent_uid) : undefined;
    if (parentComm || parentExe) {
      scope.seq += 1;
      const inferred: ProcessInstanceNode = {
        instanceId: `${scopeKey}#${scope.seq}`,
        pid: event.ppid,
        ppid: 0,
        uid: parentUid ?? event.uid,
        comm: parentComm ?? basenameOf(parentExe ?? 'unknown'),
        exe: parentExe,
        observed_at: event.observed_at,
        inferred: true,
        parentInstanceId: null,
        explicitKey: parentExplicitKey,
      };
      scope.instances.set(inferred.instanceId, inferred);
      scope.activeByPid.set(event.ppid, inferred);
      if (parentExplicitKey) {
        scope.byExplicitKey.set(`${event.ppid}\u0000${parentExplicitKey}`, inferred);
      }
      return inferred;
    }
    return null;
  };

  const explicitKey = extractProcessInstanceKey(event);
  const explicitLookupKey = explicitKey ? `${event.pid}\u0000${explicitKey}` : undefined;
  let instance: ProcessInstanceNode | undefined = explicitLookupKey
    ? scope.byExplicitKey.get(explicitLookupKey)
    : undefined;

  if (instance) {
    if (instance.inferred) {
      instance.inferred = false;
      instance.comm = event.comm;
      instance.uid = event.uid;
      if (event.ppid > 0 && event.ppid !== event.pid) {
        instance.ppid = event.ppid;
        if (!instance.parentInstanceId) {
          instance.parentInstanceId = resolveOrInferParent()?.instanceId ?? null;
        }
      }
    } else {
      if (event.event_kind === 'process_exec') {
        instance.comm = event.comm;
        instance.uid = event.uid;
        if (event.ppid > 0 && event.ppid !== event.pid) {
          instance.ppid = event.ppid;
          if (!instance.parentInstanceId) {
            instance.parentInstanceId = resolveOrInferParent()?.instanceId ?? null;
          }
        }
      } else {
        if (event.ppid > 0 && event.ppid !== event.pid && instance.ppid === 0) {
          instance.ppid = event.ppid;
          if (!instance.parentInstanceId) {
            instance.parentInstanceId = resolveOrInferParent()?.instanceId ?? null;
          }
        }
        if (event.event_kind === 'privilege_change') {
          instance.uid = event.uid;
        }
      }
    }
    if (event.exe && (!instance.exe || event.event_kind === 'process_exec')) {
      instance.exe = event.exe;
    }
    if (event.cmdline && (!instance.cmdline || event.event_kind === 'process_exec')) {
      instance.cmdline = event.cmdline;
    }
  } else {
    const active = scope.activeByPid.get(event.pid);
    let createNew = false;
    if (!active) {
      createNew = true;
    } else if (explicitKey && active.explicitKey && explicitKey !== active.explicitKey) {
      createNew = true;
    } else if (active.inferred) {
      createNew =
        event.event_kind === 'process_exec' &&
        event.comm.toLowerCase() !== active.comm.toLowerCase();
    } else if (event.event_kind === 'process_exec') {
      createNew = true;
    } else if (event.ppid > 0 && active.ppid > 0 && event.ppid !== active.ppid) {
      createNew = true;
    }

    if (createNew) {
      const parent = resolveOrInferParent();
      scope.seq += 1;
      instance = {
        instanceId: `${scopeKey}#${scope.seq}`,
        pid: event.pid,
        ppid: event.ppid,
        uid: event.uid,
        comm: event.comm,
        exe: event.exe,
        cmdline: event.cmdline,
        observed_at: event.observed_at,
        inferred: false,
        parentInstanceId: parent?.instanceId ?? null,
        explicitKey,
      };
      scope.instances.set(instance.instanceId, instance);
      scope.activeByPid.set(event.pid, instance);
      if (explicitLookupKey) {
        scope.byExplicitKey.set(explicitLookupKey, instance);
      }
    } else {
      instance = active!;
      if (instance.inferred) {
        instance.inferred = false;
        instance.comm = event.comm;
        instance.uid = event.uid;
        if (event.ppid > 0 && event.ppid !== event.pid) {
          instance.ppid = event.ppid;
          if (!instance.parentInstanceId) {
            instance.parentInstanceId = resolveOrInferParent()?.instanceId ?? null;
          }
        }
      } else {
        if (event.ppid > 0 && event.ppid !== event.pid && instance.ppid === 0) {
          instance.ppid = event.ppid;
          if (!instance.parentInstanceId) {
            instance.parentInstanceId = resolveOrInferParent()?.instanceId ?? null;
          }
        }
        if (event.event_kind === 'privilege_change') {
          instance.uid = event.uid;
        }
      }
      if (!instance.exe && event.exe) instance.exe = event.exe;
      if (!instance.cmdline && event.cmdline) instance.cmdline = event.cmdline;
      if (explicitLookupKey && !instance.explicitKey) {
        instance.explicitKey = explicitKey;
        scope.byExplicitKey.set(explicitLookupKey, instance);
      }
    }
  }

  const chain: ProcessLineageStep[] = [];
  const visited = new Set<string>();
  let cur: ProcessInstanceNode | undefined = instance;
  while (cur && chain.length < EDR_MAX_LINEAGE_DEPTH) {
    if (visited.has(cur.instanceId)) break;
    visited.add(cur.instanceId);
    chain.push({
      pid: cur.pid,
      ppid: cur.ppid,
      uid: cur.uid,
      comm: cur.comm,
      exe: cur.exe,
      cmdline: cur.cmdline,
      observed_at: cur.observed_at,
      inferred: cur.inferred ? true : undefined,
    });
    cur = cur.parentInstanceId ? scope.instances.get(cur.parentInstanceId) : undefined;
  }

  return { instance, chain: chain.reverse() };
}

export interface EvaluateEdrEventsOptions {
  /**
   * Optional authenticated collector scope folded into deterministic detection fingerprints so
   * separate collectors cannot collide with or overwrite each other's detections (CWE-863).
   * Omitting this preserves backward-compatible unscoped fingerprints.
   */
  readonly collectorScope?: string | undefined;
  /**
   * Optional historical process events (e.g., prior batches on the same sensor/host) used solely
   * to reconstruct cross-batch process lineage before evaluating newly ingested events.
   * Context-only events never emit detections.
   */
  readonly lineageContextEvents?: readonly EdrEventInput[] | undefined;
}

export function computeEdrDetectionFingerprint(input: {
  readonly rule_id: string;
  readonly host: string;
  readonly container_id?: string | undefined;
  readonly anchor: string;
  readonly collectorScope?: string | undefined;
}): string {
  const cleanScope =
    input.collectorScope !== undefined
      ? stripControlChars(input.collectorScope, 200).toLowerCase()
      : '';
  if (cleanScope.length > 0) {
    return sha256LengthPrefixed([
      'edr_detection',
      'collector',
      cleanScope,
      input.rule_id,
      input.host.toLowerCase(),
      (input.container_id ?? '').toLowerCase(),
      input.anchor,
    ]);
  }
  return sha256LengthPrefixed([
    'edr_detection',
    input.rule_id,
    input.host.toLowerCase(),
    (input.container_id ?? '').toLowerCase(),
    input.anchor,
  ]);
}

/**
 * Evaluates a batch of normalized kernel/container EDR events through all 22 deterministic
 * behavioral rules using incrementally updated, time-valid process-instance lineage.
 */
export function evaluateEdrEvents(
  events: readonly EdrEventInput[],
  options?: EvaluateEdrEventsOptions
): EdrDetection[] {
  if (events.length === 0) return [];

  const primaryKeys = new Set<string>(events.map((ev) => `${ev.observed_at}:${ev.raw_digest}`));
  const timelineEntries: { readonly event: EdrEventInput; readonly isContextOnly: boolean }[] = [];
  if (options?.lineageContextEvents) {
    for (const ctxEv of options.lineageContextEvents) {
      if (primaryKeys.has(`${ctxEv.observed_at}:${ctxEv.raw_digest}`)) continue;
      timelineEntries.push({ event: ctxEv, isContextOnly: true });
    }
  }
  for (const ev of events) {
    timelineEntries.push({ event: ev, isContextOnly: false });
  }

  timelineEntries.sort((a, b) => {
    const ta = Date.parse(a.event.observed_at);
    const tb = Date.parse(b.event.observed_at);
    const cmp =
      !Number.isNaN(ta) && !Number.isNaN(tb)
        ? ta - tb
        : a.event.observed_at.localeCompare(b.event.observed_at);
    if (cmp !== 0) return cmp;
    if (a.isContextOnly !== b.isContextOnly) return a.isContextOnly ? -1 : 1;
    return 0;
  });

  const lineageScopes = new Map<string, IncrementalLineageScope>();
  // Track distinct /proc/<pid>/environ accesses per process instance for rule 16
  const environTargetsByInstance = new Map<string, Set<string>>();

  const byFingerprint = new Map<
    string,
    {
      detection: EdrDetection;
      rawDigests: Set<string>;
      signals: Set<string>;
    }
  >();

  for (const { event, isContextOnly } of timelineEntries) {
    const { instance, chain } = observeIncrementalLineageEvent(lineageScopes, event);
    const tp = event.target_path ?? '';
    if (parseProcPidPath(tp, '/environ') !== null) {
      let set = environTargetsByInstance.get(instance.instanceId);
      if (!set) {
        set = new Set<string>();
        environTargetsByInstance.set(instance.instanceId, set);
      }
      set.add(tp);
    }
    if (isContextOnly) continue;
    const chainText = formatProcessChain(chain) || event.comm;
    const commLower = event.comm.toLowerCase();
    const exeLower = (event.exe ?? '').toLowerCase();
    const cmdLower = (event.cmdline ?? '').toLowerCase();
    const targetPath = event.target_path ?? '';
    const targetLower = targetPath.toLowerCase();
    const syscallLower = (event.syscall ?? '').toLowerCase();
    const inContainer = isContainerContext(event);
    const webAncestor = hasWebAppDbAncestor(chain, true);
    const webSelfOrAncestor = hasWebAppDbAncestor(chain, false);
    const routeHint = extractRouteHint(event);
    const hits: RawRuleHit[] = [];

    // Rule 1: edr:container_escape_ns_mount
    {
      const nsEscapeKind = event.event_kind === 'namespace_escape';
      const containerMount =
        inContainer &&
        (event.event_kind === 'mount_op' || syscallLower === 'mount' || commLower === 'mount');
      const containerSetns =
        inContainer &&
        (syscallLower === 'setns' ||
          syscallLower === 'unshare' ||
          commLower === 'nsenter' ||
          (commLower === 'unshare' && cmdLower.includes('--')));
      const hostEscapePath =
        inContainer &&
        (targetLower.startsWith('/host/proc') ||
          targetLower.startsWith('/proc/1/ns/') ||
          targetLower.startsWith('/proc/1/root') ||
          targetLower.includes('release_agent') ||
          targetLower === '/proc/sys/kernel/core_pattern' ||
          cmdLower.includes('nsenter --target 1') ||
          cmdLower.includes('nsenter -t 1'));

      if (nsEscapeKind || containerMount || containerSetns || hostEscapePath) {
        const signals: string[] = [];
        if (nsEscapeKind) signals.push('namespace_escape_event');
        if (containerMount) signals.push('container_mount_op');
        if (containerSetns) signals.push(`syscall_or_tool:${syscallLower || commLower}`);
        if (hostEscapePath) signals.push(`host_escape_path:${targetPath || 'nsenter'}`);
        hits.push({
          rule_id: 'edr:container_escape_ns_mount',
          severity: 'critical',
          mitre_techniques: ['T1611'],
          title: 'Container namespace or mount escape attempt',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} attempted container namespace/mount escape via ${signals.join(', ')}. Chain: ${chainText}.`,
          anchor: `${commLower}:${syscallLower || targetLower || event.event_kind}`,
          signals,
          waf_mitigation_hint: webAncestor
            ? makeWafHint(
                'command_injection_rce',
                `Container escape followed shell activity under ${webAncestor.comm}. Consider a temporary edge WAF block while patching the application.`,
                routeHint
              )
            : null,
        });
      }
    }

    // Rule 2: edr:docker_socket_access
    {
      const matchedSocket = CONTAINER_RUNTIME_SOCKETS.find(
        (sock) => targetLower === sock || cmdLower.includes(sock)
      );
      if (matchedSocket && (inContainer || !RUNTIME_DAEMON_COMMS.has(commLower))) {
        hits.push({
          rule_id: 'edr:docker_socket_access',
          severity: 'critical',
          mitre_techniques: ['T1611', 'T1610'],
          title: 'Container runtime socket accessed',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} accessed container runtime socket ${matchedSocket}. Chain: ${chainText}.`,
          anchor: matchedSocket,
          signals: [
            `runtime_socket:${matchedSocket}`,
            inContainer ? 'in_container' : 'non_daemon_host',
          ],
          waf_mitigation_hint: webAncestor
            ? makeWafHint(
                'command_injection_rce',
                `Runtime socket access traced back to ${webAncestor.comm}. Pair immediate WAF blocking with root-cause fix and remove socket mount.`,
                routeHint
              )
            : null,
        });
      }
    }

    // Rule 3: edr:fileless_memfd_exec
    {
      const isMemfd =
        event.event_kind === 'memfd_exec' ||
        syscallLower === 'memfd_create' ||
        exeLower.startsWith('/proc/self/fd/') ||
        exeLower.startsWith('memfd:') ||
        /^\/proc\/[0-9]{1,10}\/fd\/[0-9]+/.test(exeLower) ||
        targetLower.startsWith('/proc/self/fd/') ||
        cmdLower.includes('memfd_create') ||
        cmdLower.includes('/proc/self/fd/');
      if (isMemfd) {
        hits.push({
          rule_id: 'edr:fileless_memfd_exec',
          severity: 'critical',
          mitre_techniques: ['T1620', 'T1055'],
          title: 'Fileless in-memory execution via memfd',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} executed or allocated an anonymous in-memory binary (${event.exe || event.syscall || 'memfd'}). Chain: ${chainText}.`,
          anchor: `${commLower}:${exeLower || syscallLower || 'memfd'}`,
          signals: ['fileless_memfd'],
          waf_mitigation_hint: webAncestor
            ? makeWafHint(
                'command_injection_rce',
                `Fileless memfd execution descended from ${webAncestor.comm}. Apply temporary edge WAF mitigation while investigating RCE root cause.`,
                routeHint
              )
            : null,
        });
      }
    }

    // Rule 4: edr:k8s_serviceaccount_token_theft
    {
      const saTokenPath =
        targetLower.includes('/var/run/secrets/kubernetes.io/serviceaccount/token') ||
        targetLower.includes('/run/secrets/kubernetes.io/serviceaccount/token') ||
        cmdLower.includes('/secrets/kubernetes.io/serviceaccount/token');
      const suspiciousReader =
        K8S_TOKEN_SUSPICIOUS_COMMS.has(commLower) ||
        (webAncestor !== null && !K8S_SYSTEM_DAEMONS.has(commLower));
      if (saTokenPath && suspiciousReader) {
        hits.push({
          rule_id: 'edr:k8s_serviceaccount_token_theft',
          severity: webAncestor ? 'critical' : 'high',
          mitre_techniques: ['T1552.007'],
          title: 'Kubernetes ServiceAccount token accessed by shell or scripting tool',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} read the Kubernetes ServiceAccount token. Chain: ${chainText}.`,
          anchor: `${commLower}:k8s_sa_token`,
          signals: ['k8s_serviceaccount_token', `reader:${commLower}`],
          waf_mitigation_hint: webAncestor
            ? makeWafHint(
                'path_traversal',
                `ServiceAccount token read originated under ${webAncestor.comm}. Apply temporary edge WAF rule while fixing application file-read/RCE bug.`,
                routeHint
              )
            : null,
        });
      }
    }

    // Rule 5: edr:credential_file_access
    {
      const isShadowOrSudoers =
        targetLower === '/etc/shadow' ||
        targetLower === '/etc/gshadow' ||
        targetLower === '/etc/sudoers' ||
        targetLower.startsWith('/etc/sudoers.d/');
      const isUserCredFile =
        targetLower.includes('/.ssh/id_') ||
        targetLower.endsWith('/.aws/credentials') ||
        targetLower.endsWith('/.kube/config') ||
        targetLower.endsWith('/.docker/config.json') ||
        targetLower.endsWith('/.netrc') ||
        targetLower.endsWith('/.pgpass') ||
        cmdLower.includes('/etc/shadow') ||
        cmdLower.includes('.aws/credentials') ||
        cmdLower.includes('.ssh/id_rsa') ||
        cmdLower.includes('.ssh/id_ed25519');
      const unexpectedSystemReader = !AUTH_SYSTEM_COMMS.has(commLower) || webAncestor !== null;
      if ((isShadowOrSudoers && unexpectedSystemReader) || isUserCredFile) {
        const credTarget = targetPath || 'credential-file';
        hits.push({
          rule_id: 'edr:credential_file_access',
          severity: webAncestor ? 'critical' : 'high',
          mitre_techniques: ['T1552.001', 'T1003.008'],
          title: 'Sensitive credential file accessed by unexpected process',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} accessed sensitive credential path ${credTarget}. Chain: ${chainText}.`,
          anchor: `${commLower}:${targetLower || 'cred_cmd'}`,
          signals: [`credential_path:${credTarget}`],
          waf_mitigation_hint: webAncestor
            ? makeWafHint(
                'path_traversal',
                `Credential file read descended from ${webAncestor.comm}. Deploy temporary WAF mitigation while remediating file disclosure or RCE.`,
                routeHint
              )
            : null,
        });
      }
    }

    // Rule 6: edr:web_or_db_spawns_shell
    {
      const isBusyboxShell =
        commLower === 'busybox' &&
        (cmdLower.includes(' sh') || cmdLower.includes(' nc') || cmdLower.includes(' wget'));
      const isShellOrNetTool = SHELL_OR_DOWNLOADER_COMMS.has(commLower) || isBusyboxShell;
      if (event.event_kind === 'process_exec' && isShellOrNetTool && webAncestor !== null) {
        hits.push({
          rule_id: 'edr:web_or_db_spawns_shell',
          severity: 'critical',
          mitre_techniques: ['T1190', 'T1059.004'],
          title: `Service process ${webAncestor.comm} spawned ${event.comm}`,
          summary: `Web/application/database ancestor ${webAncestor.comm} (pid ${webAncestor.pid}) spawned ${event.comm} (pid ${event.pid}) on ${event.host}. Chain: ${chainText}.`,
          anchor: `${webAncestor.comm.toLowerCase()}->${commLower}`,
          signals: [`ancestor:${webAncestor.comm}`, `child:${commLower}`],
          waf_mitigation_hint: makeWafHint(
            'command_injection_rce',
            `Runtime process lineage shows ${webAncestor.comm} spawning ${event.comm}. Apply a temporary edge WAF RCE mitigation while patching the underlying code.`,
            routeHint
          ),
        });
      }
    }

    // Rule 7: edr:reverse_shell_network_pattern
    {
      const hasInteractiveRevShellCmd =
        cmdLower.includes('/dev/tcp/') ||
        cmdLower.includes('/dev/udp/') ||
        cmdLower.includes('bash -i') ||
        cmdLower.includes('sh -i') ||
        cmdLower.includes('nc -e') ||
        cmdLower.includes('ncat -e') ||
        cmdLower.includes('socat exec:') ||
        cmdLower.includes('pty.spawn') ||
        (cmdLower.includes('mkfifo') && (cmdLower.includes('nc ') || cmdLower.includes('sh '))) ||
        (cmdLower.includes('openssl s_client') && cmdLower.includes('|'));
      const isShellOutbound =
        event.event_kind === 'network_connect' &&
        event.dest_ip !== undefined &&
        !isLoopbackIp(event.dest_ip) &&
        (SHELL_ONLY_COMMS.has(commLower) ||
          commLower === 'nc' ||
          commLower === 'ncat' ||
          commLower === 'netcat' ||
          commLower === 'socat' ||
          (REVERSE_SHELL_INTERPRETERS.has(commLower) &&
            event.dest_port !== undefined &&
            !STANDARD_EGRESS_PORTS.has(event.dest_port) &&
            (webAncestor !== null ||
              inContainer ||
              event.dest_port === 4444 ||
              event.dest_port === 1337 ||
              event.dest_port === 9001)));

      if (hasInteractiveRevShellCmd || isShellOutbound) {
        const signals: string[] = [];
        if (hasInteractiveRevShellCmd) signals.push('interactive_reverse_shell_cmd');
        if (isShellOutbound)
          signals.push(`shell_egress:${event.dest_ip ?? 'unknown'}:${event.dest_port ?? 0}`);
        hits.push({
          rule_id: 'edr:reverse_shell_network_pattern',
          severity: 'critical',
          mitre_techniques: ['T1059.004', 'T1071'],
          title: 'Reverse shell network activity detected',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} exhibited reverse shell behavior (${signals.join(', ')}). Chain: ${chainText}.`,
          anchor: `${commLower}:${event.dest_ip ?? 'cmd'}:${event.dest_port ?? 0}`,
          signals,
          waf_mitigation_hint: webAncestor
            ? makeWafHint(
                'command_injection_rce',
                `Reverse shell originated from ${webAncestor.comm}. Apply temporary edge WAF block while removing root-cause RCE.`,
                routeHint
              )
            : null,
        });
      }
    }

    // Rule 8: edr:cloud_imds_metadata_access
    {
      const destIsImds = event.dest_ip !== undefined && IMDS_IPS.has(event.dest_ip.toLowerCase());
      const cmdIsImds =
        cmdLower.includes('169.254.169.254') ||
        cmdLower.includes('fd00:ec2::254') ||
        cmdLower.includes('metadata.google.internal') ||
        cmdLower.includes('169.254.170.2');
      const allowedCloudAgent = CLOUD_AGENT_COMMS.has(commLower) && webAncestor === null;
      if ((destIsImds || cmdIsImds) && !allowedCloudAgent) {
        hits.push({
          rule_id: 'edr:cloud_imds_metadata_access',
          severity: 'critical',
          mitre_techniques: ['T1552.005'],
          title: 'Cloud instance metadata service (IMDS) accessed',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} contacted cloud metadata endpoint (${event.dest_ip ?? 'IMDS'}). Chain: ${chainText}.`,
          anchor: `${commLower}:${event.dest_ip ?? 'imds'}`,
          signals: [`imds_endpoint:${event.dest_ip ?? 'cmdline'}`],
          waf_mitigation_hint: webSelfOrAncestor
            ? makeWafHint(
                'ssrf',
                `Cloud IMDS access originated from ${webSelfOrAncestor.comm}. Apply temporary WAF SSRF filtering while enforcing IMDSv2 and fixing outbound URL validation.`,
                routeHint
              )
            : null,
        });
      }
    }

    // Rule 9: edr:ptrace_process_injection
    {
      const procMemTarget = parseProcPidPath(targetLower, '/mem');
      const crossPidMem =
        procMemTarget !== null && procMemTarget > 0 && procMemTarget !== event.pid;
      const targetPidAttr = isRecord(event.attrs) ? asNonNegInt(event.attrs.target_pid) : undefined;
      const isPtrace =
        event.event_kind === 'ptrace' ||
        syscallLower === 'ptrace' ||
        syscallLower === 'process_vm_writev';
      const selfPtrace = targetPidAttr !== undefined && targetPidAttr === event.pid;
      if ((isPtrace && !selfPtrace) || crossPidMem) {
        const isDebugger = commLower === 'gdb' || commLower === 'strace' || commLower === 'ltrace';
        hits.push({
          rule_id: 'edr:ptrace_process_injection',
          severity: isDebugger && !inContainer ? 'high' : 'critical',
          mitre_techniques: ['T1055.008'],
          title: 'Cross-process ptrace or memory access detected',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} invoked ${crossPidMem ? targetPath : syscallLower || 'ptrace'} against another process. Chain: ${chainText}.`,
          anchor: `${commLower}:${crossPidMem ? 'proc_mem' : 'ptrace'}`,
          signals: [crossPidMem ? `proc_mem:${targetPath}` : `syscall:${syscallLower || 'ptrace'}`],
          waf_mitigation_hint: null,
        });
      }
    }

    // Rule 10: edr:kernel_module_load
    {
      const isKernelModSyscall =
        event.event_kind === 'kernel_module' ||
        syscallLower === 'init_module' ||
        syscallLower === 'finit_module' ||
        syscallLower === 'delete_module';
      const isKernelModTool =
        (commLower === 'insmod' || commLower === 'modprobe' || commLower === 'rmmod') &&
        (inContainer ||
          isTempExecPath(targetPath) ||
          cmdLower.includes('/tmp/') ||
          cmdLower.includes('/dev/shm/') ||
          webAncestor !== null ||
          event.event_kind === 'process_exec');
      if (isKernelModSyscall || isKernelModTool) {
        hits.push({
          rule_id: 'edr:kernel_module_load',
          severity: 'critical',
          mitre_techniques: ['T1547.006', 'T1014'],
          title: 'Linux kernel module load or modification',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} attempted kernel module operation (${syscallLower || commLower}). Chain: ${chainText}.`,
          anchor: `${commLower}:${syscallLower || 'kmod'}`,
          signals: [`kernel_module:${syscallLower || commLower}`],
          waf_mitigation_hint: null,
        });
      }
    }

    // Rule 11: edr:tmp_or_shm_binary_exec
    {
      const execFromTemp =
        (event.event_kind === 'process_exec' || event.event_kind === 'container_drift') &&
        (isTempExecPath(event.exe) || isTempExecPath(targetPath));
      if (execFromTemp) {
        const execPath = isTempExecPath(event.exe) ? (event.exe ?? '') : targetPath;
        hits.push({
          rule_id: 'edr:tmp_or_shm_binary_exec',
          severity: inContainer || webAncestor ? 'critical' : 'high',
          mitre_techniques: ['T1059', 'T1204.002'],
          title: 'Binary executed from temporary or shared-memory directory',
          summary: `Process executed drifted binary ${execPath} (pid ${event.pid}) on ${event.host}. Chain: ${chainText}.`,
          anchor: execPath.toLowerCase(),
          signals: [`temp_exec:${execPath}`, ...(inContainer ? ['container_drift'] : [])],
          waf_mitigation_hint: webAncestor
            ? makeWafHint(
                'command_injection_rce',
                `Temporary-directory payload execution traced to ${webAncestor.comm}. Apply temporary WAF mitigation while fixing RCE/upload vulnerability.`,
                routeHint
              )
            : null,
        });
      }
    }

    // Rule 12: edr:privilege_escalation_uid0
    {
      const parentStep = chain.length >= 2 ? chain[chain.length - 2] : undefined;
      const oldUidAttr = isRecord(event.attrs) ? asNonNegInt(event.attrs.old_uid) : undefined;
      const privChangeToRoot =
        event.event_kind === 'privilege_change' &&
        event.uid === 0 &&
        ((oldUidAttr !== undefined && oldUidAttr > 0) ||
          (parentStep !== undefined && parentStep.uid > 0));
      const nonRootSpawnsRoot =
        event.event_kind === 'process_exec' &&
        event.uid === 0 &&
        parentStep !== undefined &&
        parentStep.uid > 0 &&
        (!AUTH_SYSTEM_COMMS.has(commLower) || inContainer || webAncestor !== null);
      const sudoersOrSetuidTamper =
        ((targetLower === '/etc/sudoers' || targetLower.startsWith('/etc/sudoers.d/')) &&
          hasWriteFlag(event) &&
          !AUTH_SYSTEM_COMMS.has(commLower)) ||
        (commLower === 'chmod' &&
          (cmdLower.includes('+s') || cmdLower.includes(' 47') || cmdLower.includes(' 67')));

      if (privChangeToRoot || nonRootSpawnsRoot || sudoersOrSetuidTamper) {
        const signals: string[] = [];
        if (privChangeToRoot) signals.push('uid_transition_to_0');
        if (nonRootSpawnsRoot) signals.push(`non_root_parent_uid_${parentStep?.uid ?? 0}_to_uid_0`);
        if (sudoersOrSetuidTamper) signals.push('sudoers_or_setuid_tamper');
        hits.push({
          rule_id: 'edr:privilege_escalation_uid0',
          severity: 'critical',
          mitre_techniques: ['T1548', 'T1068'],
          title: 'Unexpected privilege escalation to root (uid 0)',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} escalated privileges (${signals.join(', ')}). Chain: ${chainText}.`,
          anchor: `${commLower}:${signals[0] ?? 'uid0'}`,
          signals,
          waf_mitigation_hint: null,
        });
      }
    }

    // Rule 13: edr:persistence_cron_or_systemd
    {
      const persistencePath =
        targetLower.startsWith('/etc/cron') ||
        targetLower.startsWith('/var/spool/cron') ||
        targetLower.startsWith('/etc/systemd/system/') ||
        targetLower.startsWith('/usr/lib/systemd/system/') ||
        targetLower.startsWith('/etc/init.d/') ||
        targetLower === '/etc/ld.so.preload' ||
        targetLower.endsWith('/.ssh/authorized_keys') ||
        targetLower === '/etc/rc.local';
      const writeOrExecPersistence =
        (persistencePath && (hasWriteFlag(event) || event.event_kind !== 'file_access')) ||
        (event.event_kind === 'process_exec' &&
          ((commLower === 'crontab' && !cmdLower.includes(' -l')) ||
            cmdLower.includes('/etc/ld.so.preload') ||
            cmdLower.includes('authorized_keys') ||
            cmdLower.includes('/etc/cron') ||
            cmdLower.includes('/etc/systemd/system/')));
      if (writeOrExecPersistence && commLower !== 'systemd') {
        hits.push({
          rule_id: 'edr:persistence_cron_or_systemd',
          severity: 'high',
          mitre_techniques: ['T1053.003', 'T1543.002', 'T1098.004', 'T1574.006'],
          title: 'Persistence mechanism modified (cron, systemd, SSH keys, or ld.so.preload)',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} modified host persistence location ${targetPath || 'persistence-config'}. Chain: ${chainText}.`,
          anchor: `${commLower}:${targetLower || 'persistence'}`,
          signals: [`persistence_target:${targetPath || commLower}`],
          waf_mitigation_hint: null,
        });
      }
    }

    // Rule 14: edr:cryptominer_stratum_activity
    {
      const minerCmd =
        cmdLower.includes('--donate-level') ||
        cmdLower.includes('stratum+tcp://') ||
        cmdLower.includes('stratum+ssl://') ||
        cmdLower.includes('xmrig') ||
        cmdLower.includes('minerd') ||
        cmdLower.includes('cpuminer') ||
        cmdLower.includes('--coin monero') ||
        cmdLower.includes('randomx') ||
        commLower === 'xmrig' ||
        commLower === 'minerd' ||
        commLower === 'cpuminer';
      const stratumConnect =
        event.event_kind === 'network_connect' &&
        event.dest_port !== undefined &&
        STRATUM_PORTS.has(event.dest_port) &&
        event.dest_ip !== undefined &&
        !isLoopbackIp(event.dest_ip);
      if (minerCmd || stratumConnect) {
        const signals: string[] = [];
        if (minerCmd) signals.push('miner_cmdline_signature');
        if (stratumConnect) signals.push(`stratum_port:${event.dest_port}`);
        hits.push({
          rule_id: 'edr:cryptominer_stratum_activity',
          severity: 'high',
          mitre_techniques: ['T1496'],
          title: 'Cryptocurrency mining or Stratum pool activity',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} matched cryptominer indicators (${signals.join(', ')}). Chain: ${chainText}.`,
          anchor: `${commLower}:${event.dest_port ?? 'miner'}`,
          signals,
          waf_mitigation_hint: null,
        });
      }
    }

    // Rule 15: edr:defense_evasion_log_tamper
    {
      const logFileTamper =
        targetLower.startsWith('/var/log/') &&
        (hasWriteFlag(event) ||
          syscallLower === 'unlink' ||
          syscallLower === 'unlinkat' ||
          syscallLower === 'truncate' ||
          syscallLower === 'ftruncate') &&
        (commLower === 'rm' ||
          commLower === 'truncate' ||
          commLower === 'shred' ||
          SHELL_ONLY_COMMS.has(commLower) ||
          syscallLower === 'unlink' ||
          syscallLower === 'truncate');
      const cmdLogOrControlTamper =
        cmdLower.includes('history -c') ||
        cmdLower.includes('unset histfile') ||
        cmdLower.includes('histsize=0') ||
        cmdLower.includes('.bash_history') ||
        cmdLower.includes('.zsh_history') ||
        cmdLower.includes('auditctl -d') ||
        cmdLower.includes('systemctl stop auditd') ||
        cmdLower.includes('systemctl disable auditd') ||
        cmdLower.includes('service auditd stop') ||
        cmdLower.includes('ufw disable') ||
        cmdLower.includes('iptables -f') ||
        cmdLower.includes('iptables --flush') ||
        cmdLower.includes('nft flush ruleset') ||
        cmdLower.includes('setenforce 0') ||
        ((commLower === 'rm' || commLower === 'truncate' || commLower === 'shred') &&
          cmdLower.includes('/var/log/'));
      if (logFileTamper || cmdLogOrControlTamper) {
        hits.push({
          rule_id: 'edr:defense_evasion_log_tamper',
          severity: 'high',
          mitre_techniques: ['T1070.002', 'T1070.003', 'T1562.001'],
          title: 'Log tampering, history clearing, or security control disabling',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} attempted log or security-control tampering. Chain: ${chainText}.`,
          anchor: `${commLower}:${targetLower || 'evasion'}`,
          signals: [logFileTamper ? `log_tamper:${targetPath}` : 'evasion_command'],
          waf_mitigation_hint: null,
        });
      }
    }

    // Rule 16: edr:sensitive_env_harvest
    {
      const envPid = parseProcPidPath(targetLower, '/environ');
      const crossPidEnv = envPid !== null && envPid > 0 && envPid !== event.pid;
      const distinctEnvReads = environTargetsByInstance.get(instance.instanceId)?.size ?? 0;
      const cmdEnvHarvest =
        cmdLower.includes('/proc/') &&
        cmdLower.includes('/environ') &&
        !cmdLower.includes('/proc/self/environ');
      const webShellSelfEnv =
        envPid === -1 && webAncestor !== null && SHELL_ONLY_COMMS.has(commLower);
      if (crossPidEnv || distinctEnvReads >= 2 || cmdEnvHarvest || webShellSelfEnv) {
        hits.push({
          rule_id: 'edr:sensitive_env_harvest',
          severity: distinctEnvReads >= 2 || crossPidEnv ? 'high' : 'medium',
          mitre_techniques: ['T1552.001'],
          title: 'Process environment harvesting via /proc/*/environ',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} harvested process environment variables (${targetPath || '/proc/*/environ'}). Chain: ${chainText}.`,
          anchor: `${commLower}:proc_environ`,
          signals: [
            crossPidEnv ? `cross_pid_environ:${envPid}` : 'proc_environ_scan',
            ...(distinctEnvReads >= 2 ? [`distinct_proc_count:${distinctEnvReads}`] : []),
          ],
          waf_mitigation_hint: webAncestor
            ? makeWafHint(
                'path_traversal',
                `Environment harvesting descended from ${webAncestor.comm}. Apply temporary edge WAF block while patching underlying exposure.`,
                routeHint
              )
            : null,
        });
      }
    }

    // Rule 17: edr:rogue_bpf_program_load (T1014)
    {
      const bpfCmdAttr = isRecord(event.attrs) ? asNonNegInt(event.attrs.bpf_cmd) : undefined;
      const flagsUpper = (event.flags ?? []).map((f) => f.toUpperCase());
      const isBpfProgLoad =
        bpfCmdAttr === 5 ||
        flagsUpper.includes('BPF_PROG_LOAD') ||
        flagsUpper.includes('BPF_LINK_CREATE') ||
        flagsUpper.includes('BPF_PROG_ATTACH') ||
        cmdLower.includes('bpf_prog_load') ||
        cmdLower.includes('bpftool prog load') ||
        (event.event_kind === 'bpf_load' && bpfCmdAttr === undefined);
      const isBpfEvent =
        event.event_kind === 'bpf_load' ||
        syscallLower === 'bpf' ||
        cmdLower.includes('bpftool prog load');
      const allowlistedLoader =
        ALLOWED_BPF_LOADER_COMMS.has(commLower) &&
        webAncestor === null &&
        !isTempExecPath(event.exe);

      if (isBpfEvent && isBpfProgLoad && !allowlistedLoader) {
        const signals = [`bpf_cmd:${bpfCmdAttr ?? 'BPF_PROG_LOAD'}`];
        if (inContainer) signals.push('in_container');
        hits.push({
          rule_id: 'edr:rogue_bpf_program_load',
          severity: 'critical',
          mitre_techniques: ['T1014'],
          title: 'Unauthorized eBPF program load or attach detected',
          summary: `Non-allowlisted process ${event.comm} (pid ${event.pid}) on ${event.host} invoked bpf(BPF_PROG_LOAD) (${signals.join(', ')}). Chain: ${chainText}.`,
          anchor: `${commLower}:bpf_prog_load`,
          signals,
          waf_mitigation_hint: null,
        });
      }
    }

    // Rule 18: edr:io_uring_evasion_channel (T1562.001)
    {
      const isIoUring =
        event.event_kind === 'io_uring_setup' ||
        syscallLower === 'io_uring_setup' ||
        syscallLower === 'io_uring_enter';
      const isShellOrScript =
        SHELL_OR_DOWNLOADER_COMMS.has(commLower) || REVERSE_SHELL_INTERPRETERS.has(commLower);
      const allowlistedIoUring =
        ALLOWED_IO_URING_COMMS.has(commLower) &&
        !inContainer &&
        webAncestor === null &&
        !isTempExecPath(event.exe);
      if (
        isIoUring &&
        !allowlistedIoUring &&
        (inContainer || isShellOrScript || webAncestor !== null || isTempExecPath(event.exe))
      ) {
        const entriesAttr = isRecord(event.attrs) ? asNonNegInt(event.attrs.entries) : undefined;
        const signals = ['syscall:io_uring_setup'];
        if (entriesAttr !== undefined) signals.push(`io_uring_entries:${entriesAttr}`);
        if (inContainer) signals.push('in_container');
        if (isShellOrScript) signals.push(`shell_or_script:${commLower}`);
        hits.push({
          rule_id: 'edr:io_uring_evasion_channel',
          severity: inContainer || webAncestor !== null ? 'critical' : 'high',
          mitre_techniques: ['T1562.001'],
          title: 'Unexpected io_uring_setup syscall evasion channel',
          summary: `Unexpected process ${event.comm} (pid ${event.pid}) on ${event.host} initialized an io_uring submission ring (${signals.join(', ')}). Chain: ${chainText}.`,
          anchor: `${commLower}:io_uring_setup`,
          signals,
          waf_mitigation_hint: webAncestor
            ? makeWafHint(
                'command_injection_rce',
                `io_uring evasion channel originated under ${webAncestor.comm}. Apply temporary edge WAF block while investigating RCE root cause.`,
                routeHint
              )
            : null,
        });
      }
    }

    // Rule 19: edr:userfaultfd_kernel_exploit_primitive (T1068)
    {
      const isUserfaultfd = event.event_kind === 'userfaultfd' || syscallLower === 'userfaultfd';
      const allowlistedVmm =
        ALLOWED_USERFAULTFD_COMMS.has(commLower) &&
        !inContainer &&
        event.uid === 0 &&
        webAncestor === null;
      if (
        isUserfaultfd &&
        !allowlistedVmm &&
        (event.uid !== 0 ||
          inContainer ||
          webAncestor !== null ||
          !ALLOWED_USERFAULTFD_COMMS.has(commLower))
      ) {
        const uffdFlags = isRecord(event.attrs)
          ? asNonNegInt(event.attrs.userfaultfd_flags)
          : undefined;
        const signals = ['syscall:userfaultfd'];
        if (event.uid !== 0) signals.push(`unprivileged_uid:${event.uid}`);
        if (inContainer) signals.push('in_container');
        if (uffdFlags !== undefined) signals.push(`uffd_flags:${uffdFlags}`);
        hits.push({
          rule_id: 'edr:userfaultfd_kernel_exploit_primitive',
          severity: 'critical',
          mitre_techniques: ['T1068'],
          title: 'Suspicious userfaultfd kernel exploitation primitive',
          summary: `Process ${event.comm} (pid ${event.pid}, uid ${event.uid}) on ${event.host} invoked userfaultfd (${signals.join(', ')}). Chain: ${chainText}.`,
          anchor: `${commLower}:userfaultfd`,
          signals,
          waf_mitigation_hint: null,
        });
      }
    }

    // Rule 20: edr:cloud_imds_v1_credential_theft (T1552.005)
    {
      const destNorm = event.dest_ip?.toLowerCase();
      const isImdsV1Connect =
        destNorm !== undefined && IMDS_V1_IPS.has(destNorm) && event.dest_port === 80;
      const isImdsV1Cmd =
        (cmdLower.includes('169.254.169.254') ||
          cmdLower.includes('100.100.100.200') ||
          cmdLower.includes('fd00:ec2::254')) &&
        (cmdLower.includes('meta-data') ||
          cmdLower.includes('security-credentials') ||
          cmdLower.includes(':80') ||
          cmdLower.includes('http://'));
      const allowedCloudAgent = CLOUD_AGENT_COMMS.has(commLower) && webAncestor === null;
      if ((isImdsV1Connect || isImdsV1Cmd) && !allowedCloudAgent) {
        const signals = [`imds_v1_target:${destNorm ?? 'cmdline'}:80`];
        hits.push({
          rule_id: 'edr:cloud_imds_v1_credential_theft',
          severity: 'critical',
          mitre_techniques: ['T1552.005'],
          title: 'Cloud IMDSv1 HTTP credential theft attempt on port 80',
          summary: `Non-cloud-agent process ${event.comm} (pid ${event.pid}) on ${event.host} contacted IMDSv1 endpoint ${destNorm ?? 'metadata'} port 80. Chain: ${chainText}.`,
          anchor: `${commLower}:${destNorm ?? 'imds_v1'}:80`,
          signals,
          waf_mitigation_hint: webSelfOrAncestor
            ? makeWafHint(
                'ssrf',
                `IMDSv1 port-80 metadata access originated from ${webSelfOrAncestor.comm}. Enforce IMDSv2 hop-limit=1 and pair temporary WAF SSRF filtering with outbound URL validation fixes.`,
                routeHint
              )
            : null,
        });
      }
    }

    // Rule 21: edr:ld_preload_hijack (T1574.006)
    {
      const writeLdPreloadFile =
        targetLower === '/etc/ld.so.preload' &&
        (hasWriteFlag(event) ||
          syscallLower === 'unlink' ||
          syscallLower === 'unlinkat' ||
          event.event_kind !== 'file_access');
      const cmdWriteLdPreload =
        cmdLower.includes('/etc/ld.so.preload') &&
        (cmdLower.includes('>') ||
          cmdLower.includes('tee') ||
          cmdLower.includes('echo') ||
          cmdLower.includes('printf') ||
          cmdLower.includes('cp ') ||
          cmdLower.includes('mv ') ||
          cmdLower.includes('sed -i'));
      const envLdPreloadAttr = isRecord(event.attrs)
        ? (asString(event.attrs.ld_preload) ?? asString(event.attrs.env))
        : undefined;
      const tempLdPreloadEnv =
        hasSuspiciousLdPreload(event.cmdline ?? '') ||
        (envLdPreloadAttr !== undefined &&
          (isTempExecPath(envLdPreloadAttr) || hasSuspiciousLdPreload(envLdPreloadAttr)));

      if (writeLdPreloadFile || cmdWriteLdPreload || tempLdPreloadEnv) {
        const signals: string[] = [];
        if (writeLdPreloadFile || cmdWriteLdPreload) signals.push('etc_ld_so_preload_write');
        if (tempLdPreloadEnv) signals.push('ld_preload_writable_tmp_path');
        hits.push({
          rule_id: 'edr:ld_preload_hijack',
          severity: 'critical',
          mitre_techniques: ['T1574.006'],
          title: 'Dynamic linker hijacking via /etc/ld.so.preload or LD_PRELOAD',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} attempted dynamic linker hijacking (${signals.join(', ')}). Chain: ${chainText}.`,
          anchor: `${commLower}:${signals[0] ?? 'ld_preload'}`,
          signals,
          waf_mitigation_hint: null,
        });
      }
    }

    // Rule 22: edr:crypto_miner_stratum_behavior (T1496)
    {
      const minerIndicators =
        cmdLower.includes('--donate-level') ||
        cmdLower.includes('stratum+tcp://') ||
        cmdLower.includes('stratum+ssl://') ||
        cmdLower.includes('stratum2+tcp://') ||
        cmdLower.includes('xmrig') ||
        cmdLower.includes('minerd') ||
        cmdLower.includes('cpuminer') ||
        cmdLower.includes('--algo rx/0') ||
        commLower === 'xmrig' ||
        commLower === 'minerd' ||
        commLower === 'cpuminer';
      const minerPortConnect =
        event.event_kind === 'network_connect' &&
        event.dest_port !== undefined &&
        MINER_PRIMARY_STRATUM_PORTS.has(event.dest_port) &&
        event.dest_ip !== undefined &&
        !isLoopbackIp(event.dest_ip);
      if (minerIndicators || minerPortConnect) {
        const signals: string[] = [];
        if (minerIndicators) signals.push('miner_cli_or_stratum_uri');
        if (minerPortConnect) signals.push(`stratum_port:${event.dest_port}`);
        hits.push({
          rule_id: 'edr:crypto_miner_stratum_behavior',
          severity: 'high',
          mitre_techniques: ['T1496'],
          title: 'Cryptocurrency miner CLI or Stratum pool behavior detected',
          summary: `Process ${event.comm} (pid ${event.pid}) on ${event.host} exhibited cryptominer Stratum behavior (${signals.join(', ')}). Chain: ${chainText}.`,
          anchor: `${commLower}:${event.dest_port ?? 'stratum'}`,
          signals,
          waf_mitigation_hint: null,
        });
      }
    }

    // Aggregate deduplicated detections by deterministic fingerprint
    for (const hit of hits) {
      const fp = computeEdrDetectionFingerprint({
        rule_id: hit.rule_id,
        host: event.host,
        container_id: event.container_id,
        anchor: hit.anchor,
        collectorScope: options?.collectorScope,
      });

      const existing = byFingerprint.get(fp);
      if (!existing) {
        const rawDigests = new Set<string>([event.raw_digest]);
        const signals = new Set<string>(hit.signals);
        const det: EdrDetection = {
          fingerprint: fp,
          rule_id: hit.rule_id,
          severity: hit.severity,
          mitre_techniques: [...new Set(hit.mitre_techniques)].sort(),
          title: stripControlChars(hit.title, 300),
          summary: stripControlChars(scrubTelemetrySecrets(hit.summary), 4000),
          host: event.host,
          sensor_id: event.sensor_id,
          container_id: event.container_id,
          image_digest: event.image_digest,
          k8s_namespace: event.k8s_namespace,
          k8s_pod: event.k8s_pod,
          process_chain: chain,
          process_chain_text: chainText,
          waf_mitigation_hint: hit.waf_mitigation_hint,
          runtime_evidence: {
            producer: event.producer,
            event_kind: event.event_kind,
            pid: event.pid,
            ppid: event.ppid,
            uid: event.uid,
            comm: event.comm,
            exe: event.exe,
            cmdline: event.cmdline,
            target_path: event.target_path,
            dest_ip: event.dest_ip,
            dest_port: event.dest_port,
            syscall: event.syscall,
            k8s_namespace: event.k8s_namespace,
            k8s_pod: event.k8s_pod,
            matched_signals: [...signals],
            raw_digests: [...rawDigests],
            event_count: 1,
            first_seen_at: event.observed_at,
            last_seen_at: event.observed_at,
          },
          event_count: 1,
          first_seen_at: event.observed_at,
          last_seen_at: event.observed_at,
        };
        byFingerprint.set(fp, { detection: det, rawDigests, signals });
      } else {
        if (existing.rawDigests.size < EDR_MAX_RAW_DIGESTS_PER_DETECTION) {
          existing.rawDigests.add(event.raw_digest);
        }
        for (const sig of hit.signals) existing.signals.add(sig);
        const prev = existing.detection;
        const nextSeverity =
          SEVERITY_RANK[hit.severity] > SEVERITY_RANK[prev.severity] ? hit.severity : prev.severity;
        const nextCount = prev.event_count + 1;
        const firstSeen =
          event.observed_at < prev.first_seen_at ? event.observed_at : prev.first_seen_at;
        const lastSeen =
          event.observed_at > prev.last_seen_at ? event.observed_at : prev.last_seen_at;
        existing.detection = {
          ...prev,
          severity: nextSeverity,
          waf_mitigation_hint: prev.waf_mitigation_hint ?? hit.waf_mitigation_hint,
          event_count: nextCount,
          first_seen_at: firstSeen,
          last_seen_at: lastSeen,
          runtime_evidence: {
            ...prev.runtime_evidence,
            matched_signals: [...existing.signals],
            raw_digests: [...existing.rawDigests],
            event_count: nextCount,
            first_seen_at: firstSeen,
            last_seen_at: lastSeen,
          },
        };
      }
    }
  }

  return [...byFingerprint.values()]
    .map((entry) => entry.detection)
    .sort((a, b) => {
      const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      if (sevDiff !== 0) return sevDiff;
      return b.last_seen_at.localeCompare(a.last_seen_at);
    });
}

// ---------------------------------------------------------------------------
// 6. Runtime-to-Code/Finding Correlation
// ---------------------------------------------------------------------------

export interface RuntimeCorrelatableFinding {
  readonly id: string;
  readonly rule_id: string;
  readonly title: string;
  readonly severity: Severity;
  readonly status: string;
  readonly asset_key?: string | undefined;
  readonly asset_kind?: string | undefined;
  readonly image_digest?: string | undefined;
  readonly host?: string | undefined;
  readonly k8s_namespace?: string | undefined;
  readonly k8s_pod?: string | undefined;
  readonly route?: string | undefined;
  readonly exe?: string | undefined;
  readonly file_path?: string | undefined;
}

export interface RuntimeFindingCorrelation {
  readonly finding_id: string;
  readonly rule_id: string;
  readonly base_severity: Severity;
  readonly effective_severity: Severity;
  readonly runtime_confirmed: true;
  readonly actively_exercised: boolean;
  readonly risk_boost: number;
  readonly match_reasons: readonly string[];
  readonly detection_fingerprints: readonly string[];
  readonly detection_rule_ids: readonly string[];
  readonly mitre_techniques: readonly string[];
  readonly waf_mitigation_recommended: boolean;
}

const CLOSED_FINDING_STATUSES = new Set(['fixed', 'retired', 'false_positive']);

function normalizeDigest(digest: string | undefined): string | null {
  if (!digest) return null;
  const lower = digest.trim().toLowerCase();
  const idx = lower.indexOf('sha256:');
  if (idx >= 0) return lower.slice(idx);
  if (SHA256_HEX_PATTERN.test(lower)) return `sha256:${lower}`;
  return lower.length > 0 ? lower : null;
}

function promoteSeverity(base: Severity): Severity {
  switch (base) {
    case 'info':
      return 'low';
    case 'low':
      return 'medium';
    case 'medium':
      return 'high';
    case 'high':
    case 'critical':
      return 'critical';
  }
}

/**
 * Matches runtime eBPF EDR detections (and optional raw runtime events) against open static
 * findings by image_digest, exe, k8s_pod, host, or route to compute Runtime Confirmed / Actively
 * Exercised risk elevation.
 */
export function correlateRuntimeWithFindings(
  detections: readonly EdrDetection[],
  findings: readonly RuntimeCorrelatableFinding[],
  events: readonly EdrEventInput[] = []
): RuntimeFindingCorrelation[] {
  const results: RuntimeFindingCorrelation[] = [];

  for (const finding of findings) {
    if (CLOSED_FINDING_STATUSES.has(finding.status.toLowerCase())) continue;

    const findingDigest = normalizeDigest(finding.image_digest);
    const findingHost = finding.host?.trim().toLowerCase();
    const findingPod = finding.k8s_pod?.trim().toLowerCase();
    const findingNs = finding.k8s_namespace?.trim().toLowerCase();
    const findingRoute = finding.route?.trim().toLowerCase();
    const findingExe = finding.exe?.trim().toLowerCase();
    const findingFile = finding.file_path?.trim().toLowerCase();

    const matchedDetections: EdrDetection[] = [];
    const reasons = new Set<string>();
    let scoreBoost = 0;

    for (const det of detections) {
      let matched = false;
      const detDigest = normalizeDigest(det.image_digest);
      if (findingDigest && detDigest && findingDigest === detDigest) {
        reasons.add('image_digest');
        scoreBoost = Math.max(scoreBoost, 30);
        matched = true;
      }
      if (
        findingPod &&
        det.k8s_pod &&
        det.k8s_pod.toLowerCase() === findingPod &&
        (!findingNs || !det.k8s_namespace || det.k8s_namespace.toLowerCase() === findingNs)
      ) {
        reasons.add('k8s_pod');
        scoreBoost = Math.max(scoreBoost, 25);
        matched = true;
      }
      if (findingHost && det.host.toLowerCase() === findingHost) {
        reasons.add('host');
        scoreBoost = Math.max(scoreBoost, 20);
        matched = true;
      }
      const detExe = det.runtime_evidence.exe?.toLowerCase();
      if (
        detExe &&
        ((findingExe && detExe === findingExe) || (findingFile && detExe.endsWith(findingFile)))
      ) {
        reasons.add('exe');
        scoreBoost = Math.max(scoreBoost, 20);
        matched = true;
      }
      const detRoute = det.waf_mitigation_hint?.route_hint?.toLowerCase();
      if (
        findingRoute &&
        detRoute &&
        (detRoute === findingRoute || detRoute.startsWith(findingRoute))
      ) {
        reasons.add('route');
        scoreBoost = Math.max(scoreBoost, 25);
        matched = true;
      }
      if (matched) matchedDetections.push(det);
    }

    // Also allow raw runtime events (e.g., running image/exe proof) to confirm exposure
    let rawRuntimeMatched = false;
    if (events.length > 0 && matchedDetections.length === 0) {
      for (const ev of events) {
        const evDigest = normalizeDigest(ev.image_digest);
        if (findingDigest && evDigest && findingDigest === evDigest) {
          reasons.add('image_digest_observed');
          scoreBoost = Math.max(scoreBoost, 15);
          rawRuntimeMatched = true;
          break;
        }
        if (findingExe && ev.exe && ev.exe.toLowerCase() === findingExe) {
          reasons.add('exe_observed');
          scoreBoost = Math.max(scoreBoost, 15);
          rawRuntimeMatched = true;
          break;
        }
      }
    }

    if (matchedDetections.length === 0 && !rawRuntimeMatched) continue;

    // Multi-signal boost capped at 40
    if (reasons.size >= 2) scoreBoost += 10;
    const hasHighOrCritDet = matchedDetections.some(
      (d) => d.severity === 'high' || d.severity === 'critical'
    );
    if (hasHighOrCritDet) scoreBoost += 5;
    const cappedBoost = Math.min(40, scoreBoost);

    const activelyExercised = hasHighOrCritDet || matchedDetections.length >= 2;
    const effectiveSeverity =
      activelyExercised && cappedBoost >= 25 ? promoteSeverity(finding.severity) : finding.severity;

    const mitre = new Set<string>();
    for (const det of matchedDetections) {
      for (const t of det.mitre_techniques) mitre.add(t);
    }

    results.push({
      finding_id: finding.id,
      rule_id: finding.rule_id,
      base_severity: finding.severity,
      effective_severity: effectiveSeverity,
      runtime_confirmed: true,
      actively_exercised: activelyExercised,
      risk_boost: cappedBoost,
      match_reasons: [...reasons].sort(),
      detection_fingerprints: matchedDetections.map((d) => d.fingerprint),
      detection_rule_ids: [...new Set(matchedDetections.map((d) => d.rule_id))].sort(),
      mitre_techniques: [...mitre].sort(),
      waf_mitigation_recommended: matchedDetections.some((d) => d.waf_mitigation_hint !== null),
    });
  }

  return results.sort((a, b) => b.risk_boost - a.risk_boost);
}

// ---------------------------------------------------------------------------
// 7. TableRecord Definitions Matching 0084_edr_and_high_volume_siem.sql
// ---------------------------------------------------------------------------

const uuid = z.guid();
const time = z.date();
const text = z.string();
const integer = z.int();
const sequence = text.regex(SEQUENCE_PATTERN);
const jsonObject = z.record(text, z.unknown());
const jsonArray = z.array(z.unknown());
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

const edrSensorRow = z.object({
  id: uuid,
  sensor_key: text,
  producer: z.enum(EDR_PRODUCERS),
  hostname: text,
  os_kernel: text.nullable(),
  arch: z.enum(EDR_SENSOR_ARCHS).nullable(),
  sensor_version: text,
  status: z.enum(EDR_SENSOR_STATUSES),
  ebpf_programs: z.array(text),
  events_ingested: sequence,
  events_dropped: sequence,
  labels: jsonObject,
  last_heartbeat_at: time,
  created_at: time,
  updated_at: time,
});

export const edrSensorSchema = edrSensorRow.extend({
  hostname: outside,
  os_kernel: optionalOutside,
  labels: outside,
});
export type EdrSensorRecord = z.output<typeof edrSensorSchema>;

export function edrSensorFromRow(this: void, input: unknown): EdrSensorRecord {
  const row = edrSensorRow.parse(input);
  return edrSensorSchema.parse({
    ...row,
    hostname: untrusted(row.hostname),
    os_kernel: row.os_kernel === null ? null : untrusted(row.os_kernel),
    labels: untrustedJson(row.labels),
  });
}

const edrEventRow = z.object({
  id: sequence,
  observed_at: time,
  received_at: time,
  sensor_id: uuid.nullable(),
  producer: z.enum(EDR_PRODUCERS),
  event_kind: z.enum(EDR_EVENT_KINDS),
  severity: z.enum(SEVERITIES),
  hostname: text,
  pid: integer,
  ppid: integer,
  uid: integer,
  gid: integer,
  comm: text,
  exe: text.nullable(),
  cmdline: text.nullable(),
  sha256: text.regex(SHA256_HEX_PATTERN).nullable(),
  cgroup_id: text.nullable(),
  container_id: text.nullable(),
  image_digest: text.nullable(),
  k8s_namespace: text.nullable(),
  k8s_pod: text.nullable(),
  target_path: text.nullable(),
  dest_ip: text.nullable(),
  dest_port: integer.nullable(),
  syscall: text.nullable(),
  mitre_techniques: z.array(text),
  attrs: jsonObject,
  raw_digest: text.regex(SHA256_HEX_PATTERN),
});

export const edrEventRecordSchema = edrEventRow.extend({
  hostname: outside,
  comm: outside,
  exe: optionalOutside,
  cmdline: optionalOutside,
  cgroup_id: optionalOutside,
  container_id: optionalOutside,
  image_digest: optionalOutside,
  k8s_namespace: optionalOutside,
  k8s_pod: optionalOutside,
  target_path: optionalOutside,
  attrs: outside,
});
export type EdrEventRecord = z.output<typeof edrEventRecordSchema>;

export function edrEventFromRow(this: void, input: unknown): EdrEventRecord {
  const row = edrEventRow.parse(input);
  return edrEventRecordSchema.parse({
    ...row,
    hostname: untrusted(row.hostname),
    comm: untrusted(row.comm),
    exe: row.exe === null ? null : untrusted(row.exe),
    cmdline: row.cmdline === null ? null : untrusted(row.cmdline),
    cgroup_id: row.cgroup_id === null ? null : untrusted(row.cgroup_id),
    container_id: row.container_id === null ? null : untrusted(row.container_id),
    image_digest: row.image_digest === null ? null : untrusted(row.image_digest),
    k8s_namespace: row.k8s_namespace === null ? null : untrusted(row.k8s_namespace),
    k8s_pod: row.k8s_pod === null ? null : untrusted(row.k8s_pod),
    target_path: row.target_path === null ? null : untrusted(row.target_path),
    attrs: untrustedJson(row.attrs),
  });
}

const edrDetectionRow = z.object({
  id: uuid,
  fingerprint: text,
  rule_id: text,
  sensor_id: uuid.nullable(),
  hostname: text,
  container_id: text.nullable(),
  image_digest: text.nullable(),
  severity: z.enum(SEVERITIES),
  status: z.enum(EDR_DETECTION_STATUSES),
  title: text,
  summary: text,
  mitre_techniques: z.array(text),
  process_chain: jsonArray,
  runtime_evidence: jsonObject,
  event_count: integer,
  linked_finding_id: uuid.nullable(),
  case_id: uuid.nullable(),
  first_seen_at: time,
  last_seen_at: time,
  created_at: time,
  updated_at: time,
  triaged_at: time.nullable(),
  triaged_severity: z.enum(SEVERITIES).nullable(),
});

export const edrDetectionRecordSchema = edrDetectionRow.extend({
  hostname: outside,
  container_id: optionalOutside,
  image_digest: optionalOutside,
  title: outside,
  summary: outside,
  process_chain: outside,
  runtime_evidence: outside,
});
export type EdrDetectionRecord = z.output<typeof edrDetectionRecordSchema>;

export function edrDetectionFromRow(this: void, input: unknown): EdrDetectionRecord {
  const row = edrDetectionRow.parse(input);
  return edrDetectionRecordSchema.parse({
    ...row,
    hostname: untrusted(row.hostname),
    container_id: row.container_id === null ? null : untrusted(row.container_id),
    image_digest: row.image_digest === null ? null : untrusted(row.image_digest),
    title: untrusted(row.title),
    summary: untrusted(row.summary),
    process_chain: untrustedJson(row.process_chain),
    runtime_evidence: untrustedJson(row.runtime_evidence),
  });
}

export const edrRecords = {
  edr_sensors: {
    row: edrSensorRow,
    schema: edrSensorSchema,
    fromRow: edrSensorFromRow,
    untrusted: ['hostname', 'os_kernel', 'labels'],
  },
  edr_events: {
    row: edrEventRow,
    schema: edrEventRecordSchema,
    fromRow: edrEventFromRow,
    untrusted: [
      'hostname',
      'comm',
      'exe',
      'cmdline',
      'cgroup_id',
      'container_id',
      'image_digest',
      'k8s_namespace',
      'k8s_pod',
      'target_path',
      'attrs',
    ],
  },
  edr_detections: {
    row: edrDetectionRow,
    schema: edrDetectionRecordSchema,
    fromRow: edrDetectionFromRow,
    untrusted: [
      'hostname',
      'container_id',
      'image_digest',
      'title',
      'summary',
      'process_chain',
      'runtime_evidence',
    ],
  },
} as const;
