// Deterministic scope matcher for hostnames, explicit host:port (rejecting
// mismatched ports), origin- and scheme-bound path prefixes, IPv4/IPv6 CIDRs,
// and repo-relative file globs using linear segment dynamic programming (zero ReDoS).
//
// Strictly pure string/BigInt logic with zero network or DNS calls.

import { createHash } from 'node:crypto';
import {
  DogfoodValidationError,
  type DogfoodEngagement,
  type ScopeCheckFailureCode,
  type ScopeEntry,
  type ScopeEntryKind,
  type ScopeRefusal,
  assertNoSecretLeak,
  isScopeEntryKind,
  sanitizeRefusalText,
} from './types.js';

const MAX_PATTERN_LENGTH = 512;
const MAX_GLOB_SEGMENTS = 64;
const MAX_SEGMENT_LENGTH = 256;
const MAX_REFUSAL_ENTRIES = 2000;

const IPV4_OCTET_RE = /^(?:0|[1-9][0-9]{0,2})$/;
const IPV6_GROUP_RE = /^[0-9a-fA-F]{1,4}$/;
const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PORT_RE = /^[1-9][0-9]{0,4}$/;

export const HTTP_SCHEME_RE = /^https?:\/\//i;
export const ANY_URI_SCHEME_RE = /^[a-z][a-z0-9+.-]*:/i;

export interface ScopeCheckResult {
  readonly allowed: boolean;
  readonly matchedEntry?: ScopeEntry;
  readonly code?: ScopeCheckFailureCode;
  readonly reason: string;
}

function stableScopeId(kind: ScopeEntryKind, pattern: string): string {
  const digest = createHash('sha256').update(`${kind}:${pattern}`, 'utf8').digest('hex');
  return `scope_${digest.slice(0, 12)}`;
}

function hasControlChars(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 32 || code === 127) return true;
  }
  return false;
}

export function parseIpv4(raw: string): bigint | null {
  const parts = raw.split('.');
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!IPV4_OCTET_RE.test(part)) return null;
    const num = Number.parseInt(part, 10);
    if (!Number.isInteger(num) || num < 0 || num > 255) return null;
    value = (value << 8n) | BigInt(num);
  }
  return value;
}

export function parseIpv6(raw: string): bigint | null {
  if (raw.length === 0 || raw.length > 45 || raw.includes('%')) return null;
  let normalized = raw;
  const lastColon = normalized.lastIndexOf(':');
  // Support IPv4-embedded tail such as ::ffff:192.0.2.1
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes('.')) {
    const v4 = parseIpv4(normalized.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = Number((v4 >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4 & 0xffffn).toString(16);
    normalized = `${normalized.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const doubleColonParts = normalized.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseGroups = (segment: string): number[] | null => {
    if (segment === '') return [];
    const groups = segment.split(':');
    const out: number[] = [];
    for (const g of groups) {
      if (!IPV6_GROUP_RE.test(g)) return null;
      out.push(Number.parseInt(g, 16));
    }
    return out;
  };

  let allGroups: number[];
  if (doubleColonParts.length === 1) {
    const groups = parseGroups(doubleColonParts[0] ?? '');
    if (groups === null || groups.length !== 8) return null;
    allGroups = groups;
  } else {
    const left = parseGroups(doubleColonParts[0] ?? '');
    const right = parseGroups(doubleColonParts[1] ?? '');
    if (left === null || right === null) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    allGroups = [...left, ...new Array<number>(missing).fill(0), ...right];
  }

  if (allGroups.length !== 8) return null;
  let value = 0n;
  for (const g of allGroups) {
    value = (value << 16n) | BigInt(g);
  }
  return value;
}

/**
 * Formats a 128-bit IPv6 integer into canonical RFC 5952 lowercase text.
 */
export function formatIpv6(value: bigint): string {
  const groups: number[] = new Array<number>(8).fill(0);
  for (let i = 7; i >= 0; i -= 1) {
    groups[i] = Number((value >> BigInt((7 - i) * 16)) & 0xffffn);
  }

  let bestStart = -1;
  let bestLen = 0;
  let runStart = -1;
  let runLen = 0;
  for (let i = 0; i < 8; i += 1) {
    if (groups[i] === 0) {
      if (runStart === -1) runStart = i;
      runLen += 1;
      if (runLen > bestLen) {
        bestStart = runStart;
        bestLen = runLen;
      }
    } else {
      runStart = -1;
      runLen = 0;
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

export interface ParsedCidr {
  readonly family: 4 | 6;
  readonly network: bigint;
  readonly prefix: number;
  readonly normalized: string;
}

export function parseCidr(raw: string): ParsedCidr | null {
  const slash = raw.indexOf('/');
  if (slash <= 0 || slash !== raw.lastIndexOf('/')) return null;
  const addrStr = raw.slice(0, slash).trim();
  const prefixStr = raw.slice(slash + 1).trim();
  if (!/^(?:0|[1-9][0-9]{0,2})$/.test(prefixStr)) return null;
  const prefix = Number.parseInt(prefixStr, 10);

  const v4 = parseIpv4(addrStr);
  if (v4 !== null) {
    if (prefix < 0 || prefix > 32) return null;
    const shift = BigInt(32 - prefix);
    const masked = prefix === 0 ? 0n : (v4 >> shift) << shift;
    return { family: 4, network: masked, prefix, normalized: `${addrStr}/${prefix}` };
  }

  const v6 = parseIpv6(addrStr);
  if (v6 !== null) {
    if (prefix < 0 || prefix > 128) return null;
    const shift = BigInt(128 - prefix);
    const masked = prefix === 0 ? 0n : (v6 >> shift) << shift;
    return {
      family: 6,
      network: masked,
      prefix,
      normalized: `${formatIpv6(v6)}/${prefix}`,
    };
  }
  return null;
}

// Prohibited link-local & cloud instance metadata IP ranges (SSRF / IMDS protection).
const PROHIBITED_CIDRS: readonly ParsedCidr[] = Object.freeze(
  [
    parseCidr('169.254.0.0/16'), // IPv4 link-local & AWS/GCP/Azure metadata (169.254.169.254)
    parseCidr('fe80::/10'), // IPv6 link-local
    parseCidr('fd00:ec2::254/128'), // AWS IMDSv2 IPv6 endpoint
    parseCidr('::ffff:169.254.0.0/112'), // IPv4-mapped IPv6 link-local / metadata
  ].filter((c): c is ParsedCidr => c !== null)
);

function cidrsOverlap(a: ParsedCidr, b: ParsedCidr): boolean {
  if (a.family !== b.family) return false;
  const bits = a.family === 4 ? 32 : 128;
  const minPrefix = Math.min(a.prefix, b.prefix);
  if (minPrefix === 0) return true;
  const shift = BigInt(bits - minPrefix);
  return a.network >> shift === b.network >> shift;
}

function isProhibitedScopeIp(ipCandidate: string): boolean {
  const cleaned =
    ipCandidate.startsWith('[') && ipCandidate.endsWith(']')
      ? ipCandidate.slice(1, -1)
      : ipCandidate;
  const v4 = parseIpv4(cleaned);
  if (v4 !== null) {
    const single: ParsedCidr = { family: 4, network: v4, prefix: 32, normalized: `${cleaned}/32` };
    return PROHIBITED_CIDRS.some((blocked) => cidrsOverlap(single, blocked));
  }
  const v6 = parseIpv6(cleaned);
  if (v6 !== null) {
    const single: ParsedCidr = {
      family: 6,
      network: v6,
      prefix: 128,
      normalized: `${formatIpv6(v6)}/128`,
    };
    return PROHIBITED_CIDRS.some((blocked) => cidrsOverlap(single, blocked));
  }
  return false;
}

function assertAllowedScopeCidr(parsed: ParsedCidr, raw: string): void {
  if (parsed.prefix === 0) {
    throw new DogfoodValidationError(
      'INVALID_SCOPE',
      `Refused catch-all /0 CIDR scope '${raw}'. Narrow the network scope to an explicit owned range.`
    );
  }
  for (const blocked of PROHIBITED_CIDRS) {
    if (cidrsOverlap(parsed, blocked)) {
      throw new DogfoodValidationError(
        'INVALID_SCOPE',
        `Refused link-local or cloud metadata CIDR scope '${raw}' (overlaps ${blocked.normalized}).`
      );
    }
  }
}

function assertAllowedScopeHost(normHost: string, raw: string): void {
  if (isProhibitedScopeIp(normHost)) {
    throw new DogfoodValidationError(
      'INVALID_SCOPE',
      `Refused link-local or cloud metadata IP scope '${raw}'.`
    );
  }
}

export function matchCidr(cidrPattern: string, ipCandidate: string): boolean {
  const cidr = parseCidr(cidrPattern);
  if (cidr === null) return false;
  const cleaned =
    ipCandidate.startsWith('[') && ipCandidate.endsWith(']')
      ? ipCandidate.slice(1, -1)
      : ipCandidate;
  if (cidr.family === 4) {
    const addr = parseIpv4(cleaned);
    if (addr === null) return false;
    if (cidr.prefix === 0) return true;
    const shift = BigInt(32 - cidr.prefix);
    return addr >> shift === cidr.network >> shift;
  }
  const addr = parseIpv6(cleaned);
  if (addr === null) return false;
  if (cidr.prefix === 0) return true;
  const shift = BigInt(128 - cidr.prefix);
  return addr >> shift === cidr.network >> shift;
}

export function normalizeHostname(raw: string): string | null {
  const trimmed = raw.trim().toLowerCase().replace(/\.$/, '');
  if (trimmed.length === 0 || trimmed.length > 253) return null;
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1);
    const v6 = parseIpv6(inner);
    return v6 !== null ? `[${formatIpv6(v6)}]` : null;
  }
  if (parseIpv4(trimmed) !== null) return trimmed;
  const bareV6 = parseIpv6(trimmed);
  if (bareV6 !== null) return `[${formatIpv6(bareV6)}]`;

  const wildcard = trimmed.startsWith('*.');
  const domainPart = wildcard ? trimmed.slice(2) : trimmed;
  const labels = domainPart.split('.');
  if (labels.length === 0) return null;
  if (wildcard && labels.length < 2) return null;
  for (const label of labels) {
    if (!HOST_LABEL_RE.test(label)) return null;
  }
  return wildcard ? `*.${domainPart}` : domainPart;
}

export function matchHostnamePattern(pattern: string, candidateHost: string): boolean {
  const normPat = normalizeHostname(pattern);
  const normHost = normalizeHostname(candidateHost);
  if (normPat === null || normHost === null) return false;
  if (normPat.startsWith('*.')) {
    const suffix = normPat.slice(1); // ".example.com"
    if (normHost.startsWith('*.')) return false;
    return normHost.length > suffix.length && normHost.endsWith(suffix);
  }
  return normPat === normHost;
}

interface ParsedHostPort {
  readonly host: string;
  readonly port: number;
  readonly normalized: string;
}

export function parseHostPort(raw: string): ParsedHostPort | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.includes('/') || trimmed.includes(' ')) return null;
  let hostPart: string;
  let portPart: string;
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx <= 1 || trimmed[closeIdx + 1] !== ':') return null;
    hostPart = trimmed.slice(0, closeIdx + 1);
    portPart = trimmed.slice(closeIdx + 2);
  } else {
    const colonIdx = trimmed.lastIndexOf(':');
    if (colonIdx <= 0 || trimmed.indexOf(':') !== colonIdx) return null;
    hostPart = trimmed.slice(0, colonIdx);
    portPart = trimmed.slice(colonIdx + 1);
  }
  if (!PORT_RE.test(portPart)) return null;
  const port = Number.parseInt(portPart, 10);
  if (!Number.isInteger(port) || port < 1 || port > 65535) return null;
  const normHost = normalizeHostname(hostPart);
  if (normHost === null) return null;
  return { host: normHost, port, normalized: `${normHost}:${port}` };
}

function isUnsafeDecodedSegment(value: string): boolean {
  return (
    hasControlChars(value) ||
    value === '.' ||
    value === '..' ||
    value.includes('/') ||
    value.includes('\\') ||
    value.includes('?') ||
    value.includes('#')
  );
}

export function normalizeUrlPath(rawPath: string): string | null {
  if (!rawPath.startsWith('/') || hasControlChars(rawPath)) return null;
  if (rawPath.includes('?') || rawPath.includes('#') || rawPath.includes('\\')) return null;

  const segments = rawPath.split('/');
  for (const seg of segments) {
    if (seg === '..' || seg === '.') return null;
    let decoded: string;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      return null;
    }
    if (isUnsafeDecodedSegment(decoded)) return null;

    // Detect double/nested percent-encoding bypasses (e.g. %252e%252e, %252f, %255c).
    let current = decoded;
    for (let pass = 0; pass < 3; pass += 1) {
      if (!/%[0-9a-fA-F]{2}/.test(current)) break;
      let next: string;
      try {
        next = decodeURIComponent(current);
      } catch {
        return null;
      }
      if (isUnsafeDecodedSegment(next)) return null;
      if (next === current) break;
      current = next;
    }
    if (/%[0-9a-fA-F]{2}/.test(current)) {
      return null;
    }
  }

  return rawPath.replace(/\/+$/, '') || '/';
}

export interface ParsedPathPrefix {
  readonly originProtocol?: 'http:' | 'https:';
  readonly originHost?: string;
  readonly originPort?: number;
  readonly pathPrefix: string;
  readonly normalized: string;
}

export function parsePathPrefixPattern(raw: string): ParsedPathPrefix | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || hasControlChars(trimmed)) return null;
  if (HTTP_SCHEME_RE.test(trimmed)) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
      return null;
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    if (
      parsed.username !== '' ||
      parsed.password !== '' ||
      parsed.search !== '' ||
      parsed.hash !== ''
    ) {
      return null;
    }
    const normHost = normalizeHostname(parsed.hostname);
    if (normHost === null) return null;
    const protocol: 'http:' | 'https:' = parsed.protocol === 'https:' ? 'https:' : 'http:';
    const port =
      parsed.port !== '' ? Number.parseInt(parsed.port, 10) : protocol === 'https:' ? 443 : 80;
    const normPath = normalizeUrlPath(parsed.pathname || '/');
    if (normPath === null) return null;
    return {
      originProtocol: protocol,
      originHost: normHost,
      originPort: port,
      pathPrefix: normPath,
      normalized: `${protocol}//${normHost}:${port}${normPath}`,
    };
  }
  const normPath = normalizeUrlPath(trimmed);
  if (normPath === null) return null;
  return { pathPrefix: normPath, normalized: normPath };
}

export function matchPathPrefix(prefix: string, candidatePath: string): boolean {
  const normPrefix = normalizeUrlPath(prefix);
  const normCandidate = normalizeUrlPath(candidatePath.split('?')[0] ?? '');
  if (normPrefix === null || normCandidate === null) return false;
  if (normPrefix === '/') return true;
  return normCandidate === normPrefix || normCandidate.startsWith(`${normPrefix}/`);
}

export function normalizeRepoRelativePath(raw: string): string | null {
  if (raw.length === 0 || raw.length > MAX_PATTERN_LENGTH || hasControlChars(raw)) return null;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || ANY_URI_SCHEME_RE.test(trimmed)) return null;
  let cleaned = trimmed.replaceAll('\\', '/');
  if (ANY_URI_SCHEME_RE.test(cleaned)) return null;
  while (cleaned.startsWith('./')) {
    cleaned = cleaned.slice(2);
  }
  if (cleaned.length === 0 || cleaned.startsWith('/') || ANY_URI_SCHEME_RE.test(cleaned)) {
    return null;
  }
  const segments = cleaned.split('/').filter((s) => s.length > 0);
  if (segments.length === 0 || segments.length > MAX_GLOB_SEGMENTS) return null;
  for (const seg of segments) {
    if (seg === '.' || seg === '..' || seg.length > MAX_SEGMENT_LENGTH) return null;
  }
  return segments.join('/');
}

/**
 * Linear O(|pattern| * |text|) single-segment wildcard matcher supporting `*`
 * and `?` with zero regular expressions and zero backtracking.
 */
function matchSegmentGlob(patternSeg: string, textSeg: string): boolean {
  const pLen = patternSeg.length;
  const tLen = textSeg.length;
  let prev = new Array<boolean>(tLen + 1).fill(false);
  let curr = new Array<boolean>(tLen + 1).fill(false);
  prev[0] = true;

  for (let i = 1; i <= pLen; i += 1) {
    const ch = patternSeg[i - 1];
    curr.fill(false);
    if (ch === '*') {
      curr[0] = prev[0] === true;
      for (let j = 1; j <= tLen; j += 1) {
        curr[j] = prev[j] === true || curr[j - 1] === true;
      }
    } else {
      for (let j = 1; j <= tLen; j += 1) {
        if (prev[j - 1] === true && (ch === '?' || ch === textSeg[j - 1])) {
          curr[j] = true;
        }
      }
    }
    const swap = prev;
    prev = curr;
    curr = swap;
  }
  return prev[tLen] === true;
}

/**
 * Linear segment DP matcher for repo-relative file globs (`**`, `*`, `?`).
 * Guaranteed polynomial O(P * T) time with zero ReDoS risk.
 */
export function matchFileGlob(pattern: string, candidatePath: string): boolean {
  const normPat = normalizeRepoRelativePath(pattern);
  const normCand = normalizeRepoRelativePath(candidatePath);
  if (normPat === null || normCand === null) return false;

  const pSegs = normPat.split('/');
  const cSegs = normCand.split('/');
  const pLen = pSegs.length;
  const cLen = cSegs.length;

  let prev = new Array<boolean>(cLen + 1).fill(false);
  let curr = new Array<boolean>(cLen + 1).fill(false);
  prev[0] = true;

  for (let i = 1; i <= pLen; i += 1) {
    const pSeg = pSegs[i - 1] ?? '';
    curr.fill(false);
    if (pSeg === '**') {
      curr[0] = prev[0] === true;
      for (let j = 1; j <= cLen; j += 1) {
        curr[j] = prev[j] === true || curr[j - 1] === true;
      }
    } else {
      for (let j = 1; j <= cLen; j += 1) {
        if (prev[j - 1] === true && matchSegmentGlob(pSeg, cSegs[j - 1] ?? '')) {
          curr[j] = true;
        }
      }
    }
    const swap = prev;
    prev = curr;
    curr = swap;
  }
  return prev[cLen] === true;
}

export function createScopeEntry(
  rawPattern: string,
  options: { kind?: ScopeEntryKind; note?: string; now?: string } = {}
): ScopeEntry {
  const trimmed = rawPattern.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_PATTERN_LENGTH || hasControlChars(trimmed)) {
    throw new DogfoodValidationError(
      'INVALID_SCOPE',
      'Scope pattern must be a non-empty single-line string up to 512 characters.'
    );
  }
  assertNoSecretLeak(trimmed, 'scope.pattern');
  assertNoSecretLeak(options.note, 'scope.note');

  let kind: ScopeEntryKind;
  if (options.kind !== undefined) {
    if (!isScopeEntryKind(options.kind)) {
      throw new DogfoodValidationError(
        'INVALID_SCOPE',
        `Unsupported scope kind: ${String(options.kind)}`
      );
    }
    kind = options.kind;
  } else if (parseCidr(trimmed) !== null) {
    kind = 'cidr';
  } else if (HTTP_SCHEME_RE.test(trimmed) || trimmed.startsWith('/')) {
    kind = 'path-prefix';
  } else if (parseHostPort(trimmed) !== null) {
    kind = 'host-port';
  } else if (parseIpv4(trimmed) !== null || parseIpv6(trimmed) !== null) {
    kind = 'host';
  } else if (ANY_URI_SCHEME_RE.test(trimmed)) {
    throw new DogfoodValidationError(
      'INVALID_SCOPE',
      `Unsupported URI scheme in scope pattern: ${sanitizeRefusalText(trimmed, 120)}`
    );
  } else if (
    trimmed.includes('/') ||
    trimmed.includes('**') ||
    trimmed.includes('?') ||
    (trimmed.includes('*') && !trimmed.startsWith('*.'))
  ) {
    kind = 'glob';
  } else {
    kind = 'host';
  }

  let normalized: string;
  switch (kind) {
    case 'cidr': {
      const parsed = parseCidr(trimmed);
      if (parsed === null) {
        throw new DogfoodValidationError(
          'INVALID_SCOPE',
          `Invalid IPv4/IPv6 CIDR scope: ${trimmed}`
        );
      }
      assertAllowedScopeCidr(parsed, trimmed);
      normalized = parsed.normalized;
      break;
    }
    case 'host-port': {
      const parsed = parseHostPort(trimmed);
      if (parsed === null) {
        throw new DogfoodValidationError('INVALID_SCOPE', `Invalid host:port scope: ${trimmed}`);
      }
      assertAllowedScopeHost(parsed.host, trimmed);
      normalized = parsed.normalized;
      break;
    }
    case 'host': {
      const normHost = normalizeHostname(trimmed);
      if (normHost === null) {
        throw new DogfoodValidationError('INVALID_SCOPE', `Invalid hostname scope: ${trimmed}`);
      }
      assertAllowedScopeHost(normHost, trimmed);
      normalized = normHost;
      break;
    }
    case 'path-prefix': {
      const parsed = parsePathPrefixPattern(trimmed);
      if (parsed === null) {
        throw new DogfoodValidationError(
          'INVALID_SCOPE',
          `Invalid path-prefix scope (use /prefix or https://host[:port]/prefix without traversal or query): ${trimmed}`
        );
      }
      if (parsed.originHost !== undefined) {
        assertAllowedScopeHost(parsed.originHost, trimmed);
      }
      normalized = parsed.normalized;
      break;
    }
    case 'glob': {
      const normGlob = normalizeRepoRelativePath(trimmed);
      if (normGlob === null) {
        throw new DogfoodValidationError(
          'INVALID_SCOPE',
          `Invalid repo-relative file glob (no absolute paths, URI schemes, or '..' traversal): ${trimmed}`
        );
      }
      normalized = normGlob;
      break;
    }
  }

  const entry: ScopeEntry = {
    id: stableScopeId(kind, normalized),
    kind,
    pattern: normalized,
    addedAt: options.now ?? new Date().toISOString(),
  };
  if (options.note !== undefined && options.note.trim().length > 0) {
    entry.note = options.note.trim();
  }
  return entry;
}

export function matchNetworkEndpoint(
  host: string,
  port: number | undefined,
  path: string | undefined,
  scope: readonly ScopeEntry[],
  protocol?: 'http:' | 'https:'
): ScopeCheckResult {
  const normHost = normalizeHostname(host);
  if (normHost === null) {
    return {
      allowed: false,
      code: 'INVALID_TARGET',
      reason: `Invalid target host: ${sanitizeRefusalText(host, 120)}`,
    };
  }
  let normPath: string | undefined;
  if (path !== undefined) {
    const validatedPath = normalizeUrlPath(path.split('?')[0] ?? '');
    if (validatedPath === null) {
      return {
        allowed: false,
        code: 'INVALID_PATH',
        reason: 'Target path contains invalid encoding or path traversal segments.',
      };
    }
    normPath = validatedPath;
  }

  const bareIp =
    normHost.startsWith('[') && normHost.endsWith(']') ? normHost.slice(1, -1) : normHost;
  const isIp = parseIpv4(bareIp) !== null || parseIpv6(bareIp) !== null;

  let protocolMismatchFound = false;
  let portMismatchFound = false;
  let pathMismatchFound = false;

  // Pass 1: Prioritize origin-bound path-prefix rules BEFORE bare host/host-port/cidr rules
  // so specific origin-bound paths are never shadowed by broader host + bare path-prefix rules.
  for (const entry of scope) {
    if (entry.kind !== 'path-prefix') continue;
    const parsed = parsePathPrefixPattern(entry.pattern);
    if (parsed === null || parsed.originHost === undefined) continue;
    if (!matchHostnamePattern(parsed.originHost, normHost)) continue;
    if (
      protocol !== undefined &&
      parsed.originProtocol !== undefined &&
      parsed.originProtocol !== protocol
    ) {
      protocolMismatchFound = true;
      continue;
    }
    if (port === undefined || parsed.originPort !== port) {
      portMismatchFound = true;
      continue;
    }
    if (normPath !== undefined && matchPathPrefix(parsed.pathPrefix, normPath)) {
      return {
        allowed: true,
        matchedEntry: entry,
        reason: `Matched ${entry.kind} ${entry.pattern}`,
      };
    }
    pathMismatchFound = true;
  }

  // Pass 2: Evaluate host-port, host, and CIDR rules.
  let matchedNetworkEntry: ScopeEntry | undefined;
  for (const entry of scope) {
    if (entry.kind === 'host-port') {
      const hp = parseHostPort(entry.pattern);
      if (hp !== null && matchHostnamePattern(hp.host, normHost)) {
        if (port !== undefined && hp.port === port) {
          matchedNetworkEntry = entry;
          break;
        }
        portMismatchFound = true;
      }
      continue;
    }
    if (entry.kind === 'host') {
      if (matchHostnamePattern(entry.pattern, normHost)) {
        matchedNetworkEntry = entry;
        break;
      }
      continue;
    }
    if (entry.kind === 'cidr' && isIp) {
      if (matchCidr(entry.pattern, bareIp)) {
        matchedNetworkEntry = entry;
        break;
      }
    }
  }

  if (matchedNetworkEntry !== undefined) {
    // If bare path-prefix scopes also exist and target carries a path, enforce path-prefix match too.
    const barePrefixes = scope.filter((e) => e.kind === 'path-prefix' && e.pattern.startsWith('/'));
    if (normPath !== undefined && barePrefixes.length > 0) {
      const pathMatch = barePrefixes.find((e) => matchPathPrefix(e.pattern, normPath));
      if (pathMatch === undefined) {
        return {
          allowed: false,
          code: 'PATH_OUT_OF_SCOPE',
          reason: `Path '${sanitizeRefusalText(normPath, 160)}' does not match any configured path-prefix scope.`,
        };
      }
    }
    return {
      allowed: true,
      matchedEntry: matchedNetworkEntry,
      reason: `Matched ${matchedNetworkEntry.kind} ${matchedNetworkEntry.pattern}`,
    };
  }

  if (pathMismatchFound) {
    return {
      allowed: false,
      code: 'PATH_OUT_OF_SCOPE',
      reason: `Path '${sanitizeRefusalText(normPath ?? '/', 160)}' on '${normHost}:${port ?? 'default'}' is outside scoped path prefixes.`,
    };
  }
  if (portMismatchFound) {
    return {
      allowed: false,
      code: 'PORT_MISMATCH',
      reason: `Port mismatch for host '${normHost}' (target port: ${port ?? 'unspecified'}).`,
    };
  }
  if (protocolMismatchFound) {
    return {
      allowed: false,
      code: 'PROTOCOL_MISMATCH',
      reason: `Protocol mismatch for host '${normHost}' (target protocol: ${protocol ?? 'unspecified'}).`,
    };
  }
  return {
    allowed: false,
    code: 'HOST_OUT_OF_SCOPE',
    reason: `Target host '${normHost}${port !== undefined ? `:${port}` : ''}' is outside configured scope.`,
  };
}

export function checkFileInScope(filePath: string, scope: readonly ScopeEntry[]): ScopeCheckResult {
  const norm = normalizeRepoRelativePath(filePath);
  if (norm === null) {
    return {
      allowed: false,
      code: 'INVALID_TARGET',
      reason: `Invalid repo-relative file path: ${sanitizeRefusalText(filePath, 160)}`,
    };
  }
  const globEntries = scope.filter((e) => e.kind === 'glob');
  if (globEntries.length === 0) {
    return {
      allowed: false,
      code: 'NO_GLOB_SCOPE',
      reason: 'No file glob scope rules configured.',
    };
  }
  for (const entry of globEntries) {
    if (matchFileGlob(entry.pattern, norm)) {
      return { allowed: true, matchedEntry: entry, reason: `Matched glob ${entry.pattern}` };
    }
  }
  return {
    allowed: false,
    code: 'FILE_OUT_OF_SCOPE',
    reason: `File '${sanitizeRefusalText(norm, 160)}' does not match any configured scope glob.`,
  };
}

export function checkUrlInScope(rawUrl: string, scope: readonly ScopeEntry[]): ScopeCheckResult {
  if (scope.length === 0) {
    return {
      allowed: false,
      code: 'EMPTY_SCOPE',
      reason: 'Scope is empty; add at least one scope rule first.',
    };
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return {
      allowed: false,
      code: 'INVALID_TARGET',
      reason: `Invalid URL target: ${sanitizeRefusalText(rawUrl, 160)}`,
    };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return {
      allowed: false,
      code: 'UNSUPPORTED_SCHEME',
      reason: `Unsupported URL scheme '${parsed.protocol}'.`,
    };
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return {
      allowed: false,
      code: 'EMBEDDED_CREDENTIALS',
      reason: 'URL targets must not contain embedded credentials.',
    };
  }
  const normPath = normalizeUrlPath(parsed.pathname || '/');
  if (normPath === null) {
    return {
      allowed: false,
      code: 'INVALID_PATH',
      reason: 'URL path contains invalid encoding or path traversal segments.',
    };
  }
  const protocol: 'http:' | 'https:' = parsed.protocol === 'https:' ? 'https:' : 'http:';
  const port =
    parsed.port !== '' ? Number.parseInt(parsed.port, 10) : protocol === 'https:' ? 443 : 80;
  return matchNetworkEndpoint(parsed.hostname, port, normPath, scope, protocol);
}

export function checkTargetInScope(target: string, scope: readonly ScopeEntry[]): ScopeCheckResult {
  const trimmed = target.trim();
  if (trimmed.length === 0 || hasControlChars(trimmed)) {
    return {
      allowed: false,
      code: 'INVALID_TARGET',
      reason: 'Target must be a non-empty single-line string.',
    };
  }
  if (scope.length === 0) {
    return {
      allowed: false,
      code: 'EMPTY_SCOPE',
      reason: 'Scope is empty; add at least one scope rule first.',
    };
  }

  if (HTTP_SCHEME_RE.test(trimmed)) {
    return checkUrlInScope(trimmed, scope);
  }

  if (trimmed.startsWith('/')) {
    const normPath = normalizeUrlPath(trimmed.split('?')[0] ?? '');
    if (normPath === null) {
      return {
        allowed: false,
        code: 'INVALID_PATH',
        reason: 'Target path contains invalid encoding or path traversal segments.',
      };
    }
    const prefixEntries = scope.filter(
      (e) => e.kind === 'path-prefix' && e.pattern.startsWith('/')
    );
    if (prefixEntries.length === 0) {
      return {
        allowed: false,
        code: 'PATH_OUT_OF_SCOPE',
        reason: `No bare path-prefix scope matches '${sanitizeRefusalText(normPath, 160)}'.`,
      };
    }
    for (const entry of prefixEntries) {
      if (matchPathPrefix(entry.pattern, normPath)) {
        return {
          allowed: true,
          matchedEntry: entry,
          reason: `Matched path-prefix ${entry.pattern}`,
        };
      }
    }
    return {
      allowed: false,
      code: 'PATH_OUT_OF_SCOPE',
      reason: `Path '${sanitizeRefusalText(normPath, 160)}' is outside configured path-prefix scopes.`,
    };
  }

  const hostPort = parseHostPort(trimmed);
  if (hostPort !== null) {
    return matchNetworkEndpoint(hostPort.host, hostPort.port, undefined, scope);
  }

  if (parseIpv4(trimmed) !== null || parseIpv6(trimmed) !== null) {
    return matchNetworkEndpoint(trimmed, undefined, undefined, scope);
  }

  // Reject any non-HTTP URI scheme (e.g. file://, ftp://, data:, javascript:) so it can never
  // fall through to repo-relative file glob matching.
  if (ANY_URI_SCHEME_RE.test(trimmed)) {
    const scheme = trimmed.slice(0, trimmed.indexOf(':') + 1).toLowerCase();
    return {
      allowed: false,
      code: 'UNSUPPORTED_SCHEME',
      reason: `Unsupported URL scheme '${scheme}'.`,
    };
  }

  // Distinguish repo-relative file paths (contain '/' or match configured globs) from bare hostnames.
  if (trimmed.includes('/')) {
    return checkFileInScope(trimmed, scope);
  }

  const globEntries = scope.filter((e) => e.kind === 'glob');
  if (globEntries.length > 0) {
    const fileRes = checkFileInScope(trimmed, scope);
    if (fileRes.allowed) return fileRes;
  }

  const normHost = normalizeHostname(trimmed);
  if (normHost !== null) {
    return matchNetworkEndpoint(normHost, undefined, undefined, scope);
  }

  return checkFileInScope(trimmed, scope);
}

export function hasFileGlobScopes(scope: readonly ScopeEntry[]): boolean {
  return scope.some((e) => e.kind === 'glob');
}

export function hasNetworkScopes(scope: readonly ScopeEntry[]): boolean {
  return scope.some(
    (e) =>
      e.kind === 'host' ||
      e.kind === 'host-port' ||
      e.kind === 'cidr' ||
      (e.kind === 'path-prefix' && !e.pattern.startsWith('/'))
  );
}

export function hasBarePathPrefixScopes(scope: readonly ScopeEntry[]): boolean {
  return scope.some((e) => e.kind === 'path-prefix' && e.pattern.startsWith('/'));
}

export function recordScopeRefusal(
  engagement: DogfoodEngagement,
  refusal: Omit<ScopeRefusal, 'timestamp' | 'count'> & { timestamp?: string; count?: number }
): ScopeRefusal {
  const ts = refusal.timestamp ?? new Date().toISOString();
  const inc = refusal.count ?? 1;
  const safeSource = sanitizeRefusalText(refusal.source, 120) || 'unknown';
  const safeTarget = sanitizeRefusalText(refusal.target, 512) || '[REDACTED]';
  const safeReason = sanitizeRefusalText(refusal.reason, 512) || 'Outside configured scope';

  assertNoSecretLeak(safeSource, 'scopeRefusal.source');
  assertNoSecretLeak(safeTarget, 'scopeRefusal.target');
  assertNoSecretLeak(safeReason, 'scopeRefusal.reason');

  const existing = engagement.scopeRefusals.find(
    (item) => item.source === safeSource && item.target === safeTarget && item.reason === safeReason
  );
  if (existing !== undefined) {
    existing.count += inc;
    existing.timestamp = ts;
    engagement.updatedAt = ts;
    return existing;
  }
  const entry: ScopeRefusal = {
    timestamp: ts,
    source: safeSource,
    target: safeTarget,
    reason: safeReason,
    count: inc,
  };
  if (engagement.scopeRefusals.length < MAX_REFUSAL_ENTRIES) {
    engagement.scopeRefusals.push(entry);
  } else {
    const overflow = engagement.scopeRefusals[MAX_REFUSAL_ENTRIES - 1];
    if (overflow !== undefined) {
      overflow.count += inc;
      overflow.timestamp = ts;
    }
  }
  engagement.updatedAt = ts;
  return entry;
}

export function appendScopeRefusals(
  engagement: DogfoodEngagement,
  refusals: readonly ScopeRefusal[]
): void {
  for (const r of refusals) {
    recordScopeRefusal(engagement, r);
  }
}
