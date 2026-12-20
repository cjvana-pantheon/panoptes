// Deterministic scope matcher for hostnames, explicit host:port (rejecting
// mismatched ports), path prefixes, IPv4/IPv6 CIDRs, and repo-relative file
// globs using linear segment dynamic programming (zero ReDoS).
//
// Strictly pure string/BigInt logic with zero network or DNS calls.

import { createHash } from 'node:crypto';
import {
  DogfoodValidationError,
  type DogfoodEngagement,
  type ScopeEntry,
  type ScopeEntryKind,
  type ScopeRefusal,
  isScopeEntryKind,
} from './types.js';

const MAX_PATTERN_LENGTH = 512;
const MAX_GLOB_SEGMENTS = 64;
const MAX_SEGMENT_LENGTH = 256;
const MAX_REFUSAL_ENTRIES = 2000;

const IPV4_OCTET_RE = /^(?:0|[1-9][0-9]{0,2})$/;
const IPV6_GROUP_RE = /^[0-9a-fA-F]{1,4}$/;
const HOST_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PORT_RE = /^[1-9][0-9]{0,4}$/;

export interface ScopeCheckResult {
  readonly allowed: boolean;
  readonly matchedEntry?: ScopeEntry;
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
      normalized: `${addrStr.toLowerCase()}/${prefix}`,
    };
  }
  return null;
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

function normalizeHostname(raw: string): string | null {
  const trimmed = raw.trim().toLowerCase().replace(/\.$/, '');
  if (trimmed.length === 0 || trimmed.length > 253) return null;
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1);
    return parseIpv6(inner) !== null ? `[${inner}]` : null;
  }
  if (parseIpv4(trimmed) !== null) return trimmed;
  if (parseIpv6(trimmed) !== null) return `[${trimmed}]`;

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

function normalizeUrlPath(rawPath: string): string | null {
  if (!rawPath.startsWith('/') || hasControlChars(rawPath)) return null;
  if (rawPath.includes('?') || rawPath.includes('#')) return null;
  const segments = rawPath.split('/');
  for (const seg of segments) {
    if (seg === '..' || seg === '.') return null;
  }
  if (rawPath.length > 1 && rawPath.endsWith('/')) {
    return rawPath.replace(/\/+$/, '');
  }
  return rawPath;
}

interface ParsedPathPrefix {
  readonly originHost?: string;
  readonly originPort?: number;
  readonly pathPrefix: string;
  readonly normalized: string;
}

function parsePathPrefixPattern(raw: string): ParsedPathPrefix | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || hasControlChars(trimmed)) return null;
  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    let parsed: URL;
    try {
      parsed = new URL(trimmed);
    } catch {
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
    const port =
      parsed.port !== ''
        ? Number.parseInt(parsed.port, 10)
        : parsed.protocol === 'https:'
          ? 443
          : 80;
    const normPath = normalizeUrlPath(parsed.pathname || '/');
    if (normPath === null) return null;
    return {
      originHost: normHost,
      originPort: port,
      pathPrefix: normPath,
      normalized: `${parsed.protocol}//${normHost}:${port}${normPath}`,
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
  let cleaned = raw.trim().replaceAll('\\', '/');
  while (cleaned.startsWith('./')) {
    cleaned = cleaned.slice(2);
  }
  if (cleaned.length === 0 || cleaned.startsWith('/')) return null;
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
  } else if (
    trimmed.startsWith('http://') ||
    trimmed.startsWith('https://') ||
    trimmed.startsWith('/')
  ) {
    kind = 'path-prefix';
  } else if (parseHostPort(trimmed) !== null) {
    kind = 'host-port';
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
      normalized = parsed.normalized;
      break;
    }
    case 'host-port': {
      const parsed = parseHostPort(trimmed);
      if (parsed === null) {
        throw new DogfoodValidationError('INVALID_SCOPE', `Invalid host:port scope: ${trimmed}`);
      }
      normalized = parsed.normalized;
      break;
    }
    case 'host': {
      const normHost = normalizeHostname(trimmed);
      if (normHost === null) {
        throw new DogfoodValidationError('INVALID_SCOPE', `Invalid hostname scope: ${trimmed}`);
      }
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
      normalized = parsed.normalized;
      break;
    }
    case 'glob': {
      const normGlob = normalizeRepoRelativePath(trimmed);
      if (normGlob === null) {
        throw new DogfoodValidationError(
          'INVALID_SCOPE',
          `Invalid repo-relative file glob (no absolute paths or '..' traversal): ${trimmed}`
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

function matchNetworkEndpoint(
  host: string,
  port: number | undefined,
  path: string | undefined,
  scope: readonly ScopeEntry[]
): ScopeCheckResult {
  const normHost = normalizeHostname(host);
  if (normHost === null) {
    return { allowed: false, reason: `Invalid target host: ${host}` };
  }
  const bareIp =
    normHost.startsWith('[') && normHost.endsWith(']') ? normHost.slice(1, -1) : normHost;
  const isIp = parseIpv4(bareIp) !== null || parseIpv6(bareIp) !== null;

  let portMismatchFound = false;
  let pathMismatchFound = false;
  let matchedNetworkEntry: ScopeEntry | undefined;

  for (const entry of scope) {
    if (entry.kind === 'path-prefix') {
      const parsed = parsePathPrefixPattern(entry.pattern);
      if (parsed !== null && parsed.originHost !== undefined) {
        if (matchHostnamePattern(parsed.originHost, normHost)) {
          if (port === undefined || parsed.originPort !== port) {
            portMismatchFound = true;
            continue;
          }
          if (path !== undefined && matchPathPrefix(parsed.pathPrefix, path)) {
            return {
              allowed: true,
              matchedEntry: entry,
              reason: `Matched ${entry.kind} ${entry.pattern}`,
            };
          }
          pathMismatchFound = true;
        }
      }
      continue;
    }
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
    if (path !== undefined && barePrefixes.length > 0) {
      const pathMatch = barePrefixes.find((e) => matchPathPrefix(e.pattern, path));
      if (pathMatch === undefined) {
        return {
          allowed: false,
          reason: `Path '${path}' does not match any configured path-prefix scope.`,
        };
      }
    }
    return {
      allowed: true,
      matchedEntry: matchedNetworkEntry,
      reason: `Matched ${matchedNetworkEntry.kind} ${matchedNetworkEntry.pattern}`,
    };
  }

  if (portMismatchFound) {
    return {
      allowed: false,
      reason: `Port mismatch for host '${normHost}' (target port: ${port ?? 'unspecified'}).`,
    };
  }
  if (pathMismatchFound) {
    return {
      allowed: false,
      reason: `Path '${path ?? '/'}' on '${normHost}:${port ?? 'default'}' is outside scoped path prefixes.`,
    };
  }
  return {
    allowed: false,
    reason: `Target host '${normHost}${port !== undefined ? `:${port}` : ''}' is outside configured scope.`,
  };
}

export function checkFileInScope(filePath: string, scope: readonly ScopeEntry[]): ScopeCheckResult {
  const norm = normalizeRepoRelativePath(filePath);
  if (norm === null) {
    return { allowed: false, reason: `Invalid repo-relative file path: ${filePath}` };
  }
  const globEntries = scope.filter((e) => e.kind === 'glob');
  if (globEntries.length === 0) {
    return { allowed: false, reason: 'No file glob scope rules configured.' };
  }
  for (const entry of globEntries) {
    if (matchFileGlob(entry.pattern, norm)) {
      return { allowed: true, matchedEntry: entry, reason: `Matched glob ${entry.pattern}` };
    }
  }
  return { allowed: false, reason: `File '${norm}' does not match any configured scope glob.` };
}

export function checkUrlInScope(rawUrl: string, scope: readonly ScopeEntry[]): ScopeCheckResult {
  if (scope.length === 0) {
    return { allowed: false, reason: 'Scope is empty; add at least one scope rule first.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: `Invalid URL target: ${rawUrl}` };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { allowed: false, reason: `Unsupported URL scheme '${parsed.protocol}'.` };
  }
  if (parsed.username !== '' || parsed.password !== '') {
    return { allowed: false, reason: 'URL targets must not contain embedded credentials.' };
  }
  const port =
    parsed.port !== '' ? Number.parseInt(parsed.port, 10) : parsed.protocol === 'https:' ? 443 : 80;
  return matchNetworkEndpoint(parsed.hostname, port, parsed.pathname || '/', scope);
}

export function checkTargetInScope(target: string, scope: readonly ScopeEntry[]): ScopeCheckResult {
  const trimmed = target.trim();
  if (trimmed.length === 0 || hasControlChars(trimmed)) {
    return { allowed: false, reason: 'Target must be a non-empty single-line string.' };
  }
  if (scope.length === 0) {
    return { allowed: false, reason: 'Scope is empty; add at least one scope rule first.' };
  }

  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    return checkUrlInScope(trimmed, scope);
  }

  if (trimmed.startsWith('/')) {
    const prefixEntries = scope.filter(
      (e) => e.kind === 'path-prefix' && e.pattern.startsWith('/')
    );
    if (prefixEntries.length === 0) {
      return { allowed: false, reason: `No bare path-prefix scope matches '${trimmed}'.` };
    }
    for (const entry of prefixEntries) {
      if (matchPathPrefix(entry.pattern, trimmed)) {
        return {
          allowed: true,
          matchedEntry: entry,
          reason: `Matched path-prefix ${entry.pattern}`,
        };
      }
    }
    return {
      allowed: false,
      reason: `Path '${trimmed}' is outside configured path-prefix scopes.`,
    };
  }

  const hostPort = parseHostPort(trimmed);
  if (hostPort !== null) {
    return matchNetworkEndpoint(hostPort.host, hostPort.port, undefined, scope);
  }

  if (parseIpv4(trimmed) !== null || parseIpv6(trimmed) !== null) {
    return matchNetworkEndpoint(trimmed, undefined, undefined, scope);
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
  const existing = engagement.scopeRefusals.find(
    (item) =>
      item.source === refusal.source &&
      item.target === refusal.target &&
      item.reason === refusal.reason
  );
  if (existing !== undefined) {
    existing.count += inc;
    existing.timestamp = ts;
    engagement.updatedAt = ts;
    return existing;
  }
  const entry: ScopeRefusal = {
    timestamp: ts,
    source: refusal.source,
    target: refusal.target,
    reason: refusal.reason,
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
