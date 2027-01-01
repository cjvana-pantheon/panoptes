// High-Volume Multi-Format SIEM parser (zero-ReDoS linear-time), declarative Sigma-style
// streaming correlation engine, O(1)/CIDR IOC matcher, WAF mitigation live-effectiveness
// analyzer, cross-layer attack-story correlator, behavioral ML window adapter, and DB records.
// Zero database, filesystem, or network side effects. Pure ASCII. Zero ReDoS.

import { z } from 'zod';
import {
  EDR_WAF_DISCLAIMER,
  ipMatchesCidr,
  normalizeIpAddress,
  parseCidr,
  parseIpv4ToUint32,
  parseIpv6ToBigInt,
  parseTimestampIso,
  scrubTelemetrySecrets,
  sha256LengthPrefixed,
  stripControlChars,
  type EdrDetection,
  type EdrEventInput,
  type ParsedCidr,
  type RuntimeCorrelatableFinding,
} from './edr.js';
import { ACTOR_KINDS, SEVERITIES, type Severity } from './enums.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const SIEM_SOURCE_TYPES = [
  'ocsf',
  'cef',
  'syslog',
  'cloud_audit',
  'waf_http',
  'k8s_audit',
  'dns_query',
  'scm_audit',
  'network_flow',
  'vault_audit',
  'ebpf_edr',
  'app_activity',
  'custom',
] as const;
export type SiemSourceType = (typeof SIEM_SOURCE_TYPES)[number];

export const SIEM_PARSER_FORMATS = [
  'ocsf',
  'cef',
  'syslog',
  'cloud_audit',
  'waf_http',
  'k8s_audit',
  'dns_query',
  'scm_audit',
  'network_flow',
  'vault_audit',
] as const;
export type SiemParserFormat = (typeof SIEM_PARSER_FORMATS)[number];

export const SIEM_OUTCOMES = [
  'success',
  'failure',
  'denied',
  'blocked',
  'logged',
  'unknown',
] as const;
export type SiemOutcome = (typeof SIEM_OUTCOMES)[number];

export const SIEM_WAF_ACTIONS = [
  'log',
  'count',
  'challenge',
  'block',
  'allow',
  'rate_limit',
] as const;
export type SiemWafAction = (typeof SIEM_WAF_ACTIONS)[number];

export const SIEM_IOC_TYPES = ['ip', 'cidr', 'domain', 'sha256', 'user_agent', 'ja3'] as const;
export type SiemIocType = (typeof SIEM_IOC_TYPES)[number];

export const SIEM_MAX_LINE_BYTES = 65_536;
export const SIEM_MAX_BATCH_LINES = 10_000;
export const SIEM_MAX_BATCH_BYTES = 10 * 1024 * 1024;
export const SIEM_MAX_TAGS = 32;
export const SIEM_MAX_INDICATORS = 32;

const SHA256_HEX_PATTERN = /^[0-9a-f]{64}$/;
const JA3_HEX_PATTERN = /^[0-9a-f]{32}$/;
const SEQUENCE_PATTERN = /^[0-9]+$/;
const COUNTRY_PATTERN = /^[A-Z]{2}$/;
const RULE_KEY_PATTERN = /^[a-z][a-z0-9_:-]{1,99}$/;
const ATTR_KEY_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/;
const FORBIDDEN_PROTO_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

// ---------------------------------------------------------------------------
// 1. Canonical Normalized SIEM Event Schema
// ---------------------------------------------------------------------------

export const siemEventInputSchema = z.object({
  observed_at: z.string().refine((v) => !Number.isNaN(Date.parse(v)), 'Invalid ISO timestamp.'),
  source_type: z.enum(SIEM_SOURCE_TYPES),
  source_name: z.string().min(1).max(120),
  category: z.string().min(1).max(80),
  action: z.string().min(1).max(120),
  outcome: z.enum(SIEM_OUTCOMES).default('unknown'),
  severity: z.enum(SEVERITIES).default('info'),
  host: z.string().max(255).optional(),
  actor: z.string().max(300).optional(),
  target: z.string().max(500).optional(),
  src_ip: z
    .string()
    .max(64)
    .refine((v) => normalizeIpAddress(v) !== null, 'Invalid src_ip.')
    .optional(),
  dest_ip: z
    .string()
    .max(64)
    .refine((v) => normalizeIpAddress(v) !== null, 'Invalid dest_ip.')
    .optional(),
  src_country: z.string().regex(COUNTRY_PATTERN).optional(),
  http_method: z.string().max(16).optional(),
  http_path: z.string().max(1024).optional(),
  http_status: z.int().min(100).max(599).optional(),
  waf_action: z.enum(SIEM_WAF_ACTIONS).optional(),
  waf_rule_id: z.string().max(200).optional(),
  user_agent: z.string().max(512).optional(),
  message: z.string().max(2000).optional(),
  tags: z.array(z.string().min(1).max(64)).max(SIEM_MAX_TAGS).default([]),
  indicators: z.array(z.string().min(1).max(256)).max(SIEM_MAX_INDICATORS).default([]),
  mitre_techniques: z.array(z.string().min(1).max(32)).max(24).default([]),
  attrs: z.record(z.string().max(64), z.unknown()).default({}),
  raw_digest: z.string().regex(SHA256_HEX_PATTERN),
});

export type NormalizedSiemEvent = z.output<typeof siemEventInputSchema>;

// ---------------------------------------------------------------------------
// 2. Shared Linear-Time Parser Helpers (Zero ReDoS)
// ---------------------------------------------------------------------------

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function cleanText(value: unknown, maxLen: number): string | undefined {
  if (typeof value !== 'string') return undefined;
  const cleaned = stripControlChars(value, maxLen);
  return cleaned.length > 0 ? cleaned : undefined;
}

const SIEM_MAX_JSON_INSPECT_DEPTH = 32;
const SIEM_MAX_JSON_INSPECT_NODES = 1024;

interface BoundedJsonInspectionOk {
  readonly ok: true;
  readonly hasPrincipalWildcard: boolean;
  readonly matchedSubstrings: Set<string>;
}

interface BoundedJsonInspectionErr {
  readonly ok: false;
  readonly reason: string;
}

/**
 * Bounded iterative stack-based JSON inspector (zero recursion, hard depth & node caps).
 * Prevents stack overflow / DoS on deeply nested untrusted audit payloads.
 */
function inspectBoundedJsonValue(
  root: unknown,
  label: string,
  substrings: readonly string[],
  checkPrincipalWildcard: boolean,
  maxDepth: number = SIEM_MAX_JSON_INSPECT_DEPTH,
  maxNodes: number = SIEM_MAX_JSON_INSPECT_NODES
): BoundedJsonInspectionOk | BoundedJsonInspectionErr {
  const matchedSubstrings = new Set<string>();
  let hasPrincipalWildcard = false;
  let visitedNodes = 0;

  const stack: [unknown, number, string][] = [[root, 0, '']];
  while (stack.length > 0) {
    const entry = stack.pop();
    if (!entry) break;
    const [val, depth, parentKeyLower] = entry;
    if (depth > maxDepth) {
      return {
        ok: false,
        reason: `${label} exceeds maximum JSON nesting depth of ${maxDepth}.`,
      };
    }
    visitedNodes += 1;
    if (visitedNodes > maxNodes) {
      return {
        ok: false,
        reason: `${label} exceeds maximum JSON node limit of ${maxNodes}.`,
      };
    }

    if (typeof val === 'string') {
      const lower = val.toLowerCase();
      if (checkPrincipalWildcard) {
        if (
          (parentKeyLower === 'principal' && lower.trim() === '*') ||
          lower.includes('"principal":"*"') ||
          lower.includes('"principal": "*"')
        ) {
          hasPrincipalWildcard = true;
        }
      }
      for (const needle of substrings) {
        if (lower.includes(needle)) matchedSubstrings.add(needle);
      }
      continue;
    }

    if (val === null || typeof val !== 'object') continue;

    if (Array.isArray(val)) {
      for (let i = val.length - 1; i >= 0; i -= 1) {
        stack.push([val[i], depth + 1, '']);
      }
      continue;
    }

    const keys = Object.keys(val);
    for (let i = keys.length - 1; i >= 0; i -= 1) {
      const k = keys[i] ?? '';
      const kLower = k.toLowerCase();
      for (const needle of substrings) {
        if (kLower.includes(needle)) matchedSubstrings.add(needle);
      }
      stack.push([(val as Record<string, unknown>)[k], depth + 1, kLower]);
    }
  }

  return { ok: true, hasPrincipalWildcard, matchedSubstrings };
}

function cleanSecretScrubbed(value: unknown, maxLen: number): string | undefined {
  if (typeof value !== 'string') return undefined;
  const scrubbed = scrubTelemetrySecrets(stripControlChars(value, maxLen * 2))
    .slice(0, maxLen)
    .trim();
  return scrubbed.length > 0 ? scrubbed : undefined;
}

function cleanCountry(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const upper = value.trim().toUpperCase();
  return COUNTRY_PATTERN.test(upper) ? upper : undefined;
}

function cleanHttpStatus(value: unknown): number | undefined {
  if (typeof value === 'number' && Number.isInteger(value) && value >= 100 && value <= 599) {
    return value;
  }
  if (typeof value === 'string' && /^[1-5][0-9]{2}$/.test(value.trim())) {
    return Number.parseInt(value.trim(), 10);
  }
  return undefined;
}

function cleanHttpMethod(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const upper = stripControlChars(value, 16).toUpperCase();
  return /^[A-Z]{2,16}$/.test(upper) ? upper : undefined;
}

function normalizeWafAction(raw: unknown): SiemWafAction | undefined {
  const s = cleanText(raw, 40)?.toLowerCase();
  if (!s) return undefined;
  if (s === 'block' || s === 'deny' || s === 'drop' || s === 'blocked' || s === 'reject')
    return 'block';
  if (
    s === 'challenge' ||
    s === 'managed_challenge' ||
    s === 'jschallenge' ||
    s === 'captcha' ||
    s === 'interactive_challenge'
  ) {
    return 'challenge';
  }
  if (s === 'rate_limit' || s === 'ratelimit' || s === 'throttle' || s === 'limit_req') {
    return 'rate_limit';
  }
  if (s === 'count' || s === 'simulate') return 'count';
  if (s === 'log' || s === 'audit' || s === 'preview' || s === 'detect') return 'log';
  if (s === 'allow' || s === 'pass' || s === 'skip' || s === 'bypass') return 'allow';
  return undefined;
}

function mapSeverityString(raw: unknown, fallback: Severity = 'info'): Severity {
  const s = cleanText(raw, 32)?.toLowerCase();
  if (!s) return fallback;
  if (
    s === 'critical' ||
    s === 'crit' ||
    s === 'emergency' ||
    s === 'alert' ||
    s === 'fatal' ||
    s === 'very-high'
  ) {
    return 'critical';
  }
  if (s === 'high' || s === 'error' || s === 'err') return 'high';
  if (s === 'medium' || s === 'med' || s === 'warn' || s === 'warning') return 'medium';
  if (s === 'low' || s === 'notice') return 'low';
  if (s === 'info' || s === 'informational' || s === 'debug') return 'info';
  if (/^[0-9]{1,2}$/.test(s)) {
    const n = Number.parseInt(s, 10);
    if (n >= 9) return 'critical';
    if (n >= 7) return 'high';
    if (n >= 4) return 'medium';
    if (n >= 2) return 'low';
    return 'info';
  }
  return fallback;
}

function uniqueBounded(
  items: readonly (string | undefined)[],
  maxItems: number,
  maxLen: number
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const item of items) {
    if (!item) continue;
    const clean = stripControlChars(item, maxLen);
    if (clean.length === 0 || seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
    if (out.length >= maxItems) break;
  }
  return out;
}

/** Private, shared, loopback and link-local addresses: a client here, not one on the internet. */
const INTERNAL_NETWORKS = [
  '10.0.0.0/8',
  '172.16.0.0/12',
  '192.168.0.0/16',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  'fc00::/7',
  'fe80::/10',
  '::1/128',
];
const INTERNAL_CIDRS = INTERNAL_NETWORKS.map(parseCidr).filter((cidr) => cidr !== null);

function isInternalAddress(ip: string): boolean {
  return INTERNAL_CIDRS.some((cidr) => ipMatchesCidr(ip, cidr));
}

const WAF_SENSITIVE_PROBE_SEGMENTS: readonly string[] = [
  '/.env',
  '/.git',
  '/actuator',
  '/wp-login',
  '/wp-admin',
  '/phpmyadmin',
  '/etc/passwd',
  '/.aws/',
  '/swagger',
  '/debug/pprof',
  '/server-status',
];

const HTTP_PATH_CLASSIFY_MAX_LEN = 1024;

const BIN = '(?:\\/(?:usr\\/(?:local\\/)?)?s?bin\\/)?';
const SHELL = '(?:sh|bash|dash|zsh)';
// Lists such as `?skills=java|python|sh` and `?fields=name;id` put bare names after a separator
// too. A name counts only where a command would end or take an argument.
const COMMAND_END = '(?:(?=[ \\t]{0,8}(?:$|[;&|)#"\'`\\n>]))|(?=[ \\t]{1,8}-[a-z0-9]))';
const SEPARATOR = '(?:;|\\|\\|?|&&|\\n)[ \\t]{0,8}(?:sudo[ \\t]{1,8})?';
const ANY_COMMAND =
  `${BIN}(?:${SHELL}|python[23]?|perl|php|id|whoami|uname|hostname|ifconfig|printenv|pwd|` +
  'cat|ls|ps|netstat|find|grep|awk|sed|curl|wget|ncat|netcat|socat|nslookup|dig|ping|echo|printf|' +
  'base64|sleep)(?![a-z0-9_.:/=-])';

const SHELL_COMMAND_PATTERNS: readonly RegExp[] = [
  `(?:^|[^a-z0-9_.-])base64[ \\t]{1,8}(?:-d|--decode)[^|;\\n]{0,64}\\|[ \\t]{0,8}[a-z/]`,
  `${SEPARATOR}(?:${BIN}(?:whoami|uname|ifconfig|printenv)|\\/(?:usr\\/(?:local\\/)?)?s?bin\\/[a-z]{2,16})${COMMAND_END}`,
  // After a word and one ";" these are field names in a list, not commands.
  `(?:&&|\\|\\||\\n|(?<![a-z_][a-z0-9_]{0,40});)[ \\t]{0,8}(?:id|hostname|pwd)${COMMAND_END}`,
  `${SEPARATOR}${BIN}cat[ \\t]{1,8}["']?[/.~$]`,
  `${SEPARATOR}${BIN}(?:${SHELL}|python[23]?|perl|php|curl|wget|chmod|nohup|ncat|netcat|socat|nc)[ \\t]{1,8}["']?(?:-[a-z0-9]|\\/|https?:)`,
  `${SEPARATOR}${BIN}(?:curl|wget|ncat|netcat|socat|nc)[ \\t]{1,8}["']?[a-z0-9-]{0,63}[.0-9]`,
  `${SEPARATOR}${BIN}chmod[ \\t]{1,8}[ugoa0-7]{1,4}[ +=-]`,
  `${SEPARATOR}${BIN}(?:${SHELL}|python[23]?|perl|php)[ \\t]{1,8}[a-z0-9_./-]{1,64}\\.(?:sh|py|pl|php)${COMMAND_END}`,
  `\\n[ \\t]{0,8}${BIN}${SHELL}${COMMAND_END}`,
  `\\/bin\\/${SHELL}[ \\t]{1,8}-c(?![a-z0-9])`,
  `=[ \\t]{0,8}${SHELL}[ \\t]{1,8}-c[ \\t]{1,8}(?:["']|${ANY_COMMAND})`,
  `\\$\\([ \\t]{0,8}${ANY_COMMAND}`,
].map((source) => new RegExp(source));
const PIPE_INTO_SHELL = new RegExp(
  `\\|[ \\t]{0,8}(?:sudo[ \\t]{1,8})?${BIN}${SHELL}${COMMAND_END}`,
  'g'
);
const PRINTS_TEXT =
  /(?:^|[^a-z0-9_.-])(?:echo|printf|curl|wget|cat|base64|gunzip|openssl|xxd|tr|rev)[ \t]/;
const BACKTICK_COMMAND = new RegExp(`^[ \\t]{0,8}${ANY_COMMAND}`);

/** Leaves escapes that are malformed or not printable ASCII as they are, so it never throws. */
function decodeHttpPathOnce(input: string): string {
  return input
    .replaceAll('+', ' ')
    .replace(/%(?:0[9aAdD]|[2-6][0-9a-fA-F]|7[0-9a-eA-E])/g, (m) =>
      String.fromCharCode(Number.parseInt(m.slice(1), 16))
    );
}

/** The text as sent, decoded once and decoded twice, in lower case and without repeats. */
function httpPathForms(path: string): string[] {
  const once = decodeHttpPathOnce(path);
  return [...new Set([path, once, decodeHttpPathOnce(once)].map((form) => form.toLowerCase()))];
}

function hasShellCommand(text: string): boolean {
  if (SHELL_COMMAND_PATTERNS.some((pattern) => pattern.test(text))) return true;
  const printsIntoShell = text.split(/[;\n]/).some((command) => {
    const pipe = [...command.matchAll(PIPE_INTO_SHELL)].at(-1);
    return pipe !== undefined && PRINTS_TEXT.test(command.slice(0, pipe.index));
  });
  if (printsIntoShell) return true;
  return text
    .split('`')
    .slice(0, -1)
    .some((part, i) => i % 2 === 1 && BACKTICK_COMMAND.test(part));
}

/** One "&" separates parameters. "&&" runs a command, and "2>&1" redirects its output. */
const PARAMETERS = /(?<![&>])&(?!&)/;

/**
 * Checks each parameter by itself, so text in one can't complete a command in another. A parameter
 * can hold a whole address with parameters of its own, which only show once it is decoded.
 */
function requestHasShellCommand(request: string): boolean {
  const query = request.indexOf('?');
  const parts =
    query < 0
      ? [request]
      : [request.slice(0, query), ...request.slice(query + 1).split(PARAMETERS)];
  return parts.some(
    (part) =>
      part.length > 2 &&
      httpPathForms(part).some((form) =>
        form.replaceAll('\r', '').split(PARAMETERS).some(hasShellCommand)
      )
  );
}

/** Whether a path in lower case is the Jenkins script console, for the server or for one agent. */
function isJenkinsScriptConsole(path: string): boolean {
  const names = (path.split('?', 1)[0] ?? '')
    .split('/')
    .map((name) => name.split(';', 1)[0] ?? '')
    .filter((name) => name !== '' && name !== '.');
  const last = names.at(-1);
  if (last === 'scripttext') return true;
  const parent = names.at(-2);
  // `script` is an ordinary name, so it counts only where Jenkins has its console.
  return (
    last === 'script' &&
    (parent === undefined ||
      parent === 'manage' ||
      parent === 'jenkins' ||
      names.at(-3) === 'computer')
  );
}

/** Linear-time HTTP attack-signal classifier for WAF telemetry tagging (zero backtracking regexes). */
function classifyHttpAttackTags(path: string | undefined, userAgent: string | undefined): string[] {
  const tags: string[] = [];
  const boundedPath = (path ?? '').slice(0, HTTP_PATH_CLASSIFY_MAX_LEN);
  const variants = httpPathForms(boundedPath);
  const uaLower = (userAgent ?? '').toLowerCase();

  if (
    variants.some(
      (v) =>
        v.includes('union select') ||
        v.includes("' or 1=1") ||
        v.includes('or%201=1') ||
        v.includes('sleep(') ||
        v.includes('benchmark(') ||
        v.includes('information_schema')
    )
  ) {
    tags.push('sqli', 'attack');
  }
  if (
    variants.some(
      (v) =>
        v.includes('<script') ||
        v.includes('onerror=') ||
        v.includes('onload=') ||
        v.includes('javascript:')
    )
  ) {
    tags.push('xss', 'attack');
  }
  if (variants.some((v) => v.includes('../') || v.includes('..\\') || v.includes('/etc/passwd'))) {
    tags.push('path_traversal', 'attack');
  }
  if (
    variants.some(
      (v) =>
        v.includes('169.254.169.254') ||
        v.includes('fd00:ec2::254') ||
        v.includes('metadata.google.internal')
    )
  ) {
    tags.push('ssrf', 'attack');
  }
  if (variants.some(isJenkinsScriptConsole)) tags.push('ci_script_console');
  if (requestHasShellCommand(boundedPath)) {
    tags.push('shell_command', 'rce', 'attack');
  } else if (
    variants.some(
      (v) =>
        v.includes('${jndi:') ||
        v.includes('%24%7bjndi') ||
        v.includes('cmd=') ||
        v.includes('/bin/sh')
    )
  ) {
    tags.push('rce', 'attack');
  }
  if (variants.some((v) => WAF_SENSITIVE_PROBE_SEGMENTS.some((seg) => v.includes(seg)))) {
    tags.push('sensitive_probe', 'probe');
  }
  if (
    uaLower.includes('sqlmap') ||
    uaLower.includes('nikto') ||
    uaLower.includes('nuclei') ||
    uaLower.includes('masscan') ||
    uaLower.includes('gobuster') ||
    uaLower.includes('ffuf') ||
    uaLower.includes('wpscan')
  ) {
    tags.push('scanner', 'attack');
  }
  if (
    variants.some(
      (v) =>
        v.includes('/login') ||
        v.includes('/signin') ||
        v.includes('/auth/') ||
        v.includes('/oauth/token') ||
        v.includes('/api/v1/auth')
    )
  ) {
    tags.push('auth_endpoint');
  }

  return uniqueBounded(tags, 16, 64);
}

const MONTH_INDEX: Record<string, number> = {
  jan: 0,
  feb: 1,
  mar: 2,
  apr: 3,
  may: 4,
  jun: 5,
  jul: 6,
  aug: 7,
  sep: 8,
  oct: 9,
  nov: 10,
  dec: 11,
};

/** Parses NGINX/Apache CLF timestamp `28/Dec/2026:12:34:56 +0000` in O(1) without backtracking regexes. */
function parseClfTimestamp(raw: string): string | null {
  if (raw.length < 20 || raw.length > 32) return null;
  const slash1 = raw.indexOf('/');
  const slash2 = raw.indexOf('/', slash1 + 1);
  const colon1 = raw.indexOf(':', slash2 + 1);
  if (slash1 !== 2 || slash2 !== 6 || colon1 !== 11) return null;
  const day = Number.parseInt(raw.slice(0, 2), 10);
  const mon = MONTH_INDEX[raw.slice(3, 6).toLowerCase()];
  const year = Number.parseInt(raw.slice(7, 11), 10);
  const timeAndZone = raw.slice(12).trim();
  const spaceIdx = timeAndZone.indexOf(' ');
  const timePart = spaceIdx >= 0 ? timeAndZone.slice(0, spaceIdx) : timeAndZone;
  const tzPart = spaceIdx >= 0 ? timeAndZone.slice(spaceIdx + 1).trim() : '+0000';
  const timePieces = timePart.split(':');
  if (
    mon === undefined ||
    timePieces.length !== 3 ||
    !Number.isInteger(day) ||
    !Number.isInteger(year)
  ) {
    return null;
  }
  const hour = Number.parseInt(timePieces[0] ?? '', 10);
  const min = Number.parseInt(timePieces[1] ?? '', 10);
  const sec = Number.parseInt(timePieces[2] ?? '', 10);
  if (
    day < 1 ||
    day > 31 ||
    year < 1970 ||
    year > 2100 ||
    hour < 0 ||
    hour > 23 ||
    min < 0 ||
    min > 59 ||
    sec < 0 ||
    sec > 60
  ) {
    return null;
  }
  let offsetMinutes = 0;
  if (/^[+-][0-9]{4}$/.test(tzPart)) {
    const sign = tzPart[0] === '-' ? -1 : 1;
    const tzH = Number.parseInt(tzPart.slice(1, 3), 10);
    const tzM = Number.parseInt(tzPart.slice(3, 5), 10);
    offsetMinutes = sign * (tzH * 60 + tzM);
  }
  const utcMs = Date.UTC(year, mon, day, hour, min, sec) - offsetMinutes * 60_000;
  const d = new Date(utcMs);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

/**
 * How far ahead of the receive time a syslog line without a year can be. Its local time is read as
 * UTC, so this has to cover time zones and clock drift. Older lines belong to the past.
 */
const SYSLOG_MAX_AHEAD_MS = 7 * 86_400_000;

function parseRfc3164Timestamp(
  monStr: string,
  dayStr: string,
  timeStr: string,
  defaultYear: number,
  receivedAt?: Date
): string | null {
  const mon = MONTH_INDEX[monStr.toLowerCase()];
  if (mon === undefined) return null;
  if (!/^[0-9]{1,2}$/.test(dayStr)) return null;
  const day = Number.parseInt(dayStr, 10);
  const parts = timeStr.split(':');
  if (parts.length !== 3) return null;
  const h = Number.parseInt(parts[0] ?? '', 10);
  const m = Number.parseInt(parts[1] ?? '', 10);
  const s = Number.parseInt(parts[2] ?? '', 10);
  if (day < 1 || day > 31 || h < 0 || h > 23 || m < 0 || m > 59 || s < 0 || s > 60) return null;
  let year = defaultYear;
  if (receivedAt) {
    const received = receivedAt.getUTCFullYear();
    const latest = receivedAt.getTime() + SYSLOG_MAX_AHEAD_MS;
    year =
      [received + 1, received, received - 1].find(
        (y) =>
          Date.UTC(y, mon, day, h, m, s) <= latest &&
          // February 29 rolls over to March in most years.
          new Date(Date.UTC(y, mon, day)).getUTCMonth() === mon
      ) ?? received;
  }
  const d = new Date(Date.UTC(year, mon, day, h, m, s));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function buildDigest(sourceType: SiemSourceType, sourceName: string, rawLine: string): string {
  return sha256LengthPrefixed(['siem_v1', sourceType, sourceName.toLowerCase(), rawLine.trim()]);
}

function looksLikeClfLine(line: string): boolean {
  const firstSpace = line.indexOf(' ');
  if (firstSpace < 2 || firstSpace > 46) return false;
  const candidateIp = line.slice(0, firstSpace);
  if (normalizeIpAddress(candidateIp) === null) return false;
  const bracketOpen = line.indexOf('[', firstSpace);
  const bracketClose = bracketOpen > 0 ? line.indexOf(']', bracketOpen) : -1;
  const quoteOpen = bracketClose > 0 ? line.indexOf('"', bracketClose) : -1;
  return bracketOpen > 0 && bracketClose > bracketOpen && quoteOpen > bracketClose;
}

function looksLikeRfc3164(line: string): boolean {
  if (line.length < 16) return false;
  const mon = line.slice(0, 3).toLowerCase();
  if (MONTH_INDEX[mon] === undefined) return false;
  return line[3] === ' ';
}

const RFC3339_TIMESTAMP_PATTERN =
  /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})$/;

const LOG_LEVEL_WORDS = new Set([
  'TRACE',
  'DEBUG',
  'DBG',
  'INFO',
  'INFORMATION',
  'NOTICE',
  'WARN',
  'WARNING',
  'ERR',
  'ERROR',
  'CRIT',
  'CRITICAL',
  'ALERT',
  'EMERG',
  'FATAL',
  'PANIC',
]);

/** Application logs also start with a time and a word, so ask for `<time> <host> tag[pid]:`. */
function looksLikeRfc3339Syslog(line: string): boolean {
  const [time = '', host = '', tag = ''] = line.slice(0, 512).split(/\s+/, 3);
  return (
    RFC3339_TIMESTAMP_PATTERN.test(time) &&
    (/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(host) || normalizeIpAddress(host) !== null) &&
    !LOG_LEVEL_WORDS.has(host.toUpperCase()) &&
    /^[A-Za-z0-9_.@/()-]+(?:\[[0-9]+\])?:$/.test(tag)
  );
}

const DNS_QTYPES = new Set([
  'A',
  'AAAA',
  'CNAME',
  'TXT',
  'MX',
  'NS',
  'PTR',
  'SRV',
  'SOA',
  'NULL',
  'ANY',
  'HTTPS',
  'SVCB',
  'CAA',
  'DS',
  'DNSKEY',
]);

const DNS_RCODES = new Set([
  'NOERROR',
  'NXDOMAIN',
  'SERVFAIL',
  'REFUSED',
  'FORMERR',
  'NOTIMP',
  'YXDOMAIN',
]);

function looksLikeDnsQueryText(line: string): boolean {
  if (line.includes(' queries: ') && line.includes(' query: ')) return true;
  if (line.includes(' client ') && line.includes(': query: ')) return true;
  // CoreDNS log: [INFO] <ip>:<port> - <id> "<QTYPE> IN <qname> ..." <RCODE>
  const infoIdx = line.indexOf('[INFO] ');
  if (infoIdx >= 0 && infoIdx < 40) {
    const q1 = line.indexOf('"', infoIdx);
    const q2 = q1 > 0 ? line.indexOf('"', q1 + 1) : -1;
    if (q1 > 0 && q2 > q1) {
      const inner = line
        .slice(q1 + 1, q2)
        .trim()
        .split(/\s+/);
      if (
        inner.length >= 3 &&
        DNS_QTYPES.has((inner[0] ?? '').toUpperCase()) &&
        inner[1] === 'IN'
      ) {
        return true;
      }
    }
  }
  // Pipe-delimited or tab-delimited DNS log with recognizable qtype/rcode
  const sep = line.includes('|') ? '|' : line.includes('\t') ? '\t' : null;
  if (sep) {
    const parts = line.split(sep);
    if (parts.length >= 5) {
      const firstLower = (parts[0] ?? '').trim().toLowerCase();
      if (firstLower === 'dns_query' || firstLower === 'dns') return true;
      const hasRcode = parts.some((p) => DNS_RCODES.has(p.trim().toUpperCase()));
      const hasQtype = parts.some((p) => DNS_QTYPES.has(p.trim().toUpperCase()));
      if (hasRcode && hasQtype) return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// 3. Auto-Format Detector & 8 Linear-Time SIEM Parsers
// ---------------------------------------------------------------------------

function isFlowRecord(obj: Record<string, unknown>): boolean {
  const connection = isRecord(obj.jsonPayload) ? obj.jsonPayload.connection : undefined;
  return isRecord(connection)
    ? typeof connection.src_ip === 'string' && typeof connection.dest_ip === 'string'
    : typeof obj.srcaddr === 'string' && typeof obj.dstaddr === 'string';
}

/** The default AWS format: version, account, interface, then eleven more fields. */
function looksLikeAwsFlowLine(line: string): boolean {
  const fields = line.slice(0, 512).split(' ');
  return (
    fields.length === 14 &&
    /^[0-9]{1,2}$/.test(fields[0] ?? '') &&
    // A regional NAT gateway has no interface.
    ((fields[2] ?? '').startsWith('eni-') || fields[2] === '-') &&
    ['OK', 'NODATA', 'SKIPDATA'].includes(fields[13] ?? '')
  );
}

/** Detects SIEM wire format in O(n) linear time without backtracking regexes. */
export function detectSiemFormat(rawLine: string): SiemParserFormat | null {
  if (typeof rawLine !== 'string') return null;
  const trimmed = rawLine.trim();
  if (trimmed.length === 0 || Buffer.byteLength(trimmed, 'utf8') > SIEM_MAX_LINE_BYTES) {
    return null;
  }

  // CEF can appear standalone or wrapped in a syslog prefix
  const cefIndex = trimmed.indexOf('CEF:0|');
  if (cefIndex === 0 || (cefIndex > 0 && cefIndex < 160 && !trimmed.startsWith('{'))) {
    return 'cef';
  }

  if (trimmed.startsWith('{')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return null;
    }
    if (!isRecord(parsed)) return null;

    if (
      (typeof parsed.apiVersion === 'string' && parsed.apiVersion.startsWith('audit.k8s.io/')) ||
      (parsed.kind === 'Event' &&
        typeof parsed.auditID === 'string' &&
        typeof parsed.verb === 'string')
    ) {
      return 'k8s_audit';
    }
    if (
      typeof parsed.class_uid === 'number' &&
      (typeof parsed.category_uid === 'number' ||
        typeof parsed.activity_id === 'number' ||
        isRecord(parsed.metadata))
    ) {
      return 'ocsf';
    }
    if (
      (typeof parsed.eventSource === 'string' && typeof parsed.eventName === 'string') ||
      (isRecord(parsed.protoPayload) &&
        (typeof parsed.logName === 'string' ||
          typeof parsed.protoPayload.methodName === 'string')) ||
      (parsed.operationName !== undefined &&
        (typeof parsed.resourceId === 'string' || typeof parsed.caller === 'string'))
    ) {
      return 'cloud_audit';
    }
    if (
      typeof parsed.query_name === 'string' ||
      typeof parsed.QueryName === 'string' ||
      (typeof parsed.qname === 'string' &&
        (parsed.qtype !== undefined ||
          parsed.rcode !== undefined ||
          parsed.client_ip !== undefined ||
          parsed.src_ip !== undefined)) ||
      (typeof parsed.query === 'string' &&
        (parsed.qtype_name !== undefined ||
          parsed.rcode_name !== undefined ||
          parsed['id.orig_h'] !== undefined))
    ) {
      return 'dns_query';
    }
    if (
      (typeof parsed.action === 'string' &&
        !isRecord(parsed.httpRequest) &&
        typeof parsed.webaclId !== 'string' &&
        typeof parsed.RayID !== 'string' &&
        (typeof parsed.org === 'string' ||
          typeof parsed.repo === 'string' ||
          typeof parsed.actor_ip === 'string' ||
          (typeof parsed.actor === 'string' && parsed.action.includes('.')))) ||
      (typeof parsed.event_type === 'string' &&
        (typeof parsed.entity_path === 'string' ||
          typeof parsed.author_name === 'string' ||
          typeof parsed.author_username === 'string'))
    ) {
      return 'scm_audit';
    }
    if (isFlowRecord(parsed)) return 'network_flow';
    if (
      typeof parsed.RayID === 'string' ||
      typeof parsed.webaclId === 'string' ||
      (isRecord(parsed.httpRequest) && typeof parsed.action === 'string') ||
      (typeof parsed.ClientIP === 'string' &&
        (parsed.ClientRequestURI !== undefined || parsed.EdgeResponseStatus !== undefined)) ||
      ((parsed.request_uri !== undefined || parsed.uri !== undefined) &&
        (parsed.remote_addr !== undefined || parsed.status !== undefined))
    ) {
      return 'waf_http';
    }
    if (
      isVaultAuditRecord(parsed) ||
      (isRecord(parsed.jsonPayload) && isVaultAuditRecord(parsed.jsonPayload))
    ) {
      return 'vault_audit';
    }
    return null;
  }

  if (trimmed.startsWith('<')) {
    const close = trimmed.indexOf('>');
    if (close >= 2 && close <= 4 && /^[0-9]{1,3}$/.test(trimmed.slice(1, close))) {
      return 'syslog';
    }
  }

  if (looksLikeDnsQueryText(trimmed)) return 'dns_query';
  if (looksLikeAwsFlowLine(trimmed)) return 'network_flow';
  if (looksLikeClfLine(trimmed)) return 'waf_http';
  if (looksLikeRfc3164(trimmed) || looksLikeRfc3339Syslog(trimmed)) return 'syslog';

  return null;
}

export interface SiemParseOptions {
  readonly formatHint?: SiemParserFormat;
  readonly defaultSourceName?: string;
  readonly defaultTimestamp?: string;
  /** Year for syslog lines without one. `receivedAt` wins when both are set. */
  readonly defaultYear?: number;
  /** When the line arrived. Picks the year of a syslog line that has none. */
  readonly receivedAt?: Date;
}

export type SiemParseLineResult =
  | { readonly ok: true; readonly event: NormalizedSiemEvent }
  | { readonly ok: false; readonly reason: string };

/** Blocked, Dropped, Reset and Rejected in the OCSF security control profile. */
const OCSF_BLOCKING_DISPOSITIONS: ReadonlySet<unknown> = new Set([2, 6, 21, 25]);

function parseOcsfObject(
  obj: Record<string, unknown>,
  rawLine: string,
  options: SiemParseOptions
): SiemParseLineResult {
  const observedAt =
    parseTimestampIso(obj.time) ?? parseTimestampIso(obj.start_time) ?? options.defaultTimestamp;
  if (!observedAt) return { ok: false, reason: 'OCSF event missing valid timestamp.' };

  const meta = isRecord(obj.metadata) ? obj.metadata : undefined;
  const product = meta && isRecord(meta.product) ? meta.product : undefined;
  const sourceName =
    cleanText(product?.name, 120) ??
    cleanText(meta?.log_provider, 120) ??
    options.defaultSourceName ??
    'ocsf';
  const category =
    cleanText(obj.category_name, 80) ??
    (typeof obj.category_uid === 'number' ? `ocsf_cat_${obj.category_uid}` : 'ocsf');
  const action =
    cleanText(obj.activity_name, 120) ??
    cleanText(obj.class_name, 120) ??
    (typeof obj.class_uid === 'number' ? `ocsf_class_${obj.class_uid}` : 'event');

  const sevId = typeof obj.severity_id === 'number' ? obj.severity_id : undefined;
  let severity: Severity = mapSeverityString(obj.severity, 'info');
  if (sevId !== undefined) {
    if (sevId >= 5) severity = 'critical';
    else if (sevId === 4) severity = 'high';
    else if (sevId === 3) severity = 'medium';
    else if (sevId === 2) severity = 'low';
    else severity = 'info';
  }

  const statusId = typeof obj.status_id === 'number' ? obj.status_id : undefined;
  const statusStr = cleanText(obj.status, 32)?.toLowerCase();
  const isAuthentication = obj.class_uid === 3002;
  const isLogon = isAuthentication && obj.activity_id === 1;
  // The status of a refused connection can still be "success", so the action comes first.
  const stopped = OCSF_BLOCKING_DISPOSITIONS.has(obj.disposition_id);
  let outcome: SiemOutcome = 'unknown';
  if (statusStr === 'blocked' || statusStr === 'dropped') outcome = 'blocked';
  else if (statusStr === 'denied' || obj.action_id === 2 || (isLogon && stopped))
    outcome = 'denied';
  else if (stopped) outcome = 'blocked';
  else if (statusId === 1 || statusStr === 'success') outcome = 'success';
  else if (statusId === 2 || statusStr === 'failure') outcome = 'failure';

  const actorObj = isRecord(obj.actor) ? obj.actor : undefined;
  const requester = actorObj && isRecord(actorObj.user) ? actorObj.user : undefined;
  // In an Authentication record `user` is the account that signs in, and `actor` only asked for it.
  const signingIn = isAuthentication && isRecord(obj.user) ? obj.user : undefined;
  const actorUser = [signingIn?.email_addr, signingIn?.name, signingIn?.uid].some((id) =>
    cleanText(id, 300)
  )
    ? signingIn
    : requester;
  const device = isRecord(obj.device) ? obj.device : undefined;
  const srcEnd = isRecord(obj.src_endpoint) ? obj.src_endpoint : undefined;
  const dstEnd = isRecord(obj.dst_endpoint) ? obj.dst_endpoint : undefined;
  const httpReq = isRecord(obj.http_request) ? obj.http_request : undefined;
  const httpUrl = httpReq && isRecord(httpReq.url) ? httpReq.url : undefined;
  const httpRes = isRecord(obj.http_response) ? obj.http_response : undefined;

  const srcIp = normalizeIpAddress(cleanText(srcEnd?.ip, 64) ?? '') ?? undefined;
  const destIp = normalizeIpAddress(cleanText(dstEnd?.ip, 64) ?? '') ?? undefined;
  const host =
    cleanText(device?.hostname, 255) ??
    cleanText(dstEnd?.hostname, 255) ??
    cleanText(srcEnd?.hostname, 255);
  const actor =
    cleanText(actorUser?.email_addr, 300) ??
    cleanText(actorUser?.name, 300) ??
    cleanText(actorUser?.uid, 300);
  const httpPath = cleanSecretScrubbed(httpUrl?.path, 1024);
  const target = httpPath?.slice(0, 500) ?? cleanSecretScrubbed(dstEnd?.hostname, 500);
  const userAgent = cleanText(httpReq?.user_agent, 512);

  const mitre: string[] = [];
  if (Array.isArray(obj.attacks)) {
    for (const atk of obj.attacks) {
      if (isRecord(atk) && isRecord(atk.technique)) {
        const uid = cleanText(atk.technique.uid, 32);
        if (uid) mitre.push(uid);
      }
    }
  }

  const indicators: (string | undefined)[] = [srcIp, destIp];
  if (Array.isArray(obj.observables)) {
    for (const obs of obj.observables) {
      if (isRecord(obs)) indicators.push(cleanText(obs.value, 256));
    }
  }

  const tags = [
    'ocsf',
    isLogon ? 'auth' : undefined,
    isLogon && ['failure', 'denied', 'blocked'].includes(outcome) ? 'auth_failure' : undefined,
    ...classifyHttpAttackTags(httpPath, userAgent),
  ];

  const attrs: Record<string, unknown> = {};
  // `device` is the machine someone signs in to. Any other host can be the whole company's sign-in
  // service, where many people mistype a password. A request to a sign-in page counts as web traffic.
  if (isLogon && !cleanText(device?.hostname, 255) && !tags.includes('auth_endpoint')) {
    attrs.shared_sign_in = true;
  }
  if (typeof obj.class_uid === 'number') attrs.class_uid = obj.class_uid;
  if (typeof obj.category_uid === 'number') attrs.category_uid = obj.category_uid;
  if (typeof obj.activity_id === 'number') attrs.activity_id = obj.activity_id;
  if (cleanText(meta?.version, 32)) attrs.ocsf_version = cleanText(meta?.version, 32);
  const connection = isRecord(obj.connection_info) ? obj.connection_info : undefined;
  if (connection?.direction_id === 1) attrs.connection_direction = 'inbound';
  if (connection?.direction_id === 2) attrs.connection_direction = 'outbound';

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'ocsf',
      source_name: sourceName,
      category,
      action,
      outcome,
      severity,
      host,
      actor,
      target,
      src_ip: srcIp,
      dest_ip: destIp,
      http_method: cleanHttpMethod(httpReq?.http_method),
      http_path: httpPath,
      http_status: cleanHttpStatus(httpRes?.code),
      user_agent: userAgent,
      message: cleanSecretScrubbed(obj.message, 2000),
      tags: uniqueBounded(tags, SIEM_MAX_TAGS, 64),
      indicators: uniqueBounded(indicators, SIEM_MAX_INDICATORS, 256),
      mitre_techniques: uniqueBounded(mitre, 24, 32),
      attrs,
      raw_digest: buildDigest('ocsf', sourceName, rawLine),
    }),
  };
}

function unescapeCefValue(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '\\' && i + 1 < raw.length) {
      const next = raw[i + 1];
      if (next === 'n' || next === 'r') out += ' ';
      else if (next === '\\' || next === '=' || next === '|') out += next;
      else out += next ?? '';
      i += 1;
    } else {
      out += ch ?? '';
    }
  }
  return stripControlChars(out);
}

/** Linear character-by-character CEF extension `key=value` parser (zero ReDoS). */
function parseCefExtensions(ext: string): Record<string, string> {
  const result = Object.create(null) as Record<string, string>;
  const matches: { key: string; keyStart: number; valStart: number }[] = [];
  const n = ext.length;

  let i = 0;
  while (i < n) {
    // Skip spaces
    while (i < n && ext.charCodeAt(i) === 0x20) i += 1;
    const tokenStart = i;
    // Scan until space or unescaped '='
    let eqPos = -1;
    while (i < n) {
      const c = ext.charCodeAt(i);
      if (c === 0x5c && i + 1 < n) {
        i += 2;
        continue;
      }
      if (c === 0x20) break;
      if (c === 0x3d && eqPos === -1) {
        eqPos = i;
        break;
      }
      i += 1;
    }
    if (eqPos > tokenStart) {
      const candidateKey = ext.slice(tokenStart, eqPos);
      if (/^[A-Za-z][A-Za-z0-9._-]{0,63}$/.test(candidateKey)) {
        matches.push({ key: candidateKey, keyStart: tokenStart, valStart: eqPos + 1 });
        i = eqPos + 1;
        continue;
      }
    }
    // Advance to next space
    while (i < n && ext.charCodeAt(i) !== 0x20) {
      if (ext.charCodeAt(i) === 0x5c && i + 1 < n) i += 2;
      else i += 1;
    }
  }

  for (let m = 0; m < matches.length; m += 1) {
    const cur = matches[m];
    if (!cur || FORBIDDEN_PROTO_KEYS.has(cur.key)) continue;
    const next = matches[m + 1];
    const valEnd = next ? next.keyStart : n;
    const rawVal = ext.slice(cur.valStart, valEnd).trim();
    result[cur.key] = unescapeCefValue(rawVal);
  }
  return result;
}

function parseCefLine(rawLine: string, options: SiemParseOptions): SiemParseLineResult {
  const trimmed = rawLine.trim();
  const cefStart = trimmed.indexOf('CEF:0|');
  if (cefStart < 0) return { ok: false, reason: 'Missing CEF:0| header.' };

  const prefix = cefStart > 0 ? trimmed.slice(0, cefStart).trim() : '';
  const body = trimmed.slice(cefStart + 'CEF:0|'.length);

  // Split exactly 6 header pipes (DeviceVendor|DeviceProduct|DeviceVersion|SignatureID|Name|Severity|Extension)
  const fields: string[] = [];
  let current = '';
  let idx = 0;
  while (idx < body.length && fields.length < 6) {
    const ch = body[idx];
    if (ch === '\\' && idx + 1 < body.length) {
      current += body[idx + 1] ?? '';
      idx += 2;
      continue;
    }
    if (ch === '|') {
      fields.push(stripControlChars(current, 256));
      current = '';
      idx += 1;
      continue;
    }
    current += ch ?? '';
    idx += 1;
  }
  if (fields.length < 6) {
    return { ok: false, reason: 'CEF header must contain 7 pipe-delimited fields.' };
  }
  const extensionStr = body.slice(idx);
  const ext = parseCefExtensions(extensionStr);

  const vendor = fields[0] || 'unknown';
  const product = fields[1] || 'cef';
  const sigId = fields[3] || 'event';
  const name = fields[4] || sigId;
  const sevRaw = fields[5] || 'info';
  const sourceName = cleanText(`${vendor}:${product}`, 120) ?? options.defaultSourceName ?? 'cef';

  const observedAt =
    parseTimestampIso(ext.rt) ??
    parseTimestampIso(ext.end) ??
    parseTimestampIso(ext.start) ??
    parseTimestampIso(ext.deviceReceiptTime) ??
    options.defaultTimestamp ??
    new Date().toISOString();

  const srcIp = normalizeIpAddress(ext.src ?? ext.c6a2 ?? '') ?? undefined;
  const destIp = normalizeIpAddress(ext.dst ?? ext.c6a3 ?? '') ?? undefined;
  const wafAction = normalizeWafAction(ext.act);
  const actLower = (ext.act ?? '').toLowerCase();
  let outcome: SiemOutcome = 'unknown';
  if (
    wafAction === 'block' ||
    ['block', 'drop', 'reset', 'reject'].some((a) => actLower.includes(a))
  )
    outcome = 'blocked';
  else if (actLower.includes('deny') || actLower.includes('denied')) outcome = 'denied';
  else if (actLower.includes('fail')) outcome = 'failure';
  else if (wafAction === 'log' || wafAction === 'count' || actLower.includes('alert'))
    outcome = 'logged';
  else if (wafAction === 'allow' || actLower.includes('allow') || actLower.includes('accept')) {
    outcome = 'success';
  }

  let prefixHost: string | undefined;
  if (prefix.length > 0) {
    const tokens = prefix.split(/\s+/);
    prefixHost = cleanText(tokens[tokens.length - 1], 255);
  }
  const host = cleanText(ext.dhost ?? ext.dvchost ?? ext.shost ?? prefixHost, 255);
  const actor = cleanText(ext.suser ?? ext.duser ?? ext.suid, 300);
  const httpPath = cleanSecretScrubbed(ext.request, 1024);
  const userAgent = cleanText(ext.requestClientApplication, 512);
  const message = cleanSecretScrubbed(ext.msg ?? name, 2000);

  const indicators = uniqueBounded(
    [srcIp, destIp, cleanText(ext.fileHash, 128), cleanText(ext.dhost, 255)],
    SIEM_MAX_INDICATORS,
    256
  );

  const attrs: Record<string, unknown> = {
    cef_vendor: vendor,
    cef_product: product,
    cef_version: fields[2] || '0',
    cef_signature_id: sigId,
  };
  if (ext.cs1) attrs.cs1 = scrubTelemetrySecrets(ext.cs1).slice(0, 256);
  if (ext.cs2) attrs.cs2 = scrubTelemetrySecrets(ext.cs2).slice(0, 256);
  if (ext.deviceDirection === '0') attrs.connection_direction = 'inbound';
  if (ext.deviceDirection === '1') attrs.connection_direction = 'outbound';

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'cef',
      source_name: sourceName,
      category: cleanText(ext.cat, 80) ?? 'cef_alert',
      action: cleanText(ext.act ?? sigId, 120) ?? 'cef_event',
      outcome,
      severity: mapSeverityString(sevRaw, 'info'),
      host,
      actor,
      target:
        cleanSecretScrubbed(ext.fname, 500) ??
        httpPath?.slice(0, 500) ??
        cleanSecretScrubbed(ext.dhost, 500),
      src_ip: srcIp,
      dest_ip: destIp,
      http_method: cleanHttpMethod(ext.requestMethod),
      http_path: httpPath,
      waf_action: wafAction,
      waf_rule_id: cleanText(ext.cs1Label === 'RuleID' ? ext.cs1 : sigId, 200),
      user_agent: userAgent,
      message,
      tags: uniqueBounded(
        ['cef', ...classifyHttpAttackTags(httpPath, userAgent)],
        SIEM_MAX_TAGS,
        64
      ),
      indicators,
      mitre_techniques: [],
      attrs,
      raw_digest: buildDigest('cef', sourceName, rawLine),
    }),
  };
}

function mapSyslogSeverity(code: number): Severity {
  if (code <= 2) return 'critical';
  if (code === 3) return 'high';
  if (code === 4) return 'medium';
  if (code === 5) return 'low';
  return 'info';
}

/** What sshd and TCP wrappers write, besides a failed password, about a client that got nowhere. */
const REFUSED_LOGIN_PHRASES = [
  'failed publickey',
  'failed keyboard-interactive',
  'failed none',
  'failed hostbased',
  'failed gssapi',
  'maximum authentication attempts exceeded',
  'did not receive identification string',
  'not allowed because',
  'refused connect',
];

function extractSyslogAuthSignals(msg: string): {
  actor?: string | undefined;
  src_ip?: string | undefined;
  action?: string | undefined;
  outcome?: SiemOutcome | undefined;
  tags: string[];
} {
  const lower = msg.toLowerCase();
  const tags: string[] = [];
  let action: string | undefined;
  let outcome: SiemOutcome | undefined;

  if (
    lower.includes('failed password') ||
    lower.includes('authentication failure') ||
    lower.includes('invalid user')
  ) {
    action = 'auth_failed';
    outcome = 'denied';
    tags.push('auth', 'auth_failure');
  } else if (
    lower.includes('accepted publickey') ||
    lower.includes('accepted password') ||
    lower.includes('accepted keyboard-interactive') ||
    lower.includes('session opened')
  ) {
    action = 'auth_succeeded';
    outcome = 'success';
    tags.push('auth');
  } else if (
    lower.includes('denied') ||
    lower.includes('blocked') ||
    // sshd marks every line about a client that has not signed in yet.
    lower.trimEnd().endsWith('[preauth]') ||
    REFUSED_LOGIN_PHRASES.some((phrase) => lower.includes(phrase))
  ) {
    outcome = 'denied';
  }

  // Linear token scan for "for [invalid user] <actor>" and "from <ip>"
  const tokens = msg.split(/\s+/);
  let actor: string | undefined;
  let srcIp: string | undefined;
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = (tokens[i] ?? '').toLowerCase();
    if (tok === 'for' && !actor && i + 1 < tokens.length) {
      if (
        (tokens[i + 1] ?? '').toLowerCase() === 'invalid' &&
        (tokens[i + 2] ?? '').toLowerCase() === 'user'
      ) {
        actor = cleanText(tokens[i + 3], 120);
      } else {
        actor = cleanText(tokens[i + 1], 120);
      }
    } else if (tok === 'from' && !srcIp && i + 1 < tokens.length) {
      const rawCandidate = tokens[i + 1] ?? '';
      let end = rawCandidate.length;
      while (end > 0) {
        const ch = rawCandidate.charCodeAt(end - 1);
        if (ch === 44 || ch === 59 || ch === 58 || ch === 93) {
          end -= 1;
        } else {
          break;
        }
      }
      const candidate = rawCandidate.slice(0, end);
      srcIp = normalizeIpAddress(candidate) ?? undefined;
    } else if (tok.startsWith('rhost=') && !srcIp) {
      srcIp = normalizeIpAddress(tok.slice(6)) ?? undefined;
    } else if (tok.startsWith('user=') && !actor) {
      actor = cleanText(tok.slice(5), 120);
    }
  }
  return { actor, src_ip: srcIp, action, outcome, tags };
}

/** Linear-time RFC 5424 & RFC 3164 Syslog parser (zero ReDoS). */
function parseSyslogLine(rawLine: string, options: SiemParseOptions): SiemParseLineResult {
  const trimmed = rawLine.trim();
  let pos = 0;
  let severity: Severity = 'info';
  let facility: number | undefined;

  if (trimmed.startsWith('<')) {
    const close = trimmed.indexOf('>');
    if (close < 2 || close > 4) return { ok: false, reason: 'Invalid syslog PRI header.' };
    const priStr = trimmed.slice(1, close);
    if (!/^[0-9]{1,3}$/.test(priStr)) return { ok: false, reason: 'Non-numeric syslog PRI.' };
    const pri = Number.parseInt(priStr, 10);
    if (pri < 0 || pri > 191) return { ok: false, reason: 'Syslog PRI out of 0..191 range.' };
    facility = pri >> 3;
    severity = mapSyslogSeverity(pri & 7);
    pos = close + 1;
  }

  const rest = trimmed.slice(pos);
  const attrs: Record<string, unknown> = {};
  if (facility !== undefined) attrs.syslog_facility = facility;

  // Detect RFC 5424: starts with digit version followed by space
  if (
    rest.length >= 3 &&
    rest.charCodeAt(0) >= 0x31 &&
    rest.charCodeAt(0) <= 0x39 &&
    rest[1] === ' '
  ) {
    const version = rest[0];
    attrs.syslog_rfc = '5424';
    attrs.syslog_version = version;
    const cursorParts: string[] = [];
    let p = 2;
    for (let f = 0; f < 5; f += 1) {
      const sp = rest.indexOf(' ', p);
      if (sp < 0) return { ok: false, reason: 'Truncated RFC 5424 header.' };
      cursorParts.push(rest.slice(p, sp));
      p = sp + 1;
    }
    const [tsStr, hostStr, appStr, procIdStr, msgIdStr] = cursorParts;
    const observedAt =
      (tsStr && tsStr !== '-' ? parseTimestampIso(tsStr) : null) ??
      options.defaultTimestamp ??
      new Date().toISOString();

    // Parse Structured Data: either '-' or one/more '[sdId k="v" ...]' blocks
    let msgStart = p;
    if (rest[p] === '-') {
      msgStart = p + 1;
      if (rest[msgStart] === ' ') msgStart += 1;
    } else if (rest[p] === '[') {
      let cur = p;
      const sd: Record<string, string> = {};
      while (cur < rest.length && rest[cur] === '[') {
        let end = cur + 1;
        let inQuotes = false;
        while (end < rest.length) {
          const c = rest[end];
          if (c === '\\' && inQuotes && end + 1 < rest.length) {
            end += 2;
            continue;
          }
          if (c === '"') inQuotes = !inQuotes;
          else if (c === ']' && !inQuotes) break;
          end += 1;
        }
        if (end >= rest.length || rest[end] !== ']') {
          return { ok: false, reason: 'Unterminated RFC 5424 structured data block.' };
        }
        const block = rest.slice(cur + 1, end);
        const spIdx = block.indexOf(' ');
        if (spIdx > 0) {
          const sdId = stripControlChars(block.slice(0, spIdx), 64);
          let kPos = spIdx + 1;
          while (kPos < block.length) {
            while (kPos < block.length && block[kPos] === ' ') kPos += 1;
            const eq = block.indexOf('="', kPos);
            if (eq < 0) break;
            const k = stripControlChars(block.slice(kPos, eq), 48);
            let vEnd = eq + 2;
            let val = '';
            while (vEnd < block.length && block[vEnd] !== '"') {
              if (block[vEnd] === '\\' && vEnd + 1 < block.length) {
                val += block[vEnd + 1] ?? '';
                vEnd += 2;
              } else {
                val += block[vEnd] ?? '';
                vEnd += 1;
              }
            }
            if (k) sd[`${sdId}.${k}`] = scrubTelemetrySecrets(stripControlChars(val, 256));
            kPos = vEnd + 1;
          }
        }
        cur = end + 1;
      }
      if (Object.keys(sd).length > 0) attrs.structured_data = sd;
      msgStart = cur;
      if (rest[msgStart] === ' ') msgStart += 1;
    }

    const rawMsg = rest.slice(msgStart);
    const auth = extractSyslogAuthSignals(rawMsg);
    const appName = appStr && appStr !== '-' ? cleanText(appStr, 120) : undefined;
    const sourceName = appName ?? options.defaultSourceName ?? 'syslog';
    if (procIdStr && procIdStr !== '-') attrs.proc_id = stripControlChars(procIdStr, 64);
    if (msgIdStr && msgIdStr !== '-') attrs.msg_id = stripControlChars(msgIdStr, 64);

    return {
      ok: true,
      event: siemEventInputSchema.parse({
        observed_at: observedAt,
        source_type: 'syslog',
        source_name: sourceName,
        category: auth.tags.includes('auth') ? 'authentication' : 'system_log',
        action:
          auth.action ??
          (msgIdStr && msgIdStr !== '-' ? cleanText(msgIdStr, 120) : undefined) ??
          'syslog_message',
        outcome: auth.outcome ?? 'logged',
        severity,
        host: hostStr && hostStr !== '-' ? cleanText(hostStr, 255) : undefined,
        actor: auth.actor,
        src_ip: auth.src_ip,
        message: cleanSecretScrubbed(rawMsg, 2000),
        tags: uniqueBounded(['syslog', 'rfc5424', ...auth.tags], SIEM_MAX_TAGS, 64),
        indicators: uniqueBounded([auth.src_ip], SIEM_MAX_INDICATORS, 256),
        mitre_techniques: [],
        attrs,
        raw_digest: buildDigest('syslog', sourceName, rawLine),
      }),
    };
  }

  // RFC 3164: Mmm DD HH:MM:SS HOST TAG[PID]: MSG. rsyslog can write an RFC 3339 time instead.
  const tokens = rest.trimStart().split(/\s+/);
  const isRfc3339 = RFC3339_TIMESTAMP_PATTERN.test(tokens[0] ?? '');
  const hostAt = isRfc3339 ? 1 : 3;
  if (tokens.length < hostAt + 2) return { ok: false, reason: 'Malformed RFC 3164 syslog line.' };
  const observedAt = isRfc3339
    ? parseTimestampIso(tokens[0])
    : parseRfc3164Timestamp(
        tokens[0] ?? '',
        tokens[1] ?? '',
        tokens[2] ?? '',
        options.defaultYear ?? new Date().getUTCFullYear(),
        options.receivedAt
      );
  if (!observedAt) return { ok: false, reason: 'Invalid syslog timestamp.' };

  const host = cleanText(tokens[hostAt], 255);
  // Locate the tag token in original string after host
  const timeToken = tokens[hostAt - 1] ?? '';
  const hostToken = tokens[hostAt] ?? '';
  const timeIdx = rest.indexOf(timeToken);
  const hostIdx = timeIdx >= 0 ? rest.indexOf(hostToken, timeIdx + timeToken.length) : -1;
  const afterHost =
    hostIdx >= 0
      ? rest.slice(hostIdx + hostToken.length).trimStart()
      : tokens.slice(hostAt + 1).join(' ');
  const colonIdx = afterHost.indexOf(':');
  let appName = options.defaultSourceName ?? 'syslog';
  let rawMsg = afterHost;
  if (colonIdx > 0 && colonIdx <= 80) {
    const tagPart = afterHost.slice(0, colonIdx).trim();
    const bracket = tagPart.indexOf('[');
    appName = cleanText(bracket > 0 ? tagPart.slice(0, bracket) : tagPart, 120) ?? appName;
    rawMsg = afterHost.slice(colonIdx + 1).trim();
  }

  const auth = extractSyslogAuthSignals(rawMsg);
  attrs.syslog_rfc = '3164';

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'syslog',
      source_name: appName,
      category: auth.tags.includes('auth') ? 'authentication' : 'system_log',
      action: auth.action ?? 'syslog_message',
      outcome: auth.outcome ?? 'logged',
      severity,
      host,
      actor: auth.actor,
      src_ip: auth.src_ip,
      message: cleanSecretScrubbed(rawMsg, 2000),
      tags: uniqueBounded(['syslog', 'rfc3164', ...auth.tags], SIEM_MAX_TAGS, 64),
      indicators: uniqueBounded([auth.src_ip], SIEM_MAX_INDICATORS, 256),
      mitre_techniques: [],
      attrs,
      raw_digest: buildDigest('syslog', appName, rawLine),
    }),
  };
}

function awsPartition(region: unknown): string {
  if (typeof region !== 'string') return 'aws';
  if (region.startsWith('us-gov-')) return 'aws-us-gov';
  return region.startsWith('cn-') ? 'aws-cn' : 'aws';
}

/**
 * The IAM user behind a console sign-in, named the same whether it failed or not. A failed one has
 * no ARN, and doesn't say under which path IAM keeps the user.
 */
function awsConsoleUser(
  userId: Record<string, unknown> | undefined,
  region: unknown
): string | undefined {
  const accountId = cleanText(userId?.accountId, 20) ?? '';
  const userName = cleanText(userId?.userName, 200) ?? '';
  if (userId?.type !== 'IAMUser' || !/^[0-9]{12}$/.test(accountId)) return undefined;
  return /^[\w+=,.@-]+$/.test(userName)
    ? `${awsPartition(region)}:${accountId}:${userName}`
    : undefined;
}

function parseCloudAuditObject(
  obj: Record<string, unknown>,
  rawLine: string,
  options: SiemParseOptions
): SiemParseLineResult {
  // 1. AWS CloudTrail
  if (typeof obj.eventSource === 'string' && typeof obj.eventName === 'string') {
    const observedAt = parseTimestampIso(obj.eventTime) ?? options.defaultTimestamp;
    if (!observedAt) return { ok: false, reason: 'CloudTrail event missing eventTime.' };
    const eventName = cleanText(obj.eventName, 120) ?? 'cloudtrail_event';
    const eventSource = cleanText(obj.eventSource, 120) ?? 'aws.cloudtrail';
    const userId = isRecord(obj.userIdentity) ? obj.userIdentity : undefined;
    const identityType = cleanText(userId?.type, 40) ?? '';
    const actor =
      cleanText(userId?.arn, 300) ??
      cleanText(userId?.userName, 300) ??
      cleanText(userId?.principalId, 300) ??
      (identityType || undefined);
    const errorCode = cleanText(obj.errorCode, 120);
    const errorMessage = cleanText(obj.errorMessage, 1000);
    let outcome: SiemOutcome = 'success';
    if (errorCode) {
      const ecLower = errorCode.toLowerCase();
      outcome =
        ecLower.includes('denied') || ecLower.includes('unauthorized') ? 'denied' : 'failure';
    } else if (eventName === 'ConsoleLogin' || eventName === 'CheckMfa') {
      // A failed sign-in has no errorCode. The result is under the event's own name.
      const result = isRecord(obj.responseElements) ? obj.responseElements[eventName] : undefined;
      if (result === 'Failure' || errorMessage) outcome = 'failure';
    }

    const reqParams = isRecord(obj.requestParameters) ? obj.requestParameters : undefined;
    let target: string | undefined;
    if (Array.isArray(obj.resources) && isRecord(obj.resources[0])) {
      target = cleanText(obj.resources[0].ARN, 500) ?? cleanText(obj.resources[0].accountId, 500);
    }
    target =
      target ??
      cleanText(reqParams?.bucketName, 500) ??
      cleanText(reqParams?.roleName, 500) ??
      cleanText(reqParams?.userName, 500) ??
      cleanText(reqParams?.name, 500);

    const srcIp = normalizeIpAddress(cleanText(obj.sourceIPAddress, 64) ?? '') ?? undefined;
    const tags: string[] = ['cloud_audit', 'aws_cloudtrail'];
    const mitre: string[] = [];
    let severity: Severity = outcome === 'denied' ? 'medium' : 'info';

    if (identityType.toLowerCase() === 'root') {
      tags.push('root_account');
      severity = 'critical';
      mitre.push('T1078.004');
    }
    if (eventName === 'StopLogging' || eventName === 'DeleteTrail' || eventName === 'UpdateTrail') {
      tags.push('audit_tamper', 'defense_evasion');
      severity = 'critical';
      mitre.push('T1562.008');
    }
    if (
      eventName === 'AttachUserPolicy' ||
      eventName === 'AttachRolePolicy' ||
      eventName === 'PutUserPolicy' ||
      eventName === 'PutRolePolicy' ||
      eventName === 'CreateAccessKey' ||
      eventName === 'AddUserToGroup' ||
      eventName === 'UpdateAssumeRolePolicy'
    ) {
      tags.push('iam_escalation', 'privilege_change');
      if (SEVERITY_RANK[severity] < SEVERITY_RANK.high) severity = 'high';
      mitre.push('T1098');
    }
    if (obj.requestParameters !== undefined && obj.requestParameters !== null) {
      const isPublicExposureOp =
        eventName === 'DeletePublicAccessBlock' ||
        eventName === 'PutBucketPolicy' ||
        eventName === 'PutBucketAcl';
      const inspected = inspectBoundedJsonValue(
        obj.requestParameters,
        'AWS CloudTrail requestParameters',
        isPublicExposureOp ? ['public-read', 'allusers'] : [],
        isPublicExposureOp
      );
      if (!inspected.ok) {
        return { ok: false, reason: inspected.reason };
      }
      if (
        isPublicExposureOp &&
        (eventName === 'DeletePublicAccessBlock' ||
          inspected.hasPrincipalWildcard ||
          inspected.matchedSubstrings.has('public-read') ||
          inspected.matchedSubstrings.has('allusers'))
      ) {
        tags.push('public_exposure');
        if (SEVERITY_RANK[severity] < SEVERITY_RANK.high) severity = 'high';
        mitre.push('T1537');
      }
    } else if (eventName === 'DeletePublicAccessBlock') {
      tags.push('public_exposure');
      if (SEVERITY_RANK[severity] < SEVERITY_RANK.high) severity = 'high';
      mitre.push('T1537');
    }
    if (eventName === 'GetObject') {
      tags.push('storage_read');
    }
    if (eventName === 'ConsoleLogin') {
      tags.push('auth');
      if (outcome === 'failure') tags.push('auth_failure');
    }

    const attrs: Record<string, unknown> = {
      cloud_provider: 'aws',
      event_source: eventSource,
    };
    if (cleanText(obj.awsRegion, 40)) attrs.region = cleanText(obj.awsRegion, 40);
    if (identityType) attrs.identity_type = identityType;
    // How AWS records a request without credentials, such as one to a public bucket.
    if (userId?.accountId === 'anonymous') attrs.anonymous_caller = true;
    if (errorCode) attrs.error_code = errorCode;
    const consoleUser =
      eventName === 'ConsoleLogin' ? awsConsoleUser(userId, obj.awsRegion) : undefined;
    if (consoleUser) attrs.console_user = consoleUser;

    return {
      ok: true,
      event: siemEventInputSchema.parse({
        observed_at: observedAt,
        source_type: 'cloud_audit',
        source_name: options.defaultSourceName ?? 'aws_cloudtrail',
        category: eventSource.split('.')[0] || 'cloud_audit',
        action: eventName,
        outcome,
        severity,
        host: cleanText(obj.recipientAccountId, 255) ?? cleanText(obj.awsRegion, 255),
        actor,
        target,
        src_ip: srcIp,
        user_agent: cleanText(obj.userAgent, 512),
        message: cleanSecretScrubbed(errorMessage ?? `${eventSource}:${eventName}`, 2000),
        tags: uniqueBounded(tags, SIEM_MAX_TAGS, 64),
        indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
        mitre_techniques: uniqueBounded(mitre, 24, 32),
        attrs,
        raw_digest: buildDigest('cloud_audit', 'aws_cloudtrail', rawLine),
      }),
    };
  }

  // 2. GCP Cloud Audit
  if (isRecord(obj.protoPayload)) {
    const pp = obj.protoPayload;
    const k8sEvent = gkeAuditAsK8sEvent(obj, pp);
    if (k8sEvent) {
      return parseK8sAuditObject(k8sEvent, rawLine, {
        ...options,
        defaultSourceName: options.defaultSourceName ?? 'gke_audit',
      });
    }
    const observedAt = parseTimestampIso(obj.timestamp) ?? options.defaultTimestamp;
    if (!observedAt) return { ok: false, reason: 'GCP Audit event missing timestamp.' };
    const methodName = cleanText(pp.methodName, 120) ?? 'gcp_audit_event';
    const serviceName = cleanText(pp.serviceName, 120) ?? 'gcp_audit';
    const authInfo = isRecord(pp.authenticationInfo) ? pp.authenticationInfo : undefined;
    const reqMeta = isRecord(pp.requestMetadata) ? pp.requestMetadata : undefined;
    const status = isRecord(pp.status) ? pp.status : undefined;
    const statusCode = typeof status?.code === 'number' ? status.code : 0;
    const outcome: SiemOutcome =
      statusCode === 0 ? 'success' : statusCode === 7 ? 'denied' : 'failure';
    const srcIp = normalizeIpAddress(cleanText(reqMeta?.callerIp, 64) ?? '') ?? undefined;
    const tags: string[] = ['cloud_audit', 'gcp_audit'];
    const mitre: string[] = [];
    let severity = mapSeverityString(obj.severity, 'info');
    const methodLower = methodName.toLowerCase();
    const isSetIamPolicy = methodLower.includes('setiampolicy');
    if (isSetIamPolicy) {
      tags.push('iam_escalation', 'privilege_change');
    }
    if (pp.request !== undefined && pp.request !== null) {
      const inspected = inspectBoundedJsonValue(
        pp.request,
        'GCP Cloud Audit request',
        isSetIamPolicy ? ['allusers', 'allauthenticatedusers'] : [],
        false
      );
      if (!inspected.ok) {
        return { ok: false, reason: inspected.reason };
      }
      if (
        isSetIamPolicy &&
        (inspected.matchedSubstrings.has('allusers') ||
          inspected.matchedSubstrings.has('allauthenticatedusers'))
      ) {
        tags.push('public_exposure');
        severity = 'high';
        mitre.push('T1537');
      }
    }
    if (methodLower.includes('storage.objects.get')) tags.push('storage_read');

    return {
      ok: true,
      event: siemEventInputSchema.parse({
        observed_at: observedAt,
        source_type: 'cloud_audit',
        source_name: options.defaultSourceName ?? 'gcp_audit',
        category: serviceName.slice(0, 80),
        action: methodName,
        outcome,
        severity,
        host: cleanText(obj.logName, 255),
        actor: cleanText(authInfo?.principalEmail, 300),
        target: cleanText(pp.resourceName, 500),
        src_ip: srcIp,
        user_agent: cleanText(reqMeta?.callerSuppliedUserAgent, 512),
        message: cleanSecretScrubbed(
          cleanText(status?.message, 1000) ?? `${serviceName}:${methodName}`,
          2000
        ),
        tags: uniqueBounded(tags, SIEM_MAX_TAGS, 64),
        indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
        mitre_techniques: uniqueBounded(mitre, 24, 32),
        attrs: { cloud_provider: 'gcp', service_name: serviceName },
        raw_digest: buildDigest('cloud_audit', 'gcp_audit', rawLine),
      }),
    };
  }

  // 3. Azure Activity Log
  if (obj.operationName !== undefined) {
    const observedAt =
      parseTimestampIso(obj.time) ??
      parseTimestampIso(obj.eventTimestamp) ??
      options.defaultTimestamp;
    if (!observedAt) return { ok: false, reason: 'Azure Activity event missing timestamp.' };
    const opName =
      typeof obj.operationName === 'string'
        ? cleanText(obj.operationName, 120)
        : isRecord(obj.operationName)
          ? cleanText(obj.operationName.value, 120)
          : undefined;
    const action = opName ?? 'azure_activity';
    const resultStr = cleanText(obj.resultType ?? obj.status, 32)?.toLowerCase() ?? '';
    const outcome: SiemOutcome =
      resultStr.includes('success') || resultStr === 'succeeded'
        ? 'success'
        : resultStr.includes('fail')
          ? 'failure'
          : resultStr.includes('deny') || resultStr.includes('forbid')
            ? 'denied'
            : 'unknown';
    const srcIp = normalizeIpAddress(cleanText(obj.callerIpAddress, 64) ?? '') ?? undefined;

    return {
      ok: true,
      event: siemEventInputSchema.parse({
        observed_at: observedAt,
        source_type: 'cloud_audit',
        source_name: options.defaultSourceName ?? 'azure_activity',
        category: cleanText(obj.category, 80) ?? 'azure_activity',
        action,
        outcome,
        severity: mapSeverityString(obj.level, 'info'),
        actor: cleanText(obj.caller, 300),
        target: cleanText(obj.resourceId, 500),
        src_ip: srcIp,
        message: cleanSecretScrubbed(action, 2000),
        tags: ['cloud_audit', 'azure_activity'],
        indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
        mitre_techniques: [],
        attrs: { cloud_provider: 'azure' },
        raw_digest: buildDigest('cloud_audit', 'azure_activity', rawLine),
      }),
    };
  }

  return { ok: false, reason: 'Unrecognized cloud_audit JSON structure.' };
}

/** Linear-time NGINX/Apache CLF/Combined text parser (zero ReDoS). */
function parseClfWafHttpLine(rawLine: string, options: SiemParseOptions): SiemParseLineResult {
  const line = rawLine.trim();
  const sp1 = line.indexOf(' ');
  if (sp1 <= 0) return { ok: false, reason: 'Malformed CLF line.' };
  const srcIp = normalizeIpAddress(line.slice(0, sp1));
  if (!srcIp) return { ok: false, reason: 'Invalid client IP in CLF log.' };

  const bracketOpen = line.indexOf('[', sp1);
  const bracketClose = bracketOpen > 0 ? line.indexOf(']', bracketOpen) : -1;
  if (bracketOpen < 0 || bracketClose < 0) return { ok: false, reason: 'Missing CLF timestamp.' };
  const observedAt = parseClfTimestamp(line.slice(bracketOpen + 1, bracketClose));
  if (!observedAt) return { ok: false, reason: 'Invalid CLF timestamp.' };

  // Extract optional auth user between IP and '['
  const preBracket = line
    .slice(sp1 + 1, bracketOpen)
    .trim()
    .split(/\s+/);
  const userToken = preBracket[1];
  const actor = userToken && userToken !== '-' ? cleanText(userToken, 300) : undefined;

  const q1 = line.indexOf('"', bracketClose);
  const q2 = q1 > 0 ? line.indexOf('"', q1 + 1) : -1;
  if (q1 < 0 || q2 < 0) return { ok: false, reason: 'Missing CLF request line.' };
  const reqParts = line.slice(q1 + 1, q2).split(' ');
  const httpMethod = cleanHttpMethod(reqParts[0]);
  const httpPath = cleanSecretScrubbed(reqParts[1], 1024);

  const afterReq = line.slice(q2 + 1).trim();
  const statusSp = afterReq.indexOf(' ');
  const statusToken = statusSp > 0 ? afterReq.slice(0, statusSp) : afterReq;
  const httpStatus = cleanHttpStatus(statusToken);

  // Extract optional "referer" and "user-agent"
  let userAgent: string | undefined;
  let trailing = '';
  const rq1 = afterReq.indexOf('"');
  if (rq1 >= 0) {
    const rq2 = afterReq.indexOf('"', rq1 + 1);
    const uq1 = rq2 > 0 ? afterReq.indexOf('"', rq2 + 1) : -1;
    const uq2 = uq1 > 0 ? afterReq.indexOf('"', uq1 + 1) : -1;
    if (uq1 > 0 && uq2 > uq1) {
      const uaRaw = afterReq.slice(uq1 + 1, uq2);
      if (uaRaw !== '-') userAgent = cleanText(uaRaw, 512);
      trailing = afterReq.slice(uq2 + 1).trim();
    }
  }

  // Optional trailing waf_action=block waf_rule=rule-123 host=api.example.com
  let wafAction: SiemWafAction | undefined;
  let wafRuleId: string | undefined;
  let host: string | undefined;
  if (trailing.length > 0) {
    for (const kv of trailing.split(/\s+/)) {
      const eq = kv.indexOf('=');
      if (eq <= 0) continue;
      const k = kv.slice(0, eq).toLowerCase();
      const v = kv.slice(eq + 1);
      if (k === 'waf_action') wafAction = normalizeWafAction(v);
      else if (k === 'waf_rule' || k === 'waf_rule_id') wafRuleId = cleanText(v, 200);
      else if (k === 'host') host = cleanText(v, 255);
    }
  }

  const attackTags = classifyHttpAttackTags(httpPath, userAgent);
  let outcome: SiemOutcome = 'success';
  if (wafAction === 'block' || wafAction === 'rate_limit') outcome = 'blocked';
  else if (wafAction === 'log' || wafAction === 'count') outcome = 'logged';
  else if (
    httpStatus !== undefined &&
    (httpStatus === 401 || httpStatus === 403 || httpStatus === 429)
  ) {
    outcome = 'denied';
  } else if (httpStatus !== undefined && httpStatus >= 500) {
    outcome = 'failure';
  }

  let severity: Severity = 'info';
  if (wafAction === 'block' || attackTags.includes('attack')) severity = 'medium';
  if (httpStatus !== undefined && httpStatus >= 500) severity = 'medium';
  if (attackTags.includes('rce') || attackTags.includes('sqli')) severity = 'high';

  const sourceName = options.defaultSourceName ?? 'nginx_clf';
  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'waf_http',
      source_name: sourceName,
      category: wafAction ? 'waf' : 'http_access',
      action: wafAction ? `waf_${wafAction}` : 'http_request',
      outcome,
      severity,
      host,
      actor,
      target: httpPath?.slice(0, 500),
      src_ip: srcIp,
      http_method: httpMethod,
      http_path: httpPath,
      http_status: httpStatus,
      waf_action: wafAction,
      waf_rule_id: wafRuleId,
      user_agent: userAgent,
      message: cleanSecretScrubbed(
        `${httpMethod ?? 'HTTP'} ${httpPath ?? '/'} -> ${httpStatus ?? 0}`,
        2000
      ),
      tags: uniqueBounded(['waf_http', 'nginx_clf', ...attackTags], SIEM_MAX_TAGS, 64),
      indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
      mitre_techniques: attackTags.includes('attack') ? ['T1190'] : [],
      attrs: {},
      raw_digest: buildDigest('waf_http', sourceName, rawLine),
    }),
  };
}

function parseWafHttpObject(
  obj: Record<string, unknown>,
  rawLine: string,
  options: SiemParseOptions
): SiemParseLineResult {
  // 1. AWS WAFv2 JSON
  if (
    typeof obj.webaclId === 'string' ||
    (isRecord(obj.httpRequest) && typeof obj.action === 'string')
  ) {
    const req = isRecord(obj.httpRequest) ? obj.httpRequest : {};
    const observedAt = parseTimestampIso(obj.timestamp) ?? options.defaultTimestamp;
    if (!observedAt) return { ok: false, reason: 'AWS WAF event missing timestamp.' };

    let host: string | undefined;
    let userAgent: string | undefined;
    if (Array.isArray(req.headers)) {
      for (const h of req.headers) {
        if (!isRecord(h)) continue;
        const hName = cleanText(h.name, 64)?.toLowerCase();
        if (hName === 'host') host = cleanText(h.value, 255);
        else if (hName === 'user-agent') userAgent = cleanText(h.value, 512);
      }
    }
    const uri = cleanText(req.uri, 1024) ?? '/';
    const args = cleanText(req.args, 512);
    const fullPath = cleanSecretScrubbed(args ? `${uri}?${args}` : uri, 1024);
    const srcIp = normalizeIpAddress(cleanText(req.clientIp, 64) ?? '') ?? undefined;
    const wafAction = normalizeWafAction(obj.action) ?? 'log';
    const ruleId = cleanText(obj.terminatingRuleId, 200);
    const attackTags = classifyHttpAttackTags(fullPath, userAgent);
    const outcome: SiemOutcome =
      wafAction === 'block' || wafAction === 'rate_limit'
        ? 'blocked'
        : wafAction === 'count' || wafAction === 'log'
          ? 'logged'
          : wafAction === 'challenge'
            ? 'denied'
            : 'success';
    const severity: Severity =
      attackTags.includes('rce') || attackTags.includes('sqli')
        ? 'high'
        : wafAction === 'block' || wafAction === 'challenge' || attackTags.includes('attack')
          ? 'medium'
          : 'info';
    const sourceName = options.defaultSourceName ?? 'aws_waf';

    return {
      ok: true,
      event: siemEventInputSchema.parse({
        observed_at: observedAt,
        source_type: 'waf_http',
        source_name: sourceName,
        category: 'waf',
        action: `waf_${wafAction}`,
        outcome,
        severity,
        host,
        target: fullPath?.slice(0, 500),
        src_ip: srcIp,
        src_country: cleanCountry(req.country),
        http_method: cleanHttpMethod(req.httpMethod),
        http_path: fullPath,
        http_status: wafAction === 'block' ? 403 : cleanHttpStatus(obj.httpStatus),
        waf_action: wafAction,
        waf_rule_id: ruleId,
        user_agent: userAgent,
        message: cleanSecretScrubbed(
          `AWS WAF ${wafAction} ${ruleId ?? ''} ${fullPath ?? '/'}`,
          2000
        ),
        tags: uniqueBounded(['waf_http', 'aws_waf', ...attackTags], SIEM_MAX_TAGS, 64),
        indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
        mitre_techniques: attackTags.includes('attack') ? ['T1190'] : [],
        attrs: { webacl_id: cleanText(obj.webaclId, 256) ?? '' },
        raw_digest: buildDigest('waf_http', sourceName, rawLine),
      }),
    };
  }

  // 2. Cloudflare Firewall / HTTP JSON
  if (
    typeof obj.RayID === 'string' ||
    typeof obj.ClientIP === 'string' ||
    obj.EdgeResponseStatus !== undefined
  ) {
    const observedAt =
      parseTimestampIso(obj.EdgeStartTimestamp) ??
      parseTimestampIso(obj.Timestamp) ??
      parseTimestampIso(obj.Datetime) ??
      options.defaultTimestamp;
    if (!observedAt) return { ok: false, reason: 'Cloudflare WAF event missing timestamp.' };

    const srcIp = normalizeIpAddress(cleanText(obj.ClientIP, 64) ?? '') ?? undefined;
    const httpPath = cleanSecretScrubbed(
      cleanText(obj.ClientRequestURI, 1024) ?? cleanText(obj.ClientRequestPath, 1024),
      1024
    );
    const httpMethod = cleanHttpMethod(obj.ClientRequestMethod);
    const httpStatus = cleanHttpStatus(obj.EdgeResponseStatus);
    const userAgent = cleanText(obj.ClientRequestUserAgent, 512);
    const fwActions = Array.isArray(obj.FirewallMatchesActions) ? obj.FirewallMatchesActions : [];
    const fwRules = Array.isArray(obj.FirewallMatchesRuleIDs) ? obj.FirewallMatchesRuleIDs : [];
    const wafAction = normalizeWafAction(obj.Action ?? fwActions[0]);
    const wafRuleId = cleanText(obj.RuleID ?? fwRules[0], 200);
    const ja3 = cleanText(obj.JA3Hash, 64)?.toLowerCase();
    const attackTags = classifyHttpAttackTags(httpPath, userAgent);

    let outcome: SiemOutcome = 'success';
    if (wafAction === 'block' || wafAction === 'rate_limit') outcome = 'blocked';
    else if (wafAction === 'challenge') outcome = 'denied';
    else if (wafAction === 'log' || wafAction === 'count') outcome = 'logged';
    else if (httpStatus !== undefined && httpStatus >= 500) outcome = 'failure';
    else if (
      httpStatus !== undefined &&
      (httpStatus === 401 || httpStatus === 403 || httpStatus === 429)
    ) {
      outcome = 'denied';
    }

    let severity: Severity = 'info';
    if (
      wafAction === 'block' ||
      attackTags.includes('attack') ||
      (httpStatus !== undefined && httpStatus >= 500)
    ) {
      severity = 'medium';
    }
    if (attackTags.includes('rce') || attackTags.includes('sqli')) severity = 'high';

    const attrs: Record<string, unknown> = {};
    if (cleanText(obj.RayID, 64)) attrs.ray_id = cleanText(obj.RayID, 64);
    if (ja3 && JA3_HEX_PATTERN.test(ja3)) attrs.ja3 = ja3;
    const sourceName = options.defaultSourceName ?? 'cloudflare_waf';

    return {
      ok: true,
      event: siemEventInputSchema.parse({
        observed_at: observedAt,
        source_type: 'waf_http',
        source_name: sourceName,
        category: wafAction ? 'waf' : 'http_access',
        action: wafAction ? `waf_${wafAction}` : 'http_request',
        outcome,
        severity,
        host: cleanText(obj.ClientRequestHost, 255),
        target: httpPath?.slice(0, 500),
        src_ip: srcIp,
        src_country: cleanCountry(obj.ClientCountry),
        http_method: httpMethod,
        http_path: httpPath,
        http_status: httpStatus,
        waf_action: wafAction,
        waf_rule_id: wafRuleId,
        user_agent: userAgent,
        message: cleanSecretScrubbed(
          `Cloudflare ${wafAction ?? 'http'} ${httpMethod ?? ''} ${httpPath ?? '/'} (${httpStatus ?? 0})`,
          2000
        ),
        tags: uniqueBounded(['waf_http', 'cloudflare', ...attackTags], SIEM_MAX_TAGS, 64),
        indicators: uniqueBounded(
          [srcIp, ja3 && JA3_HEX_PATTERN.test(ja3) ? `ja3:${ja3}` : undefined],
          SIEM_MAX_INDICATORS,
          256
        ),
        mitre_techniques: attackTags.includes('attack') ? ['T1190'] : [],
        attrs,
        raw_digest: buildDigest('waf_http', sourceName, rawLine),
      }),
    };
  }

  // 3. NGINX JSON access / WAF log
  const observedAt =
    parseTimestampIso(obj.time_iso8601) ??
    parseTimestampIso(obj.timestamp) ??
    parseTimestampIso(obj.time) ??
    options.defaultTimestamp;
  if (!observedAt) return { ok: false, reason: 'NGINX JSON event missing timestamp.' };

  const srcIp =
    normalizeIpAddress(cleanText(obj.remote_addr ?? obj.client_ip, 64) ?? '') ?? undefined;
  const httpPath = cleanSecretScrubbed(
    cleanText(obj.request_uri ?? obj.uri ?? obj.path, 1024),
    1024
  );
  const httpMethod = cleanHttpMethod(obj.request_method ?? obj.method);
  const httpStatus = cleanHttpStatus(obj.status ?? obj.http_status);
  const userAgent = cleanText(obj.http_user_agent ?? obj.user_agent, 512);
  const wafAction = normalizeWafAction(obj.waf_action);
  const wafRuleId = cleanText(obj.waf_rule_id, 200);
  const attackTags = classifyHttpAttackTags(httpPath, userAgent);

  let outcome: SiemOutcome = 'success';
  if (wafAction === 'block' || wafAction === 'rate_limit') outcome = 'blocked';
  else if (wafAction === 'log' || wafAction === 'count') outcome = 'logged';
  else if (httpStatus !== undefined && httpStatus >= 500) outcome = 'failure';
  else if (
    httpStatus !== undefined &&
    (httpStatus === 401 || httpStatus === 403 || httpStatus === 429)
  ) {
    outcome = 'denied';
  }

  let severity: Severity = 'info';
  if (
    wafAction === 'block' ||
    attackTags.includes('attack') ||
    (httpStatus !== undefined && httpStatus >= 500)
  ) {
    severity = 'medium';
  }
  if (attackTags.includes('rce') || attackTags.includes('sqli')) severity = 'high';
  const sourceName = options.defaultSourceName ?? 'nginx_json';

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'waf_http',
      source_name: sourceName,
      category: wafAction ? 'waf' : 'http_access',
      action: wafAction ? `waf_${wafAction}` : 'http_request',
      outcome,
      severity,
      host: cleanText(obj.host ?? obj.server_name, 255),
      actor: cleanText(obj.remote_user, 300),
      target: httpPath?.slice(0, 500),
      src_ip: srcIp,
      src_country: cleanCountry(obj.country ?? obj.src_country),
      http_method: httpMethod,
      http_path: httpPath,
      http_status: httpStatus,
      waf_action: wafAction,
      waf_rule_id: wafRuleId,
      user_agent: userAgent,
      message: cleanSecretScrubbed(
        `${httpMethod ?? 'HTTP'} ${httpPath ?? '/'} -> ${httpStatus ?? 0}`,
        2000
      ),
      tags: uniqueBounded(['waf_http', 'nginx_json', ...attackTags], SIEM_MAX_TAGS, 64),
      indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
      mitre_techniques: attackTags.includes('attack') ? ['T1190'] : [],
      attrs: {},
      raw_digest: buildDigest('waf_http', sourceName, rawLine),
    }),
  };
}

const K8S_API_VERSION_PATTERN = /^v[0-9]{1,3}(?:(?:alpha|beta)[0-9]{1,3})?$/;
/** From the mapping in google/rpc/code.proto. */
const HTTP_STATUS_BY_RPC_CODE: ReadonlyMap<number, number> = new Map([
  [0, 200],
  [1, 499],
  [3, 400],
  [4, 504],
  [5, 404],
  [6, 409],
  [7, 403],
  [8, 429],
  [9, 400],
  [10, 409],
  [11, 400],
  [12, 501],
  [14, 503],
  [16, 401],
]);

/**
 * GKE writes each API server event as a Cloud Audit entry with no `verb` or `objectRef`: the method
 * is `io.k8s.core.v1.pods.exec.create` and the path `core/v1/namespaces/demo/pods/web/exec`.
 * Returns null when the two disagree, because a wrong name would turn a named read into a list.
 */
function gkeAuditAsK8sEvent(
  obj: Record<string, unknown>,
  payload: Record<string, unknown>
): Record<string, unknown> | null {
  if (payload.serviceName !== 'k8s.io') return null;
  if (typeof payload.methodName !== 'string' || typeof payload.resourceName !== 'string') {
    return null;
  }
  const method = payload.methodName.split('.');
  const version = method.findIndex((part) => K8S_API_VERSION_PATTERN.test(part));
  const resource = method[version + 1];
  if (version < 0 || !resource || method.length < version + 3) return null;
  const subresource = method.slice(version + 2, -1).join('/') || undefined;

  let path = payload.resourceName.split('/').slice(2);
  let namespace: string | undefined;
  if (resource !== 'namespaces' && path[0] === 'namespaces') {
    namespace = path[1];
    path = path.slice(2);
  }
  if (path[0] !== resource || (subresource === undefined && path.length > 2)) return null;

  const auth = isRecord(payload.authenticationInfo) ? payload.authenticationInfo : {};
  const request = isRecord(payload.requestMetadata) ? payload.requestMetadata : {};
  const labels = isRecord(obj.resource) && isRecord(obj.resource.labels) ? obj.resource.labels : {};
  const rpcCode =
    isRecord(payload.status) && typeof payload.status.code === 'number' ? payload.status.code : 0;
  return {
    requestReceivedTimestamp: obj.timestamp,
    auditID: isRecord(obj.operation) ? obj.operation.id : undefined,
    verb: method.at(-1),
    host: labels.cluster_name,
    user: { username: cleanText(auth.principalEmail, 300) ?? auth.principalSubject },
    impersonatedUser: { username: auth.authoritySelector },
    sourceIPs: [request.callerIp],
    userAgent: request.callerSuppliedUserAgent,
    objectRef: {
      namespace,
      resource,
      subresource,
      name: path[1],
    },
    responseStatus: { code: HTTP_STATUS_BY_RPC_CODE.get(rpcCode) ?? 500 },
    requestObject: payload.request,
  };
}

function parseK8sAuditObject(
  obj: Record<string, unknown>,
  rawLine: string,
  options: SiemParseOptions
): SiemParseLineResult {
  const observedAt =
    parseTimestampIso(obj.requestReceivedTimestamp) ??
    parseTimestampIso(obj.stageTimestamp) ??
    options.defaultTimestamp;
  if (!observedAt) return { ok: false, reason: 'Kubernetes audit event missing timestamp.' };

  const verb = cleanText(obj.verb, 32)?.toLowerCase() ?? 'unknown';
  const objRef = isRecord(obj.objectRef) ? obj.objectRef : undefined;
  const ns = cleanText(objRef?.namespace, 128);
  const resource = cleanText(objRef?.resource, 80)?.toLowerCase() ?? 'resource';
  const subresource = cleanText(objRef?.subresource, 64)?.toLowerCase();
  const objName = cleanText(objRef?.name, 200);
  const resourcePath = subresource ? `${resource}/${subresource}` : resource;
  const action = cleanText(`${verb}:${resourcePath}`, 120) ?? verb;
  const target = cleanText([ns, resourcePath, objName].filter(Boolean).join('/'), 500);

  const userObj = isRecord(obj.user) ? obj.user : undefined;
  const impUser = isRecord(obj.impersonatedUser) ? obj.impersonatedUser : undefined;
  const username = cleanText(userObj?.username, 300);
  const impersonated = cleanText(impUser?.username, 300);
  const actor = impersonated ?? username;
  const impersonator = impersonated === undefined ? undefined : (username ?? 'unknown');

  const sourceIps = Array.isArray(obj.sourceIPs) ? obj.sourceIPs : [];
  const srcIp = normalizeIpAddress(cleanText(sourceIps[0], 64) ?? '') ?? undefined;
  const respStatus = isRecord(obj.responseStatus) ? obj.responseStatus : undefined;
  const httpStatus = cleanHttpStatus(respStatus?.code);
  const outcome: SiemOutcome =
    httpStatus === undefined
      ? 'unknown'
      : httpStatus < 400
        ? 'success'
        : httpStatus === 401 || httpStatus === 403
          ? 'denied'
          : 'failure';

  const tags: string[] = ['k8s_audit'];
  const mitre: string[] = [];
  let severity: Severity = outcome === 'denied' ? 'medium' : 'info';

  if (ns) tags.push(`ns:${ns.slice(0, 48)}`);
  if (resourcePath === 'pods/exec' || resourcePath === 'pods/attach') {
    tags.push('k8s_pod_exec');
    severity = ns === 'prod' || ns === 'production' || ns === 'kube-system' ? 'high' : 'medium';
    mitre.push('T1609');
  }
  if (impersonator !== undefined) tags.push('k8s_impersonated');
  if (resource === 'secrets' && (verb === 'get' || verb === 'list' || verb === 'watch')) {
    tags.push('k8s_secret_read');
    // Without a namespace, a name filter still returns that secret from every namespace.
    if (verb !== 'get' && (objName === undefined || ns === undefined)) {
      tags.push('k8s_secret_list');
    }
    if (SEVERITY_RANK[severity] < SEVERITY_RANK.medium) severity = 'medium';
    mitre.push('T1552.007');
  }
  let reqObjHasClusterAdmin = false;
  if (obj.requestObject !== undefined && obj.requestObject !== null) {
    const inspected = inspectBoundedJsonValue(
      obj.requestObject,
      'Kubernetes audit requestObject',
      ['cluster-admin'],
      false
    );
    if (!inspected.ok) {
      return { ok: false, reason: inspected.reason };
    }
    reqObjHasClusterAdmin = inspected.matchedSubstrings.has('cluster-admin');
  }
  if (
    resource === 'clusterrolebindings' &&
    (verb === 'create' || verb === 'update' || verb === 'patch') &&
    (reqObjHasClusterAdmin || (objName ?? '').toLowerCase().includes('cluster-admin'))
  ) {
    tags.push('k8s_cluster_admin_binding', 'privilege_change');
    severity = 'critical';
    mitre.push('T1098', 'T1609');
  }
  if (actor === 'system:anonymous') {
    tags.push('k8s_anonymous');
    if (SEVERITY_RANK[severity] < SEVERITY_RANK.high) severity = 'high';
  }

  const attrs: Record<string, unknown> = {
    k8s_verb: verb,
    k8s_resource: resourcePath,
  };
  if (ns) attrs.k8s_namespace = ns;
  if (objName) attrs.k8s_object_name = objName;
  if (impersonator !== undefined) attrs.k8s_impersonator = impersonator;
  if (cleanText(obj.auditID, 128)) attrs.audit_id = cleanText(obj.auditID, 128);
  const sourceName = options.defaultSourceName ?? 'k8s_apiserver';

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'k8s_audit',
      source_name: sourceName,
      category: 'k8s_audit',
      action,
      outcome,
      severity,
      host: cleanText(obj.host, 255) ?? ns,
      actor,
      target,
      src_ip: srcIp,
      http_path: cleanSecretScrubbed(obj.requestURI, 1024),
      http_status: httpStatus,
      user_agent: cleanText(obj.userAgent, 512),
      message: cleanSecretScrubbed(
        `k8s ${action} ${target ?? ''} by ${actor ?? 'unknown'}` +
          `${impersonator === undefined ? '' : ` impersonated by ${impersonator}`} (${httpStatus ?? 0})`,
        2000
      ),
      tags: uniqueBounded(tags, SIEM_MAX_TAGS, 64),
      indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
      mitre_techniques: uniqueBounded(mitre, 24, 32),
      attrs,
      raw_digest: buildDigest('k8s_audit', sourceName, rawLine),
    }),
  };
}

// ---------------------------------------------------------------------------
// 3b. Pure-TS Shannon-Entropy DNS Tunneling & DGA Scorer + DNS & SCM Parsers
// ---------------------------------------------------------------------------

const COMMON_SECOND_LEVEL_TLDS = new Set(['co', 'com', 'org', 'net', 'gov', 'edu', 'ac']);
const VOWEL_CODES = new Set([0x61, 0x65, 0x69, 0x6f, 0x75, 0x79]); // a e i o u y

export interface DnsEntropyScore {
  readonly qname: string;
  readonly subdomain: string;
  readonly total_length: number;
  readonly label_count: number;
  readonly max_label_length: number;
  readonly subdomain_entropy: number;
  readonly sld_entropy: number;
  readonly consonant_ratio: number;
  readonly digit_ratio: number;
  readonly max_consonant_run: number;
  readonly hex_or_base32_like: boolean;
  readonly tunneling_score: number;
  readonly dga_score: number;
  readonly dns_tunneling_suspect: boolean;
  readonly dga_suspect: boolean;
}

function computeCharShannonEntropy(text: string): number {
  const len = text.length;
  if (len <= 1) return 0;
  const counts = new Map<number, number>();
  for (let i = 0; i < len; i += 1) {
    const code = text.charCodeAt(i);
    counts.set(code, (counts.get(code) ?? 0) + 1);
  }
  let h = 0;
  for (const count of counts.values()) {
    const p = count / len;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 10_000) / 10_000;
}

function analyzeLabelCharStats(label: string): {
  consonantRatio: number;
  digitRatio: number;
  maxConsonantRun: number;
  isHexOrBase32: boolean;
} {
  let letters = 0;
  let consonants = 0;
  let digits = 0;
  let alnum = 0;
  let curConsonantRun = 0;
  let maxConsonantRun = 0;
  let allHex = label.length >= 16;
  let allBase32 = label.length >= 16;

  for (let i = 0; i < label.length; i += 1) {
    const c = label.charCodeAt(i);
    const isLower = c >= 0x61 && c <= 0x7a;
    const isDigit = c >= 0x30 && c <= 0x39;
    const isHexChar = isDigit || (c >= 0x61 && c <= 0x66);
    const isBase32Char = isLower || (c >= 0x32 && c <= 0x37);
    if (!isHexChar) allHex = false;
    if (!isBase32Char) allBase32 = false;

    if (isLower) {
      letters += 1;
      alnum += 1;
      if (VOWEL_CODES.has(c)) {
        curConsonantRun = 0;
      } else {
        consonants += 1;
        curConsonantRun += 1;
        if (curConsonantRun > maxConsonantRun) maxConsonantRun = curConsonantRun;
      }
    } else if (isDigit) {
      digits += 1;
      alnum += 1;
      curConsonantRun = 0;
    } else {
      curConsonantRun = 0;
    }
  }

  const consonantRatio = letters > 0 ? Math.round((consonants / letters) * 10_000) / 10_000 : 0;
  const digitRatio = alnum > 0 ? Math.round((digits / alnum) * 10_000) / 10_000 : 0;
  return {
    consonantRatio,
    digitRatio,
    maxConsonantRun,
    isHexOrBase32: allHex || allBase32,
  };
}

/** One hex digit per label, as in a reverse lookup. Any other name under ip6.arpa is scored. */
const IPV6_REVERSE_NAME_PATTERN = /^(?:[0-9a-f]\.){1,32}ip6\.arpa$/;

/**
 * Pure TypeScript O(n) linear-time Shannon-entropy DNS Tunneling and DGA scorer.
 * Computes subdomain entropy, SLD entropy, max label length, total query length,
 * consonant/digit ratios, and longest consonant run without regex backtracking.
 */
export function scoreDnsTunnelingAndDga(rawQname: string): DnsEntropyScore {
  let cleaned = stripControlChars(rawQname, 255).toLowerCase();
  while (cleaned.endsWith('.')) cleaned = cleaned.slice(0, -1);
  while (cleaned.startsWith('.')) cleaned = cleaned.slice(1);

  const labels = cleaned.split('.').filter((part) => part.length > 0);
  const labelCount = labels.length;
  let maxLabelLength = 0;
  for (const label of labels) {
    if (label.length > maxLabelLength) maxLabelLength = label.length;
  }

  let baseLabelsCount = 2;
  if (labelCount >= 3) {
    const tld = labels[labelCount - 1] ?? '';
    const secondLevel = labels[labelCount - 2] ?? '';
    if (tld.length === 2 && COMMON_SECOND_LEVEL_TLDS.has(secondLevel)) {
      baseLabelsCount = 3;
    }
  }

  const subdomainLabels =
    labelCount > baseLabelsCount ? labels.slice(0, labelCount - baseLabelsCount) : [];
  const subdomain = subdomainLabels.join('.');
  const subdomainCompact = subdomainLabels.join('');
  const sld =
    labelCount >= baseLabelsCount
      ? (labels[labelCount - baseLabelsCount] ?? '')
      : (labels[0] ?? '');

  const subdomainEntropy = computeCharShannonEntropy(subdomainCompact);
  const sldEntropy = computeCharShannonEntropy(sld);

  let longestSubLabel = '';
  for (const label of subdomainLabels) {
    if (label.length > longestSubLabel.length) longestSubLabel = label;
  }

  // Choose candidate label for DGA character-distribution scoring
  const firstLabel = labels[0] ?? '';
  const dgaCandidate =
    labelCount <= baseLabelsCount
      ? sld
      : firstLabel.length >= 10 && firstLabel.length <= 28
        ? firstLabel
        : sld.length >= 10
          ? sld
          : longestSubLabel;

  const subStats = analyzeLabelCharStats(longestSubLabel || subdomainCompact);
  const dgaStats = analyzeLabelCharStats(dgaCandidate);
  const reportedStats = subdomainCompact.length >= 10 ? subStats : dgaStats;

  const isIpv6ReverseName = IPV6_REVERSE_NAME_PATTERN.test(cleaned);

  // Deterministic DNS Tunneling score (0..100)
  let tunnelingScore = 0;
  if (subdomainCompact.length >= 20) {
    if (subdomainEntropy >= 4.0) tunnelingScore += 40;
    else if (subdomainEntropy >= 3.55) tunnelingScore += 30;
    else if (subdomainEntropy >= 3.2) tunnelingScore += 18;
  }
  if (maxLabelLength >= 42) tunnelingScore += 35;
  else if (maxLabelLength >= 30) tunnelingScore += 25;
  else if (subdomainCompact.length >= 32) tunnelingScore += 20;

  if (cleaned.length >= 90) tunnelingScore += 20;
  else if (cleaned.length >= 60) tunnelingScore += 12;

  if (labelCount >= 5 && subdomainCompact.length >= 24) tunnelingScore += 10;
  if (subStats.isHexOrBase32 && subdomainEntropy >= 3.2) tunnelingScore += 15;
  if (subdomainCompact.length >= 20 && subStats.digitRatio >= 0.25) tunnelingScore += 10;
  tunnelingScore = isIpv6ReverseName ? 0 : Math.min(100, tunnelingScore);

  // Deterministic DGA score (0..100)
  let dgaScore = 0;
  const dgaCandidateEntropy =
    dgaCandidate === sld ? sldEntropy : computeCharShannonEntropy(dgaCandidate);
  if (dgaCandidate.length >= 10 && dgaCandidate.length <= 32) {
    if (dgaCandidateEntropy >= 3.4) dgaScore += 30;
    else if (dgaCandidateEntropy >= 3.1) dgaScore += 20;

    if (dgaStats.consonantRatio >= 0.85) dgaScore += 25;
    else if (dgaStats.consonantRatio >= 0.78 && dgaStats.digitRatio >= 0.15) dgaScore += 15;

    if (dgaStats.maxConsonantRun >= 6) dgaScore += 25;
    else if (dgaStats.maxConsonantRun >= 5) dgaScore += 18;

    if (dgaStats.digitRatio >= 0.2 && dgaStats.digitRatio <= 0.65) dgaScore += 20;
    else if (dgaStats.digitRatio >= 0.12 && dgaStats.consonantRatio >= 0.85) dgaScore += 15;
  }
  dgaScore = isIpv6ReverseName ? 0 : Math.min(100, dgaScore);

  const dnsTunnelingSuspect = tunnelingScore >= 55;
  const dgaSuspect = dgaScore >= 55;

  return {
    qname: cleaned,
    subdomain,
    total_length: cleaned.length,
    label_count: labelCount,
    max_label_length: maxLabelLength,
    subdomain_entropy: subdomainEntropy,
    sld_entropy: sldEntropy,
    consonant_ratio: reportedStats.consonantRatio,
    digit_ratio: reportedStats.digitRatio,
    max_consonant_run: Math.max(subStats.maxConsonantRun, dgaStats.maxConsonantRun),
    hex_or_base32_like: subStats.isHexOrBase32,
    tunneling_score: tunnelingScore,
    dga_score: dgaScore,
    dns_tunneling_suspect: dnsTunnelingSuspect,
    dga_suspect: dgaSuspect,
  };
}

function normalizeDnsQtype(raw: unknown): string {
  const s = cleanText(raw, 16)?.toUpperCase();
  if (s && DNS_QTYPES.has(s)) return s;
  if (typeof raw === 'number') {
    if (raw === 1) return 'A';
    if (raw === 28) return 'AAAA';
    if (raw === 5) return 'CNAME';
    if (raw === 16) return 'TXT';
    if (raw === 15) return 'MX';
    if (raw === 10) return 'NULL';
  }
  return 'A';
}

function normalizeDnsRcode(raw: unknown): string {
  if (typeof raw === 'number') {
    if (raw === 0) return 'NOERROR';
    if (raw === 2) return 'SERVFAIL';
    if (raw === 3) return 'NXDOMAIN';
    if (raw === 5) return 'REFUSED';
    return 'NOERROR';
  }
  const s = cleanText(raw, 24)?.toUpperCase();
  if (s && DNS_RCODES.has(s)) return s;
  return 'NOERROR';
}

function stripIpPort(token: string): string | undefined {
  const trimmed = token.trim();
  if (!trimmed) return undefined;
  if (trimmed.startsWith('[')) {
    const close = trimmed.indexOf(']');
    if (close > 1) return normalizeIpAddress(trimmed.slice(1, close)) ?? undefined;
  }
  const hashIdx = trimmed.indexOf('#');
  if (hashIdx > 0) {
    return normalizeIpAddress(trimmed.slice(0, hashIdx)) ?? undefined;
  }
  const direct = normalizeIpAddress(trimmed);
  if (direct) return direct;
  const lastColon = trimmed.lastIndexOf(':');
  if (lastColon > 0) {
    return normalizeIpAddress(trimmed.slice(0, lastColon)) ?? undefined;
  }
  return undefined;
}

function parseBindTimestamp(datePart: string, timePart: string): string | null {
  // Format: 28-Dec-2026 12:00:00.123
  const dPieces = datePart.split('-');
  if (dPieces.length !== 3) return null;
  const day = Number.parseInt(dPieces[0] ?? '', 10);
  const mon = MONTH_INDEX[(dPieces[1] ?? '').toLowerCase()];
  const year = Number.parseInt(dPieces[2] ?? '', 10);
  if (mon === undefined || !Number.isInteger(day) || !Number.isInteger(year)) return null;
  const dotIdx = timePart.indexOf('.');
  const hms = (dotIdx >= 0 ? timePart.slice(0, dotIdx) : timePart).split(':');
  if (hms.length !== 3) return null;
  const h = Number.parseInt(hms[0] ?? '', 10);
  const m = Number.parseInt(hms[1] ?? '', 10);
  const s = Number.parseInt(hms[2] ?? '', 10);
  const ms =
    dotIdx >= 0 ? Number.parseInt((timePart.slice(dotIdx + 1) + '000').slice(0, 3), 10) : 0;
  if (
    day < 1 ||
    day > 31 ||
    year < 1970 ||
    year > 2100 ||
    h < 0 ||
    h > 23 ||
    m < 0 ||
    m > 59 ||
    s < 0 ||
    s > 60 ||
    Number.isNaN(ms)
  ) {
    return null;
  }
  const d = new Date(Date.UTC(year, mon, day, h, m, s, ms));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function buildDnsSiemEvent(
  fields: {
    observedAt: string;
    sourceName: string;
    qnameRaw: string;
    qtype: string;
    rcode: string;
    srcIp?: string | undefined;
    destIp?: string | undefined;
    host?: string | undefined;
    actor?: string | undefined;
    blocked?: boolean | undefined;
    policyName?: string | undefined;
    transport?: string | undefined;
  },
  rawLine: string
): SiemParseLineResult {
  const score = scoreDnsTunnelingAndDga(fields.qnameRaw);
  if (score.qname.length < 3 || !score.qname.includes('.')) {
    return { ok: false, reason: 'DNS query event missing valid domain name.' };
  }

  const tags: string[] = ['dns_query', `qtype:${fields.qtype.toLowerCase()}`];
  const mitre: string[] = [];
  let severity: Severity = 'info';

  if (fields.rcode === 'NXDOMAIN') tags.push('nxdomain');
  else if (fields.rcode === 'REFUSED' || fields.rcode === 'SERVFAIL') {
    tags.push(`rcode:${fields.rcode.toLowerCase()}`);
  }

  if (score.dns_tunneling_suspect) {
    tags.push('dns_tunneling_suspect');
    mitre.push('T1071.004');
    severity = 'high';
  }
  if (score.dga_suspect) {
    tags.push('dga_suspect');
    mitre.push('T1568.002');
    if (fields.rcode === 'NXDOMAIN') {
      severity = 'high';
    } else if (SEVERITY_RANK[severity] < SEVERITY_RANK.medium) {
      severity = 'medium';
    }
  }
  if (fields.blocked) {
    tags.push('dns_blocked');
    if (SEVERITY_RANK[severity] < SEVERITY_RANK.medium) severity = 'medium';
  }

  let outcome: SiemOutcome = 'success';
  if (fields.blocked || fields.rcode === 'REFUSED') outcome = 'blocked';
  else if (fields.rcode === 'NXDOMAIN' || fields.rcode === 'SERVFAIL') outcome = 'failure';

  const attrs: Record<string, unknown> = {
    qname: score.qname,
    domain: score.qname,
    qtype: fields.qtype,
    rcode: fields.rcode,
    subdomain_entropy: score.subdomain_entropy,
    sld_entropy: score.sld_entropy,
    max_label_length: score.max_label_length,
    total_length: score.total_length,
    consonant_ratio: score.consonant_ratio,
    digit_ratio: score.digit_ratio,
    tunneling_score: score.tunneling_score,
    dga_score: score.dga_score,
    dns_tunneling_suspect: score.dns_tunneling_suspect,
    dga_suspect: score.dga_suspect,
  };
  if (fields.transport) attrs.transport = fields.transport;
  if (fields.policyName) attrs.policy_name = fields.policyName;

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: fields.observedAt,
      source_type: 'dns_query',
      source_name: fields.sourceName,
      category: 'dns',
      action: `dns_query_${fields.qtype.toLowerCase()}`,
      outcome,
      severity,
      host: fields.host,
      actor: fields.actor,
      target: score.qname.slice(0, 500),
      src_ip: fields.srcIp,
      dest_ip: fields.destIp,
      message: cleanSecretScrubbed(
        `DNS ${fields.qtype} ${score.qname} -> ${fields.rcode} (H=${score.subdomain_entropy}, tun=${score.tunneling_score}, dga=${score.dga_score})`,
        2000
      ),
      tags: uniqueBounded(tags, SIEM_MAX_TAGS, 64),
      indicators: uniqueBounded([fields.srcIp, score.qname], SIEM_MAX_INDICATORS, 256),
      mitre_techniques: uniqueBounded(mitre, 24, 32),
      attrs,
      raw_digest: buildDigest('dns_query', fields.sourceName, rawLine),
    }),
  };
}

/**
 * Linear-time zero-ReDoS DNS query parser supporting CoreDNS, AWS Route53 Resolver,
 * Cloudflare Gateway DNS, and Zeek/BIND JSON or pipe/space/tab text logs, enriched
 * with pure-TS Shannon-entropy DNS tunneling and DGA scoring.
 */
export function parseDnsQueryLine(
  rawLine: string,
  options: SiemParseOptions = {}
): SiemParseLineResult {
  if (typeof rawLine !== 'string') {
    return { ok: false, reason: 'DNS query line must be a string.' };
  }
  const trimmed = rawLine.trim();
  if (trimmed.length === 0) return { ok: false, reason: 'Empty DNS query line.' };
  if (Buffer.byteLength(trimmed, 'utf8') > SIEM_MAX_LINE_BYTES) {
    return { ok: false, reason: `DNS query line exceeds ${SIEM_MAX_LINE_BYTES} byte limit.` };
  }

  // 1. JSON DNS logs (Route53 Resolver, Cloudflare Gateway DNS, CoreDNS/Zeek JSON)
  if (trimmed.startsWith('{')) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      return { ok: false, reason: 'Malformed JSON in dns_query log.' };
    }
    if (!isRecord(parsed)) return { ok: false, reason: 'Expected JSON object for dns_query log.' };

    // AWS Route53 Resolver Query Log
    if (typeof parsed.query_name === 'string') {
      const observedAt =
        parseTimestampIso(parsed.query_timestamp) ??
        parseTimestampIso(parsed.timestamp) ??
        options.defaultTimestamp;
      if (!observedAt) return { ok: false, reason: 'Route53 DNS log missing timestamp.' };
      return buildDnsSiemEvent(
        {
          observedAt,
          sourceName: options.defaultSourceName ?? 'route53_resolver',
          qnameRaw: parsed.query_name,
          qtype: normalizeDnsQtype(parsed.query_type),
          rcode: normalizeDnsRcode(parsed.rcode),
          srcIp: normalizeIpAddress(cleanText(parsed.srcaddr, 64) ?? '') ?? undefined,
          host: cleanText(parsed.vpc_id, 255) ?? cleanText(parsed.account_id, 255),
          transport: cleanText(parsed.transport, 16)?.toLowerCase(),
        },
        trimmed
      );
    }

    // Cloudflare Gateway DNS JSON
    if (typeof parsed.QueryName === 'string') {
      const observedAt =
        parseTimestampIso(parsed.Datetime) ??
        parseTimestampIso(parsed.Timestamp) ??
        options.defaultTimestamp;
      if (!observedAt) return { ok: false, reason: 'Cloudflare Gateway DNS missing timestamp.' };
      const decision = cleanText(parsed.ResolverDecision ?? parsed.Action, 32)?.toLowerCase() ?? '';
      const blocked =
        decision.includes('block') || decision.includes('deny') || decision.includes('override');
      return buildDnsSiemEvent(
        {
          observedAt,
          sourceName: options.defaultSourceName ?? 'cloudflare_gateway_dns',
          qnameRaw: parsed.QueryName,
          qtype: normalizeDnsQtype(parsed.QueryType ?? parsed.QueryTypeName),
          rcode: normalizeDnsRcode(parsed.RCode ?? parsed.ResponseCode),
          srcIp:
            normalizeIpAddress(cleanText(parsed.SrcIP ?? parsed.ClientIP, 64) ?? '') ?? undefined,
          destIp: normalizeIpAddress(cleanText(parsed.DstIP, 64) ?? '') ?? undefined,
          host: cleanText(parsed.LocationName ?? parsed.DeviceName, 255),
          actor: cleanText(parsed.Email ?? parsed.UserEmail, 300),
          blocked,
          policyName: cleanText(parsed.PolicyName, 128),
          transport: cleanText(parsed.Protocol, 16)?.toLowerCase(),
        },
        trimmed
      );
    }

    // CoreDNS / Zeek / Generic DNS JSON
    const qnameRaw =
      cleanText(parsed.qname, 255) ?? cleanText(parsed.query, 255) ?? cleanText(parsed.name, 255);
    if (!qnameRaw) return { ok: false, reason: 'DNS JSON event missing qname/query.' };
    const observedAt =
      parseTimestampIso(parsed.ts) ??
      parseTimestampIso(parsed.time) ??
      parseTimestampIso(parsed.timestamp) ??
      options.defaultTimestamp;
    if (!observedAt) return { ok: false, reason: 'DNS JSON event missing valid timestamp.' };
    const isZeek = parsed['id.orig_h'] !== undefined || parsed.qtype_name !== undefined;
    const srcIp =
      normalizeIpAddress(
        cleanText(parsed.client_ip ?? parsed.src_ip ?? parsed.remote ?? parsed['id.orig_h'], 64) ??
          ''
      ) ?? undefined;
    const destIp =
      normalizeIpAddress(
        cleanText(parsed.server_ip ?? parsed.dest_ip ?? parsed['id.resp_h'], 64) ?? ''
      ) ?? undefined;
    return buildDnsSiemEvent(
      {
        observedAt,
        sourceName: options.defaultSourceName ?? (isZeek ? 'zeek_dns' : 'coredns'),
        qnameRaw,
        qtype: normalizeDnsQtype(parsed.qtype_name ?? parsed.qtype ?? parsed.type),
        rcode: normalizeDnsRcode(parsed.rcode_name ?? parsed.rcode),
        srcIp,
        destIp,
        host: cleanText(parsed.host ?? parsed.server, 255),
        transport: cleanText(parsed.proto ?? parsed.protocol, 16)?.toLowerCase(),
      },
      trimmed
    );
  }

  // 2. CoreDNS text format: [ts] [INFO] <ip>:<port> - <id> "<qtype> IN <qname> <proto> ..." <rcode>
  const infoIdx = trimmed.indexOf('[INFO] ');
  if (infoIdx >= 0 && infoIdx < 40) {
    const leadingTs = infoIdx > 0 ? parseTimestampIso(trimmed.slice(0, infoIdx).trim()) : null;
    const observedAt = leadingTs ?? options.defaultTimestamp ?? new Date().toISOString();
    const afterInfo = trimmed.slice(infoIdx + '[INFO] '.length).trim();
    const firstSpace = afterInfo.indexOf(' ');
    const srcIp = firstSpace > 0 ? stripIpPort(afterInfo.slice(0, firstSpace)) : undefined;
    const q1 = afterInfo.indexOf('"');
    const q2 = q1 > 0 ? afterInfo.indexOf('"', q1 + 1) : -1;
    if (q1 < 0 || q2 < 0) return { ok: false, reason: 'Malformed CoreDNS log query section.' };
    const inner = afterInfo
      .slice(q1 + 1, q2)
      .trim()
      .split(/\s+/);
    const qtype = normalizeDnsQtype(inner[0]);
    const qnameRaw = inner[2] ?? '';
    const transport = cleanText(inner[3], 16)?.toLowerCase();
    const afterQuote = afterInfo
      .slice(q2 + 1)
      .trim()
      .split(/\s+/);
    const rcode = normalizeDnsRcode(afterQuote[0]);
    return buildDnsSiemEvent(
      {
        observedAt,
        sourceName: options.defaultSourceName ?? 'coredns',
        qnameRaw,
        qtype,
        rcode,
        srcIp,
        transport,
      },
      trimmed
    );
  }

  // 3. BIND query log format: <date> <time> queries: info: client [@0x...] <ip>#<port> (...): query: <qname> IN <qtype> ...
  const queryMarker = trimmed.indexOf(': query: ');
  if (queryMarker > 0) {
    const headTokens = trimmed.slice(0, queryMarker).split(/\s+/);
    let observedAt =
      parseBindTimestamp(headTokens[0] ?? '', headTokens[1] ?? '') ??
      parseTimestampIso(headTokens[0]) ??
      options.defaultTimestamp ??
      new Date().toISOString();
    if (!observedAt) observedAt = new Date().toISOString();
    let srcIp: string | undefined;
    for (let i = 0; i < headTokens.length; i += 1) {
      if (headTokens[i] === 'client') {
        const nextTok = headTokens[i + 1] ?? '';
        const ipTok = nextTok.startsWith('@0x') ? (headTokens[i + 2] ?? '') : nextTok;
        srcIp = stripIpPort(ipTok);
        break;
      }
    }
    const tailTokens = trimmed
      .slice(queryMarker + ': query: '.length)
      .trim()
      .split(/\s+/);
    const qnameRaw = tailTokens[0] ?? '';
    const qtype = normalizeDnsQtype(tailTokens[2] ?? tailTokens[1]);
    return buildDnsSiemEvent(
      {
        observedAt,
        sourceName: options.defaultSourceName ?? 'bind_dns',
        qnameRaw,
        qtype,
        rcode: 'NOERROR',
        srcIp,
      },
      trimmed
    );
  }

  // 4. Pipe-delimited or Tab-delimited Zeek/DNS log
  const sep = trimmed.includes('|') ? '|' : trimmed.includes('\t') ? '\t' : null;
  if (sep) {
    const parts = trimmed.split(sep).map((p) => p.trim());
    // Format A: dns_query|<ts>|<src_ip>|<qname>|<qtype>|<rcode>[|<dest_ip>]
    if (parts[0]?.toLowerCase() === 'dns_query' || parts[0]?.toLowerCase() === 'dns') {
      if (parts.length < 6) return { ok: false, reason: 'Truncated pipe-delimited DNS record.' };
      const observedAt =
        parseTimestampIso(parts[1]) ?? options.defaultTimestamp ?? new Date().toISOString();
      return buildDnsSiemEvent(
        {
          observedAt,
          sourceName: options.defaultSourceName ?? 'zeek_dns',
          srcIp: normalizeIpAddress(parts[2] ?? '') ?? undefined,
          qnameRaw: parts[3] ?? '',
          qtype: normalizeDnsQtype(parts[4]),
          rcode: normalizeDnsRcode(parts[5]),
          destIp: parts[6] ? (normalizeIpAddress(parts[6]) ?? undefined) : undefined,
        },
        trimmed
      );
    }
    // Format B: <ts>|<uid>|<src_ip>|<src_port>|<dest_ip>|<dest_port>|<proto>|<qname>|<qtype>|<rcode>
    if (parts.length >= 10 && normalizeIpAddress(parts[2] ?? '') !== null) {
      const observedAt =
        parseTimestampIso(parts[0]) ?? options.defaultTimestamp ?? new Date().toISOString();
      // Zeek dns.log full TSV (15+ cols) puts qname at index 9, qtype_name at 13, rcode_name at 15
      const isFullZeek = parts.length >= 16 && DNS_RCODES.has((parts[15] ?? '').toUpperCase());
      const qnameRaw = isFullZeek ? (parts[9] ?? '') : (parts[7] ?? '');
      const qtype = normalizeDnsQtype(isFullZeek ? parts[13] : parts[8]);
      const rcode = normalizeDnsRcode(isFullZeek ? parts[15] : parts[9]);
      return buildDnsSiemEvent(
        {
          observedAt,
          sourceName: options.defaultSourceName ?? 'zeek_dns',
          srcIp: normalizeIpAddress(parts[2] ?? '') ?? undefined,
          destIp: normalizeIpAddress(parts[4] ?? '') ?? undefined,
          qnameRaw,
          qtype,
          rcode,
          transport: cleanText(parts[6], 16)?.toLowerCase(),
        },
        trimmed
      );
    }
    // Format C: <ts>|<src_ip>|<qname>|<qtype>|<rcode>
    if (parts.length >= 5 && normalizeIpAddress(parts[1] ?? '') !== null) {
      const observedAt =
        parseTimestampIso(parts[0]) ?? options.defaultTimestamp ?? new Date().toISOString();
      return buildDnsSiemEvent(
        {
          observedAt,
          sourceName: options.defaultSourceName ?? 'zeek_dns',
          srcIp: normalizeIpAddress(parts[1] ?? '') ?? undefined,
          qnameRaw: parts[2] ?? '',
          qtype: normalizeDnsQtype(parts[3]),
          rcode: normalizeDnsRcode(parts[4]),
        },
        trimmed
      );
    }
  }

  return { ok: false, reason: 'Unrecognized dns_query log format.' };
}

const DATABASE_PORTS = [
  1433, 1521, 3306, 5432, 5984, 6379, 8086, 9042, 9200, 9300, 11211, 26257, 27017, 27018,
];
/** Ports above 1023 that servers listen on. A NAT gateway can give a client one of them too. */
const SERVICE_PORTS = new Set([
  ...DATABASE_PORTS,
  2049,
  2375,
  2376,
  2379,
  2380,
  3389,
  5601,
  5672,
  5900,
  5985,
  5986,
  6443,
  8080,
  8200,
  8443,
  9092,
  10250,
  10255,
]);
const CLIENT_PORT_MIN = 32_768;

/** Whether a one-way record carries the answers of a server, going by its two ports. */
function isFlowReply(srcPort: number | undefined, destPort: number | undefined): boolean {
  if (srcPort === undefined || destPort === undefined) return false;
  const [fromService, toService] = [srcPort, destPort].map(
    (port) => (port > 0 && port < 1024) || SERVICE_PORTS.has(port)
  );
  if (fromService !== toService) return fromService === true;
  return srcPort > 0 && srcPort < CLIENT_PORT_MIN && destPort >= CLIENT_PORT_MIN;
}

const IP_PROTOCOLS: Readonly<Record<string, string>> = {
  '1': 'icmp',
  '6': 'tcp',
  '17': 'udp',
  '58': 'icmpv6',
};

function wholeNumber(value: unknown, max: number): number | undefined {
  const n = typeof value === 'string' && /^[0-9]{1,16}$/.test(value) ? Number(value) : value;
  return typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= max ? n : undefined;
}

interface FlowRecord {
  readonly provider: 'gcp_vpc_flow' | 'gcp_firewall' | 'aws_vpc_flow';
  readonly time: unknown;
  readonly srcIp: unknown;
  readonly destIp: unknown;
  readonly srcPort: unknown;
  readonly destPort: unknown;
  readonly protocol: unknown;
  readonly bytes?: unknown;
  readonly refused: boolean;
  /** The source is known to be the side that connected. */
  readonly sourceIsClient?: boolean;
  readonly srcHost?: unknown;
  readonly destHost?: unknown;
}

const FIREWALL_DISPOSITIONS = new Set<unknown>(['ALLOWED', 'DENIED', 'INTERCEPTED']);

function readFlowRecord(line: string): FlowRecord | string {
  if (!line.startsWith('{')) {
    const fields = line.split(' ');
    if (!looksLikeAwsFlowLine(line)) return 'Not a flow log line in the default AWS format.';
    if (fields[13] !== 'OK') return 'This flow log interval has no traffic.';
    return {
      provider: 'aws_vpc_flow',
      time: fields[10],
      srcIp: fields[3],
      destIp: fields[4],
      srcPort: fields[5],
      destPort: fields[6],
      protocol: fields[7],
      bytes: fields[9],
      refused: fields[12] === 'REJECT',
    };
  }
  let obj: unknown;
  try {
    obj = JSON.parse(line);
  } catch {
    return 'Malformed JSON for network_flow SIEM event.';
  }
  if (!isRecord(obj) || !isFlowRecord(obj)) return 'Unrecognized network_flow JSON structure.';
  const payload = isRecord(obj.jsonPayload) ? obj.jsonPayload : undefined;
  if (!payload || !isRecord(payload.connection)) {
    return {
      provider: 'aws_vpc_flow',
      time: obj.start,
      srcIp: obj.srcaddr,
      destIp: obj.dstaddr,
      srcPort: obj.srcport,
      destPort: obj.dstport,
      protocol: obj.protocol,
      bytes: obj.bytes,
      refused: obj.action === 'REJECT',
    };
  }
  const vmName = (value: unknown) => (isRecord(value) ? value.vm_name : undefined);
  const { connection } = payload;
  const isFirewall = FIREWALL_DISPOSITIONS.has(payload.disposition);
  const inbound = isRecord(payload.rule_details) && payload.rule_details.direction === 'INGRESS';
  return {
    provider: isFirewall ? 'gcp_firewall' : 'gcp_vpc_flow',
    time: payload.start_time ?? obj.timestamp,
    srcIp: connection.src_ip,
    destIp: connection.dest_ip,
    srcPort: connection.src_port,
    destPort: connection.dest_port,
    protocol: connection.protocol,
    bytes: payload.bytes_sent,
    refused: payload.disposition === 'DENIED' || payload.disposition === 'DROPPED',
    // With TCP connection logging, Google names the direction of the connection.
    sourceIsClient: isFirewall || typeof payload.connection_direction === 'string',
    // A firewall log names the machine that the rule applies to, and the one at the other end.
    srcHost: vmName(
      isFirewall ? (inbound ? payload.remote_instance : payload.instance) : payload.src_instance
    ),
    destHost: vmName(
      isFirewall ? (inbound ? payload.instance : payload.remote_instance) : payload.dest_instance
    ),
  };
}

/**
 * Parses Google Cloud VPC flow and firewall logs, and AWS VPC flow logs. A flow log has one record
 * for each direction. Both become an event from the client to the server, so `src_ip` is always the
 * side that connected, and the byte count says which way the data went.
 */
function parseNetworkFlowLine(rawLine: string, options: SiemParseOptions): SiemParseLineResult {
  const trimmed = rawLine.trim();
  const flow = readFlowRecord(trimmed);
  if (typeof flow === 'string') return { ok: false, reason: flow };

  const observedAt = parseTimestampIso(flow.time) ?? parseTimestampIso(options.defaultTimestamp);
  if (!observedAt) return { ok: false, reason: 'Network flow record has no valid time.' };
  const from = {
    ip: normalizeIpAddress(cleanText(flow.srcIp, 64) ?? ''),
    port: wholeNumber(flow.srcPort, 65_535),
    host: cleanText(flow.srcHost, 255),
  };
  const to = {
    ip: normalizeIpAddress(cleanText(flow.destIp, 64) ?? ''),
    port: wholeNumber(flow.destPort, 65_535),
    host: cleanText(flow.destHost, 255),
  };
  if (from.ip === null || to.ip === null) {
    return { ok: false, reason: 'Network flow record has no valid addresses.' };
  }

  const isReply = !flow.sourceIsClient && isFlowReply(from.port, to.port);
  const [client, server] = isReply ? [to, from] : [from, to];
  const clientIp = isReply ? to.ip : from.ip;
  const serverIp = isReply ? from.ip : to.ip;
  const path = !isInternalAddress(clientIp)
    ? isInternalAddress(serverIp)
      ? 'flow_from_outside'
      : undefined
    : isInternalAddress(serverIp)
      ? 'flow_internal'
      : 'flow_to_outside';

  const protocol = String(wholeNumber(flow.protocol, 255) ?? '');
  const bytes = wholeNumber(flow.bytes, Number.MAX_SAFE_INTEGER);
  const attrs: Record<string, unknown> = {
    ...(client.port !== undefined ? { src_port: client.port } : {}),
    ...(server.port !== undefined ? { dest_port: server.port } : {}),
    ...(protocol ? { protocol: IP_PROTOCOLS[protocol] ?? protocol } : {}),
    ...(bytes !== undefined ? { [isReply ? 'bytes_to_client' : 'bytes_to_server']: bytes } : {}),
    ...(client.host ? { src_host: client.host } : {}),
  };
  const sourceName = cleanText(options.defaultSourceName, 120) ?? flow.provider;
  const address = serverIp.includes(':') ? `[${serverIp}]` : serverIp;

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'network_flow',
      source_name: sourceName,
      category: 'network_flow',
      action: flow.refused ? 'connection_refused' : 'connection',
      outcome: flow.refused ? 'blocked' : 'success',
      severity: 'info',
      host: server.host,
      target: server.port === undefined ? address : `${address}:${server.port}`,
      src_ip: clientIp,
      dest_ip: serverIp,
      tags: uniqueBounded(['network_flow', flow.provider, path], SIEM_MAX_TAGS, 64),
      indicators: [...new Set([clientIp, serverIp])],
      mitre_techniques: [],
      attrs,
      raw_digest: buildDigest('network_flow', sourceName, trimmed),
    }),
  };
}

/** Everyday GitHub Actions events, which weaken nothing. Turning a workflow off isn't one. */
const ROUTINE_WORKFLOW_ACTIONS = new Set([
  'workflows.approve_workflow_job',
  'workflows.cancel_workflow_run',
  'workflows.completed_workflow_run',
  'workflows.created_workflow_run',
  'workflows.enable_workflow',
  'workflows.pin_workflow',
  'workflows.prepared_workflow_job',
  'workflows.reject_workflow_job',
  'workflows.rerun_workflow_run',
  'workflows.unpin_workflow',
]);

/**
 * True when a GitHub action turns secret scanning or push protection on. The bypass list says who
 * may skip push protection: `.enable` limits that to the list, and `.remove` shortens it.
 */
function tightensSecretProtection(action: string): boolean {
  if (action.includes('push_protection_bypass_list')) return /\.(?:enable|remove)$/.test(action);
  return (
    (action.includes('secret_scanning') || action.includes('push_protection')) &&
    !action.includes('bypass') &&
    /[._]enabled?(?:_for_new_repos)?$/.test(action)
  );
}

/**
 * Linear-time zero-ReDoS SCM audit parser for GitHub Org/Enterprise Audit JSON and
 * GitLab Audit Event JSON with automatic MITRE mapping for workflow, branch-protection,
 * deploy-key, token, and secret tampering.
 */
export function parseScmAuditLine(
  rawLine: string,
  options: SiemParseOptions = {}
): SiemParseLineResult {
  if (typeof rawLine !== 'string') {
    return { ok: false, reason: 'SCM audit line must be a string.' };
  }
  const trimmed = rawLine.trim();
  if (trimmed.length === 0) return { ok: false, reason: 'Empty SCM audit line.' };
  if (Buffer.byteLength(trimmed, 'utf8') > SIEM_MAX_LINE_BYTES) {
    return { ok: false, reason: `SCM audit line exceeds ${SIEM_MAX_LINE_BYTES} byte limit.` };
  }
  if (!trimmed.startsWith('{')) {
    return { ok: false, reason: 'Expected JSON object for scm_audit event.' };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, reason: 'Malformed JSON in scm_audit event.' };
  }
  if (!isRecord(parsed)) return { ok: false, reason: 'Expected JSON object for scm_audit event.' };

  const isGitLab =
    typeof parsed.event_type === 'string' &&
    (typeof parsed.entity_path === 'string' ||
      typeof parsed.author_name === 'string' ||
      typeof parsed.author_username === 'string');

  const isGitHub =
    !isGitLab &&
    typeof parsed.action === 'string' &&
    (typeof parsed.actor === 'string' ||
      typeof parsed.org === 'string' ||
      typeof parsed.repo === 'string' ||
      typeof parsed.actor_ip === 'string');

  if (!isGitHub && !isGitLab) {
    return { ok: false, reason: 'Unrecognized scm_audit JSON structure.' };
  }

  const scmProvider = isGitHub ? 'github' : 'gitlab';
  const sourceName = options.defaultSourceName ?? (isGitHub ? 'github_audit' : 'gitlab_audit');
  const observedAt =
    parseTimestampIso(parsed['@timestamp']) ??
    parseTimestampIso(parsed.created_at) ??
    parseTimestampIso(parsed.timestamp) ??
    options.defaultTimestamp;
  if (!observedAt) return { ok: false, reason: 'SCM audit event missing valid timestamp.' };

  const action = cleanText(isGitHub ? parsed.action : parsed.event_type, 120) ?? 'scm_event';
  const actionLower = action.toLowerCase();
  const detailsObj = isRecord(parsed.details) ? parsed.details : undefined;

  const actor = cleanText(
    isGitHub ? parsed.actor : (parsed.author_username ?? parsed.author_name),
    300
  );
  const org = cleanText(isGitHub ? parsed.org : parsed.entity_type, 255);
  const repo = cleanText(isGitHub ? parsed.repo : parsed.entity_path, 500);
  const target = repo ?? org;
  const srcIp =
    normalizeIpAddress(cleanText(isGitHub ? parsed.actor_ip : parsed.ip_address, 64) ?? '') ??
    undefined;

  const tags: string[] = ['scm_audit', `${scmProvider}_audit`];
  const mitre: string[] = [];
  let severity: Severity = 'info';

  // Branch protection disabled / destroyed / bypassed
  const isBranchProtectionTamper =
    actionLower.includes('protected_branch.destroy') ||
    actionLower.includes('protected_branch.policy_override') ||
    actionLower.includes('protected_branch.update_admin_enforced') ||
    actionLower.includes('protected_branch_removed') ||
    actionLower.includes('protected_branch_deleted') ||
    actionLower.includes('branch_protection_disabled') ||
    actionLower.includes('merge_request_approval_settings_updated') ||
    (actionLower.includes('protected_branch') &&
      (actionLower.includes('disable') ||
        actionLower.includes('delete') ||
        actionLower.includes('remove') ||
        actionLower.includes('bypass')));

  if (isBranchProtectionTamper) {
    tags.push('branch_protection_disabled', 'scm_tamper');
    mitre.push('T1195.002', 'T1562.001');
    severity =
      actionLower.includes('destroy') ||
      actionLower.includes('removed') ||
      actionLower.includes('override')
        ? 'critical'
        : 'high';
  }

  // Git push / force push
  const isPush =
    actionLower === 'git.push' ||
    actionLower === 'git.force_push' ||
    actionLower === 'repo.push' ||
    actionLower === 'project_push' ||
    actionLower.endsWith('.push');
  if (isPush) {
    tags.push('scm_push');
    mitre.push('T1195.002');
    if (actionLower.includes('force') || parsed.forced === true) {
      tags.push('force_push');
      if (SEVERITY_RANK[severity] < SEVERITY_RANK.medium) severity = 'medium';
    }
  }

  // Workflow / CI / runner / webhook tampering
  const isRoutineWorkflow =
    ROUTINE_WORKFLOW_ACTIONS.has(actionLower) ||
    /\.self_hosted_runner_(?:online|offline|updated)$/.test(actionLower);
  const isWorkflowTamper =
    actionLower.startsWith('workflows.') ||
    actionLower.startsWith('actions.') ||
    actionLower.includes('workflow') ||
    actionLower.includes('runner_registered') ||
    actionLower.includes('self_hosted_runner') ||
    actionLower === 'hook.create' ||
    actionLower === 'webhook_created';
  if (isRoutineWorkflow) {
    tags.push('scm_workflow_activity');
  } else if (isWorkflowTamper) {
    tags.push('scm_workflow_tamper');
    mitre.push('T1195.002', 'T1059');
    if (SEVERITY_RANK[severity] < SEVERITY_RANK.high) severity = 'high';
  }

  // Deploy key / SSH key / PAT / OAuth token persistence
  const isDeployKeyOrToken =
    actionLower.includes('deploy_key') ||
    actionLower.includes('public_key.create') ||
    actionLower.includes('ssh_key_created') ||
    actionLower.includes('add_ssh_key') ||
    actionLower.includes('deploy_token') ||
    actionLower.includes('group_access_token') ||
    actionLower.includes('personal_access_token') ||
    actionLower.includes('project_access_token') ||
    actionLower.includes('oauth_application');
  if (isDeployKeyOrToken) {
    tags.push('scm_deploy_key_or_token');
    mitre.push('T1098.004', 'T1098.001');
    if (SEVERITY_RANK[severity] < SEVERITY_RANK.high) severity = 'high';
  }

  // Secret scanning / push protection disabled or CI/repo secret tampering
  const isSecretTamper =
    actionLower.includes('secret_scanning') ||
    actionLower.includes('push_protection') ||
    actionLower.includes('secret') ||
    actionLower.includes('ci_variable');
  if (tightensSecretProtection(actionLower)) {
    tags.push('scm_secret_protection_enabled');
  } else if (isSecretTamper) {
    tags.push('scm_secret_tamper', 'secret_access');
    mitre.push('T1552.001');
    if (
      actionLower.includes('disable') ||
      actionLower.includes('bypass') ||
      // Someone may push a secret, or did.
      /push_protection_request\.(?:approve|complete)$/.test(actionLower)
    ) {
      mitre.push('T1562.001');
      severity = 'critical';
    } else if (SEVERITY_RANK[severity] < SEVERITY_RANK.high) {
      severity = 'high';
    }
  }

  // Org/repo member role or admin escalation
  if (
    actionLower.includes('add_member') ||
    actionLower.includes('update_member') ||
    actionLower.includes('member_role_updated')
  ) {
    tags.push('scm_permission_change');
    mitre.push('T1098');
    if (SEVERITY_RANK[severity] < SEVERITY_RANK.medium) severity = 'medium';
  }

  const rawOutcome = cleanText(parsed.outcome ?? parsed.result, 32)?.toLowerCase();
  const outcome: SiemOutcome =
    rawOutcome === 'denied' || rawOutcome === 'blocked'
      ? rawOutcome
      : rawOutcome === 'failure'
        ? 'failure'
        : 'success';

  const attrs: Record<string, unknown> = {
    scm_provider: scmProvider,
  };
  if (org) attrs.org = org;
  if (repo) attrs.repo = repo;
  const branch = cleanText(parsed.branch ?? parsed.ref ?? detailsObj?.target_details, 200);
  if (branch) attrs.branch = branch;

  const customMsg = cleanText(detailsObj?.custom_message ?? parsed.message, 500);
  const message = cleanSecretScrubbed(
    customMsg ?? `${scmProvider} ${action} on ${target ?? 'org'} by ${actor ?? 'unknown'}`,
    2000
  );

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'scm_audit',
      source_name: sourceName,
      category: 'scm_audit',
      action,
      outcome,
      severity,
      host: org ?? `${scmProvider}.com`,
      actor,
      target,
      src_ip: srcIp,
      user_agent: cleanText(parsed.user_agent, 512),
      message,
      tags: uniqueBounded(tags, SIEM_MAX_TAGS, 64),
      indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
      mitre_techniques: uniqueBounded(mitre, 24, 32),
      attrs,
      raw_digest: buildDigest('scm_audit', sourceName, trimmed),
    }),
  };
}

const VAULT_MACHINE_AUTH_METHODS = new Set([
  'cert',
  'approle',
  'kubernetes',
  'aws',
  'gcp',
  'azure',
]);

const VAULT_HUMAN_AUTH_METHODS = new Set([
  'userpass',
  'ldap',
  'okta',
  'oidc',
  'github',
  'radius',
  'saml',
  'kerberos',
]);

const VAULT_KNOWN_AUTH_PREFIXES = [
  'cert',
  'approle',
  'kubernetes',
  'aws',
  'gcp',
  'azure',
  'jwt',
  'oidc',
  'userpass',
  'ldap',
  'okta',
  'github',
  'radius',
  'saml',
  'kerberos',
  'token',
] as const;

const VAULT_CAPABILITY_PATHS = new Set([
  'sys/capabilities',
  'sys/capabilities-self',
  'sys/capabilities-accessor',
]);

/** What Vault issued before 1.10. An upgraded server still accepts these. */
const OLD_VAULT_TOKEN = /^[sbr]\.[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9]+)?$/;
const VAULT_TOKEN_ENDPOINTS = new Set([
  'lookup',
  'lookup-accessor',
  'renew',
  'renew-accessor',
  'revoke',
  'revoke-accessor',
  'revoke-orphan',
]);

/** Vault doesn't hash the path, and a client can put a token or an accessor in it. */
function hideVaultTokens(path: string): string {
  const names = path.split('/');
  const endpoint = names.findIndex(
    (name, i) =>
      VAULT_TOKEN_ENDPOINTS.has(name) && names[i - 1] === 'token' && names[i - 2] === 'auth'
  );
  return names
    .map((name, i) =>
      (name !== '' && endpoint >= 0 && i > endpoint) || OLD_VAULT_TOKEN.test(name)
        ? '[redacted]'
        : name
    )
    .join('/');
}

function isVaultAuditRecord(obj: Record<string, unknown>): boolean {
  if (obj.type !== 'request' && obj.type !== 'response') return false;
  if (!isRecord(obj.request)) return false;
  return typeof obj.request.path === 'string' && typeof obj.request.operation === 'string';
}

function unwrapVaultAuditObject(
  obj: Record<string, unknown>
): { entry: Record<string, unknown>; envelope?: Record<string, unknown> } | null {
  if (isVaultAuditRecord(obj)) return { entry: obj };
  if (isRecord(obj.jsonPayload) && isVaultAuditRecord(obj.jsonPayload)) {
    return { entry: obj.jsonPayload, envelope: obj };
  }
  return null;
}

function stripLeadingSlashes(value: string): string {
  let i = 0;
  while (i < value.length && value.charCodeAt(i) === 0x2f) i += 1;
  return i > 0 ? value.slice(i) : value;
}

function stripTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 0x2f) end -= 1;
  return end < value.length ? value.slice(0, end) : value;
}

function hasVaultRootPolicy(authObj: Record<string, unknown> | undefined): boolean {
  if (!authObj) return false;
  const lists = [authObj.policies, authObj.token_policies, authObj.identity_policies];
  for (const list of lists) {
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      if (typeof item === 'string' && item.trim().toLowerCase() === 'root') {
        return true;
      }
    }
  }
  return false;
}

function isVaultLoginPath(
  relativePath: string,
  operation: string,
  mountType: string | undefined,
  mountClass: string | undefined,
  mountPoint: string | undefined
): boolean {
  if (mountClass === 'secret' || mountType === 'kv' || mountType === 'generic') return false;
  if (!relativePath.startsWith('auth/')) return false;
  if (relativePath.startsWith('auth/token/')) return false;
  const cleanPath = stripTrailingSlashes(relativePath);
  const mount = mountPoint ? `${stripTrailingSlashes(stripLeadingSlashes(mountPoint))}/` : '';
  const pathInMount =
    mount && cleanPath.startsWith(mount) ? `/${cleanPath.slice(mount.length)}` : undefined;
  // A role can have the name `login`, and a change to it isn't a sign-in.
  const isLogin = pathInMount
    ? `${pathInMount}/`.startsWith('/login/')
    : cleanPath.endsWith('/login') || cleanPath.includes('/login/');
  if ((operation === 'update' || operation === 'create') && isLogin) {
    return true;
  }
  if (
    (operation === 'read' || operation === 'update') &&
    ['/oidc/callback', '/saml/callback'].some((end) =>
      pathInMount ? pathInMount === end : cleanPath.endsWith(end)
    )
  ) {
    return true;
  }
  return false;
}

function buildVaultActionPath(relativePath: string, isAuthPath: boolean): string {
  const cleanPath = stripTrailingSlashes(relativePath);
  if (!isAuthPath) return cleanPath;
  const loginSeg = cleanPath.indexOf('/login/');
  if (loginSeg > 0) {
    return cleanPath.slice(0, loginSeg + '/login'.length);
  }
  return cleanPath;
}

function authMethodFromDisplayName(displayName: string | undefined): string | undefined {
  if (!displayName) return undefined;
  const lower = displayName.toLowerCase();
  if (lower === 'root' || lower === 'token' || lower.startsWith('token-')) return 'token';
  for (const prefix of VAULT_KNOWN_AUTH_PREFIXES) {
    if (lower === prefix || lower.startsWith(`${prefix}-`)) {
      return prefix;
    }
  }
  return undefined;
}

function authMethodFromMetadata(meta: Record<string, unknown> | undefined): string | undefined {
  if (!meta) return undefined;
  if (cleanText(meta.username, 200)) {
    return cleanText(meta.org, 200) ? 'github' : undefined;
  }
  if (cleanText(meta.cert_name, 200) || cleanText(meta.common_name, 300)) return 'cert';
  if (cleanText(meta.role_name, 200)) return 'approle';
  if (
    cleanText(meta.service_account_namespace, 200) ||
    cleanText(meta.service_account_name, 200) ||
    cleanText(meta.service_account_uid, 200)
  ) {
    return 'kubernetes';
  }
  if (
    cleanText(meta.canonical_arn, 300) ||
    cleanText(meta.client_user_id, 200) ||
    cleanText(meta.ami_id, 200) ||
    cleanText(meta.auth_type, 64) === 'ec2' ||
    cleanText(meta.auth_type, 64) === 'iam'
  ) {
    return 'aws';
  }
  if (cleanText(meta.service_account_email, 300) || cleanText(meta.service_account_id, 200)) {
    return 'gcp';
  }
  if (
    cleanText(meta.subscription_id, 200) &&
    (cleanText(meta.resource_group_name, 200) ||
      cleanText(meta.vm_name, 200) ||
      cleanText(meta.vmss_name, 200) ||
      cleanText(meta.app_id, 200))
  ) {
    return 'azure';
  }
  return undefined;
}

function resolveVaultAuthMethod(
  isLogin: boolean,
  relativePath: string,
  mountType: string | undefined,
  displayName: string | undefined,
  meta: Record<string, unknown> | undefined
): string | undefined {
  if (isLogin) {
    if (relativePath.includes('/oidc/')) return 'oidc';
    if (relativePath.includes('/saml/')) return 'saml';
    if (mountType) return mountType === 'aws-ec2' ? 'aws' : mountType;
    const parts = relativePath.split('/');
    if (parts[0] === 'auth' && parts[1]) {
      const candidate = parts[1].toLowerCase();
      if ((VAULT_KNOWN_AUTH_PREFIXES as readonly string[]).includes(candidate)) {
        return candidate;
      }
    }
  }
  const fromDisplay = authMethodFromDisplayName(displayName);
  if (fromDisplay && fromDisplay !== 'token') return fromDisplay;
  return authMethodFromMetadata(meta) ?? fromDisplay;
}

function isVaultMachineIdentity(
  authMethod: string | undefined,
  meta: Record<string, unknown> | undefined,
  isRootToken: boolean
): boolean {
  if (isRootToken || !authMethod) return false;
  if (VAULT_HUMAN_AUTH_METHODS.has(authMethod)) return false;
  if (VAULT_MACHINE_AUTH_METHODS.has(authMethod)) return true;
  if (authMethod === 'jwt') {
    const hasRole = Boolean(cleanText(meta?.role, 200));
    const hasUsername = Boolean(cleanText(meta?.username, 200));
    return hasRole && !hasUsername;
  }
  return false;
}

/** Each answer of a versioned mount under `config`, `metadata` or `subkeys` has one of these. */
const VAULT_VERSIONED_MOUNT_FIELDS = ['cas_required', 'current_version', 'subkeys'];

/**
 * Only a versioned mount has endpoints such as `metadata`. On any other, a secret can have that
 * name. Vault logs the field names of each answer, and those tell the two apart. Without them, a
 * `generic` mount counts as unversioned, because it is nearly always an old one.
 */
function isVaultVersionedMountEndpoint(
  mountType: string | undefined,
  responseData: unknown
): boolean {
  if (!isRecord(responseData) || Object.keys(responseData).length === 0) {
    return mountType !== 'generic';
  }
  return VAULT_VERSIONED_MOUNT_FIELDS.some((field) => Object.hasOwn(responseData, field));
}

function isVaultKvSecretRead(
  relativePath: string,
  operation: string,
  mountType: string | undefined,
  mountPoint: string | undefined,
  responseData: unknown
): boolean {
  if (operation !== 'read') return false;
  const isKvMount =
    mountType === 'kv' ||
    mountType === 'generic' ||
    (mountType === undefined &&
      (relativePath.startsWith('secret/') || relativePath.startsWith('kv/')));
  if (!isKvMount) return false;

  let subpath: string | undefined;
  const cleanMount = mountPoint ? stripTrailingSlashes(stripLeadingSlashes(mountPoint)) : '';
  if (cleanMount && relativePath.startsWith(`${cleanMount}/`)) {
    subpath = relativePath.slice(cleanMount.length + 1);
  } else {
    const firstSlash = relativePath.indexOf('/');
    if (firstSlash <= 0) return false;
    subpath = relativePath.slice(firstSlash + 1);
  }

  subpath = stripLeadingSlashes(subpath);
  if (subpath.length === 0) return false;
  const cleanSub = stripTrailingSlashes(subpath);
  if (cleanSub.length === 0) return false;

  if (
    cleanSub === 'config' ||
    cleanSub === 'metadata' ||
    cleanSub.startsWith('metadata/') ||
    cleanSub === 'subkeys' ||
    cleanSub.startsWith('subkeys/') ||
    cleanSub === 'delete' ||
    cleanSub.startsWith('delete/') ||
    cleanSub === 'undelete' ||
    cleanSub.startsWith('undelete/') ||
    cleanSub === 'destroy' ||
    cleanSub.startsWith('destroy/') ||
    cleanSub === 'data'
  ) {
    return !isVaultVersionedMountEndpoint(mountType, responseData);
  }
  return true;
}

/**
 * Vault answers many refused requests, failed logins among them, with a lone `error` in the response
 * data and no error on the entry. This is the test that Vault itself uses.
 */
function isVaultErrorResponse(response: Record<string, unknown> | undefined): boolean {
  if (!isRecord(response?.data) || !Object.hasOwn(response.data, 'error')) return false;
  return Object.keys(response.data).every((key) => key === 'error' || key === 'data');
}

function parseVaultAuditObject(
  obj: Record<string, unknown>,
  rawLine: string,
  options: SiemParseOptions
): SiemParseLineResult {
  const unwrapped = unwrapVaultAuditObject(obj);
  if (!unwrapped) {
    return { ok: false, reason: 'Unrecognized vault_audit JSON structure.' };
  }
  const { entry, envelope } = unwrapped;
  const entryType = entry.type === 'response' ? 'response' : 'request';
  const req = entry.request as Record<string, unknown>;
  const resp = isRecord(entry.response) ? entry.response : undefined;

  const observedAt =
    parseTimestampIso(entry.time) ??
    (envelope ? parseTimestampIso(envelope.timestamp) : null) ??
    parseTimestampIso(options.defaultTimestamp);
  if (!observedAt) {
    return { ok: false, reason: 'Vault audit event missing valid timestamp.' };
  }

  const rawPath =
    typeof req.path === 'string' ? cleanSecretScrubbed(hideVaultTokens(req.path), 500) : undefined;
  const operation = cleanText(req.operation, 32)?.toLowerCase();
  if (!rawPath || !operation) {
    return { ok: false, reason: 'Vault audit event missing request.path or request.operation.' };
  }

  const nsObj = isRecord(req.namespace) ? req.namespace : undefined;
  const rawNsPath = cleanText(nsObj?.path, 200);
  const trimmedNsPath = rawNsPath ? stripTrailingSlashes(stripLeadingSlashes(rawNsPath)) : '';
  const nonRootNs = trimmedNsPath.length > 0 && trimmedNsPath !== 'root' ? trimmedNsPath : '';
  const vaultNamespace = nonRootNs || 'root';

  const cleanPath = stripLeadingSlashes(rawPath);
  if (cleanPath.length === 0) {
    return { ok: false, reason: 'Vault audit event has empty request.path.' };
  }
  const relativePath =
    nonRootNs && cleanPath.startsWith(`${nonRootNs}/`)
      ? cleanPath.slice(nonRootNs.length + 1)
      : cleanPath;
  const target = cleanText(nonRootNs ? `${nonRootNs}/${relativePath}` : relativePath, 500);
  if (!target) {
    return { ok: false, reason: 'Vault audit event has empty target path.' };
  }

  const mountType =
    cleanText(req.mount_type, 64)?.toLowerCase() ?? cleanText(resp?.mount_type, 64)?.toLowerCase();
  const mountClass =
    cleanText(req.mount_class, 32)?.toLowerCase() ??
    cleanText(resp?.mount_class, 32)?.toLowerCase();
  const rawMountPoint = cleanText(req.mount_point, 200) ?? cleanText(resp?.mount_point, 200);
  const relMountPoint =
    rawMountPoint && nonRootNs && stripLeadingSlashes(rawMountPoint).startsWith(`${nonRootNs}/`)
      ? stripLeadingSlashes(rawMountPoint).slice(nonRootNs.length + 1)
      : rawMountPoint;

  const isLogin = isVaultLoginPath(relativePath, operation, mountType, mountClass, relMountPoint);
  const actionPath = buildVaultActionPath(
    relativePath,
    relativePath.startsWith('auth/') || mountClass === 'auth'
  );
  const action = cleanText(`${operation}:${actionPath}`, 120) ?? operation;

  const topAuth =
    isRecord(entry.auth) && Object.keys(entry.auth).length > 0 ? entry.auth : undefined;
  const respAuth =
    resp && isRecord(resp.auth) && Object.keys(resp.auth).length > 0 ? resp.auth : undefined;
  const effectiveAuth = isLogin ? (respAuth ?? topAuth) : (topAuth ?? respAuth);
  const meta =
    effectiveAuth && isRecord(effectiveAuth.metadata) ? effectiveAuth.metadata : undefined;
  const displayName = cleanText(effectiveAuth?.display_name, 300);
  const isRootToken = hasVaultRootPolicy(effectiveAuth) || hasVaultRootPolicy(topAuth);
  const authMethod = resolveVaultAuthMethod(isLogin, relativePath, mountType, displayName, meta);
  const machineIdentity = isVaultMachineIdentity(authMethod, meta, isRootToken);

  let actor: string | undefined;
  if (isRootToken) {
    actor = 'root';
  } else if (authMethod === 'cert') {
    // `cert_name` is the role, which many certificates can share.
    const role = cleanText(meta?.cert_name, 200) ?? displayName;
    const certificate =
      cleanText(meta?.subject_key_id, 90) ??
      cleanText(meta?.serial_number, 90) ??
      cleanText(req.client_certificate_serial_number, 90);
    actor =
      cleanText(meta?.common_name, 300) ??
      (role && certificate ? cleanText(`${role}/${certificate}`, 300) : (role ?? certificate));
  } else if (authMethod === 'approle') {
    actor = cleanText(meta?.role_name, 300) ?? displayName;
  } else if (authMethod === 'kubernetes') {
    const saNs = cleanText(meta?.service_account_namespace, 128);
    const saName = cleanText(meta?.service_account_name, 128);
    actor =
      saNs && saName ? cleanText(`system:serviceaccount:${saNs}:${saName}`, 300) : displayName;
  } else if (authMethod === 'gcp') {
    actor = cleanText(meta?.service_account_email, 300) ?? displayName;
  } else {
    actor = displayName;
  }

  const rawRemoteAddr = cleanText(req.remote_address, 64);
  const srcIp = rawRemoteAddr
    ? (normalizeIpAddress(rawRemoteAddr) ?? stripIpPort(rawRemoteAddr))
    : undefined;

  const errorText =
    typeof entry.error === 'string' ? cleanSecretScrubbed(entry.error, 500) : undefined;
  const hasNonStringError =
    entry.error !== undefined && entry.error !== null && typeof entry.error !== 'string';

  let outcome: SiemOutcome;
  if (entryType === 'request') {
    outcome = 'logged';
  } else if (!errorText && !hasNonStringError) {
    outcome = isVaultErrorResponse(resp) ? 'failure' : 'success';
  } else if (errorText && errorText.toLowerCase().includes('permission denied')) {
    outcome = 'denied';
  } else {
    outcome = 'failure';
  }

  const tags: string[] = ['vault_audit'];
  const mitre: string[] = [];
  let severity: Severity = 'info';

  const cleanRelPath = stripTrailingSlashes(relativePath);
  // Vault Enterprise and OpenBao give this mount another type outside the root namespace.
  const isSystemMount = mountType === undefined || ['system', 'ns_system'].includes(mountType);
  // Vault logs each call twice (request and response); only responses carry rule tags.
  if (entryType === 'response') {
    if (outcome === 'denied') severity = 'medium';

    if (isLogin) {
      tags.push('vault_login');
      if (authMethod === 'cert') {
        tags.push('vault_cert_login');
      }
    }

    if (isSystemMount && VAULT_CAPABILITY_PATHS.has(cleanRelPath)) {
      tags.push('vault_capability_check');
      if (machineIdentity) {
        if (SEVERITY_RANK[severity] < SEVERITY_RANK.high) severity = 'high';
        mitre.push('T1069');
      }
    }

    if (isRootToken) {
      tags.push('vault_root_token');
      if (SEVERITY_RANK[severity] < SEVERITY_RANK.high) severity = 'high';
      mitre.push('T1078');
    }

    if (isVaultKvSecretRead(relativePath, operation, mountType, relMountPoint, resp?.data)) {
      tags.push('vault_secret_read');
    }
  }

  // A device that is turned off logs the request, but no longer the response. Vault puts an error
  // on the request when it refuses it. Only the root namespace has audit devices.
  if (
    (outcome === 'success' || (entryType === 'request' && !errorText && !hasNonStringError)) &&
    operation === 'delete' &&
    (mountType === undefined || mountType === 'system') &&
    cleanRelPath.startsWith('sys/audit/')
  ) {
    tags.push('vault_audit_disabled', 'audit_tamper');
    severity = 'critical';
    mitre.push('T1562.008');
  }

  const attrs: Record<string, unknown> = {
    vault_operation: operation,
    vault_namespace: vaultNamespace,
    vault_machine_identity: machineIdentity,
  };
  if (authMethod) attrs.vault_auth_method = authMethod;
  if (mountType) attrs.vault_mount_type = mountType;

  const envResource = envelope && isRecord(envelope.resource) ? envelope.resource : undefined;
  const envLabels = envResource && isRecord(envResource.labels) ? envResource.labels : undefined;
  const host =
    cleanText(envLabels?.cluster_name, 255) ??
    cleanText(envLabels?.instance_id, 255) ??
    cleanText(entry.forwarded_from, 255);

  const sourceName = cleanText(options.defaultSourceName, 120) ?? 'vault';

  return {
    ok: true,
    event: siemEventInputSchema.parse({
      observed_at: observedAt,
      source_type: 'vault_audit',
      source_name: sourceName,
      category: 'vault_audit',
      action,
      outcome,
      severity,
      host,
      actor,
      target,
      src_ip: srcIp,
      message: cleanSecretScrubbed(
        `vault ${entryType} ${action} ${target} by ${actor ?? 'unknown'} (${outcome})`,
        2000
      ),
      tags: uniqueBounded(tags, SIEM_MAX_TAGS, 64),
      indicators: uniqueBounded([srcIp], SIEM_MAX_INDICATORS, 256),
      mitre_techniques: uniqueBounded(mitre, 24, 32),
      attrs,
      raw_digest: buildDigest('vault_audit', sourceName, rawLine),
    }),
  };
}

/** Parses one raw SIEM line in any of the supported formats in O(n) linear time. */
export function parseSiemLine(
  rawLine: string,
  options: SiemParseOptions = {}
): SiemParseLineResult {
  if (typeof rawLine !== 'string') {
    return { ok: false, reason: 'SIEM line must be a string.' };
  }
  const byteLen = Buffer.byteLength(rawLine, 'utf8');
  if (byteLen === 0) return { ok: false, reason: 'Empty SIEM line.' };
  if (byteLen > SIEM_MAX_LINE_BYTES) {
    return { ok: false, reason: `SIEM line exceeds ${SIEM_MAX_LINE_BYTES} byte limit.` };
  }

  const format = options.formatHint ?? detectSiemFormat(rawLine);
  if (!format) return { ok: false, reason: 'Unable to detect supported SIEM log format.' };

  if (format === 'cef') return parseCefLine(rawLine, options);
  if (format === 'syslog') return parseSyslogLine(rawLine, options);
  if (format === 'dns_query') return parseDnsQueryLine(rawLine, options);
  if (format === 'scm_audit') return parseScmAuditLine(rawLine, options);
  if (format === 'network_flow') return parseNetworkFlowLine(rawLine, options);

  const trimmed = rawLine.trim();
  if (format === 'waf_http' && !trimmed.startsWith('{')) {
    return parseClfWafHttpLine(trimmed, options);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, reason: `Malformed JSON for ${format} SIEM event.` };
  }
  if (!isRecord(parsed))
    return { ok: false, reason: `Expected JSON object for ${format} SIEM event.` };

  switch (format) {
    case 'ocsf':
      return parseOcsfObject(parsed, trimmed, options);
    case 'cloud_audit':
      return parseCloudAuditObject(parsed, trimmed, options);
    case 'waf_http':
      return parseWafHttpObject(parsed, trimmed, options);
    case 'k8s_audit':
      return typeof parsed.verb !== 'string' && isRecord(parsed.protoPayload)
        ? parseCloudAuditObject(parsed, trimmed, options)
        : parseK8sAuditObject(parsed, trimmed, options);
    case 'vault_audit':
      return parseVaultAuditObject(parsed, trimmed, options);
  }
}

export interface SiemBatchParseResult {
  readonly events: NormalizedSiemEvent[];
  readonly rejected: { readonly index: number; readonly reason: string }[];
  readonly stats: {
    readonly total_lines: number;
    readonly parsed_count: number;
    readonly rejected_count: number;
    readonly duplicate_count: number;
    readonly by_source_type: Record<string, number>;
  };
}

function safeSerializeBatchItem(item: unknown): string | null {
  try {
    const serialized = JSON.stringify(item);
    return typeof serialized === 'string' ? serialized : '';
  } catch {
    return null;
  }
}

/**
 * Parses a high-volume NDJSON string, JSON array/CloudTrail Records envelope, or string array
 * with strict size/line bounds and deterministic SHA-256 deduplication.
 */
export function parseSiemBatch(
  input: string | readonly string[],
  options: SiemParseOptions & { maxLines?: number } = {}
): SiemBatchParseResult {
  const maxLines = Math.max(
    0,
    Math.min(options.maxLines ?? SIEM_MAX_BATCH_LINES, SIEM_MAX_BATCH_LINES)
  );
  const nonEmptyLines: (string | null)[] = [];
  let truncated = false;
  let totalLines = 0;

  if (typeof input === 'string') {
    if (Buffer.byteLength(input, 'utf8') > SIEM_MAX_BATCH_BYTES) {
      return {
        events: [],
        rejected: [{ index: 0, reason: `SIEM batch exceeds ${SIEM_MAX_BATCH_BYTES} byte limit.` }],
        stats: {
          total_lines: 0,
          parsed_count: 0,
          rejected_count: 1,
          duplicate_count: 0,
          by_source_type: {},
        },
      };
    }
    let rawLines: (string | null)[];
    const trimmed = input.trim();
    if (trimmed.startsWith('[')) {
      try {
        const arr: unknown = JSON.parse(trimmed);
        if (Array.isArray(arr)) {
          rawLines = arr.slice(0, maxLines + 1).map((item) => safeSerializeBatchItem(item));
        } else {
          rawLines = input.split(/\r?\n/);
        }
      } catch {
        rawLines = input.split(/\r?\n/);
      }
    } else if (trimmed.startsWith('{')) {
      try {
        const envelope: unknown = JSON.parse(trimmed);
        if (isRecord(envelope) && Array.isArray(envelope.Records)) {
          rawLines = envelope.Records.slice(0, maxLines + 1).map((item) =>
            safeSerializeBatchItem(item)
          );
        } else {
          rawLines = [trimmed];
        }
      } catch {
        rawLines = input.split(/\r?\n/);
      }
    } else {
      rawLines = input.split(/\r?\n/);
    }

    for (const line of rawLines) {
      if (line !== null && line.trim().length === 0) continue;
      totalLines += 1;
      if (nonEmptyLines.length < maxLines) {
        nonEmptyLines.push(line);
      } else {
        truncated = true;
      }
    }
  } else {
    let totalBytes = 0;
    let emptySeen = 0;
    const maxEmptyEntries = Math.max(maxLines * 4, SIEM_MAX_BATCH_LINES);
    for (let i = 0; i < input.length; i += 1) {
      const line = input[i];
      if (typeof line !== 'string') {
        totalLines += 1;
        if (nonEmptyLines.length >= maxLines) {
          truncated = true;
          break;
        }
        nonEmptyLines.push(null);
        continue;
      }
      totalBytes += Buffer.byteLength(line, 'utf8');
      if (totalBytes > SIEM_MAX_BATCH_BYTES) {
        return {
          events: [],
          rejected: [
            { index: 0, reason: `SIEM batch exceeds ${SIEM_MAX_BATCH_BYTES} byte limit.` },
          ],
          stats: {
            total_lines: 0,
            parsed_count: 0,
            rejected_count: 1,
            duplicate_count: 0,
            by_source_type: {},
          },
        };
      }
      if (line.trim().length === 0) {
        emptySeen += 1;
        if (emptySeen > maxEmptyEntries) {
          truncated = true;
          break;
        }
        continue;
      }
      totalLines += 1;
      if (nonEmptyLines.length >= maxLines) {
        truncated = true;
        break;
      }
      nonEmptyLines.push(line);
    }
  }

  const events: NormalizedSiemEvent[] = [];
  const rejected: { index: number; reason: string }[] = [];
  const bySourceType: Record<string, number> = {};
  const seen = new Set<string>();
  let duplicateCount = 0;

  const limit = nonEmptyLines.length;
  for (let i = 0; i < limit; i += 1) {
    const line = nonEmptyLines[i];
    if (line === null || line === undefined) {
      rejected.push({
        index: i,
        reason: 'SIEM batch entry could not be serialized or is not a valid string.',
      });
      continue;
    }
    const res = parseSiemLine(line, options);
    if (!res.ok) {
      rejected.push({ index: i, reason: res.reason });
      continue;
    }
    const dedupeKey = `${res.event.observed_at}:${res.event.raw_digest}`;
    if (seen.has(dedupeKey)) {
      duplicateCount += 1;
      continue;
    }
    seen.add(dedupeKey);
    events.push(res.event);
    bySourceType[res.event.source_type] = (bySourceType[res.event.source_type] ?? 0) + 1;
  }

  if (truncated) {
    rejected.push({
      index: limit,
      reason: `Batch exceeded maximum of ${maxLines} events; trailing lines truncated.`,
    });
  }

  return {
    events,
    rejected,
    stats: {
      total_lines: totalLines,
      parsed_count: events.length,
      rejected_count: rejected.length,
      duplicate_count: duplicateCount,
      by_source_type: bySourceType,
    },
  };
}

// ---------------------------------------------------------------------------
// 4. Fast Declarative Sigma-Style Streaming SIEM Rule Engine (Zero Regex)
// ---------------------------------------------------------------------------

export const SIEM_RULE_FIELDS = [
  'source_type',
  'source_name',
  'category',
  'action',
  'outcome',
  'severity',
  'host',
  'actor',
  'target',
  'src_ip',
  'dest_ip',
  'src_country',
  'http_method',
  'http_path',
  'http_status',
  'waf_action',
  'waf_rule_id',
  'user_agent',
  'message',
  'tags',
  'indicators',
  'mitre_techniques',
] as const;
export type SiemRuleBaseField = (typeof SIEM_RULE_FIELDS)[number];

const siemRuleFieldSchema = z.string().refine((val) => {
  if ((SIEM_RULE_FIELDS as readonly string[]).includes(val)) return true;
  if (val.startsWith('attrs.')) {
    const attrKey = val.slice('attrs.'.length);
    if (FORBIDDEN_PROTO_KEYS.has(attrKey)) return false;
    return ATTR_KEY_PATTERN.test(attrKey);
  }
  return false;
}, 'Unknown SIEM rule field.');

export const SIEM_CONDITION_OPERATORS = [
  'equals',
  'in',
  'prefix',
  'suffix',
  'contains',
  'cidr',
  'gt',
  'gte',
  'lt',
  'lte',
  'exists',
] as const;

const scalarValueSchema = z.union([z.string().max(300), z.number().finite(), z.boolean()]);

export const siemConditionSchema = z
  .strictObject({
    field: siemRuleFieldSchema,
    equals: scalarValueSchema.optional(),
    in: z
      .array(z.union([z.string().max(300), z.number().finite()]))
      .min(1)
      .max(100)
      .optional(),
    prefix: z.string().min(1).max(300).optional(),
    suffix: z.string().min(1).max(300).optional(),
    contains: z.string().min(1).max(300).optional(),
    cidr: z
      .union([
        z.string().refine((c) => parseCidr(c) !== null, 'Invalid CIDR block.'),
        z
          .array(z.string().refine((c) => parseCidr(c) !== null, 'Invalid CIDR block.'))
          .min(1)
          .max(32),
      ])
      .optional(),
    gt: z.number().finite().optional(),
    gte: z.number().finite().optional(),
    lt: z.number().finite().optional(),
    lte: z.number().finite().optional(),
    exists: z.boolean().optional(),
    case_insensitive: z.boolean().optional(),
    negate: z.boolean().optional(),
  })
  .refine(
    (c) => SIEM_CONDITION_OPERATORS.filter((op) => c[op] !== undefined).length === 1,
    'Specify exactly one comparison operator per SIEM condition.'
  );

export type SiemRuleCondition = z.output<typeof siemConditionSchema>;

const siemPredicateBlockSchema = z.strictObject({
  where: z.array(siemConditionSchema).max(24).default([]),
  any_of: z.array(z.array(siemConditionSchema).min(1).max(12)).max(12).optional(),
});

/** An event is ignored when every condition in one of these groups matches. */
const siemExceptSchema = z.array(z.array(siemConditionSchema).min(1).max(12)).max(100).optional();

export const siemRuleDefinitionSchema = z.discriminatedUnion('mode', [
  z.strictObject({
    mode: z.literal('single'),
    where: z.array(siemConditionSchema).min(1).max(24),
    any_of: z.array(z.array(siemConditionSchema).min(1).max(12)).max(12).optional(),
    except: siemExceptSchema,
  }),
  z.strictObject({
    mode: z.literal('threshold'),
    where: z.array(siemConditionSchema).min(1).max(24),
    any_of: z.array(z.array(siemConditionSchema).min(1).max(12)).max(12).optional(),
    except: siemExceptSchema,
    group_by: z.array(siemRuleFieldSchema).min(1).max(3),
    window_seconds: z.int().min(1).max(86_400),
    threshold: z.int().min(1).max(100_000),
    distinct_field: siemRuleFieldSchema.optional(),
    distinct_threshold: z.int().min(1).max(100_000).optional(),
  }),
  z.strictObject({
    mode: z.literal('sequence'),
    group_by: z.array(siemRuleFieldSchema).min(1).max(3),
    window_seconds: z.int().min(1).max(86_400),
    steps: z
      .array(
        siemPredicateBlockSchema.extend({
          min_count: z.int().min(1).max(10_000).default(1),
        })
      )
      .min(2)
      .max(5),
  }),
]);

export type SiemRuleDefinition = z.output<typeof siemRuleDefinitionSchema>;

export const siemCorrelationRuleInputSchema = z.strictObject({
  rule_key: z.string().regex(RULE_KEY_PATTERN),
  title: z.string().min(1).max(200),
  description: z.string().min(1).max(2000),
  severity: z.enum(SEVERITIES),
  enabled: z.boolean().default(true),
  builtin: z.boolean().default(false),
  mitre_techniques: z.array(z.string().min(1).max(32)).max(16).default([]),
  definition: siemRuleDefinitionSchema,
});

export type SiemCorrelationRuleInput = z.input<typeof siemCorrelationRuleInputSchema>;
export type SiemCorrelationRule = z.output<typeof siemCorrelationRuleInputSchema>;

type CompiledPredicate = (event: NormalizedSiemEvent) => boolean;

export interface CompiledSiemRule {
  readonly rule: SiemCorrelationRule;
  readonly matchSingle?: CompiledPredicate | undefined;
  readonly matchSteps?:
    readonly { readonly predicate: CompiledPredicate; readonly minCount: number }[] | undefined;
}

function getEventField(event: NormalizedSiemEvent, field: string): unknown {
  if (field.startsWith('attrs.')) {
    const attrKey = field.slice('attrs.'.length);
    if (FORBIDDEN_PROTO_KEYS.has(attrKey)) return undefined;
    return Object.hasOwn(event.attrs, attrKey) ? event.attrs[attrKey] : undefined;
  }
  switch (field as SiemRuleBaseField) {
    case 'source_type':
      return event.source_type;
    case 'source_name':
      return event.source_name;
    case 'category':
      return event.category;
    case 'action':
      return event.action;
    case 'outcome':
      return event.outcome;
    case 'severity':
      return event.severity;
    case 'host':
      return event.host;
    case 'actor':
      return event.actor;
    case 'target':
      return event.target;
    case 'src_ip':
      return event.src_ip;
    case 'dest_ip':
      return event.dest_ip;
    case 'src_country':
      return event.src_country;
    case 'http_method':
      return event.http_method;
    case 'http_path':
      return event.http_path;
    case 'http_status':
      return event.http_status;
    case 'waf_action':
      return event.waf_action;
    case 'waf_rule_id':
      return event.waf_rule_id;
    case 'user_agent':
      return event.user_agent;
    case 'message':
      return event.message;
    case 'tags':
      return event.tags;
    case 'indicators':
      return event.indicators;
    case 'mitre_techniques':
      return event.mitre_techniques;
  }
}

function compileCondition(cond: SiemRuleCondition): CompiledPredicate {
  const ci = cond.case_insensitive ?? true;
  const negate = cond.negate ?? false;
  const field = cond.field;

  const evalAtom = (value: unknown): boolean => {
    if (cond.exists !== undefined) {
      const present =
        value !== undefined &&
        value !== null &&
        value !== '' &&
        !(Array.isArray(value) && value.length === 0);
      return present === cond.exists;
    }
    if (value === undefined || value === null) return false;

    if (Array.isArray(value)) {
      return value.some((item) => evalAtom(item));
    }

    if (cond.equals !== undefined) {
      if (typeof value === 'string' && typeof cond.equals === 'string') {
        return ci ? value.toLowerCase() === cond.equals.toLowerCase() : value === cond.equals;
      }
      return value === cond.equals;
    }

    if (cond.in !== undefined) {
      if (typeof value === 'string') {
        const cmp = ci ? value.toLowerCase() : value;
        return cond.in.some((item) =>
          typeof item === 'string' ? (ci ? item.toLowerCase() === cmp : item === cmp) : false
        );
      }
      if (typeof value === 'number') {
        return cond.in.some((item) => item === value);
      }
      return false;
    }

    if (cond.prefix !== undefined && typeof value === 'string') {
      return ci
        ? value.toLowerCase().startsWith(cond.prefix.toLowerCase())
        : value.startsWith(cond.prefix);
    }

    if (cond.suffix !== undefined && typeof value === 'string') {
      return ci
        ? value.toLowerCase().endsWith(cond.suffix.toLowerCase())
        : value.endsWith(cond.suffix);
    }

    if (cond.contains !== undefined && typeof value === 'string') {
      return ci
        ? value.toLowerCase().includes(cond.contains.toLowerCase())
        : value.includes(cond.contains);
    }

    if (cond.cidr !== undefined && typeof value === 'string') {
      const cidrs = (Array.isArray(cond.cidr) ? cond.cidr : [cond.cidr])
        .map((c) => parseCidr(c))
        .filter((c): c is ParsedCidr => c !== null);
      return cidrs.some((cidr) => ipMatchesCidr(value, cidr));
    }

    if (typeof value === 'number') {
      if (cond.gt !== undefined) return value > cond.gt;
      if (cond.gte !== undefined) return value >= cond.gte;
      if (cond.lt !== undefined) return value < cond.lt;
      if (cond.lte !== undefined) return value <= cond.lte;
    }

    return false;
  };

  // Pre-compile CIDR blocks and sets once for fast streaming evaluation
  if (cond.cidr !== undefined) {
    const cidrs = (Array.isArray(cond.cidr) ? cond.cidr : [cond.cidr])
      .map((c) => parseCidr(c))
      .filter((c): c is ParsedCidr => c !== null);
    return (event) => {
      const val = getEventField(event, field);
      const hit =
        typeof val === 'string'
          ? cidrs.some((c) => ipMatchesCidr(val, c))
          : Array.isArray(val)
            ? val.some(
                (item) => typeof item === 'string' && cidrs.some((c) => ipMatchesCidr(item, c))
              )
            : false;
      return negate ? !hit : hit;
    };
  }

  return (event) => {
    const hit = evalAtom(getEventField(event, field));
    return negate ? !hit : hit;
  };
}

function compilePredicateBlock(
  where: readonly SiemRuleCondition[],
  anyOf?: readonly (readonly SiemRuleCondition[])[],
  except?: readonly (readonly SiemRuleCondition[])[]
): CompiledPredicate {
  const andPreds = where.map(compileCondition);
  const orGroups = anyOf?.map((group) => group.map(compileCondition)) ?? [];
  const exceptGroups = except?.map((group) => group.map(compileCondition)) ?? [];
  return (event) => {
    for (const p of andPreds) {
      if (!p(event)) return false;
    }
    if (orGroups.length > 0 && !orGroups.some((group) => group.every((p) => p(event)))) {
      return false;
    }
    return !exceptGroups.some((group) => group.every((p) => p(event)));
  };
}

/** Validates and compiles a declarative Sigma-style SIEM rule into an O(1)-per-condition matcher. */
export function compileSiemRule(input: SiemCorrelationRuleInput): CompiledSiemRule {
  const rule = siemCorrelationRuleInputSchema.parse(input);
  if (rule.definition.mode === 'single' || rule.definition.mode === 'threshold') {
    return {
      rule,
      matchSingle: compilePredicateBlock(
        rule.definition.where,
        rule.definition.any_of,
        rule.definition.except
      ),
    };
  }
  return {
    rule,
    matchSteps: rule.definition.steps.map((step) => ({
      predicate: compilePredicateBlock(step.where, step.any_of),
      minCount: step.min_count,
    })),
  };
}

export interface SiemRuleMatch {
  readonly fingerprint: string;
  readonly rule_key: string;
  readonly title: string;
  readonly severity: Severity;
  readonly mitre_techniques: readonly string[];
  readonly group_key: string;
  readonly event_count: number;
  readonly distinct_count?: number | undefined;
  readonly first_seen_at: string;
  readonly last_seen_at: string;
  readonly matched_digests: readonly string[];
  readonly summary: string;
  readonly evidence: Record<string, unknown>;
}

function fieldValueToKey(val: unknown): string | null {
  if (val === undefined || val === null || val === '') return null;
  if (typeof val === 'string') return val.toLowerCase();
  if (typeof val === 'number' || typeof val === 'boolean') return String(val).toLowerCase();
  if (Array.isArray(val)) {
    const joined = val
      .map((item) =>
        typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean'
          ? String(item)
          : ''
      )
      .filter((s) => s.length > 0)
      .join(',');
    return joined.length > 0 ? joined.toLowerCase() : null;
  }
  return null;
}

function computeGroupKey(event: NormalizedSiemEvent, fields: readonly string[]): string | null {
  const parts: string[] = [];
  for (const f of fields) {
    const str = fieldValueToKey(getEventField(event, f));
    if (str === null) return null;
    parts.push(`${f}=${str}`);
  }
  return parts.join('|');
}

/** Evaluates compiled single, sliding-window threshold/distinct, and cross-source sequence rules. */
export function evaluateSiemRules(
  events: readonly NormalizedSiemEvent[],
  compiledRules: readonly CompiledSiemRule[]
): SiemRuleMatch[] {
  if (events.length === 0 || compiledRules.length === 0) return [];

  const timed = events
    .map((event) => ({ event, ms: Date.parse(event.observed_at) }))
    .filter((entry) => !Number.isNaN(entry.ms))
    .sort((a, b) => a.ms - b.ms);

  const matches: SiemRuleMatch[] = [];

  for (const compiled of compiledRules) {
    const { rule } = compiled;
    if (!rule.enabled) continue;
    const def = rule.definition;

    if (def.mode === 'single' && compiled.matchSingle) {
      for (const { event } of timed) {
        if (!compiled.matchSingle(event)) continue;
        const groupKey =
          event.actor ??
          event.src_ip ??
          event.host ??
          event.target ??
          event.raw_digest.slice(0, 12);
        const fp = sha256LengthPrefixed(['siem_rule', rule.rule_key, groupKey, event.raw_digest]);
        matches.push({
          fingerprint: fp,
          rule_key: rule.rule_key,
          title: rule.title,
          severity: rule.severity,
          mitre_techniques: rule.mitre_techniques,
          group_key: groupKey,
          event_count: 1,
          first_seen_at: event.observed_at,
          last_seen_at: event.observed_at,
          matched_digests: [event.raw_digest],
          summary: `${rule.title}: ${event.source_type}/${event.action} on ${groupKey}.`,
          evidence: {
            source_type: event.source_type,
            action: event.action,
            host: event.host ?? null,
            actor: event.actor ?? null,
            src_ip: event.src_ip ?? null,
            target: event.target ?? null,
          },
        });
      }
      continue;
    }

    if (def.mode === 'threshold' && compiled.matchSingle) {
      const byGroup = new Map<string, { event: NormalizedSiemEvent; ms: number }[]>();
      for (const entry of timed) {
        if (!compiled.matchSingle(entry.event)) continue;
        const gKey = computeGroupKey(entry.event, def.group_by);
        if (!gKey) continue;
        let bucket = byGroup.get(gKey);
        if (!bucket) {
          bucket = [];
          byGroup.set(gKey, bucket);
        }
        bucket.push(entry);
      }

      const windowMs = def.window_seconds * 1000;
      for (const [gKey, bucket] of byGroup) {
        let left = 0;
        const distinctCounts = new Map<string, number>();
        // One match per hour of the first event, like the fingerprint. With one per group, a large
        // burst would hide a smaller one that follows it.
        const bestByHour = new Map<
          number,
          { start: number; end: number; count: number; distinct: number }
        >();
        let hour = NaN;
        /** The first event of each hour that began within the window, and the distinct values since. */
        const hours: { start: number; distinct: Set<string> }[] = [];

        for (let right = 0; right < bucket.length; right += 1) {
          const rightEntry = bucket[right];
          if (!rightEntry) continue;
          const rightHour = Math.floor(rightEntry.ms / 3_600_000);
          if (rightHour !== hour) {
            hour = rightHour;
            hours.push({ start: right, distinct: new Set() });
          }
          if (def.distinct_field) {
            const ds = fieldValueToKey(getEventField(rightEntry.event, def.distinct_field));
            if (ds !== null) {
              distinctCounts.set(ds, (distinctCounts.get(ds) ?? 0) + 1);
              for (const { distinct } of hours) distinct.add(ds);
            }
          }
          while (left < right) {
            const leftEntry = bucket[left];
            if (!leftEntry || rightEntry.ms - leftEntry.ms <= windowMs) break;
            if (def.distinct_field) {
              const ds = fieldValueToKey(getEventField(leftEntry.event, def.distinct_field));
              if (ds !== null) {
                const rem = (distinctCounts.get(ds) ?? 1) - 1;
                if (rem <= 0) distinctCounts.delete(ds);
                else distinctCounts.set(ds, rem);
              }
            }
            left += 1;
          }

          const consider = (start: number, distinctValues: number) => {
            const count = right - start + 1;
            const distinct = def.distinct_field ? distinctValues : count;
            if (count < def.threshold || distinct < (def.distinct_threshold ?? 0)) return;
            const startHour = Math.floor((bucket[start] ?? rightEntry).ms / 3_600_000);
            const best = bestByHour.get(startHour);
            if (!best || count > best.count || (count === best.count && distinct > best.distinct)) {
              bestByHour.set(startHour, { start, end: right, count, distinct });
            }
          };
          consider(left, distinctCounts.size);
          // The widest window can start in an hour that was already reported.
          while (hours[0] && hours[0].start <= left) hours.shift();
          for (const { start, distinct } of hours) consider(start, distinct.size);
        }

        for (const bestWindow of bestByHour.values()) {
          const slice = bucket.slice(bestWindow.start, bestWindow.end + 1);
          const first = slice[0]?.event;
          const last = slice[slice.length - 1]?.event;
          if (!first || !last) continue;
          const fp = sha256LengthPrefixed([
            'siem_rule',
            rule.rule_key,
            gKey,
            first.observed_at.slice(0, 13),
          ]);
          matches.push({
            fingerprint: fp,
            rule_key: rule.rule_key,
            title: rule.title,
            severity: rule.severity,
            mitre_techniques: rule.mitre_techniques,
            group_key: gKey,
            event_count: bestWindow.count,
            distinct_count: def.distinct_field ? bestWindow.distinct : undefined,
            first_seen_at: first.observed_at,
            last_seen_at: last.observed_at,
            matched_digests: slice.slice(0, 25).map((e) => e.event.raw_digest),
            summary: `${rule.title}: ${bestWindow.count} matching events${def.distinct_field ? ` (${bestWindow.distinct} distinct ${def.distinct_field})` : ''} for ${gKey} within ${def.window_seconds}s.`,
            evidence: {
              group_key: gKey,
              window_seconds: def.window_seconds,
              count: bestWindow.count,
              distinct_count: def.distinct_field ? bestWindow.distinct : null,
            },
          });
        }
      }
      continue;
    }

    if (def.mode === 'sequence' && compiled.matchSteps) {
      const steps = compiled.matchSteps;
      const numSteps = steps.length;
      const byGroup = new Map<
        string,
        {
          readonly entries: { event: NormalizedSiemEvent; ms: number; stepMask: number }[];
          readonly stepCounts: number[];
        }
      >();
      for (const entry of timed) {
        const gKey = computeGroupKey(entry.event, def.group_by);
        if (!gKey) continue;
        let stepMask = 0;
        for (let s = 0; s < numSteps; s += 1) {
          if (steps[s]!.predicate(entry.event)) {
            stepMask |= 1 << s;
          }
        }
        if (stepMask === 0) continue;
        let bucket = byGroup.get(gKey);
        if (!bucket) {
          bucket = { entries: [], stepCounts: new Array<number>(numSteps).fill(0) };
          byGroup.set(gKey, bucket);
        }
        bucket.entries.push({ event: entry.event, ms: entry.ms, stepMask });
        for (let s = 0; s < numSteps; s += 1) {
          if ((stepMask & (1 << s)) !== 0) {
            bucket.stepCounts[s] = (bucket.stepCounts[s] ?? 0) + 1;
          }
        }
      }

      const windowMs = def.window_seconds * 1000;
      interface StepCompletion {
        readonly startMs: number;
        readonly step: number;
        readonly endMatchPos: number;
        readonly prev: StepCompletion | null;
      }
      interface StepMatchRecord {
        readonly entry: { event: NormalizedSiemEvent; ms: number };
        readonly prevBest: StepCompletion | null;
      }

      for (const [gKey, bucket] of byGroup) {
        // Fast-path skip: if any required step lacks minCount matches in the bucket,
        // no valid sequence can exist in this group.
        let feasible = true;
        for (let s = 0; s < numSteps; s += 1) {
          if ((bucket.stepCounts[s] ?? 0) < steps[s]!.minCount) {
            feasible = false;
            break;
          }
        }
        if (!feasible) continue;

        // O(N * K) linear frontier matcher (K <= 5): for each step s, track the latest
        // (maximum) startMs that completes steps 0..s strictly before the current event.
        // Updating steps in reverse order prevents a single event from satisfying two steps.
        const stepMatches: StepMatchRecord[][] = Array.from({ length: numSteps }, () => []);
        const bestCompleted: (StepCompletion | null)[] = new Array<StepCompletion | null>(
          numSteps
        ).fill(null);
        const completionByHour = new Map<number, StepCompletion>();

        for (const item of bucket.entries) {
          for (let s = numSteps - 1; s >= 0; s -= 1) {
            if ((item.stepMask & (1 << s)) === 0) continue;
            const prevBest = s === 0 ? null : (bestCompleted[s - 1] ?? null);
            const matchesForStep = stepMatches[s]!;
            matchesForStep.push({ entry: item, prevBest });

            const minCount = steps[s]!.minCount;
            if (matchesForStep.length < minCount) continue;

            const firstOfBlock = matchesForStep[matchesForStep.length - minCount]!;
            if (s === 0) {
              bestCompleted[0] = {
                startMs: firstOfBlock.entry.ms,
                step: 0,
                endMatchPos: matchesForStep.length - 1,
                prev: null,
              };
            } else if (firstOfBlock.prevBest !== null) {
              const completion: StepCompletion = {
                startMs: firstOfBlock.prevBest.startMs,
                step: s,
                endMatchPos: matchesForStep.length - 1,
                prev: firstOfBlock.prevBest,
              };
              bestCompleted[s] = completion;
              const hour = Math.floor(completion.startMs / 3_600_000);
              if (
                s === numSteps - 1 &&
                item.ms - completion.startMs <= windowMs &&
                !completionByHour.has(hour)
              ) {
                completionByHour.set(hour, completion);
              }
            }
          }
        }

        for (const completion of completionByHour.values()) {
          const stageSlices: { event: NormalizedSiemEvent; ms: number }[][] = [];
          let cur: StepCompletion | null = completion;
          while (cur !== null) {
            const minCount = steps[cur.step]!.minCount;
            const matchesForStep = stepMatches[cur.step]!;
            const startPos = cur.endMatchPos - minCount + 1;
            const slice: { event: NormalizedSiemEvent; ms: number }[] = [];
            for (let p = startPos; p <= cur.endMatchPos; p += 1) {
              const rec = matchesForStep[p];
              if (rec) slice.push(rec.entry);
            }
            stageSlices.push(slice);
            cur = cur.prev;
          }
          stageSlices.reverse();
          const matchedEvents = stageSlices.flat();
          const first = matchedEvents[0]?.event;
          const last = matchedEvents[matchedEvents.length - 1]?.event;
          if (!first || !last) continue;
          const fp = sha256LengthPrefixed([
            'siem_seq',
            rule.rule_key,
            gKey,
            first.observed_at.slice(0, 13),
          ]);
          matches.push({
            fingerprint: fp,
            rule_key: rule.rule_key,
            title: rule.title,
            severity: rule.severity,
            mitre_techniques: rule.mitre_techniques,
            group_key: gKey,
            event_count: matchedEvents.length,
            first_seen_at: first.observed_at,
            last_seen_at: last.observed_at,
            matched_digests: matchedEvents.slice(0, 25).map((e) => e.event.raw_digest),
            summary: `${rule.title}: ${compiled.matchSteps.length}-stage sequence matched for ${gKey} across ${matchedEvents.length} events within ${def.window_seconds}s.`,
            evidence: {
              group_key: gKey,
              stages_matched: compiled.matchSteps.length,
              window_seconds: def.window_seconds,
              source_types: [...new Set(matchedEvents.map((e) => e.event.source_type))],
            },
          });
        }
      }
    }
  }

  return matches.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return b.last_seen_at.localeCompare(a.last_seen_at);
  });
}

// ---------------------------------------------------------------------------
// 5. Built-in High-Volume SIEM Correlation Rules
// ---------------------------------------------------------------------------

/**
 * One `except` group for an expected account. With a program, the same account still matches when
 * another program uses it. `*` at the end of the account matches a prefix. Letter case counts,
 * because Kubernetes treats `Reports` and `reports` as two accounts.
 */
export function siemAccountExclusion(account: string, program?: string): SiemRuleCondition[] {
  return [
    account.endsWith('*')
      ? { field: 'actor', prefix: account.slice(0, -1), case_insensitive: false }
      : { field: 'actor', equals: account, case_insensitive: false },
    ...(program ? [{ field: 'user_agent', prefix: program }] : []),
    { field: 'tags', equals: 'k8s_impersonated', negate: true },
  ];
}

/** One `except` group for an expected client: an address, or a network such as `10.0.8.0/24`. */
export function siemAddressExclusion(client: string): SiemRuleCondition[] {
  const cidr = client.includes('/') ? client : `${client}/${client.includes(':') ? 128 : 32}`;
  return [{ field: 'src_ip', cidr }];
}

/** Google's load balancers and health checks, which connect to every backend from these networks. */
const GOOGLE_PROXY_NETWORKS = ['35.191.0.0/16', '130.211.0.0/22'];

export const BUILTIN_SIEM_RULES: readonly SiemCorrelationRule[] = [
  {
    rule_key: 'siem:waf_probe_to_origin_5xx',
    title: 'WAF SQLi/XSS/RCE probe wave followed by origin 5xx spike',
    description:
      'Correlates edge WAF attack probes with subsequent origin HTTP 5xx server error spikes on the same host.',
    severity: 'critical',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1190'],
    definition: {
      mode: 'sequence',
      group_by: ['host'],
      window_seconds: 300,
      steps: [
        {
          where: [
            { field: 'source_type', equals: 'waf_http' },
            { field: 'tags', in: ['sqli', 'xss', 'rce', 'ssrf', 'path_traversal', 'attack'] },
          ],
          min_count: 3,
        },
        {
          where: [
            { field: 'source_type', equals: 'waf_http' },
            { field: 'http_status', gte: 500 },
          ],
          min_count: 3,
        },
      ],
    },
  },
  {
    rule_key: 'siem:cloudtrail_iam_escalation_and_trail_stop',
    title: 'Cloud IAM privilege escalation followed by audit trail tampering',
    description:
      'Correlates cloud IAM policy/key escalation with CloudTrail StopLogging, DeleteTrail, or UpdateTrail by the same actor.',
    severity: 'critical',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1098', 'T1562.008'],
    definition: {
      mode: 'sequence',
      group_by: ['actor'],
      window_seconds: 1800,
      steps: [
        {
          where: [
            { field: 'source_type', equals: 'cloud_audit' },
            {
              field: 'action',
              in: [
                'AttachUserPolicy',
                'AttachRolePolicy',
                'PutUserPolicy',
                'PutRolePolicy',
                'CreateAccessKey',
                'SetIamPolicy',
              ],
            },
          ],
          min_count: 1,
        },
        {
          where: [
            { field: 'source_type', equals: 'cloud_audit' },
            { field: 'action', in: ['StopLogging', 'DeleteTrail', 'UpdateTrail'] },
          ],
          min_count: 1,
        },
      ],
    },
  },
  {
    rule_key: 'siem:cloudtrail_root_console_login',
    title: 'Cloud root account activity or ConsoleLogin observed',
    description:
      'Detects AWS root account authentication or API operations in CloudTrail audit logs.',
    severity: 'critical',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1078.004'],
    definition: {
      mode: 'single',
      where: [
        { field: 'source_type', equals: 'cloud_audit' },
        { field: 'tags', equals: 'root_account' },
      ],
    },
  },
  {
    rule_key: 'siem:k8s_cluster_admin_binding',
    title: 'Kubernetes cluster-admin ClusterRoleBinding created or modified',
    description:
      'Detects creation or modification of a cluster-admin binding in Kubernetes audit logs.',
    severity: 'critical',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1098', 'T1609'],
    definition: {
      mode: 'single',
      where: [
        { field: 'source_type', equals: 'k8s_audit' },
        { field: 'tags', equals: 'k8s_cluster_admin_binding' },
      ],
    },
  },
  {
    rule_key: 'siem:k8s_exec_into_prod_pod',
    title: 'Interactive exec or attach into production Kubernetes pod',
    description:
      'Detects pods/exec or pods/attach operations targeting production or kube-system namespaces.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1609'],
    definition: {
      mode: 'single',
      where: [
        { field: 'source_type', equals: 'k8s_audit' },
        { field: 'tags', equals: 'k8s_pod_exec' },
        { field: 'attrs.k8s_namespace', in: ['prod', 'production', 'kube-system'] },
      ],
    },
  },
  {
    rule_key: 'siem:k8s_bulk_secret_enumeration',
    title: 'Bulk Kubernetes secret enumeration by single principal',
    description:
      'Detects a principal reading 5 or more distinct Kubernetes secrets within 5 minutes. ' +
      'Kubelets are left out, because each node reads the secrets of its own pods.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1552.007'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'k8s_audit' },
        { field: 'tags', equals: 'k8s_secret_read' },
      ],
      except: [siemAccountExclusion('system:node:*', 'kubelet/')],
      group_by: ['actor'],
      window_seconds: 300,
      threshold: 5,
      distinct_field: 'target',
      distinct_threshold: 5,
    },
  },
  {
    rule_key: 'siem:k8s_secret_list_read',
    title: 'Many Kubernetes secrets read in one request',
    description:
      'Detects one successful list or watch that covers every secret in a namespace, or more than one namespace. ' +
      'Control plane programs that do this all the time are left out.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1552.007'],
    definition: {
      mode: 'single',
      where: [
        { field: 'source_type', equals: 'k8s_audit' },
        { field: 'tags', equals: 'k8s_secret_list' },
        { field: 'outcome', equals: 'success' },
      ],
      except: [
        siemAccountExclusion('system:apiserver', 'kube-apiserver/'),
        siemAccountExclusion('system:addon-manager', 'addon-manager/'),
        siemAccountExclusion('system:kubestore-collector', 'kubestore_collector/'),
        ...[
          'system:kube-controller-manager',
          'system:serviceaccount:kube-system:bootstrap-signer',
          'system:serviceaccount:kube-system:generic-garbage-collector',
          'system:serviceaccount:kube-system:namespace-controller',
          'system:serviceaccount:kube-system:resourcequota-controller',
          'system:serviceaccount:kube-system:token-cleaner',
        ].map((account) => siemAccountExclusion(account, 'kube-controller-manager/')),
      ],
    },
  },
  {
    rule_key: 'siem:k8s_secret_list_denied_burst',
    title: 'Repeated refused attempts to list Kubernetes secrets',
    description:
      'Detects one address refused 10 or more times within 5 minutes when listing or watching many secrets.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1552.007'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'k8s_audit' },
        { field: 'tags', equals: 'k8s_secret_list' },
        { field: 'outcome', equals: 'denied' },
      ],
      group_by: ['src_ip'],
      window_seconds: 300,
      threshold: 10,
    },
  },
  {
    rule_key: 'siem:distributed_waf_idp_brute_force',
    title: 'Distributed brute force across multiple source IPs',
    description:
      'Detects denied or failed authentication requests targeting the same host from 5 or more distinct source IPs within 10 minutes. ' +
      'Cloud console sign-ins and OCSF sign-ins to a shared service are left out, because everyone in the company uses the same host.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1110.004'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'outcome', in: ['denied', 'failure', 'blocked'] },
        { field: 'tags', in: ['auth_endpoint', 'auth', 'auth_failure'] },
        // Not in `except`: the exclusions editor only opens a rule whose groups are accounts.
        { field: 'source_type', equals: 'cloud_audit', negate: true },
        { field: 'attrs.shared_sign_in', equals: true, negate: true },
      ],
      group_by: ['host'],
      window_seconds: 600,
      threshold: 10,
      distinct_field: 'src_ip',
      distinct_threshold: 5,
    },
  },
  {
    rule_key: 'siem:single_ip_credential_spray',
    title: 'Single-IP password spraying across multiple accounts',
    description:
      'Detects one source IP producing failed/denied authentication across 5 or more distinct actors.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1110.003'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'outcome', in: ['denied', 'failure'] },
        { field: 'tags', in: ['auth', 'auth_failure', 'auth_endpoint'] },
      ],
      group_by: ['src_ip'],
      window_seconds: 600,
      threshold: 5,
      distinct_field: 'actor',
      distinct_threshold: 5,
    },
  },
  {
    rule_key: 'siem:mass_storage_object_exfiltration',
    title: 'Mass cloud storage object read burst (possible exfiltration)',
    description:
      'Detects 25 or more storage object reads (GetObject/storage.objects.get) by one actor in 10 minutes.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1530'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'cloud_audit' },
        { field: 'tags', equals: 'storage_read' },
      ],
      group_by: ['actor'],
      window_seconds: 600,
      threshold: 25,
    },
  },
  {
    rule_key: 'siem:waf_sensitive_file_probe_wave',
    title: 'Sensitive configuration and admin path probing wave',
    description:
      'Detects repeated requests probing /.env, /.git, /actuator, or /etc/passwd from a single source IP.',
    severity: 'medium',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1595.003'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'waf_http' },
        { field: 'tags', equals: 'sensitive_probe' },
      ],
      group_by: ['src_ip'],
      window_seconds: 300,
      threshold: 5,
    },
  },
  {
    rule_key: 'siem:ssh_or_syslog_auth_burst',
    title: 'Syslog or SSH authentication failure burst',
    description:
      'Detects 10 or more syslog authentication failures from a single source IP within 5 minutes.',
    severity: 'medium',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1110.001'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'syslog' },
        { field: 'tags', equals: 'auth_failure' },
      ],
      group_by: ['src_ip'],
      window_seconds: 300,
      threshold: 10,
    },
  },
  {
    rule_key: 'siem:egress_or_dns_ioc_hit',
    title: 'High-confidence IOC match',
    description:
      'Detects high or critical severity events tagged with threat intelligence hits. A web request from outside, a listed client that was refused, and a low or medium indicator do not count. A denied cloud or Kubernetes API call by a signed-in account does.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1071'],
    definition: {
      mode: 'single',
      where: [
        { field: 'tags', in: ['ioc_hit', 'threat_intel', 'dns_c2', 'egress_blocked'] },
        { field: 'severity', in: ['high', 'critical'] },
        { field: 'attrs.ioc_severity', in: ['info', 'low', 'medium'], negate: true },
      ],
    },
  },
  {
    rule_key: 'siem:internal_port_sweep',
    title: 'One internal host reached the same port on many others',
    description:
      'Detects an internal address that contacts 20 or more internal hosts within 10 minutes on one port for remote access, cluster control or monitoring agents. ' +
      'Refused connections count too.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1021', 'T1046'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'network_flow' },
        { field: 'tags', equals: 'flow_internal' },
      ],
      any_of: [
        [
          {
            field: 'attrs.dest_port',
            in: [
              22, 135, 139, 445, 2375, 2376, 2379, 3389, 5900, 5985, 5986, 6443, 8200, 10250, 10255,
            ],
          },
        ],
        // Prometheus exporters listen here by default, and some of them run commands.
        [
          { field: 'attrs.dest_port', gte: 9100 },
          { field: 'attrs.dest_port', lte: 9999 },
        ],
      ],
      group_by: ['src_ip', 'attrs.dest_port'],
      window_seconds: 600,
      threshold: 20,
      distinct_field: 'dest_ip',
      distinct_threshold: 20,
    },
  },
  {
    rule_key: 'siem:outside_client_reads_many_databases',
    title: 'One outside address received data from many databases',
    description:
      'Detects a public address that gets 10 KB or more in one flow from each of 5 or more internal servers within an hour, on the usual database and cache ports.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1213', 'T1048'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'network_flow' },
        { field: 'tags', equals: 'flow_from_outside' },
        { field: 'attrs.bytes_to_client', gte: 10_000 },
        { field: 'attrs.dest_port', in: DATABASE_PORTS },
      ],
      group_by: ['src_ip'],
      window_seconds: 3600,
      threshold: 5,
      distinct_field: 'dest_ip',
      distinct_threshold: 5,
    },
  },
  {
    rule_key: 'siem:outside_client_reads_many_ports',
    title: 'One outside address received data from many different ports',
    description:
      'Detects a public address that gets 10 KB or more over TCP from each of 10 or more server ports within an hour, as when every database has a port of its own. ' +
      'SSH, web ports and Google load balancers are left out.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1213', 'T1048'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'network_flow' },
        { field: 'tags', equals: 'flow_from_outside' },
        { field: 'attrs.protocol', equals: 'tcp' },
        { field: 'attrs.bytes_to_client', gte: 10_000 },
        { field: 'attrs.dest_port', in: [22, 80, 443, 8080, 8443], negate: true },
        { field: 'src_ip', cidr: GOOGLE_PROXY_NETWORKS, negate: true },
      ],
      group_by: ['src_ip'],
      window_seconds: 3600,
      threshold: 10,
      distinct_field: 'attrs.dest_port',
      distinct_threshold: 10,
    },
  },
  {
    rule_key: 'siem:sign_in_after_guessing',
    title: 'Sign-in succeeded after many wrong passwords',
    description:
      'Detects 10 or more failed sign-ins to one account from one address, then a successful one from the same address, within 30 minutes.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1110.001', 'T1078'],
    definition: {
      mode: 'sequence',
      group_by: ['src_ip', 'actor'],
      window_seconds: 1800,
      steps: [
        {
          where: [
            { field: 'tags', equals: 'auth_failure' },
            { field: 'attrs.console_user', exists: false },
          ],
          min_count: 10,
        },
        {
          where: [
            { field: 'tags', equals: 'auth' },
            { field: 'outcome', equals: 'success' },
            { field: 'attrs.console_user', exists: false },
          ],
          min_count: 1,
        },
      ],
    },
  },
  {
    // A failed console sign-in has another `actor` than a successful one, so this needs its own rule.
    rule_key: 'siem:aws_sign_in_after_guessing',
    title: 'AWS console sign-in succeeded after many wrong passwords',
    description:
      'Detects 10 or more failed AWS console sign-ins of one IAM user from one address, then a successful one from the same address, within 30 minutes.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1110.001', 'T1078.004'],
    definition: {
      mode: 'sequence',
      group_by: ['src_ip', 'attrs.console_user'],
      window_seconds: 1800,
      steps: [
        {
          where: [
            { field: 'action', equals: 'ConsoleLogin' },
            { field: 'tags', equals: 'auth_failure' },
          ],
          min_count: 10,
        },
        {
          where: [
            { field: 'action', equals: 'ConsoleLogin' },
            { field: 'outcome', equals: 'success' },
          ],
          min_count: 1,
        },
      ],
    },
  },
  {
    rule_key: 'siem:ssh_sign_in_to_many_accounts',
    title: 'One address signed in to many accounts over SSH',
    description:
      'Detects successful SSH sign-ins to 20 or more accounts from one address within an hour.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1021.004', 'T1078'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'syslog' },
        { field: 'action', equals: 'auth_succeeded' },
        { field: 'source_name', contains: 'sshd' },
      ],
      group_by: ['src_ip'],
      window_seconds: 3600,
      threshold: 20,
      distinct_field: 'actor',
      distinct_threshold: 20,
    },
  },
  {
    rule_key: 'siem:scm_access_key_burst',
    title: 'One account added many keys or tokens',
    description:
      'Detects 5 or more SSH keys, deploy keys or access tokens that one source control account created within an hour.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1098.004', 'T1098.001'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'scm_audit' },
        { field: 'tags', equals: 'scm_deploy_key_or_token' },
      ],
      any_of: [
        [{ field: 'action', contains: 'create' }],
        [{ field: 'action', contains: 'added' }],
        [{ field: 'action', contains: 'granted' }],
        [{ field: 'action', equals: 'add_ssh_key' }],
      ],
      group_by: ['actor'],
      window_seconds: 3600,
      threshold: 5,
    },
  },
  {
    rule_key: 'siem:ci_script_console_used',
    title: 'Jenkins script console answered a request',
    description:
      'Detects a successful POST to the Jenkins script console, which runs any code on the server. One match per address and hour.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1059', 'T1072'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'tags', equals: 'ci_script_console' },
        { field: 'http_method', equals: 'POST' },
        { field: 'http_status', gte: 200 },
        { field: 'http_status', lt: 300 },
        { field: 'outcome', in: ['blocked', 'denied'], negate: true },
      ],
      group_by: ['src_ip'],
      window_seconds: 3600,
      threshold: 1,
    },
  },
  {
    rule_key: 'siem:k8s_service_account_from_outside',
    title: 'Kubernetes service account used from a public address',
    description:
      'Detects requests to the Kubernetes API that a service account makes from an address outside private networks. One match per account, address and hour.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1528', 'T1078.004'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'k8s_audit' },
        { field: 'actor', prefix: 'system:serviceaccount:', case_insensitive: false },
        { field: 'src_ip', cidr: INTERNAL_NETWORKS, negate: true },
      ],
      group_by: ['actor', 'src_ip'],
      window_seconds: 3600,
      threshold: 1,
    },
  },
  {
    rule_key: 'siem:waf_sqli_rce_block_spike',
    title: 'High-volume WAF SQLi, XSS, SSRF, or RCE exploit attempts from one IP',
    description:
      'Detects 10 or more WAF-observed exploit attempts from a single IP within 5 minutes.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1190'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'waf_http' },
        { field: 'tags', in: ['sqli', 'xss', 'rce', 'ssrf', 'path_traversal'] },
      ],
      group_by: ['src_ip'],
      window_seconds: 300,
      threshold: 10,
    },
  },
  {
    rule_key: 'siem:cloud_public_bucket_exposure',
    title: 'Cloud storage bucket or policy exposed publicly',
    description:
      'Detects cloud audit events removing public access blocks or granting public bucket policies/ACLs.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1537'],
    definition: {
      mode: 'single',
      where: [
        { field: 'source_type', equals: 'cloud_audit' },
        { field: 'tags', equals: 'public_exposure' },
      ],
    },
  },
  {
    rule_key: 'siem:dns_tunneling_high_entropy_burst',
    title: 'High-entropy DNS tunneling query burst from single source IP',
    description:
      'Detects 5 or more DNS tunneling suspect queries across at least 3 distinct high-entropy domains from one source IP within 5 minutes.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1071.004'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'dns_query' },
        { field: 'tags', equals: 'dns_tunneling_suspect' },
      ],
      group_by: ['src_ip'],
      window_seconds: 300,
      threshold: 5,
      distinct_field: 'target',
      distinct_threshold: 3,
    },
  },
  {
    rule_key: 'siem:dga_nxdomain_wave',
    title: 'Domain Generation Algorithm (DGA) NXDOMAIN wave',
    description:
      'Detects 5 or more distinct DGA-suspect NXDOMAIN lookups from one source IP within 5 minutes.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1568.002'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'dns_query' },
        { field: 'tags', equals: 'dga_suspect' },
        { field: 'tags', equals: 'nxdomain' },
      ],
      group_by: ['src_ip'],
      window_seconds: 300,
      threshold: 5,
      distinct_field: 'target',
      distinct_threshold: 5,
    },
  },
  {
    rule_key: 'siem:scm_branch_protection_disabled_then_push',
    title: 'SCM branch protection disabled followed by direct repository push',
    description:
      'Correlates GitHub or GitLab branch protection removal/override followed by a push to the same repository within 30 minutes.',
    severity: 'critical',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1195.002'],
    definition: {
      mode: 'sequence',
      group_by: ['target'],
      window_seconds: 1800,
      steps: [
        {
          where: [
            { field: 'source_type', equals: 'scm_audit' },
            { field: 'tags', equals: 'branch_protection_disabled' },
          ],
          min_count: 1,
        },
        {
          where: [
            { field: 'source_type', equals: 'scm_audit' },
            { field: 'tags', equals: 'scm_push' },
          ],
          min_count: 1,
        },
      ],
    },
  },
  {
    rule_key: 'siem:waf_bypass_followed_by_edr_shell',
    title: 'WAF attack bypass followed by eBPF EDR shell execution on host',
    description:
      'Correlates a non-blocked WAF attack request (SQLi/RCE/SSRF/traversal) with subsequent eBPF EDR shell activity on the same host within 5 minutes.',
    severity: 'critical',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1190', 'T1059'],
    definition: {
      mode: 'sequence',
      group_by: ['host'],
      window_seconds: 300,
      steps: [
        {
          where: [
            { field: 'source_type', equals: 'waf_http' },
            { field: 'tags', in: ['sqli', 'xss', 'rce', 'ssrf', 'path_traversal', 'attack'] },
            { field: 'outcome', in: ['success', 'logged', 'failure'] },
          ],
          min_count: 1,
        },
        {
          where: [{ field: 'source_type', equals: 'ebpf_edr' }],
          any_of: [
            [
              {
                field: 'tags',
                in: ['edr_shell', 'web_spawns_shell', 'reverse_shell', 'shell_spawn'],
              },
            ],
            [
              {
                field: 'action',
                in: [
                  'edr:web_or_db_spawns_shell',
                  'edr:reverse_shell_network_pattern',
                  'shell_exec',
                ],
              },
            ],
            [
              {
                field: 'target',
                in: ['/bin/sh', '/bin/bash', '/usr/bin/sh', '/usr/bin/bash', 'sh', 'bash'],
              },
            ],
            [{ field: 'mitre_techniques', in: ['T1059', 'T1059.004'] }],
          ],
          min_count: 1,
        },
      ],
    },
  },
  {
    rule_key: 'siem:imds_ssrf_followed_by_cloud_iam_abuse',
    title: 'IMDS SSRF or metadata access followed by cloud IAM abuse',
    description:
      'Correlates an SSRF or eBPF IMDS credential access event with subsequent cloud IAM escalation or role abuse from the same source IP within 30 minutes.',
    severity: 'critical',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1552.005', 'T1098'],
    definition: {
      mode: 'sequence',
      group_by: ['src_ip'],
      window_seconds: 1800,
      steps: [
        {
          where: [{ field: 'source_type', in: ['waf_http', 'ebpf_edr'] }],
          any_of: [
            [{ field: 'tags', in: ['ssrf', 'imds', 'cloud_imds'] }],
            [{ field: 'mitre_techniques', equals: 'T1552.005' }],
          ],
          min_count: 1,
        },
        {
          where: [{ field: 'source_type', equals: 'cloud_audit' }],
          any_of: [
            [{ field: 'tags', in: ['iam_escalation', 'privilege_change'] }],
            [
              {
                field: 'action',
                in: [
                  'AttachUserPolicy',
                  'AttachRolePolicy',
                  'PutUserPolicy',
                  'PutRolePolicy',
                  'CreateAccessKey',
                  'UpdateAssumeRolePolicy',
                  'SetIamPolicy',
                  'AssumeRole',
                ],
              },
            ],
          ],
          min_count: 1,
        },
      ],
    },
  },
  {
    rule_key: 'siem:mcp_tool_burst_and_secret_access',
    title: 'MCP tool call burst followed by secret or credential access',
    description:
      'Correlates 5 or more rapid MCP tool invocations with subsequent secret or credential reads by the same actor within 10 minutes.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1552.001'],
    definition: {
      mode: 'sequence',
      group_by: ['actor'],
      window_seconds: 600,
      steps: [
        {
          where: [{ field: 'source_type', in: ['app_activity', 'waf_http', 'ocsf', 'custom'] }],
          any_of: [
            [{ field: 'tags', in: ['mcp', 'mcp_tool', 'mcp_call'] }],
            [{ field: 'category', in: ['mcp', 'mcp_tool'] }],
            [{ field: 'action', prefix: 'mcp.' }],
            [{ field: 'http_path', prefix: '/mcp' }],
          ],
          min_count: 5,
        },
        {
          where: [],
          any_of: [
            [
              {
                field: 'tags',
                in: [
                  'k8s_secret_read',
                  'scm_secret_tamper',
                  'secret_access',
                  'credential_access',
                  'sensitive_probe',
                ],
              },
            ],
            [
              {
                field: 'action',
                in: [
                  'GetSecretValue',
                  'secrets.read',
                  'get:secrets',
                  'list:secrets',
                  'credential_read',
                ],
              },
            ],
            [{ field: 'mitre_techniques', in: ['T1552.001', 'T1552.007'] }],
          ],
          min_count: 1,
        },
      ],
    },
  },
  {
    rule_key: 'siem:vault_certificate_two_addresses',
    title: 'Vault certificate used from two addresses',
    description:
      'Detects one Vault TLS certificate identity logging in from two or more distinct addresses within two hours. Request-only entries, failed logins, and other auth methods are left out.',
    severity: 'critical',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1552.004', 'T1078'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'vault_audit' },
        { field: 'tags', equals: 'vault_cert_login' },
        { field: 'outcome', equals: 'success' },
      ],
      group_by: ['actor'],
      window_seconds: 7200,
      threshold: 2,
      distinct_field: 'src_ip',
      distinct_threshold: 2,
    },
  },
  {
    rule_key: 'siem:vault_many_certificates_one_address',
    title: 'Many Vault certificates logged in from one address',
    description:
      'Detects 10 or more distinct Vault TLS certificate identities logging in from one address within one hour. Failed logins, token renewals, and non-certificate auth methods are left out.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1552.004', 'T1078'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'vault_audit' },
        { field: 'tags', equals: 'vault_cert_login' },
        { field: 'outcome', equals: 'success' },
      ],
      group_by: ['src_ip'],
      window_seconds: 3600,
      threshold: 10,
      distinct_field: 'actor',
      distinct_threshold: 10,
    },
  },
  {
    rule_key: 'siem:vault_machine_capability_check',
    title: 'Vault machine identity checked token capabilities',
    description:
      'Detects a Vault machine identity calling sys/capabilities, sys/capabilities-self, or sys/capabilities-accessor. Human logins such as OIDC, LDAP, Okta, GitHub, and userpass are left out because the Vault web UI makes these calls.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1069'],
    definition: {
      mode: 'single',
      where: [
        { field: 'source_type', equals: 'vault_audit' },
        { field: 'tags', equals: 'vault_capability_check' },
        { field: 'attrs.vault_machine_identity', equals: true },
      ],
    },
  },
  {
    rule_key: 'siem:vault_root_token_used',
    title: 'Vault root token used',
    description:
      'Detects any completed Vault API response authenticated with a token holding the root policy. Request-only entries and non-root tokens are left out.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1078'],
    definition: {
      mode: 'single',
      where: [
        { field: 'source_type', equals: 'vault_audit' },
        { field: 'tags', equals: 'vault_root_token' },
      ],
    },
  },
  {
    rule_key: 'siem:vault_audit_device_disabled',
    title: 'Vault audit device disabled',
    description:
      'Detects a delete on sys/audit/<name>, which turns off a Vault audit device, unless Vault refused it. ' +
      'A device that is turned off never logs the result, so an allowed attempt that failed for another reason counts too. One match per device and hour.',
    severity: 'critical',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1562.008'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'vault_audit' },
        { field: 'tags', equals: 'vault_audit_disabled' },
      ],
      group_by: ['source_name', 'target'],
      window_seconds: 3600,
      threshold: 1,
    },
  },
  {
    rule_key: 'siem:vault_bulk_secret_read',
    title: 'Bulk Vault secret reads by one identity',
    description:
      'Detects one Vault identity reading 50 or more distinct KV or generic secrets within 10 minutes. Metadata listings, denied reads, and non-KV engines are left out.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1552'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'source_type', equals: 'vault_audit' },
        { field: 'tags', equals: 'vault_secret_read' },
        { field: 'outcome', equals: 'success' },
      ],
      group_by: ['actor'],
      window_seconds: 600,
      threshold: 50,
      distinct_field: 'target',
      distinct_threshold: 50,
    },
  },
  {
    rule_key: 'siem:web_shell_commands_answered',
    title: 'Shell commands in web requests were answered',
    description:
      'Detects 3 or more requests with a shell command from one source IP in the same log that were answered with 2xx and not blocked, within 10 minutes. ' +
      'Many sites answer any query with 200, so this alone does not show that a command ran.',
    severity: 'high',
    enabled: true,
    builtin: true,
    mitre_techniques: ['T1505.003', 'T1059.004'],
    definition: {
      mode: 'threshold',
      where: [
        { field: 'tags', equals: 'shell_command' },
        { field: 'http_status', gte: 200 },
        { field: 'http_status', lt: 300 },
        { field: 'outcome', in: ['blocked', 'denied'], negate: true },
        { field: 'waf_action', in: ['block', 'challenge', 'rate_limit'], negate: true },
      ],
      group_by: ['src_ip', 'source_name'],
      window_seconds: 600,
      threshold: 3,
    },
  },
];

// ---------------------------------------------------------------------------
// 5b. Safe Linear-Time Structured SIEM Query Parser (Zero ReDoS, Zero Raw SQL)
// ---------------------------------------------------------------------------

export const SIEM_QUERY_MAX_LENGTH = 512;
export const SIEM_QUERY_MAX_CLAUSES = 16;

export const SIEM_QUERY_ALLOWED_FIELDS = [
  'severity',
  'source',
  'source_name',
  'outcome',
  'category',
  'action',
  'host',
  'actor',
  'target',
  'ip',
  'src_ip',
  'dest_ip',
  'country',
  'method',
  'path',
  'status',
  'waf_action',
  'waf_rule',
  'tag',
  'mitre',
] as const;
export type SiemQueryField = (typeof SIEM_QUERY_ALLOWED_FIELDS)[number];

const SIEM_QUERY_ALLOWED_FIELD_SET = new Set<string>(SIEM_QUERY_ALLOWED_FIELDS);
const SIEM_QUERY_SEVERITY_SET = new Set<string>(SEVERITIES);
const SIEM_QUERY_SOURCE_SET = new Set<string>(SIEM_SOURCE_TYPES);
const SIEM_QUERY_OUTCOME_SET = new Set<string>(SIEM_OUTCOMES);
const SIEM_QUERY_WAF_ACTION_SET = new Set<string>(SIEM_WAF_ACTIONS);

export type SiemQueryOperator = 'eq' | 'prefix' | 'contains';

export interface SiemQueryClause {
  readonly field: SiemQueryField | 'text';
  readonly operator: SiemQueryOperator;
  readonly value: string;
  readonly negated: boolean;
  readonly quoted: boolean;
}

export interface SiemQueryAst {
  readonly clauses: readonly SiemQueryClause[];
  readonly errors: readonly string[];
  readonly normalized: string;
  readonly truncated: boolean;
}

function isQueryFieldIdentChar(code: number): boolean {
  return (
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x5f
  );
}

function escapeQueryValue(val: string, forceQuote: boolean): string {
  const needsQuote =
    forceQuote || val.length === 0 || val.includes(' ') || val.includes('"') || val.includes('\\');
  if (!needsQuote) return val;
  let escaped = '';
  for (let i = 0; i < val.length; i += 1) {
    const ch = val[i] ?? '';
    if (ch === '"' || ch === '\\') escaped += '\\';
    escaped += ch;
  }
  return `"${escaped}"`;
}

const SIEM_QUERY_RESERVED_WORDS = new Set(['AND', 'OR', 'NOT']);

function formatNormalizedSiemQuery(clauses: readonly SiemQueryClause[]): string {
  return clauses
    .map((c) => {
      const prefix = c.negated ? 'NOT ' : '';
      if (c.field === 'text') {
        if (c.operator === 'prefix') {
          const prefixOp = c.negated && c.value.startsWith('-') ? '-' : prefix;
          return `${prefixOp}${c.value}*`;
        }
        const mustQuote =
          c.quoted ||
          SIEM_QUERY_RESERVED_WORDS.has(c.value.toUpperCase()) ||
          c.value.startsWith('-');
        return `${prefix}${escapeQueryValue(c.value, mustQuote)}`;
      }
      const suffix = c.operator === 'prefix' ? '*' : '';
      const formattedVal = c.quoted
        ? escapeQueryValue(c.value, true)
        : `${escapeQueryValue(c.value, false)}${suffix}`;
      return `${prefix}${c.field}:${formattedVal}`;
    })
    .join(' AND ');
}

/**
 * Parses a structured SIEM search query in O(n) linear time with zero regex backtracking
 * and zero raw SQL generation. Supports strictly allowlisted fields, `AND`, `NOT` / `-field:val`,
 * quoted phrases `"sql injection"`, trailing prefix wildcards `path:/api/v1/*`, and bare
 * free-text terms, bounded to max 16 clauses and max 512 characters.
 */
export function parseSiemQuery(rawQuery: string): SiemQueryAst {
  if (typeof rawQuery !== 'string') {
    return {
      clauses: [],
      errors: ['SIEM query must be a string.'],
      normalized: '',
      truncated: false,
    };
  }

  if (rawQuery.length > SIEM_QUERY_MAX_LENGTH) {
    return {
      clauses: [],
      errors: [`SIEM query exceeds maximum length of ${SIEM_QUERY_MAX_LENGTH} characters.`],
      normalized: '',
      truncated: true,
    };
  }

  const input = stripControlChars(rawQuery, SIEM_QUERY_MAX_LENGTH);
  if (input.length === 0) {
    return { clauses: [], errors: [], normalized: '', truncated: false };
  }

  const clauses: SiemQueryClause[] = [];
  const errors: string[] = [];
  let truncated = false;
  let pos = 0;
  const n = input.length;
  let pendingNegate = false;
  let expectTermAfterAnd = false;

  const readQuoted = (
    startIdx: number
  ): { value: string; nextPos: number; terminated: boolean } => {
    let i = startIdx + 1; // skip opening '"'
    let out = '';
    while (i < n) {
      const ch = input[i];
      if (ch === '\\' && i + 1 < n) {
        out += input[i + 1] ?? '';
        i += 2;
        continue;
      }
      if (ch === '"') {
        return { value: out, nextPos: i + 1, terminated: true };
      }
      out += ch ?? '';
      i += 1;
    }
    return { value: out, nextPos: i, terminated: false };
  };

  const readBare = (startIdx: number): { value: string; nextPos: number } => {
    let i = startIdx;
    while (i < n && input.charCodeAt(i) > 0x20) {
      i += 1;
    }
    return { value: input.slice(startIdx, i), nextPos: i };
  };

  while (pos < n) {
    while (pos < n && input.charCodeAt(pos) <= 0x20) pos += 1;
    if (pos >= n) break;

    let negated = pendingNegate;
    let hadUnaryDash = false;
    if (input[pos] === '-' && pos + 1 < n && input.charCodeAt(pos + 1) > 0x20) {
      negated = !negated;
      hadUnaryDash = true;
      pos += 1;
    }

    // Case 1: Quoted bare free-text phrase
    if (input[pos] === '"') {
      const q = readQuoted(pos);
      pos = q.nextPos;
      pendingNegate = false;
      expectTermAfterAnd = false;
      if (!q.terminated) {
        errors.push('Unterminated quoted string in SIEM query.');
        break;
      }
      const val = q.value.trim();
      if (val.length === 0) {
        errors.push('Empty quoted phrase in SIEM query.');
        continue;
      }
      if (clauses.length >= SIEM_QUERY_MAX_CLAUSES) {
        errors.push(`SIEM query exceeds maximum of ${SIEM_QUERY_MAX_CLAUSES} clauses.`);
        truncated = true;
        break;
      }
      clauses.push({ field: 'text', operator: 'contains', value: val, negated, quoted: true });
      continue;
    }

    // Check for field:value prefix (strict ASCII identifier before ':')
    let colonPos = -1;
    let identValid = false;
    if (pos < n) {
      const firstCode = input.charCodeAt(pos);
      const startsAlpha =
        (firstCode >= 0x41 && firstCode <= 0x5a) ||
        (firstCode >= 0x61 && firstCode <= 0x7a) ||
        firstCode === 0x5f;
      if (startsAlpha) {
        let scan = pos;
        while (scan < n && isQueryFieldIdentChar(input.charCodeAt(scan))) scan += 1;
        if (scan < n && input[scan] === ':') {
          colonPos = scan;
          identValid = true;
        }
      }
    }

    if (identValid && colonPos > pos) {
      const rawField = input.slice(pos, colonPos).toLowerCase();
      pos = colonPos + 1;
      pendingNegate = false;
      expectTermAfterAnd = false;

      let rawVal = '';
      let quoted = false;
      if (pos < n && input[pos] === '"') {
        const q = readQuoted(pos);
        pos = q.nextPos;
        quoted = true;
        if (!q.terminated) {
          errors.push(`Unterminated quoted value for field "${rawField}".`);
          break;
        }
        rawVal = q.value;
      } else if (pos < n && input.charCodeAt(pos) > 0x20) {
        const b = readBare(pos);
        pos = b.nextPos;
        rawVal = b.value;
      }

      if (!SIEM_QUERY_ALLOWED_FIELD_SET.has(rawField)) {
        errors.push(`Unsupported SIEM query field "${rawField}".`);
        continue;
      }

      const field = rawField as SiemQueryField;
      if (rawVal.trim().length === 0) {
        errors.push(`Missing value for SIEM query field "${field}".`);
        continue;
      }

      let operator: SiemQueryOperator = 'eq';
      let value = rawVal.trim();
      if (!quoted && value.includes('*')) {
        const firstStar = value.indexOf('*');
        if (firstStar !== value.length - 1 || value.length === 1) {
          errors.push(
            `Invalid wildcard in "${field}:${value}"; only trailing prefix wildcards (e.g. path:/api/v1/*) are supported.`
          );
          continue;
        }
        operator = 'prefix';
        value = value.slice(0, -1);
      }

      // Field-specific strict validation & normalization
      if (field === 'severity') {
        const lower = value.toLowerCase();
        if (operator !== 'eq' || !SIEM_QUERY_SEVERITY_SET.has(lower)) {
          errors.push(`Invalid severity "${value}".`);
          continue;
        }
        value = lower;
      } else if (field === 'source') {
        const lower = value.toLowerCase();
        if (operator !== 'eq' || !SIEM_QUERY_SOURCE_SET.has(lower)) {
          errors.push(`Invalid source "${value}".`);
          continue;
        }
        value = lower;
      } else if (field === 'outcome') {
        const lower = value.toLowerCase();
        if (operator !== 'eq' || !SIEM_QUERY_OUTCOME_SET.has(lower)) {
          errors.push(`Invalid outcome "${value}".`);
          continue;
        }
        value = lower;
      } else if (field === 'waf_action') {
        const lower = value.toLowerCase();
        if (operator !== 'eq' || !SIEM_QUERY_WAF_ACTION_SET.has(lower)) {
          errors.push(`Invalid waf_action "${value}".`);
          continue;
        }
        value = lower;
      } else if (field === 'status') {
        if (operator !== 'eq' || !/^[1-5][0-9]{2}$/.test(value)) {
          errors.push(`Invalid HTTP status "${value}"; expected 100..599.`);
          continue;
        }
      } else if (field === 'country') {
        const upper = value.toUpperCase();
        if (operator !== 'eq' || !COUNTRY_PATTERN.test(upper)) {
          errors.push(`Invalid country code "${value}"; expected 2-letter ISO code.`);
          continue;
        }
        value = upper;
      } else if (field === 'method') {
        const upper = value.toUpperCase();
        if (operator !== 'eq' || !/^[A-Z]{2,16}$/.test(upper)) {
          errors.push(`Invalid HTTP method "${value}".`);
          continue;
        }
        value = upper;
      } else if (field === 'ip' || field === 'src_ip' || field === 'dest_ip') {
        if (operator !== 'eq') {
          errors.push(`Wildcard not supported on IP field "${field}"; use exact IP or CIDR.`);
          continue;
        }
        const normIp = normalizeIpAddress(value);
        const normCidr = normIp ? null : parseCidr(value);
        if (!normIp && !normCidr) {
          errors.push(`Invalid IP or CIDR "${value}" for field "${field}".`);
          continue;
        }
        value = normIp ?? normCidr!.canonical;
      }

      if (clauses.length >= SIEM_QUERY_MAX_CLAUSES) {
        errors.push(`SIEM query exceeds maximum of ${SIEM_QUERY_MAX_CLAUSES} clauses.`);
        truncated = true;
        break;
      }
      clauses.push({ field, operator, value, negated, quoted });
      continue;
    }

    // Bare unquoted word (boolean keyword or free-text term)
    const bare = readBare(pos);
    pos = bare.nextPos;
    const upperWord = bare.value.toUpperCase();

    if (!hadUnaryDash && upperWord === 'AND') {
      if (clauses.length === 0 || pendingNegate || expectTermAfterAnd) {
        errors.push('Unexpected "AND" operator without preceding term.');
      }
      expectTermAfterAnd = true;
      continue;
    }
    if (!hadUnaryDash && upperWord === 'OR') {
      errors.push('Unsupported operator "OR"; combine filters with AND or NOT.');
      continue;
    }
    if (!hadUnaryDash && upperWord === 'NOT') {
      pendingNegate = !pendingNegate;
      expectTermAfterAnd = false;
      continue;
    }

    pendingNegate = false;
    expectTermAfterAnd = false;
    let termVal = bare.value;
    let termOp: SiemQueryOperator = 'contains';
    if (termVal.includes('*')) {
      const firstStar = termVal.indexOf('*');
      if (firstStar !== termVal.length - 1 || termVal.length === 1) {
        errors.push(
          `Invalid wildcard in "${termVal}"; only trailing prefix wildcards are supported.`
        );
        continue;
      }
      termOp = 'prefix';
      termVal = termVal.slice(0, -1);
    }

    if (clauses.length >= SIEM_QUERY_MAX_CLAUSES) {
      errors.push(`SIEM query exceeds maximum of ${SIEM_QUERY_MAX_CLAUSES} clauses.`);
      truncated = true;
      break;
    }
    clauses.push({ field: 'text', operator: termOp, value: termVal, negated, quoted: false });
  }

  if (pendingNegate) {
    errors.push('Trailing "NOT" operator without a following filter term.');
  }
  if (expectTermAfterAnd) {
    errors.push('Trailing "AND" operator without a following filter term.');
  }

  return {
    clauses,
    errors,
    normalized: formatNormalizedSiemQuery(clauses),
    truncated,
  };
}

function matchStringField(candidate: string | undefined, clause: SiemQueryClause): boolean {
  if (!candidate) return false;
  const candLower = candidate.toLowerCase();
  const valLower = clause.value.toLowerCase();
  if (clause.operator === 'prefix') return candLower.startsWith(valLower);
  if (clause.operator === 'contains') return candLower.includes(valLower);
  return candLower === valLower;
}

function matchIpField(candidate: string | undefined, targetIpOrCidr: string): boolean {
  if (!candidate) return false;
  if (targetIpOrCidr.includes('/')) {
    const cidr = parseCidr(targetIpOrCidr);
    return cidr !== null && ipMatchesCidr(candidate, cidr);
  }
  const normCand = normalizeIpAddress(candidate);
  return normCand !== null && normCand === targetIpOrCidr;
}

/** Deterministically evaluates a parsed SiemQueryAst against a NormalizedSiemEvent (zero SQL). */
export function matchesSiemQuery(event: NormalizedSiemEvent, ast: SiemQueryAst): boolean {
  if (ast.errors.length > 0) return false;
  for (const clause of ast.clauses) {
    let hit = false;
    switch (clause.field) {
      case 'severity':
        hit = event.severity === clause.value;
        break;
      case 'source':
        hit = event.source_type === clause.value;
        break;
      case 'source_name':
        hit = matchStringField(event.source_name, clause);
        break;
      case 'outcome':
        hit = event.outcome === clause.value;
        break;
      case 'category':
        hit = matchStringField(event.category, clause);
        break;
      case 'action':
        hit = matchStringField(event.action, clause);
        break;
      case 'host':
        hit = matchStringField(event.host, clause);
        break;
      case 'actor':
        hit = matchStringField(event.actor, clause);
        break;
      case 'target':
        hit = matchStringField(event.target, clause);
        break;
      case 'ip':
        hit = matchIpField(event.src_ip, clause.value) || matchIpField(event.dest_ip, clause.value);
        break;
      case 'src_ip':
        hit = matchIpField(event.src_ip, clause.value);
        break;
      case 'dest_ip':
        hit = matchIpField(event.dest_ip, clause.value);
        break;
      case 'country':
        hit = event.src_country === clause.value;
        break;
      case 'method':
        hit = event.http_method === clause.value;
        break;
      case 'path':
        hit = matchStringField(event.http_path, clause);
        break;
      case 'status':
        hit = event.http_status !== undefined && String(event.http_status) === clause.value;
        break;
      case 'waf_action':
        hit = event.waf_action === clause.value;
        break;
      case 'waf_rule':
        hit = matchStringField(event.waf_rule_id, clause);
        break;
      case 'tag':
        hit = event.tags.some((t) => matchStringField(t, clause));
        break;
      case 'mitre':
        hit = event.mitre_techniques.some((m) => matchStringField(m, clause));
        break;
      case 'text': {
        const haystacks = [
          event.message,
          event.action,
          event.category,
          event.source_name,
          event.host,
          event.actor,
          event.target,
          event.http_path,
          event.waf_rule_id,
          event.user_agent,
          ...event.tags,
          ...event.indicators,
          ...event.mitre_techniques,
        ];
        hit = haystacks.some((h) => matchStringField(h, clause));
        break;
      }
    }
    if (clause.negated ? hit : !hit) return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// 6. Fast Deterministic IOC Matcher (O(1) Hash + Prefix-Grouped CIDR Bitmask)
// ---------------------------------------------------------------------------

export interface SiemIocEntry {
  readonly id?: string | undefined;
  readonly ioc_type: SiemIocType;
  readonly ioc_value: string;
  readonly severity: Severity;
  readonly confidence: number;
  readonly source: string;
  readonly description?: string | null | undefined;
  readonly tags?: readonly string[] | undefined;
  readonly active?: boolean | undefined;
  readonly expires_at?: string | Date | null | undefined;
}

export interface CompiledIocIndex {
  readonly ipMap: Map<string, SiemIocEntry[]>;
  readonly cidrV4ByPrefix: Map<number, Map<number, SiemIocEntry[]>>;
  readonly cidrV6ByPrefix: Map<number, Map<bigint, SiemIocEntry[]>>;
  readonly domainMap: Map<string, SiemIocEntry[]>;
  readonly sha256Map: Map<string, SiemIocEntry[]>;
  readonly userAgentMap: Map<string, SiemIocEntry[]>;
  readonly ja3Map: Map<string, SiemIocEntry[]>;
  readonly activeCount: number;
}

const IPV6_ALL_ONES = (1n << 128n) - 1n;

function pushMultiMap<K, V>(map: Map<K, V[]>, key: K, val: V): void {
  let list = map.get(key);
  if (!list) {
    list = [];
    map.set(key, list);
  }
  list.push(val);
}

function normalizeDomain(raw: string): string | null {
  let s = raw.trim().toLowerCase();
  if (s.endsWith('.')) s = s.slice(0, -1);
  if (s.length < 3 || s.length > 253 || !s.includes('.')) return null;
  if (!/^[a-z0-9.-]+$/.test(s)) return null;
  return s;
}

/** Compiles structured IOC records into O(1) exact hash maps and prefix-indexed IPv4/IPv6 CIDR tables. */
export function compileIocIndex(
  iocs: readonly SiemIocEntry[],
  now: Date = new Date()
): CompiledIocIndex {
  const ipMap = new Map<string, SiemIocEntry[]>();
  const cidrV4ByPrefix = new Map<number, Map<number, SiemIocEntry[]>>();
  const cidrV6ByPrefix = new Map<number, Map<bigint, SiemIocEntry[]>>();
  const domainMap = new Map<string, SiemIocEntry[]>();
  const sha256Map = new Map<string, SiemIocEntry[]>();
  const userAgentMap = new Map<string, SiemIocEntry[]>();
  const ja3Map = new Map<string, SiemIocEntry[]>();
  const nowMs = now.getTime();
  let activeCount = 0;

  for (const ioc of iocs) {
    if (ioc.active === false) continue;
    if (ioc.expires_at !== undefined && ioc.expires_at !== null) {
      const expMs =
        ioc.expires_at instanceof Date ? ioc.expires_at.getTime() : Date.parse(ioc.expires_at);
      if (!Number.isNaN(expMs) && expMs <= nowMs) continue;
    }

    switch (ioc.ioc_type) {
      case 'ip': {
        const norm = normalizeIpAddress(ioc.ioc_value);
        if (norm) {
          pushMultiMap(ipMap, norm, ioc);
          activeCount += 1;
        }
        break;
      }
      case 'cidr': {
        const parsed = parseCidr(ioc.ioc_value);
        if (parsed?.version === 4 && parsed.networkV4 !== undefined) {
          let netMap = cidrV4ByPrefix.get(parsed.prefix);
          if (!netMap) {
            netMap = new Map<number, SiemIocEntry[]>();
            cidrV4ByPrefix.set(parsed.prefix, netMap);
          }
          pushMultiMap(netMap, parsed.networkV4, ioc);
          activeCount += 1;
        } else if (parsed?.version === 6 && parsed.networkV6 !== undefined) {
          let netMap = cidrV6ByPrefix.get(parsed.prefix);
          if (!netMap) {
            netMap = new Map<bigint, SiemIocEntry[]>();
            cidrV6ByPrefix.set(parsed.prefix, netMap);
          }
          pushMultiMap(netMap, parsed.networkV6, ioc);
          activeCount += 1;
        }
        break;
      }
      case 'domain': {
        const norm = normalizeDomain(ioc.ioc_value);
        if (norm) {
          pushMultiMap(domainMap, norm, ioc);
          activeCount += 1;
        }
        break;
      }
      case 'sha256': {
        const clean = ioc.ioc_value
          .trim()
          .toLowerCase()
          .replace(/^sha256:/, '');
        if (SHA256_HEX_PATTERN.test(clean)) {
          pushMultiMap(sha256Map, clean, ioc);
          activeCount += 1;
        }
        break;
      }
      case 'user_agent': {
        const clean = stripControlChars(ioc.ioc_value, 512).toLowerCase();
        if (clean.length > 0) {
          pushMultiMap(userAgentMap, clean, ioc);
          activeCount += 1;
        }
        break;
      }
      case 'ja3': {
        const clean = ioc.ioc_value.trim().toLowerCase().replace(/^ja3:/, '');
        if (JA3_HEX_PATTERN.test(clean)) {
          pushMultiMap(ja3Map, clean, ioc);
          activeCount += 1;
        }
        break;
      }
    }
  }

  return {
    ipMap,
    cidrV4ByPrefix,
    cidrV6ByPrefix,
    domainMap,
    sha256Map,
    userAgentMap,
    ja3Map,
    activeCount,
  };
}

export interface SiemIocMatch {
  readonly event_kind: 'siem' | 'edr';
  readonly event_digest: string;
  readonly observed_at: string;
  readonly matched_field: string;
  readonly matched_value: string;
  readonly ioc: SiemIocEntry;
}

function lookupIpInIndex(index: CompiledIocIndex, rawIp: string): SiemIocEntry[] {
  const norm = normalizeIpAddress(rawIp);
  if (!norm) return [];
  const hits: SiemIocEntry[] = [];
  const exact = index.ipMap.get(norm);
  if (exact) hits.push(...exact);

  const v4 = parseIpv4ToUint32(norm);
  if (v4 !== null) {
    for (const [prefix, netMap] of index.cidrV4ByPrefix) {
      const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
      const net = (v4 & mask) >>> 0;
      const found = netMap.get(net);
      if (found) hits.push(...found);
    }
  } else {
    const v6 = parseIpv6ToBigInt(norm);
    if (v6 !== null) {
      for (const [prefix, netMap] of index.cidrV6ByPrefix) {
        const mask = prefix === 0 ? 0n : IPV6_ALL_ONES ^ ((1n << BigInt(128 - prefix)) - 1n);
        const net = v6 & mask;
        const found = netMap.get(net);
        if (found) hits.push(...found);
      }
    }
  }
  return hits;
}

function lookupDomainInIndex(index: CompiledIocIndex, rawDomain: string): SiemIocEntry[] {
  const norm = normalizeDomain(rawDomain);
  if (!norm) return [];
  const hits: SiemIocEntry[] = [];
  const labels = norm.split('.');
  const maxDepth = Math.min(labels.length - 1, 16);
  for (let start = 0; start < maxDepth; start += 1) {
    const candidate = labels.slice(start).join('.');
    const found = index.domainMap.get(candidate);
    if (found) hits.push(...found);
  }
  return hits;
}

/**
 * Matches normalized SIEM events and/or eBPF EDR events against IOC records
 * with O(1) hash lookups and prefix-grouped IPv4/IPv6 CIDR bitmask checks.
 */
export function matchSiemIocs(
  events: readonly (NormalizedSiemEvent | EdrEventInput)[],
  iocsOrIndex: readonly SiemIocEntry[] | CompiledIocIndex,
  now: Date = new Date()
): SiemIocMatch[] {
  const index = Array.isArray(iocsOrIndex)
    ? compileIocIndex(iocsOrIndex, now)
    : (iocsOrIndex as CompiledIocIndex);
  if (index.activeCount === 0 || events.length === 0) return [];

  const matches: SiemIocMatch[] = [];
  const seen = new Set<string>();

  const recordHit = (
    eventKind: 'siem' | 'edr',
    digest: string,
    observedAt: string,
    field: string,
    value: string,
    ioc: SiemIocEntry
  ) => {
    const key = `${digest}:${ioc.ioc_type}:${ioc.ioc_value}`;
    if (seen.has(key)) return;
    seen.add(key);
    matches.push({
      event_kind: eventKind,
      event_digest: digest,
      observed_at: observedAt,
      matched_field: field,
      matched_value: value,
      ioc,
    });
  };

  for (const event of events) {
    const isEdr = 'producer' in event;
    const eventKind: 'siem' | 'edr' = isEdr ? 'edr' : 'siem';

    const ipChecks: [string, string | undefined][] = isEdr
      ? [['dest_ip', event.dest_ip]]
      : [
          ['src_ip', event.src_ip],
          ['dest_ip', event.dest_ip],
        ];
    for (const [field, ip] of ipChecks) {
      if (!ip) continue;
      for (const ioc of lookupIpInIndex(index, ip)) {
        recordHit(eventKind, event.raw_digest, event.observed_at, field, ip, ioc);
      }
    }

    // Domain lookups
    const domainCandidates: [string, string | undefined][] = [];
    if (event.host) domainCandidates.push(['host', event.host]);
    if (!isEdr && event.target) domainCandidates.push(['target', event.target]);
    if (isRecord(event.attrs)) {
      if (typeof event.attrs.domain === 'string')
        domainCandidates.push(['attrs.domain', event.attrs.domain]);
      if (typeof event.attrs.dest_domain === 'string') {
        domainCandidates.push(['attrs.dest_domain', event.attrs.dest_domain]);
      }
    }
    for (const [field, dom] of domainCandidates) {
      if (!dom) continue;
      for (const ioc of lookupDomainInIndex(index, dom)) {
        recordHit(eventKind, event.raw_digest, event.observed_at, field, dom, ioc);
      }
    }

    // SHA-256 lookups
    const shaCandidates: [string, string | undefined][] = [];
    if (isEdr) {
      shaCandidates.push(['sha256', event.sha256]);
      if (event.image_digest) {
        const idx = event.image_digest.toLowerCase().indexOf('sha256:');
        if (idx >= 0)
          shaCandidates.push(['image_digest', event.image_digest.slice(idx + 7, idx + 71)]);
      }
    } else if (isRecord(event.attrs)) {
      if (typeof event.attrs.sha256 === 'string')
        shaCandidates.push(['attrs.sha256', event.attrs.sha256]);
      if (typeof event.attrs.file_hash === 'string') {
        shaCandidates.push(['attrs.file_hash', event.attrs.file_hash]);
      }
    }
    for (const [field, hash] of shaCandidates) {
      if (!hash) continue;
      const clean = hash
        .trim()
        .toLowerCase()
        .replace(/^sha256:/, '');
      const hits = index.sha256Map.get(clean);
      if (hits) {
        for (const ioc of hits) {
          recordHit(eventKind, event.raw_digest, event.observed_at, field, clean, ioc);
        }
      }
    }

    // User-Agent & JA3 & SIEM indicators
    if (!isEdr) {
      if (event.user_agent) {
        const uaLower = event.user_agent.trim().toLowerCase();
        const firstToken = uaLower.split(/\s+/)[0] ?? '';
        const uaHits = [
          ...(index.userAgentMap.get(uaLower) ?? []),
          ...(firstToken && firstToken !== uaLower
            ? (index.userAgentMap.get(firstToken) ?? [])
            : []),
        ];
        for (const ioc of uaHits) {
          recordHit(
            eventKind,
            event.raw_digest,
            event.observed_at,
            'user_agent',
            event.user_agent,
            ioc
          );
        }
      }

      if (isRecord(event.attrs) && typeof event.attrs.ja3 === 'string') {
        const cleanJa3 = event.attrs.ja3.trim().toLowerCase();
        const hits = index.ja3Map.get(cleanJa3);
        if (hits) {
          for (const ioc of hits) {
            recordHit(eventKind, event.raw_digest, event.observed_at, 'attrs.ja3', cleanJa3, ioc);
          }
        }
      }

      for (const ind of event.indicators) {
        const lowerInd = ind.trim().toLowerCase();
        if (lowerInd.startsWith('ja3:')) {
          const clean = lowerInd.slice(4);
          for (const ioc of index.ja3Map.get(clean) ?? []) {
            recordHit(eventKind, event.raw_digest, event.observed_at, 'indicators', ind, ioc);
          }
        } else if (SHA256_HEX_PATTERN.test(lowerInd)) {
          for (const ioc of index.sha256Map.get(lowerInd) ?? []) {
            recordHit(eventKind, event.raw_digest, event.observed_at, 'indicators', ind, ioc);
          }
        } else if (JA3_HEX_PATTERN.test(lowerInd)) {
          for (const ioc of index.ja3Map.get(lowerInd) ?? []) {
            recordHit(eventKind, event.raw_digest, event.observed_at, 'indicators', ind, ioc);
          }
        } else if (normalizeIpAddress(lowerInd) !== null) {
          for (const ioc of lookupIpInIndex(index, lowerInd)) {
            recordHit(eventKind, event.raw_digest, event.observed_at, 'indicators', ind, ioc);
          }
        } else {
          for (const ioc of lookupDomainInIndex(index, lowerInd)) {
            recordHit(eventKind, event.raw_digest, event.observed_at, 'indicators', ind, ioc);
          }
        }
      }
    }
  }

  return matches.sort((a, b) => SEVERITY_RANK[b.ioc.severity] - SEVERITY_RANK[a.ioc.severity]);
}

const IOC_MATCHES_IN_ATTRS_MAX = 8;

/** These fields describe the client, not something that a host here contacted. */
function isClientIocMatch(match: SiemIocMatch): boolean {
  return (
    match.matched_field === 'src_ip' ||
    match.ioc.ioc_type === 'user_agent' ||
    match.ioc.ioc_type === 'ja3'
  );
}

/** Without a direction or a client address, a record says nothing about an outsider. */
function isFromOutside(event: NormalizedSiemEvent): boolean {
  const direction = event.attrs.connection_direction;
  if (direction !== undefined) return direction === 'inbound';
  return event.src_ip !== undefined && !isInternalAddress(event.src_ip);
}

/** OCSF HTTP Activity, or CEF with a request. A web firewall writes these, and so does a proxy. */
function isWebRequest(event: NormalizedSiemEvent): boolean {
  if (event.source_type === 'ocsf') return event.attrs.class_uid === 4002;
  return event.source_type === 'cef' && Boolean(event.http_method ?? event.http_path);
}

const PUBLIC_K8S_PAGE = /^\/(?:version|healthz|livez|readyz)(?:[/?]|$)/;
const PUBLIC_S3_READS = new Set([
  'GetObject',
  'HeadObject',
  'HeadBucket',
  'ListObjects',
  'ListObjectsV2',
  'ListObjectVersions',
]);

/**
 * Whether an API call by nobody in particular got nothing that isn't public. Kubernetes serves its
 * version and health pages and `cluster-info` to everyone, and S3 serves public buckets.
 */
function isPublicRead(event: NormalizedSiemEvent): boolean {
  if (event.source_type === 'cloud_audit') {
    return event.attrs.anonymous_caller === true && PUBLIC_S3_READS.has(event.action);
  }
  if (event.source_type !== 'k8s_audit' || event.actor !== 'system:anonymous') return false;
  if (event.attrs.k8s_impersonator || event.attrs.k8s_verb !== 'get') return false;
  const { k8s_resource: resource, k8s_namespace: namespace, k8s_object_name: name } = event.attrs;
  if (resource === 'configmaps') return namespace === 'kube-public' && name === 'cluster-info';
  return PUBLIC_K8S_PAGE.test(event.http_path ?? '');
}

/**
 * Whether the client got nowhere. A denied cloud or Kubernetes call doesn't count: the caller
 * usually has valid credentials and only lacks the permission. Kubernetes and AWS say when it has
 * none. Google Cloud can leave out the name of a signed-in caller, so there it always counts.
 */
function wasRefused(event: NormalizedSiemEvent): boolean {
  if (event.outcome !== 'denied') return event.outcome === 'blocked';
  if (event.source_type === 'k8s_audit') {
    const anonymous = event.actor === 'system:anonymous' && !event.attrs.k8s_impersonator;
    return anonymous || event.http_status === 401;
  }
  return event.source_type !== 'cloud_audit' || event.attrs.anonymous_caller === true;
}

/** Whether a match only says who called, or what an outsider wrote into a request. */
function isInboundIocMatch(event: NormalizedSiemEvent, match: SiemIocMatch): boolean {
  // Anyone can send any Host header and user agent to a public site.
  if (event.source_type === 'waf_http') return true;
  if (isWebRequest(event) && match.matched_field !== 'dest_ip') {
    if (match.matched_field === 'src_ip' || isFromOutside(event)) return true;
  }
  return isClientIocMatch(match) && (wasRefused(event) || isPublicRead(event));
}

/**
 * Marks each event that matched the watchlist, before it is stored. `ioc_hit` raises the severity
 * to that of the indicator, and `siem:egress_or_dns_ioc_hit` reads it. A match on a web request from
 * outside, or on a client that was refused or only read a public page, gets `ioc_hit_inbound`
 * instead, which changes nothing else and opens no case. Any public site gets those all day.
 */
export function applySiemIocMatches(
  events: readonly NormalizedSiemEvent[],
  matches: readonly SiemIocMatch[]
): NormalizedSiemEvent[] {
  const byDigest = new Map<string, SiemIocMatch[]>();
  for (const match of matches) {
    if (match.event_kind === 'siem') pushMultiMap(byDigest, match.event_digest, match);
  }
  return events.map((event) => {
    const found = byDigest.get(event.raw_digest);
    if (!found) return event;
    const hits = found.filter((match) => !isInboundIocMatch(event, match));
    const worst = hits.reduce<Severity>(
      (max, { ioc }) => (SEVERITY_RANK[ioc.severity] > SEVERITY_RANK[max] ? ioc.severity : max),
      'info'
    );
    const added = [
      ...(hits.length > 0 ? ['ioc_hit'] : []),
      ...(hits.length < found.length ? ['ioc_hit_inbound'] : []),
    ];
    return {
      ...event,
      severity: SEVERITY_RANK[worst] > SEVERITY_RANK[event.severity] ? worst : event.severity,
      tags: [...event.tags.slice(0, SIEM_MAX_TAGS - added.length), ...added],
      attrs: {
        ...event.attrs,
        ...(hits.length > 0 ? { ioc_severity: worst } : {}),
        ioc_matches: found.slice(0, IOC_MATCHES_IN_ATTRS_MAX).map(({ ioc }) => ({
          type: ioc.ioc_type,
          value: ioc.ioc_value,
          source: ioc.source,
          severity: ioc.severity,
        })),
      },
    };
  });
}

// ---------------------------------------------------------------------------
// 7. WAF Mitigation Live-Effectiveness Analyzer
// ---------------------------------------------------------------------------

export const WAF_PROMOTION_READINESS = [
  'ready_for_enforcing',
  'needs_tuning',
  'insufficient_traffic',
  'ready_for_retirement_after_fix',
] as const;
export type WafPromotionReadiness = (typeof WAF_PROMOTION_READINESS)[number];

export interface WafMitigationTelemetryInput {
  readonly id?: string | undefined;
  readonly rule_name: string;
  readonly rule_id?: string | undefined;
  readonly target_scope: string;
  readonly rule_mode: 'draft' | 'audit_only' | 'enforcing' | 'retired' | 'expired';
  readonly deployed_at: Date | string;
  readonly expires_at?: Date | string | undefined;
  readonly finding_status?: string | undefined;
  readonly followup_status?: string | undefined;
}

export interface WafMitigationTelemetryReport {
  readonly classification: 'temporary_mitigation';
  readonly is_remediation: false;
  readonly remediation_required: true;
  readonly rule_name: string;
  readonly rule_mode: WafMitigationTelemetryInput['rule_mode'];
  readonly observation_hours: number;
  readonly total_scope_requests: number;
  readonly rule_matched_hits: number;
  readonly attack_hits: number;
  readonly blocked_hits: number;
  readonly audit_hits: number;
  readonly estimated_false_positives: number;
  readonly estimated_false_positive_rate: number;
  readonly distinct_attack_ips: number;
  readonly top_attack_ips: readonly { readonly ip: string; readonly hits: number }[];
  readonly promotion_readiness: WafPromotionReadiness;
  readonly reasons: readonly string[];
  readonly next_steps: readonly string[];
  readonly disclaimer: string;
}

const ATTACK_TAG_SET = new Set([
  'sqli',
  'xss',
  'ssrf',
  'rce',
  'shell_command',
  'path_traversal',
  'sensitive_probe',
  'probe',
  'scanner',
  'attack',
  'ioc_hit',
]);

function normalizeScopeHost(raw: string): string | null {
  let s = raw.trim().toLowerCase();
  if (s.endsWith('.')) s = s.slice(0, -1);
  const colonIdx = s.lastIndexOf(':');
  if (colonIdx > 0 && s.indexOf(':') === colonIdx && /^[0-9]{1,5}$/.test(s.slice(colonIdx + 1))) {
    s = s.slice(0, colonIdx);
  }
  if (s.length === 0 || s.length > 253) return null;
  if (s === 'localhost') return s;
  if (s.includes('.') && /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/.test(s)) {
    return s;
  }
  return null;
}

function cleanScopePathPrefix(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/')) return null;
  const end = trimmed.search(/[\s,*?]/);
  const prefix = (end > 0 ? trimmed.slice(0, end) : trimmed).toLowerCase();
  return prefix.length > 0 ? prefix : null;
}

function extractScopePathPrefix(scope: string): string | null {
  const trimmed = scope.trim();
  const slashIdx = trimmed.indexOf('/');
  if (slashIdx < 0) return null;
  return cleanScopePathPrefix(trimmed.slice(slashIdx));
}

function parseWafTargetScope(scope: string): {
  readonly host: string | null;
  readonly pathPrefix: string | null;
} {
  const trimmed = scope.trim();
  if (trimmed.length === 0) return { host: null, pathPrefix: null };

  const tokens = trimmed.split(/\s+/);
  let kvHost: string | null = null;
  let kvPath: string | null = null;
  let sawKv = false;
  for (const tok of tokens) {
    const lower = tok.toLowerCase();
    if (lower.startsWith('host=') || lower.startsWith('host:')) {
      sawKv = true;
      kvHost = normalizeScopeHost(tok.slice(5));
    } else if (lower.startsWith('path=') || lower.startsWith('path:')) {
      sawKv = true;
      kvPath = cleanScopePathPrefix(tok.slice(5));
    }
  }
  if (sawKv) {
    return {
      host: kvHost,
      pathPrefix: kvPath ?? extractScopePathPrefix(trimmed),
    };
  }

  const lowerTrimmed = trimmed.toLowerCase();
  let remainder = trimmed;
  if (lowerTrimmed.startsWith('https://')) remainder = trimmed.slice(8);
  else if (lowerTrimmed.startsWith('http://')) remainder = trimmed.slice(7);

  const slashIdx = remainder.indexOf('/');
  if (slashIdx === 0) {
    return { host: null, pathPrefix: cleanScopePathPrefix(remainder) };
  }
  if (slashIdx > 0) {
    const beforeSlash = remainder.slice(0, slashIdx).trim();
    const afterSlash = remainder.slice(slashIdx);
    const host = beforeSlash.includes(' ') ? null : normalizeScopeHost(beforeSlash);
    return { host, pathPrefix: cleanScopePathPrefix(afterSlash) };
  }
  return {
    host: remainder.includes(' ') ? null : normalizeScopeHost(remainder),
    pathPrefix: null,
  };
}

/**
 * Evaluates live `waf_http` SIEM telemetry against an active temporary WAF mitigation
 * to quantify attack hits, estimate benign false-positive collisions, and determine
 * promotion or post-fix retirement readiness.
 */
export function analyzeWafMitigationTelemetry(
  mitigation: WafMitigationTelemetryInput,
  events: readonly NormalizedSiemEvent[],
  options?: {
    now?: Date;
    min_audit_hours?: number;
    min_observed_requests?: number;
    max_fp_rate?: number;
  }
): WafMitigationTelemetryReport {
  const now = options?.now ?? new Date();
  const minAuditHours = options?.min_audit_hours ?? 24;
  const minObservedRequests = options?.min_observed_requests ?? 20;
  const maxFpRate = options?.max_fp_rate ?? 0.02;

  const deployedMs =
    mitigation.deployed_at instanceof Date
      ? mitigation.deployed_at.getTime()
      : Date.parse(mitigation.deployed_at);
  const observationHours = Number.isNaN(deployedMs)
    ? 0
    : Math.max(0, Math.round(((now.getTime() - deployedMs) / 3_600_000) * 100) / 100);

  const { host: scopeHost, pathPrefix: scopePrefix } = parseWafTargetScope(mitigation.target_scope);
  const ruleIds = new Set(
    [mitigation.rule_id, mitigation.rule_name]
      .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
      .map((v) => v.trim().toLowerCase())
  );

  let totalScopeRequests = 0;
  let ruleMatchedHits = 0;
  let attackHits = 0;
  let blockedHits = 0;
  let auditHits = 0;
  let estimatedFalsePositives = 0;
  const attackIpCounts = new Map<string, number>();

  for (const ev of events) {
    if (ev.source_type !== 'waf_http') continue;
    const evMs = Date.parse(ev.observed_at);
    if (!Number.isNaN(deployedMs) && !Number.isNaN(evMs) && evMs < deployedMs) continue;

    if (scopeHost !== null) {
      const evHost = ev.host ? (normalizeScopeHost(ev.host) ?? ev.host.trim().toLowerCase()) : null;
      if (evHost !== scopeHost) continue;
    }

    const evRuleLower = ev.waf_rule_id?.trim().toLowerCase();
    const ruleMatched = evRuleLower !== undefined && ruleIds.has(evRuleLower);
    const pathMatched =
      scopePrefix !== null &&
      ev.http_path !== undefined &&
      ev.http_path.toLowerCase().startsWith(scopePrefix);

    if (!ruleMatched && !pathMatched) continue;
    totalScopeRequests += 1;

    if (!ruleMatched) continue;
    ruleMatchedHits += 1;

    if (
      ev.waf_action === 'block' ||
      ev.waf_action === 'challenge' ||
      ev.waf_action === 'rate_limit'
    ) {
      blockedHits += 1;
    } else if (ev.waf_action === 'log' || ev.waf_action === 'count') {
      auditHits += 1;
    }

    const explicitBenign =
      ev.tags.includes('benign') ||
      ev.tags.includes('false_positive') ||
      ev.tags.includes('healthcheck');
    const hasAttackSignal =
      !explicitBenign &&
      (ev.tags.some((t) => ATTACK_TAG_SET.has(t)) ||
        classifyHttpAttackTags(ev.http_path, ev.user_agent).some((t) => ATTACK_TAG_SET.has(t)) ||
        ev.severity === 'high' ||
        ev.severity === 'critical');

    if (hasAttackSignal) {
      attackHits += 1;
      if (ev.src_ip) {
        attackIpCounts.set(ev.src_ip, (attackIpCounts.get(ev.src_ip) ?? 0) + 1);
      }
    } else {
      const looksBenignCollision =
        explicitBenign ||
        (ev.http_status !== undefined && ev.http_status >= 200 && ev.http_status < 400) ||
        ev.actor !== undefined;
      if (looksBenignCollision) {
        estimatedFalsePositives += 1;
      } else {
        attackHits += 1;
        if (ev.src_ip) {
          attackIpCounts.set(ev.src_ip, (attackIpCounts.get(ev.src_ip) ?? 0) + 1);
        }
      }
    }
  }

  const fpDenominator = Math.max(totalScopeRequests, ruleMatchedHits, 1);
  const estimatedFpRate = Math.round((estimatedFalsePositives / fpDenominator) * 10_000) / 10_000;
  const hitFpRatio = ruleMatchedHits > 0 ? estimatedFalsePositives / ruleMatchedHits : 0;

  const topAttackIps = [...attackIpCounts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 10)
    .map(([ip, hits]) => ({ ip, hits }));

  const findingFixed =
    mitigation.finding_status === 'fixed' ||
    mitigation.finding_status === 'retired' ||
    mitigation.followup_status === 'verified_fixed';

  const reasons: string[] = [];
  const nextSteps: string[] = [];
  let readiness: WafPromotionReadiness;

  if (findingFixed) {
    readiness = 'ready_for_retirement_after_fix';
    reasons.push('Underlying finding or remediation follow-up is verified fixed.');
    nextSteps.push(
      'Retire this temporary WAF rule cleanly after confirming post-fix traffic stability and record retirement_reason.'
    );
  } else if (estimatedFpRate > maxFpRate || (estimatedFalsePositives >= 3 && hitFpRatio >= 0.25)) {
    readiness = 'needs_tuning';
    reasons.push(
      `Observed ${estimatedFalsePositives} estimated benign collisions (${(estimatedFpRate * 100).toFixed(2)}% of scoped traffic), exceeding the ${(maxFpRate * 100).toFixed(1)}% false-positive ceiling.`
    );
    nextSteps.push(
      'Keep rule in audit_only mode and tighten path, header, or parameter predicates before enforcing.'
    );
    nextSteps.push('Continue root-cause code/config remediation follow-up in parallel.');
  } else if (observationHours < minAuditHours || totalScopeRequests < minObservedRequests) {
    readiness = 'insufficient_traffic';
    if (observationHours < minAuditHours) {
      reasons.push(
        `Rule has been observed for ${observationHours}h, below the ${minAuditHours}h minimum audit window.`
      );
    }
    if (totalScopeRequests < minObservedRequests) {
      reasons.push(
        `Observed ${totalScopeRequests} scoped requests, below the ${minObservedRequests}-request baseline required to validate false-positive risk.`
      );
    }
    nextSteps.push(
      'Keep rule in audit_only mode until the observation window and traffic floor are met.'
    );
    nextSteps.push('Track root-cause remediation follow-up to closure.');
  } else {
    readiness = 'ready_for_enforcing';
    reasons.push(
      `Observed ${totalScopeRequests} scoped requests over ${observationHours}h with ${attackHits} attack hits and ${estimatedFalsePositives} estimated false positives (${(estimatedFpRate * 100).toFixed(2)}%).`
    );
    nextSteps.push(
      mitigation.rule_mode === 'enforcing'
        ? 'Rule is actively enforcing with low false-positive risk; keep tracking root-cause remediation and retire before TTL expiry.'
        : 'Promote temporary WAF mitigation from audit_only to enforcing while keeping its bounded TTL and remediation follow-up active.'
    );
  }

  return {
    classification: 'temporary_mitigation',
    is_remediation: false,
    remediation_required: true,
    rule_name: mitigation.rule_name,
    rule_mode: mitigation.rule_mode,
    observation_hours: observationHours,
    total_scope_requests: totalScopeRequests,
    rule_matched_hits: ruleMatchedHits,
    attack_hits: attackHits,
    blocked_hits: blockedHits,
    audit_hits: auditHits,
    estimated_false_positives: estimatedFalsePositives,
    estimated_false_positive_rate: estimatedFpRate,
    distinct_attack_ips: attackIpCounts.size,
    top_attack_ips: topAttackIps,
    promotion_readiness: readiness,
    reasons,
    next_steps: nextSteps,
    disclaimer: EDR_WAF_DISCLAIMER,
  };
}

// ---------------------------------------------------------------------------
// 8. Cross-Layer Attack-Story Correlator (SIEM + eBPF EDR + Behavioral ML + Findings)
// ---------------------------------------------------------------------------

export interface BehavioralInsightSignal {
  readonly id?: string | undefined;
  readonly subject_kind: string;
  readonly subject_id: string;
  readonly pattern_class: string;
  readonly anomaly_score: number;
  readonly severity: Severity;
  readonly title: string;
  readonly summary: string;
  readonly observed_at: string;
  readonly mitre_techniques?: readonly string[] | undefined;
  readonly host?: string | undefined;
  readonly src_ip?: string | undefined;
  readonly container_id?: string | undefined;
  readonly route?: string | undefined;
}

export type AttackStoryLayer =
  'waf_siem' | 'cloud_k8s_siem' | 'ebpf_edr' | 'behavioral_ml' | 'static_finding';

export interface AttackStoryTimelineEntry {
  readonly timestamp: string;
  readonly layer: AttackStoryLayer;
  readonly mitre_tactic: string;
  readonly mitre_techniques: readonly string[];
  readonly severity: Severity;
  readonly title: string;
  readonly summary: string;
  readonly ref_id: string;
}

export interface CrossLayerAttackStory {
  readonly story_key: string;
  readonly severity: Severity;
  readonly layers_involved: readonly AttackStoryLayer[];
  readonly shared_pivots: readonly string[];
  readonly kill_chain_stages: readonly string[];
  readonly mitre_techniques: readonly string[];
  readonly first_seen_at: string;
  readonly last_seen_at: string;
  readonly timeline: readonly AttackStoryTimelineEntry[];
  readonly executive_summary: string;
  readonly immediate_temporary_mitigation: {
    readonly classification: 'temporary_mitigation';
    readonly is_remediation: false;
    readonly summary: string;
    readonly actions: readonly string[];
    readonly disclaimer: string;
  };
  readonly root_cause_remediation: {
    readonly summary: string;
    readonly actions: readonly string[];
  };
}

const KILL_CHAIN_ORDER: readonly string[] = [
  'reconnaissance',
  'initial_access',
  'execution',
  'persistence',
  'privilege_escalation',
  'defense_evasion',
  'credential_access',
  'discovery',
  'lateral_movement',
  'collection',
  'command_and_control',
  'exfiltration',
  'impact',
];

function inferMitreTactic(techniques: readonly string[], layer: AttackStoryLayer): string {
  for (const raw of techniques) {
    const t = raw.split('.')[0] ?? raw;
    if (t === 'T1595') return 'reconnaissance';
    if (t === 'T1190' || t === 'T1078' || t === 'T1195') return 'initial_access';
    if (t === 'T1059' || t === 'T1609' || t === 'T1204') return 'execution';
    if (t === 'T1053' || t === 'T1543' || t === 'T1547' || t === 'T1098' || t === 'T1574')
      return 'persistence';
    if (t === 'T1611' || t === 'T1548' || t === 'T1068') return 'privilege_escalation';
    if (t === 'T1070' || t === 'T1562' || t === 'T1620' || t === 'T1055' || t === 'T1014') {
      return 'defense_evasion';
    }
    if (t === 'T1552' || t === 'T1003' || t === 'T1110') return 'credential_access';
    if (t === 'T1071' || t === 'T1568') return 'command_and_control';
    if (t === 'T1530' || t === 'T1537') return 'exfiltration';
    if (t === 'T1496') return 'impact';
  }
  switch (layer) {
    case 'waf_siem':
      return 'initial_access';
    case 'ebpf_edr':
      return 'execution';
    case 'behavioral_ml':
      return 'discovery';
    case 'cloud_k8s_siem':
      return 'privilege_escalation';
    case 'static_finding':
      return 'initial_access';
  }
}

interface StoryNode {
  readonly id: number;
  readonly layer: AttackStoryLayer;
  readonly timestamp: string;
  readonly ms: number;
  readonly severity: Severity;
  readonly title: string;
  readonly summary: string;
  readonly ref_id: string;
  readonly mitre: readonly string[];
  readonly pivots: readonly string[];
  readonly isStaticFinding?: boolean;
}

class UnionFind {
  private readonly parent: number[];
  constructor(size: number) {
    this.parent = Array.from({ length: size }, (_, i) => i);
  }
  find(x: number): number {
    let cur = x;
    while (this.parent[cur] !== cur) {
      const p = this.parent[cur] ?? cur;
      this.parent[cur] = this.parent[p] ?? p;
      cur = p;
    }
    return cur;
  }
  union(a: number, b: number): void {
    const ra = this.find(a);
    const rb = this.find(b);
    if (ra !== rb) this.parent[rb] = ra;
  }
}

function normRoute(path: string | undefined): string | null {
  if (!path) return null;
  const q = path.indexOf('?');
  const base = (q >= 0 ? path.slice(0, q) : path).trim().toLowerCase();
  return base.startsWith('/') && base.length > 1 ? base : null;
}

/**
 * Unifies SIEM events, eBPF EDR detections, Behavioral ML insights, and open static findings
 * sharing (host | container | actor | src_ip | route | image_digest) within a time window into
 * deterministic MITRE ATT&CK kill-chain attack stories.
 */
export function correlateCrossLayerAttackStory(input: {
  readonly siem_events?: readonly NormalizedSiemEvent[] | undefined;
  readonly edr_detections?: readonly EdrDetection[] | undefined;
  readonly behavioral_insights?: readonly BehavioralInsightSignal[] | undefined;
  readonly open_findings?: readonly RuntimeCorrelatableFinding[] | undefined;
  readonly window_seconds?: number | undefined;
}): CrossLayerAttackStory[] {
  const windowMs = (input.window_seconds ?? 3600) * 1000;
  const nodes: StoryNode[] = [];
  let nextId = 0;

  for (const ev of input.siem_events ?? []) {
    const relevant =
      ev.severity !== 'info' ||
      ev.outcome === 'blocked' ||
      ev.outcome === 'denied' ||
      ev.tags.some((t) => ATTACK_TAG_SET.has(t));
    if (!relevant) continue;
    const ms = Date.parse(ev.observed_at);
    if (Number.isNaN(ms)) continue;
    const pivots: string[] = [];
    if (ev.host) pivots.push(`host:${ev.host.toLowerCase()}`);
    if (ev.actor) pivots.push(`actor:${ev.actor.toLowerCase()}`);
    if (ev.src_ip) pivots.push(`src_ip:${ev.src_ip}`);
    const route = normRoute(ev.http_path);
    if (route) pivots.push(`route:${route}`);
    if (pivots.length === 0) continue;

    nodes.push({
      id: nextId++,
      layer: ev.source_type === 'waf_http' ? 'waf_siem' : 'cloud_k8s_siem',
      timestamp: ev.observed_at,
      ms,
      severity: ev.severity,
      title: `${ev.source_type}: ${ev.action}`,
      summary: ev.message ?? `${ev.source_type} ${ev.action} (${ev.outcome})`,
      ref_id: ev.raw_digest,
      mitre: ev.mitre_techniques,
      pivots,
    });
  }

  for (const det of input.edr_detections ?? []) {
    const ms = Date.parse(det.first_seen_at);
    if (Number.isNaN(ms)) continue;
    const pivots: string[] = [`host:${det.host.toLowerCase()}`];
    if (det.container_id) pivots.push(`container:${det.container_id.toLowerCase()}`);
    if (det.image_digest) pivots.push(`image_digest:${det.image_digest.toLowerCase()}`);
    const route = normRoute(det.waf_mitigation_hint?.route_hint);
    if (route) pivots.push(`route:${route}`);
    if (det.runtime_evidence.dest_ip) pivots.push(`src_ip:${det.runtime_evidence.dest_ip}`);

    nodes.push({
      id: nextId++,
      layer: 'ebpf_edr',
      timestamp: det.first_seen_at,
      ms,
      severity: det.severity,
      title: det.title,
      summary: det.summary,
      ref_id: det.fingerprint,
      mitre: det.mitre_techniques,
      pivots,
    });
  }

  for (const ins of input.behavioral_insights ?? []) {
    const ms = Date.parse(ins.observed_at);
    if (Number.isNaN(ms)) continue;
    const pivots: string[] = [];
    if (ins.host) pivots.push(`host:${ins.host.toLowerCase()}`);
    if (ins.container_id) pivots.push(`container:${ins.container_id.toLowerCase()}`);
    if (ins.src_ip) pivots.push(`src_ip:${ins.src_ip}`);
    if (ins.subject_kind === 'user' || ins.subject_kind === 'api_key') {
      pivots.push(`actor:${ins.subject_id.toLowerCase()}`);
    } else if (ins.subject_kind === 'network') {
      const ip = normalizeIpAddress(ins.subject_id);
      if (ip) pivots.push(`src_ip:${ip}`);
    }
    const route = normRoute(ins.route);
    if (route) pivots.push(`route:${route}`);
    if (pivots.length === 0) continue;

    nodes.push({
      id: nextId++,
      layer: 'behavioral_ml',
      timestamp: ins.observed_at,
      ms,
      severity: ins.severity,
      title: `${ins.pattern_class} (score ${ins.anomaly_score})`,
      summary: ins.summary,
      ref_id: ins.id ?? `${ins.subject_kind}:${ins.subject_id}:${ins.pattern_class}`,
      mitre: ins.mitre_techniques ?? [],
      pivots,
    });
  }

  const runtimeNodesCount = nodes.length;
  if (runtimeNodesCount === 0) return [];

  // Open static findings attach to matching runtime nodes without time-window expiry
  const findingNodes: StoryNode[] = [];
  for (const f of input.open_findings ?? []) {
    if (f.status === 'fixed' || f.status === 'retired' || f.status === 'false_positive') continue;
    const pivots: string[] = [];
    if (f.host) pivots.push(`host:${f.host.toLowerCase()}`);
    if (f.image_digest) pivots.push(`image_digest:${f.image_digest.toLowerCase()}`);
    const route = normRoute(f.route);
    if (route) pivots.push(`route:${route}`);
    if (pivots.length === 0) continue;
    findingNodes.push({
      id: nextId++,
      layer: 'static_finding',
      timestamp: '',
      ms: 0,
      severity: f.severity,
      title: `Open finding ${f.rule_id}: ${f.title}`,
      summary: `Pre-existing open ${f.severity} finding (${f.rule_id}) matched runtime attack pivots.`,
      ref_id: f.id,
      mitre: [],
      pivots,
      isStaticFinding: true,
    });
  }

  const uf = new UnionFind(runtimeNodesCount);

  // Index runtime nodes by pivot key
  const byPivot = new Map<string, StoryNode[]>();
  for (const node of nodes) {
    for (const p of node.pivots) {
      pushMultiMap(byPivot, p, node);
    }
  }

  // Union runtime nodes sharing a pivot within windowMs
  for (const group of byPivot.values()) {
    group.sort((a, b) => a.ms - b.ms);
    for (let i = 1; i < group.length; i += 1) {
      const prev = group[i - 1];
      const cur = group[i];
      if (prev && cur && cur.ms - prev.ms <= windowMs) {
        uf.union(prev.id, cur.id);
      }
    }
  }

  // Group runtime components BEFORE attaching static findings so shared findings never
  // bridge temporally separated runtime clusters.
  const components = new Map<number, StoryNode[]>();
  for (const node of nodes) {
    const root = uf.find(node.id);
    pushMultiMap(components, root, node);
  }

  // Attach open static findings to every matching runtime component independently
  for (const fNode of findingNodes) {
    const matchedRoots = new Set<number>();
    for (const p of fNode.pivots) {
      const runtimeMatches = byPivot.get(p);
      if (!runtimeMatches) continue;
      for (const rNode of runtimeMatches) {
        matchedRoots.add(uf.find(rNode.id));
      }
    }
    for (const root of matchedRoots) {
      pushMultiMap(components, root, fNode);
    }
  }

  const stories: CrossLayerAttackStory[] = [];
  for (const members of components.values()) {
    const runtimeMembers = members.filter((m) => !m.isStaticFinding);
    if (runtimeMembers.length === 0) continue;

    const layers: AttackStoryLayer[] = [...new Set(members.map((m) => m.layer))].sort();
    // Keep cross-layer stories OR multi-signal/critical runtime stories
    const isCrossLayer = layers.length >= 2;
    const isNotableSingle =
      runtimeMembers.length >= 2 || runtimeMembers.some((m) => m.severity === 'critical');
    if (!isCrossLayer && !isNotableSingle) continue;

    runtimeMembers.sort((a, b) => a.ms - b.ms);
    const firstSeen = runtimeMembers[0]?.timestamp ?? '';
    const lastSeen = runtimeMembers[runtimeMembers.length - 1]?.timestamp ?? firstSeen;

    // Collect pivots appearing across >= 2 nodes (or all pivots if single node)
    const pivotCounts = new Map<string, number>();
    for (const m of members) {
      for (const p of new Set(m.pivots)) {
        pivotCounts.set(p, (pivotCounts.get(p) ?? 0) + 1);
      }
    }
    const sharedPivots = [...pivotCounts.entries()]
      .filter(([, count]) => count >= 2 || members.length === 1)
      .map(([p]) => p)
      .sort();
    const storyPivots =
      sharedPivots.length > 0 ? sharedPivots : [...pivotCounts.keys()].sort().slice(0, 8);

    const mitreSet = new Set<string>();
    const tacticSet = new Set<string>();
    let maxSev: Severity = 'info';

    const timeline: AttackStoryTimelineEntry[] = [];
    // Static findings first as pre-existing exposure context, then chronological runtime events
    const orderedMembers = [...members.filter((m) => m.isStaticFinding), ...runtimeMembers];
    for (const m of orderedMembers) {
      if (SEVERITY_RANK[m.severity] > SEVERITY_RANK[maxSev]) maxSev = m.severity;
      for (const t of m.mitre) mitreSet.add(t);
      const tactic = inferMitreTactic(m.mitre, m.layer);
      tacticSet.add(tactic);
      timeline.push({
        timestamp: m.timestamp || firstSeen,
        layer: m.layer,
        mitre_tactic: tactic,
        mitre_techniques: [...m.mitre].sort(),
        severity: m.severity,
        title: m.title,
        summary: m.summary,
        ref_id: m.ref_id,
      });
    }

    // Elevate to critical when multi-layer correlation confirms active runtime exploitation
    const hasEdrAndEdge =
      layers.includes('ebpf_edr') &&
      (layers.includes('waf_siem') || layers.includes('static_finding'));
    const storySeverity: Severity =
      hasEdrAndEdge && SEVERITY_RANK[maxSev] >= SEVERITY_RANK.high ? 'critical' : maxSev;

    const killChainStages = KILL_CHAIN_ORDER.filter((stage) => tacticSet.has(stage));
    const mitreList = [...mitreSet].sort();
    const storyKey = sha256LengthPrefixed([
      'attack_story',
      ...storyPivots.slice(0, 12),
      firstSeen.slice(0, 13),
    ]);

    const tempActions: string[] = [];
    const rootActions: string[] = [];
    if (layers.includes('waf_siem')) {
      tempActions.push(
        'Deploy or promote a bounded-TTL temporary WAF rule in audit-then-enforce mode on the targeted route.'
      );
    }
    if (layers.includes('ebpf_edr')) {
      tempActions.push(
        'Isolate the affected host or container workload and snapshot volatile runtime evidence before restart.'
      );
      rootActions.push(
        'Patch the application or container image vulnerability, enforce read-only rootfs, and drop unnecessary Linux capabilities.'
      );
    }
    if (layers.includes('cloud_k8s_siem') || layers.includes('behavioral_ml')) {
      tempActions.push(
        'Revoke active sessions or API tokens for implicated actors and restrict suspicious source IP ranges.'
      );
      rootActions.push(
        'Tighten IAM/RBAC least-privilege policies, enforce MFA/IMDSv2, and verify audit logging integrity.'
      );
    }
    if (layers.includes('static_finding')) {
      rootActions.push(
        'Prioritize and verify the linked open static finding to closure, then retire any temporary WAF mitigation.'
      );
    }
    if (tempActions.length === 0) {
      tempActions.push(
        'Contain impacted identity or network pivot temporarily while verifying scope.'
      );
    }
    if (rootActions.length === 0) {
      rootActions.push(
        'Complete root-cause code or configuration remediation and add regression coverage.'
      );
    }

    const executiveSummary =
      `Correlated ${timeline.length} events across ${layers.length} security layer(s) (${layers.join(', ')}) ` +
      `linked by ${storyPivots.slice(0, 4).join(', ')} from ${firstSeen} to ${lastSeen}. ` +
      `Observed kill-chain stages: ${killChainStages.join(' -> ') || 'unclassified'}.`;

    stories.push({
      story_key: storyKey,
      severity: storySeverity,
      layers_involved: layers,
      shared_pivots: storyPivots,
      kill_chain_stages: killChainStages,
      mitre_techniques: mitreList,
      first_seen_at: firstSeen,
      last_seen_at: lastSeen,
      timeline,
      executive_summary: executiveSummary,
      immediate_temporary_mitigation: {
        classification: 'temporary_mitigation',
        is_remediation: false,
        summary:
          'Apply bounded temporary containment controls to reduce active exposure while root-cause remediation proceeds.',
        actions: tempActions,
        disclaimer: EDR_WAF_DISCLAIMER,
      },
      root_cause_remediation: {
        summary:
          'Eliminate the underlying code, container, or identity weakness and verify closure before retiring temporary controls.',
        actions: rootActions,
      },
    });
  }

  return stories.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return b.layers_involved.length - a.layers_involved.length;
  });
}

// ---------------------------------------------------------------------------
// 9. Behavioral ML Adapter (Exact 36-Feature Vector Contract)
// ---------------------------------------------------------------------------

/**
 * Exact 36-feature order shared with Panoptes's GPU-trained Behavioral ML model
 * (`packages/core/src/behavioral-ml.ts` and `packages/core/src/behavioral-patterns.ts`).
 */
export const SIEM_BEHAVIORAL_FEATURE_NAMES = [
  'event_count_log1p',
  'window_duration_hours',
  'events_per_hour_log1p',
  'baseline_velocity_ratio',
  'baseline_mad_zscore',
  'peer_velocity_ratio',
  'has_baseline_history',
  'failure_ratio',
  'denied_ratio',
  'auth_failure_count_log1p',
  'distinct_actions_ratio',
  'action_entropy',
  'target_entropy',
  'distinct_targets_log1p',
  'distinct_networks_log1p',
  'distinct_countries_log1p',
  'distinct_asns_log1p',
  'distinct_user_agents_log1p',
  'novel_country_ratio',
  'novel_asn_ratio',
  'novel_network_ratio',
  'threat_list_hit_ratio',
  'circadian_anomaly_score',
  'off_hours_ratio',
  'inter_arrival_cv',
  'beaconing_regularity',
  'burstiness_fano',
  'impossible_travel_score',
  'markov_transition_surprise',
  'kill_chain_depth',
  'priv_action_ratio',
  'exfil_action_ratio',
  'persistence_action_ratio',
  'evasion_destructive_ratio',
  'is_privileged_actor',
  'cross_actor_campaign_signal',
] as const;

export type SiemBehavioralFeatureName = (typeof SIEM_BEHAVIORAL_FEATURE_NAMES)[number];

export interface BehavioralAdaptedEvent {
  readonly at: string;
  readonly source: string;
  readonly layer: 'siem' | 'edr';
  readonly action: string;
  readonly outcome: 'success' | 'failure' | 'denied';
  readonly actor_kind: 'user' | 'api_key' | 'admin' | 'system' | 'anonymous';
  readonly actor_id: string | null;
  readonly target_kind: string | null;
  readonly target_id: string | null;
  readonly ip: string | null;
  readonly country: string | null;
  readonly asn: number | null;
  readonly user_agent: string | null;
  readonly address_lists: readonly string[];
  readonly mitre_techniques: readonly string[];
}

export interface SiemBehavioralBaselineHint {
  readonly mean_events_per_hour?: number | undefined;
  readonly mad_events_per_hour?: number | undefined;
  readonly peer_events_per_hour?: number | undefined;
  readonly usual_hours_utc?: readonly number[] | undefined;
  readonly known_countries?: readonly string[] | undefined;
  readonly known_networks?: readonly string[] | undefined;
  readonly known_asns?: readonly number[] | undefined;
  readonly cross_actor_campaign_signal?: number | undefined;
}

export interface SiemBehavioralWindowOutput {
  readonly subject_kind: 'user' | 'api_key' | 'network' | 'target';
  readonly subject_id: string;
  readonly source: string;
  readonly window_start: string;
  readonly window_end: string;
  readonly event_count: number;
  readonly events: readonly BehavioralAdaptedEvent[];
  readonly feature_names: readonly SiemBehavioralFeatureName[];
  readonly feature_vector: readonly number[];
  readonly named_features: Readonly<Record<SiemBehavioralFeatureName, number>>;
}

function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.max(min, Math.min(max, value));
}

function normalizedShannonEntropy(counts: Map<string, number>, total: number): number {
  if (total <= 1 || counts.size <= 1) return 0;
  let h = 0;
  for (const c of counts.values()) {
    if (c <= 0) continue;
    const p = c / total;
    h -= p * Math.log2(p);
  }
  const maxH = Math.log2(counts.size);
  return maxH > 0 ? clamp(h / maxH, 0, 1) : 0;
}

function ipToNetworkBucket(ip: string | null): string | null {
  if (!ip) return null;
  const norm = normalizeIpAddress(ip);
  if (!norm) return null;
  const v4 = parseIpv4ToUint32(norm);
  if (v4 !== null) {
    return parseCidr(`${norm}/24`)?.canonical ?? null;
  }
  const v6 = parseIpv6ToBigInt(norm);
  if (v6 !== null) {
    return parseCidr(`${norm}/48`)?.canonical ?? null;
  }
  return null;
}

function mapEdrKindToAction(event: EdrEventInput): string {
  switch (event.event_kind) {
    case 'privilege_change':
      return 'role_change';
    case 'namespace_escape':
    case 'mount_op':
    case 'kernel_module':
    case 'bpf_load':
    case 'userfaultfd':
      return 'admin_action';
    case 'memfd_exec':
    case 'ptrace':
    case 'io_uring_setup':
      return 'cloud_config_changed';
    case 'file_access':
      return event.target_path?.includes('cron') || event.target_path?.includes('systemd')
        ? 'cron_job_changed'
        : 'read';
    case 'network_connect':
      return 'export';
    case 'process_exec':
    case 'container_drift':
      return 'deployment_published';
  }
}

function mapSiemOutcomeToBehavioral(outcome: SiemOutcome): 'success' | 'failure' | 'denied' {
  if (outcome === 'denied' || outcome === 'blocked') return 'denied';
  if (outcome === 'failure') return 'failure';
  return 'success';
}

/**
 * Converts SIEM and eBPF EDR event streams into a unified behavioral window AND exact
 * 36-element feature vector matching Panoptes's GPU-trained Behavioral Intelligence ML model.
 */
export function siemAndEdrToBehavioralWindow(input: {
  readonly subject_kind: 'user' | 'api_key' | 'network' | 'target';
  readonly subject_id: string;
  readonly source?: string | undefined;
  readonly siem_events?: readonly NormalizedSiemEvent[] | undefined;
  readonly edr_events?: readonly EdrEventInput[] | undefined;
  readonly baseline?: SiemBehavioralBaselineHint | undefined;
}): SiemBehavioralWindowOutput {
  const adapted: BehavioralAdaptedEvent[] = [];

  for (const ev of input.siem_events ?? []) {
    const actorLower = (ev.actor ?? '').toLowerCase();
    const isAdminActor =
      actorLower.includes('root') ||
      actorLower.includes('admin') ||
      ev.tags.includes('root_account');
    const isApiActor =
      actorLower.includes('serviceaccount') ||
      actorLower.includes('bot') ||
      actorLower.includes('role/');
    const asnVal =
      isRecord(ev.attrs) && typeof ev.attrs.asn === 'number' && Number.isInteger(ev.attrs.asn)
        ? ev.attrs.asn
        : null;
    const threatLists: string[] = [];
    if (ev.tags.includes('ioc_hit') || ev.tags.includes('threat_intel'))
      threatLists.push('ioc_hit');

    adapted.push({
      at: ev.observed_at,
      source: ev.source_name,
      layer: 'siem',
      action: ev.action,
      outcome: mapSiemOutcomeToBehavioral(ev.outcome),
      actor_kind: isAdminActor ? 'admin' : isApiActor ? 'api_key' : ev.actor ? 'user' : 'anonymous',
      actor_id: ev.actor ?? ev.src_ip ?? null,
      target_kind: ev.category,
      target_id: ev.target ?? ev.http_path ?? ev.host ?? null,
      ip: ev.src_ip ?? ev.dest_ip ?? null,
      country: ev.src_country ?? null,
      asn: asnVal,
      user_agent: ev.user_agent ?? null,
      address_lists: threatLists,
      mitre_techniques: ev.mitre_techniques,
    });
  }

  for (const ev of input.edr_events ?? []) {
    adapted.push({
      at: ev.observed_at,
      source: ev.producer,
      layer: 'edr',
      action: mapEdrKindToAction(ev),
      outcome: 'success',
      actor_kind: ev.uid === 0 ? 'admin' : 'system',
      actor_id: `${ev.host}:uid=${ev.uid}:${ev.comm}`,
      target_kind: ev.event_kind,
      target_id: ev.target_path ?? ev.dest_ip ?? ev.exe ?? ev.comm,
      ip: ev.dest_ip ?? null,
      country: null,
      asn: null,
      user_agent: null,
      address_lists: [],
      mitre_techniques: [],
    });
  }

  adapted.sort((a, b) => a.at.localeCompare(b.at));
  const n = adapted.length;
  const nowIso = new Date().toISOString();
  const windowStart = adapted[0]?.at ?? nowIso;
  const windowEnd = adapted[n - 1]?.at ?? windowStart;
  const timestamps = adapted
    .map((e) => Date.parse(e.at))
    .filter((ms) => !Number.isNaN(ms))
    .sort((a, b) => a - b);

  const rawHours =
    timestamps.length >= 2
      ? ((timestamps[timestamps.length - 1] ?? 0) - (timestamps[0] ?? 0)) / 3_600_000
      : 1;
  const windowDurationHours = clamp(rawHours > 0 ? rawHours : 1, 0.01, 168);
  const eventsPerHour = n / windowDurationHours;

  const base = input.baseline;
  const hasBaseline =
    base?.mean_events_per_hour !== undefined && base.mean_events_per_hour >= 0 ? 1 : 0;
  const baselineVelocityRatio =
    hasBaseline && base?.mean_events_per_hour !== undefined
      ? clamp(eventsPerHour / Math.max(base.mean_events_per_hour, 0.05), 0, 50)
      : 1.0;
  const baselineMadZscore =
    hasBaseline && base?.mean_events_per_hour !== undefined
      ? clamp(
          (eventsPerHour - base.mean_events_per_hour) /
            Math.max(base.mad_events_per_hour ?? 1, 0.25),
          -5,
          25
        )
      : 0;
  const peerVelocityRatio =
    base?.peer_events_per_hour !== undefined
      ? clamp(eventsPerHour / Math.max(base.peer_events_per_hour, 0.05), 0, 50)
      : 1.0;

  let failureCount = 0;
  let deniedCount = 0;
  let authFailureCount = 0;
  let threatHits = 0;
  let offHoursCount = 0;
  let privCount = 0;
  let exfilCount = 0;
  let persistenceCount = 0;
  let evasionCount = 0;
  let privilegedActorScore = 0;

  const actionCounts = new Map<string, number>();
  const targetCounts = new Map<string, number>();
  const networks = new Set<string>();
  const countries = new Set<string>();
  const asns = new Set<number>();
  const userAgents = new Set<string>();
  const knownCountries = new Set((base?.known_countries ?? []).map((c) => c.toUpperCase()));
  const knownNetworks = new Set(
    (base?.known_networks ?? []).map((n) => parseCidr(n)?.canonical ?? n.trim().toLowerCase())
  );
  const knownAsns = new Set(base?.known_asns ?? []);
  let novelCountries = 0;
  let novelNetworks = 0;
  let novelAsns = 0;
  let countrySamples = 0;
  let networkSamples = 0;
  let asnSamples = 0;
  let circadianDistSum = 0;
  const usualHours = base?.usual_hours_utc ?? [];

  const killStages = new Set<number>();
  let impossibleTravelTransitions = 0;
  let transitionOpportunities = 0;
  let rareTransitions = 0;

  for (let i = 0; i < adapted.length; i += 1) {
    const ev = adapted[i];
    if (!ev) continue;
    const actLower = ev.action.toLowerCase();

    if (ev.outcome === 'failure') failureCount += 1;
    if (ev.outcome === 'denied') deniedCount += 1;
    if (
      (ev.outcome === 'failure' || ev.outcome === 'denied') &&
      (actLower.includes('auth') || actLower.includes('login') || actLower.includes('sign_in'))
    ) {
      authFailureCount += 1;
    }
    if (ev.address_lists.length > 0) threatHits += 1;

    actionCounts.set(ev.action, (actionCounts.get(ev.action) ?? 0) + 1);
    if (ev.target_id) targetCounts.set(ev.target_id, (targetCounts.get(ev.target_id) ?? 0) + 1);

    const net = ipToNetworkBucket(ev.ip);
    if (net) {
      networks.add(net);
      networkSamples += 1;
      if (knownNetworks.size > 0 && !knownNetworks.has(net)) novelNetworks += 1;
    }
    if (ev.country) {
      countries.add(ev.country);
      countrySamples += 1;
      if (knownCountries.size > 0 && !knownCountries.has(ev.country)) novelCountries += 1;
    }
    if (ev.asn !== null) {
      asns.add(ev.asn);
      asnSamples += 1;
      if (knownAsns.size > 0 && !knownAsns.has(ev.asn)) novelAsns += 1;
    }
    if (ev.user_agent) userAgents.add(ev.user_agent);

    const d = new Date(ev.at);
    const hourUtc = Number.isNaN(d.getTime()) ? 12 : d.getUTCHours();
    if (hourUtc < 6 || hourUtc >= 22) offHoursCount += 1;
    if (usualHours.length > 0) {
      let minDist = 12;
      for (const uh of usualHours) {
        const diff = Math.abs(hourUtc - uh);
        minDist = Math.min(minDist, Math.min(diff, 24 - diff));
      }
      circadianDistSum += minDist / 12;
    }

    if (ev.actor_kind === 'admin') privilegedActorScore = Math.max(privilegedActorScore, 1);
    else if (ev.actor_kind === 'api_key')
      privilegedActorScore = Math.max(privilegedActorScore, 0.5);

    const isPriv =
      actLower.includes('role') ||
      actLower.includes('iam') ||
      actLower.includes('admin') ||
      actLower.includes('policy') ||
      actLower.includes('privilege') ||
      actLower.includes('exec');
    const isExfil =
      actLower.includes('export') ||
      actLower.includes('getobject') ||
      actLower.includes('bulk_read') ||
      actLower.includes('secret');
    const isPersist =
      actLower.includes('cron') ||
      actLower.includes('key_created') ||
      actLower.includes('createaccesskey') ||
      actLower.includes('systemd') ||
      actLower.includes('clusterrolebinding');
    const isEvasion =
      actLower.includes('stop') ||
      actLower.includes('delete') ||
      actLower.includes('tamper') ||
      actLower.includes('disable') ||
      actLower.includes('rls');

    if (isPriv) {
      privCount += 1;
      killStages.add(2);
    }
    if (isPersist) {
      persistenceCount += 1;
      killStages.add(3);
    }
    if (isEvasion) {
      evasionCount += 1;
      killStages.add(4);
    }
    if (isExfil) {
      exfilCount += 1;
      killStages.add(5);
    }
    if (ev.outcome === 'denied' || actLower.includes('probe')) killStages.add(0);
    if (actLower.includes('login') || actLower.includes('waf') || actLower.includes('exec'))
      killStages.add(1);

    if (i > 0) {
      const prev = adapted[i - 1];
      if (prev) {
        transitionOpportunities += 1;
        const dtSec = (Date.parse(ev.at) - Date.parse(prev.at)) / 1000;
        if (
          prev.country &&
          ev.country &&
          prev.country !== ev.country &&
          dtSec >= 0 &&
          dtSec <= 7200
        ) {
          impossibleTravelTransitions += 1;
        }
        if (prev.action !== ev.action && (isPriv || isPersist || isEvasion || isExfil)) {
          rareTransitions += 1;
        }
      }
    }
  }

  // Cadence & burstiness stats
  let interArrivalCv = 1.0;
  let beaconingRegularity = 0;
  let burstinessFano = 0;
  if (timestamps.length >= 3) {
    const gaps: number[] = [];
    for (let i = 1; i < timestamps.length; i += 1) {
      const diff = ((timestamps[i] ?? 0) - (timestamps[i - 1] ?? 0)) / 1000;
      if (diff >= 0) gaps.push(diff);
    }
    const mean = gaps.reduce((a, b) => a + b, 0) / Math.max(gaps.length, 1);
    if (mean > 0) {
      const variance = gaps.reduce((acc, g) => acc + (g - mean) ** 2, 0) / gaps.length;
      const std = Math.sqrt(variance);
      interArrivalCv = clamp(std / mean, 0, 5);
      if (gaps.length >= 4 && interArrivalCv < 0.35) {
        beaconingRegularity = clamp(1 - interArrivalCv / 0.35, 0, 1);
      }
    }
    // 5-minute bin Fano factor (variance / mean)
    const binCounts = new Map<number, number>();
    const startMs = timestamps[0] ?? 0;
    for (const t of timestamps) {
      const bin = Math.floor((t - startMs) / 300_000);
      binCounts.set(bin, (binCounts.get(bin) ?? 0) + 1);
    }
    const totalBins = Math.max(
      1,
      Math.ceil(((timestamps[timestamps.length - 1] ?? startMs) - startMs) / 300_000) + 1
    );
    const binMean = timestamps.length / totalBins;
    let binVarSum = 0;
    for (const c of binCounts.values()) binVarSum += (c - binMean) ** 2;
    binVarSum += Math.max(0, totalBins - binCounts.size) * binMean ** 2;
    burstinessFano = binMean > 0 ? clamp(binVarSum / totalBins / binMean, 0, 30) : 0;
  }

  const denom = Math.max(n, 1);
  const values: Record<SiemBehavioralFeatureName, number> = {
    event_count_log1p: Math.log1p(n),
    window_duration_hours: windowDurationHours,
    events_per_hour_log1p: Math.log1p(eventsPerHour),
    baseline_velocity_ratio: baselineVelocityRatio,
    baseline_mad_zscore: baselineMadZscore,
    peer_velocity_ratio: peerVelocityRatio,
    has_baseline_history: hasBaseline,
    failure_ratio: clamp(failureCount / denom, 0, 1),
    denied_ratio: clamp(deniedCount / denom, 0, 1),
    auth_failure_count_log1p: Math.log1p(authFailureCount),
    distinct_actions_ratio: clamp(actionCounts.size / denom, 0, 1),
    action_entropy: normalizedShannonEntropy(actionCounts, n),
    target_entropy: normalizedShannonEntropy(
      targetCounts,
      [...targetCounts.values()].reduce((a, b) => a + b, 0)
    ),
    distinct_targets_log1p: Math.log1p(targetCounts.size),
    distinct_networks_log1p: Math.log1p(networks.size),
    distinct_countries_log1p: Math.log1p(countries.size),
    distinct_asns_log1p: Math.log1p(asns.size),
    distinct_user_agents_log1p: Math.log1p(userAgents.size),
    novel_country_ratio:
      knownCountries.size > 0 && countrySamples > 0
        ? clamp(novelCountries / countrySamples, 0, 1)
        : 0,
    novel_asn_ratio: knownAsns.size > 0 && asnSamples > 0 ? clamp(novelAsns / asnSamples, 0, 1) : 0,
    novel_network_ratio:
      knownNetworks.size > 0 && networkSamples > 0
        ? clamp(novelNetworks / networkSamples, 0, 1)
        : 0,
    threat_list_hit_ratio: clamp(threatHits / denom, 0, 1),
    circadian_anomaly_score: usualHours.length > 0 && n > 0 ? clamp(circadianDistSum / n, 0, 1) : 0,
    off_hours_ratio: clamp(offHoursCount / denom, 0, 1),
    inter_arrival_cv: interArrivalCv,
    beaconing_regularity: beaconingRegularity,
    burstiness_fano: burstinessFano,
    impossible_travel_score:
      impossibleTravelTransitions > 0
        ? clamp(
            impossibleTravelTransitions / Math.max(1, Math.min(transitionOpportunities, 3)),
            0,
            1
          )
        : 0,
    markov_transition_surprise:
      transitionOpportunities > 0 ? clamp(rareTransitions / transitionOpportunities, 0, 1) : 0,
    kill_chain_depth: clamp(killStages.size / 6, 0, 1),
    priv_action_ratio: clamp(privCount / denom, 0, 1),
    exfil_action_ratio: clamp(exfilCount / denom, 0, 1),
    persistence_action_ratio: clamp(persistenceCount / denom, 0, 1),
    evasion_destructive_ratio: clamp(evasionCount / denom, 0, 1),
    is_privileged_actor: privilegedActorScore,
    cross_actor_campaign_signal: clamp(base?.cross_actor_campaign_signal ?? 0, 0, 1),
  };

  const vector = SIEM_BEHAVIORAL_FEATURE_NAMES.map((name) => values[name]);

  return {
    subject_kind: input.subject_kind,
    subject_id: input.subject_id,
    source: input.source ?? 'siem_edr_unified',
    window_start: windowStart,
    window_end: windowEnd,
    event_count: n,
    events: adapted,
    feature_names: SIEM_BEHAVIORAL_FEATURE_NAMES,
    feature_vector: vector,
    named_features: values,
  };
}

// ---------------------------------------------------------------------------
// 10. TableRecord Definitions Matching 0084_edr_and_high_volume_siem.sql
// ---------------------------------------------------------------------------

const uuid = z.guid();
const time = z.date();
const text = z.string();
const integer = z.int();
const flag = z.boolean();
const sequence = text.regex(SEQUENCE_PATTERN);
const jsonObject = z.record(text, z.unknown());
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

const siemEventRow = z.object({
  id: sequence,
  observed_at: time,
  received_at: time,
  source_type: z.enum(SIEM_SOURCE_TYPES),
  source_name: text,
  category: text,
  action: text,
  outcome: z.enum(SIEM_OUTCOMES),
  severity: z.enum(SEVERITIES),
  host: text.nullable(),
  actor: text.nullable(),
  target: text.nullable(),
  src_ip: text.nullable(),
  dest_ip: text.nullable(),
  src_country: text.regex(COUNTRY_PATTERN).nullable(),
  http_method: text.nullable(),
  http_path: text.nullable(),
  http_status: integer.nullable(),
  waf_action: z.enum(SIEM_WAF_ACTIONS).nullable(),
  waf_rule_id: text.nullable(),
  user_agent: text.nullable(),
  message: text.nullable(),
  tags: z.array(text),
  indicators: z.array(text),
  mitre_techniques: z.array(text),
  attrs: jsonObject,
  raw_digest: text.regex(SHA256_HEX_PATTERN),
});

export const siemEventRecordSchema = siemEventRow.extend({
  source_name: outside,
  host: optionalOutside,
  actor: optionalOutside,
  target: optionalOutside,
  http_path: optionalOutside,
  waf_rule_id: optionalOutside,
  user_agent: optionalOutside,
  message: optionalOutside,
  indicators: outside,
  attrs: outside,
});
export type SiemEventRecord = z.output<typeof siemEventRecordSchema>;

export function siemEventFromRow(this: void, input: unknown): SiemEventRecord {
  const row = siemEventRow.parse(input);
  return siemEventRecordSchema.parse({
    ...row,
    source_name: untrusted(row.source_name),
    host: row.host === null ? null : untrusted(row.host),
    actor: row.actor === null ? null : untrusted(row.actor),
    target: row.target === null ? null : untrusted(row.target),
    http_path: row.http_path === null ? null : untrusted(row.http_path),
    waf_rule_id: row.waf_rule_id === null ? null : untrusted(row.waf_rule_id),
    user_agent: row.user_agent === null ? null : untrusted(row.user_agent),
    message: row.message === null ? null : untrusted(row.message),
    indicators: untrustedJson(row.indicators),
    attrs: untrustedJson(row.attrs),
  });
}

const siemRollupHourlyRow = z.object({
  bucket_start: time,
  source_type: z.enum(SIEM_SOURCE_TYPES),
  source_name: text,
  event_count: sequence,
  error_count: sequence,
  blocked_count: sequence,
  high_crit_count: sequence,
  distinct_hosts: integer,
  distinct_actors: integer,
  distinct_src_ips: integer,
  updated_at: time,
  first_arrived_at: time.nullable(),
});

export const siemRollupHourlySchema = siemRollupHourlyRow.extend({
  source_name: outside,
});
export type SiemRollupHourlyRecord = z.output<typeof siemRollupHourlySchema>;

export function siemRollupHourlyFromRow(this: void, input: unknown): SiemRollupHourlyRecord {
  const row = siemRollupHourlyRow.parse(input);
  return siemRollupHourlySchema.parse({
    ...row,
    source_name: untrusted(row.source_name),
  });
}

const siemIocRow = z.object({
  id: uuid,
  ioc_type: z.enum(SIEM_IOC_TYPES),
  ioc_value: text,
  severity: z.enum(SEVERITIES),
  confidence: integer,
  source: text,
  description: text.nullable(),
  tags: z.array(text),
  active: flag,
  expires_at: time.nullable(),
  created_by_kind: z.enum(ACTOR_KINDS),
  created_by_id: uuid.nullable(),
  created_at: time,
  updated_at: time,
});

export const siemIocRecordSchema = siemIocRow.extend({
  ioc_value: outside,
  source: outside,
  description: optionalOutside,
});
export type SiemIocRecord = z.output<typeof siemIocRecordSchema>;

export function siemIocFromRow(this: void, input: unknown): SiemIocRecord {
  const row = siemIocRow.parse(input);
  return siemIocRecordSchema.parse({
    ...row,
    ioc_value: untrusted(row.ioc_value),
    source: untrusted(row.source),
    description: row.description === null ? null : untrusted(row.description),
  });
}

const siemCorrelationRuleRow = z.object({
  id: uuid,
  rule_key: text,
  title: text,
  description: text,
  severity: z.enum(SEVERITIES),
  enabled: flag,
  builtin: flag,
  definition: jsonObject,
  mitre_techniques: z.array(text),
  last_run_at: time.nullable(),
  hits_24h: integer,
  hit_buckets: jsonObject.default({}),
  builtin_base: jsonObject.nullable().default(null),
  created_at: time,
  updated_at: time,
});

export const siemCorrelationRuleRecordSchema = siemCorrelationRuleRow.extend({
  title: outside,
  description: outside,
  definition: outside,
});
export type SiemCorrelationRuleRecord = z.output<typeof siemCorrelationRuleRecordSchema>;

export function siemCorrelationRuleFromRow(this: void, input: unknown): SiemCorrelationRuleRecord {
  const row = siemCorrelationRuleRow.parse(input);
  return siemCorrelationRuleRecordSchema.parse({
    ...row,
    title: untrusted(row.title),
    description: untrusted(row.description),
    definition: untrustedJson(row.definition),
  });
}

export const siemRecords = {
  siem_events: {
    row: siemEventRow,
    schema: siemEventRecordSchema,
    fromRow: siemEventFromRow,
    untrusted: [
      'source_name',
      'host',
      'actor',
      'target',
      'http_path',
      'waf_rule_id',
      'user_agent',
      'message',
      'indicators',
      'attrs',
    ],
  },
  siem_rollups_hourly: {
    row: siemRollupHourlyRow,
    schema: siemRollupHourlySchema,
    fromRow: siemRollupHourlyFromRow,
    untrusted: ['source_name'],
  },
  siem_iocs: {
    row: siemIocRow,
    schema: siemIocRecordSchema,
    fromRow: siemIocFromRow,
    untrusted: ['ioc_value', 'source', 'description'],
  },
  siem_correlation_rules: {
    row: siemCorrelationRuleRow,
    schema: siemCorrelationRuleRecordSchema,
    fromRow: siemCorrelationRuleFromRow,
    untrusted: ['title', 'description', 'definition'],
  },
} as const;
