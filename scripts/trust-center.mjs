#!/usr/bin/env node
// Self-hosted static Customer Security & Trust Center generator for Panoptes.
// Pure Node.js 24 library and CLI with zero external dependencies, zero tracking,
// zero external CDNs, strict allowlisting, and fail-closed public leak verification.
//
// Security contract:
// - Never emits raw finding details, vulnerable file paths, internal/private IPs,
//   RFC 1918/6598/loopback/link-local hostnames, API tokens, PEM blocks, database
//   IDs, unapproved emails, or private repository names.
// - Runs assertPublicSafePayload() over both the machine-readable JSON summary and
//   rendered static HTML before returning or writing any file.
// - Keeps pass, warn, fail, and not_run strictly distinct and always displays an
//   honest non-audit-attestation notice.

import { createHash } from 'node:crypto';
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  writeFileSync,
} from 'node:fs';
import { isIP } from 'node:net';
import { basename, join, resolve } from 'node:path';
import { isCommand } from './entrypoint.mjs';

export const TRUST_CENTER_FORMAT = 'panoptes-trust-center-v1';
export const TRUST_CENTER_SCHEMA_VERSION = 1;
export const DEFAULT_HTML_FILENAME = 'trust-center.html';
export const DEFAULT_JSON_FILENAME = 'trust-summary.json';
const MAX_INPUT_BYTES = 10 * 1024 * 1024;
const MAX_FRAMEWORKS = 32;
const MAX_PUBLIC_ENDPOINTS = 64;
const MAX_HIGHLIGHTS = 10;

export const NON_AUDIT_ATTESTATION_NOTICE =
  'Summarizes automated Panoptes security checks; not an independent SOC 2 / ISO external audit attestation. A check that did not run is never reported as a pass.';

export const SUPPORTED_FRAMEWORKS = Object.freeze({
  soc2: Object.freeze({
    id: 'soc2',
    name: 'SOC 2 Trust Services Criteria',
    version: '2017 (with 2022 Points of Focus)',
    order: 1,
  }),
  iso27001: Object.freeze({
    id: 'iso27001',
    name: 'ISO/IEC 27001:2022 Annex A',
    version: '2022',
    order: 2,
  }),
  nist_csf_2: Object.freeze({
    id: 'nist_csf_2',
    name: 'NIST Cybersecurity Framework (CSF)',
    version: '2.0',
    order: 3,
  }),
  pci_dss: Object.freeze({
    id: 'pci_dss',
    name: 'PCI DSS',
    version: '4.0.1',
    order: 4,
  }),
  hipaa: Object.freeze({
    id: 'hipaa',
    name: 'HIPAA Security Rule',
    version: '45 CFR Part 164',
    order: 5,
  }),
  cis: Object.freeze({
    id: 'cis',
    name: 'CIS Critical Security Controls',
    version: '8.1',
    order: 6,
  }),
  cnsa2_pqc: Object.freeze({
    id: 'cnsa2_pqc',
    name: 'NSA CNSA 2.0 & NIST PQC Readiness',
    version: 'CNSA 2.0 / NIST IR 8547',
    order: 7,
  }),
  owasp_asvs: Object.freeze({
    id: 'owasp_asvs',
    name: 'OWASP ASVS',
    version: '4.0.3 / 5.0',
    order: 8,
  }),
  owasp_llm: Object.freeze({
    id: 'owasp_llm',
    name: 'OWASP Top 10 for LLM & MCP Guardrails',
    version: '2025',
    order: 9,
  }),
});

const FRAMEWORK_ALIASES = Object.freeze({
  soc2: 'soc2',
  'soc-2': 'soc2',
  soc_2: 'soc2',
  iso27001: 'iso27001',
  'iso-27001': 'iso27001',
  iso_27001: 'iso27001',
  nist: 'nist_csf_2',
  nist_csf: 'nist_csf_2',
  'nist-csf': 'nist_csf_2',
  nist_csf_2: 'nist_csf_2',
  'nist-csf-2': 'nist_csf_2',
  pci: 'pci_dss',
  pcidss: 'pci_dss',
  pci_dss: 'pci_dss',
  'pci-dss': 'pci_dss',
  hipaa: 'hipaa',
  cis: 'cis',
  'cis-8': 'cis',
  cnsa2: 'cnsa2_pqc',
  cnsa2_pqc: 'cnsa2_pqc',
  'cnsa2-pqc': 'cnsa2_pqc',
  'cnsa-2.0': 'cnsa2_pqc',
  cnsa_2_0: 'cnsa2_pqc',
  owasp_asvs: 'owasp_asvs',
  'owasp-asvs': 'owasp_asvs',
  owasp_llm: 'owasp_llm',
  'owasp-llm': 'owasp_llm',
});

const VALID_STATUSES = new Set(['pass', 'warn', 'fail', 'not_run']);

const FORBIDDEN_PUBLIC_KEYS = new Set([
  'findings',
  'raw_findings',
  'rawfindings',
  'evidence',
  'file_path',
  'filepath',
  'vulnerable_path',
  'vulnerable_file',
  'source_path',
  'commit_sha',
  'repository',
  'repositories',
  'repo_name',
  'private_repo',
  'database_id',
  'db_id',
  'account_id',
  'actor_id',
  'user_id',
  'owner_email',
  'reviewer_email',
  'internal_url',
  'internal_host',
  'internal_origin',
  'private_ip',
  'secret',
  'secrets',
  'token',
  'api_key',
  'password',
  'passwd',
  'credentials',
  'authorization',
  'private_key',
  'connection_string',
  'database_url',
  'dsn',
  'rule_prefixes',
  'open_findings',
  'sla_breaches',
]);

const EMAIL_EXACT_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$/;
const EMAIL_SCAN_RE = /\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}\b/g;
const ISO_UTC_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/;
const SAFE_RELATIVE_FILE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const FRAMEWORK_ID_RE = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const FQDN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_SCAN_RE = /\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b/g;
const UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i;

// Credential & secret detectors (linear-time patterns, no nested quantifiers).
const PEM_RE = /-----BEGIN [A-Z0-9 ]{2,64}-----/i;
const AUTH_HEADER_RE =
  /\b(?:Authorization|Proxy-Authorization)[ \t]*:[ \t]*(?:Bearer|Basic|Token|Digest)[ \t]+\S+/i;
const COOKIE_HEADER_RE = /\b(?:Cookie|Set-Cookie)[ \t]*:[ \t]*\S+/i;
const BEARER_OR_BASIC_RE = /\b(?:Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{10,}/i;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/;
const PREFIXED_SECRET_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}|whsec_[A-Za-z0-9]{16,}|sk-or-v1-[0-9a-f]{16,}|sk-(?:proj|ant|svcacct)-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9]{24,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}|sbp_[A-Za-z0-9]{20,}|sb_secret_[A-Za-z0-9_-]{16,}|nfp_[A-Za-z0-9_-]{16,}|(?:panoptes|pansl)_[A-Za-z0-9_-]{12,}|age-secret-key-1[a-z0-9]{20,})\b/;
const URL_CREDENTIALS_RE = /[a-z][a-z0-9+.-]{0,15}:\/\/[^/\s:@]+:[^/\s@]+@/i;
const QUERY_SECRET_RE =
  /[?&](?:token|access_token|refresh_token|api_key|apikey|secret|password|passwd|auth|signature|sig|key|client_secret|session_id|jwt)=[^&\s#]+/i;
const KV_SECRET_RE =
  /\b(?:password|passwd|passphrase|secret|client_secret|api_key|apikey|access_key|secret_key|private_key|auth_token|access_token|refresh_token|bearer_token|session_token|signing_key|database_url|connection_string|dsn)[ \t]*[:=][ \t]*(?:"[^"\r\n]+"|'[^'\r\n]+'|[^\s,;}\]]+)/i;

// Non-HTTPS or internal URL / host / path detectors.
const FORBIDDEN_SCHEME_RE =
  /(?<![A-Za-z0-9_-])(?:http|file|postgres|postgresql|mysql|redis|rediss|mongodb|mongodb\+srv|ssh|ftp|ftps|ldap|ldaps|ws|wss|javascript|vbscript|data):(?:\/\/|\S)/i;
const HTTPS_URL_SCAN_RE = /\bhttps:\/\/[^\s"'<>)\]]+/gi;
const PRIVATE_HOST_SUFFIXES = Object.freeze([
  '.local',
  '.localhost',
  '.internal',
  '.lan',
  '.home',
  '.home.arpa',
  '.corp',
  '.intranet',
  '.private',
  '.svc',
  '.cluster.local',
  '.ts.net',
  '.localdomain',
]);
const BARE_INTERNAL_HOST_RE =
  /\b(?:localhost(?::\d{1,5})?|host\.docker\.internal|metadata\.google\.internal|[a-z0-9-]+(?:\.[a-z0-9-]+)*\.(?:internal|local|localhost|lan|corp|intranet|private|svc|cluster\.local|svc\.cluster\.local|ts\.net|home\.arpa|localdomain))\b/i;
const IPV6_PRIVATE_RE =
  /(?:^|[\s"'([]|(?<=,))(?:\[?(?:::1|0:0:0:0:0:0:0:1|::ffff:[0-9a-f:.]+|f[cd][0-9a-f]{2}:[0-9a-f:]*|fe[89ab][0-9a-f]:[0-9a-f:]*)\]?)(?:$|[\s"')\],/:;])/i;
const UNIX_INTERNAL_PATH_RE =
  /(?:^|[\s"'([])\/(?:etc|var|opt|home|Users|root|srv|proc|sys|tmp|private|usr\/local|mnt|Volumes)\/[^\s"')\]<>]+/;
const WINDOWS_PATH_RE = /\b[A-Za-z]:\\[^\s"')\]<>]+/;
const SOURCE_CODE_PATH_RE =
  /(?:^|[\s"'([])(?:apps|packages|src|services|server|backend|frontend|infra|terraform|k8s|helm|charts|supabase|\.github)\/[A-Za-z0-9._/-]+\.[A-Za-z0-9]{1,8}\b/;
const SENSITIVE_FILENAME_RE =
  /(?:^|[\s"'(/\\])(?:\.env(?:\.[A-Za-z0-9_-]+)?|id_rsa|id_ed25519|authorized_keys|htpasswd)(?:$|[\s"')\],;:])/;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/;
const BIDI_CHAR_RE = /\p{Cf}/u;

export class TrustCenterError extends Error {
  constructor(code, message, violations = []) {
    super(message);
    this.name = 'TrustCenterError';
    this.code = code;
    this.violations = Object.freeze([...violations]);
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isPrivateOrReservedIpv4(a, b, c, d) {
  if ([a, b, c, d].some((octet) => !Number.isInteger(octet) || octet < 0 || octet > 255)) {
    return false;
  }
  if (a === 10) return true; // RFC 1918 10.0.0.0/8
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918 172.16.0.0/12
  if (a === 192 && b === 168) return true; // RFC 1918 192.168.0.0/16
  if (a === 100 && b >= 64 && b <= 127) return true; // RFC 6598 CGNAT / Tailscale 100.64.0.0/10
  if (a === 127) return true; // Loopback 127.0.0.0/8
  if (a === 169 && b === 254) return true; // Link-local / Cloud IMDS 169.254.0.0/16
  if (a === 0) return true; // Unspecified 0.0.0.0/8
  return false;
}

function isPrivateOrInternalHostname(rawHostname) {
  if (typeof rawHostname !== 'string') return true;
  const host = rawHostname.trim().toLowerCase().replace(/\.$/, '');
  if (host.length === 0 || host.length > 253) return true;
  if (host.startsWith('[') && host.endsWith(']')) return true;
  if (isIP(host) !== 0) return true;
  if (
    host === 'localhost' ||
    host === 'host.docker.internal' ||
    host === 'metadata.google.internal'
  ) {
    return true;
  }
  for (const suffix of PRIVATE_HOST_SUFFIXES) {
    if (host.endsWith(suffix)) return true;
  }
  const labels = host.split('.');
  if (labels.length < 2) return true;
  const tld = labels[labels.length - 1];
  if (!tld || !/^[a-z]{2,63}$/.test(tld)) return true;
  for (const label of labels) {
    if (!FQDN_LABEL_RE.test(label)) return true;
  }
  return false;
}

function validatePublicHostname(raw, fieldName) {
  if (typeof raw !== 'string') {
    throw new TrustCenterError('INVALID_INPUT', `${fieldName} must be a non-empty hostname.`);
  }
  const trimmed = raw.trim().toLowerCase().replace(/\.$/, '');
  if (
    trimmed.length === 0 ||
    trimmed.includes('://') ||
    trimmed.includes('/') ||
    trimmed.includes(':') ||
    trimmed.includes('@') ||
    /\s/.test(trimmed)
  ) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `${fieldName} must be a bare public hostname without scheme, port, or path.`
    );
  }
  if (isPrivateOrInternalHostname(trimmed)) {
    throw new TrustCenterError(
      'PUBLIC_LEAK_DETECTED',
      `${fieldName} cannot reference a private IP, single-label host, or internal domain.`,
      [`${fieldName}: internal or non-public hostname`]
    );
  }
  return trimmed;
}

function validatePublicHttpsUrl(raw, fieldName) {
  if (typeof raw !== 'string') {
    throw new TrustCenterError('INVALID_INPUT', `${fieldName} must be a valid HTTPS URL.`);
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || trimmed.length > 512 || /[\s"'<>]/.test(trimmed)) {
    throw new TrustCenterError('INVALID_INPUT', `${fieldName} must be a clean HTTPS URL.`);
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new TrustCenterError('INVALID_INPUT', `${fieldName} is not a valid URL.`);
  }
  if (parsed.protocol !== 'https:') {
    throw new TrustCenterError(
      'PUBLIC_LEAK_DETECTED',
      `${fieldName} must use https:// for public trust center links.`,
      [`${fieldName}: non-HTTPS protocol`]
    );
  }
  if (parsed.username !== '' || parsed.password !== '') {
    throw new TrustCenterError('PUBLIC_LEAK_DETECTED', `${fieldName} must not embed credentials.`, [
      `${fieldName}: URL credentials`,
    ]);
  }
  if (isPrivateOrInternalHostname(parsed.hostname)) {
    throw new TrustCenterError(
      'PUBLIC_LEAK_DETECTED',
      `${fieldName} must reference a public hostname, not a private IP or internal host.`,
      [`${fieldName}: private or internal host`]
    );
  }
  if (QUERY_SECRET_RE.test(parsed.search)) {
    throw new TrustCenterError(
      'PUBLIC_LEAK_DETECTED',
      `${fieldName} must not include credential query parameters.`,
      [`${fieldName}: secret query parameter`]
    );
  }
  return parsed.toString();
}

function validatePublicEmail(raw, fieldName) {
  if (typeof raw !== 'string') {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `${fieldName} must be a valid public security contact email address.`
    );
  }
  const trimmed = raw.trim();
  if (!EMAIL_EXACT_RE.test(trimmed)) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `${fieldName} must be a valid email address (for example security@example.com).`
    );
  }
  const domain = trimmed.slice(trimmed.indexOf('@') + 1);
  if (isPrivateOrInternalHostname(domain)) {
    throw new TrustCenterError(
      'PUBLIC_LEAK_DETECTED',
      `${fieldName} must use a public domain, not an internal or private domain.`,
      [`${fieldName}: internal email domain`]
    );
  }
  return trimmed;
}

function validateText(raw, fieldName, { min = 1, max = 240 } = {}) {
  if (typeof raw !== 'string') {
    throw new TrustCenterError('INVALID_INPUT', `${fieldName} must be a string.`);
  }
  const trimmed = raw.trim();
  if (trimmed.length < min || trimmed.length > max) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `${fieldName} must be between ${min} and ${max} characters.`
    );
  }
  if (CONTROL_CHAR_RE.test(trimmed) || BIDI_CHAR_RE.test(trimmed)) {
    throw new TrustCenterError(
      'PUBLIC_LEAK_DETECTED',
      `${fieldName} contains disallowed control or bidirectional formatting characters.`,
      [`${fieldName}: control or BiDi character`]
    );
  }
  return trimmed;
}

function validateNonNegativeInt(raw, fieldName) {
  if (typeof raw !== 'number' || !Number.isInteger(raw) || raw < 0 || raw > 1_000_000) {
    throw new TrustCenterError('INVALID_INPUT', `${fieldName} must be a non-negative integer.`);
  }
  return raw;
}

function validatePercent(raw, fieldName) {
  if (typeof raw !== 'number' || !Number.isFinite(raw) || raw < 0 || raw > 100) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `${fieldName} must be a finite number from 0 to 100.`
    );
  }
  return Math.round(raw * 10) / 10;
}

function validateStatus(raw, fieldName) {
  if (typeof raw !== 'string' || !VALID_STATUSES.has(raw)) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `${fieldName} must be one of: pass, warn, fail, not_run.`
    );
  }
  return raw;
}

function validateIsoUtc(raw, fieldName) {
  if (typeof raw !== 'string') {
    throw new TrustCenterError('INVALID_INPUT', `${fieldName} must be an ISO-8601 UTC timestamp.`);
  }
  const trimmed = raw.trim();
  if (!ISO_UTC_RE.test(trimmed)) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `${fieldName} must be an ISO-8601 UTC timestamp ending in Z (for example 2026-12-20T18:00:00Z).`
    );
  }
  const parsed = new Date(trimmed);
  if (Number.isNaN(parsed.getTime())) {
    throw new TrustCenterError('INVALID_INPUT', `${fieldName} is not a valid UTC timestamp.`);
  }
  return parsed.toISOString();
}

function inspectStringForLeaks(text, location, allowedEmails, allowMailtoContact, violations) {
  if (CONTROL_CHAR_RE.test(text) || BIDI_CHAR_RE.test(text)) {
    violations.push(`${location}: disallowed control or BiDi formatting character`);
  }
  if (PEM_RE.test(text)) {
    violations.push(`${location}: PEM key or certificate material`);
  }
  if (AUTH_HEADER_RE.test(text)) {
    violations.push(`${location}: HTTP authorization header`);
  }
  if (COOKIE_HEADER_RE.test(text)) {
    violations.push(`${location}: HTTP cookie header`);
  }
  if (BEARER_OR_BASIC_RE.test(text)) {
    violations.push(`${location}: bearer or basic credential token`);
  }
  if (JWT_RE.test(text)) {
    violations.push(`${location}: JSON Web Token (JWT)`);
  }
  if (PREFIXED_SECRET_RE.test(text)) {
    violations.push(`${location}: prefixed API or cloud secret token`);
  }
  if (URL_CREDENTIALS_RE.test(text)) {
    violations.push(`${location}: URL containing embedded credentials`);
  }
  if (QUERY_SECRET_RE.test(text)) {
    violations.push(`${location}: query parameter containing credential`);
  }
  if (KV_SECRET_RE.test(text)) {
    violations.push(`${location}: inline credential key=value assignment`);
  }
  if (UUID_RE.test(text)) {
    violations.push(`${location}: internal UUID identifier`);
  }
  if (FORBIDDEN_SCHEME_RE.test(text)) {
    violations.push(`${location}: non-HTTPS or internal URI scheme`);
  }

  // Check every https:// URL for private/internal hosts or credentials.
  HTTPS_URL_SCAN_RE.lastIndex = 0;
  let urlMatch;
  while ((urlMatch = HTTPS_URL_SCAN_RE.exec(text)) !== null) {
    const candidate = urlMatch[0].replace(/[.,;]+$/, '');
    try {
      const parsed = new URL(candidate);
      if (parsed.username !== '' || parsed.password !== '') {
        violations.push(`${location}: URL embeds credentials`);
      }
      if (isPrivateOrInternalHostname(parsed.hostname)) {
        violations.push(`${location}: internal or non-public URL host`);
      }
    } catch {
      violations.push(`${location}: malformed HTTPS URL`);
    }
  }

  // Check IPv4 addresses against private, CGNAT, loopback, link-local, and reserved ranges.
  IPV4_SCAN_RE.lastIndex = 0;
  let ipMatch;
  while ((ipMatch = IPV4_SCAN_RE.exec(text)) !== null) {
    const a = Number(ipMatch[1]);
    const b = Number(ipMatch[2]);
    const c = Number(ipMatch[3]);
    const d = Number(ipMatch[4]);
    if (isPrivateOrReservedIpv4(a, b, c, d)) {
      violations.push(`${location}: private or reserved IPv4 address`);
      break;
    }
  }

  if (IPV6_PRIVATE_RE.test(text)) {
    violations.push(`${location}: private, loopback, or IPv4-mapped IPv6 address`);
  }
  if (BARE_INTERNAL_HOST_RE.test(text)) {
    violations.push(`${location}: internal or private hostname`);
  }

  // Strip validated https:// URLs before checking filesystem/source paths so URL segments do not false-positive.
  const withoutHttpsUrls = text.replace(HTTPS_URL_SCAN_RE, ' ');
  if (UNIX_INTERNAL_PATH_RE.test(withoutHttpsUrls)) {
    violations.push(`${location}: internal Unix filesystem path`);
  }
  if (WINDOWS_PATH_RE.test(withoutHttpsUrls)) {
    violations.push(`${location}: internal Windows filesystem path`);
  }
  if (SOURCE_CODE_PATH_RE.test(withoutHttpsUrls)) {
    violations.push(`${location}: internal repository source file path`);
  }
  if (SENSITIVE_FILENAME_RE.test(withoutHttpsUrls)) {
    violations.push(`${location}: sensitive local configuration or key filename`);
  }

  // Reject any email address except the explicitly configured public security contact.
  EMAIL_SCAN_RE.lastIndex = 0;
  let emailMatch;
  while ((emailMatch = EMAIL_SCAN_RE.exec(text)) !== null) {
    const found = emailMatch[0].toLowerCase();
    if (!allowedEmails.has(found)) {
      violations.push(`${location}: unapproved email address`);
      break;
    }
  }

  // Reject mailto: targets that do not match the configured public security contact.
  const mailtoRe = /\bmailto:([^\s"'<>?&#]+)/gi;
  let mailtoMatch;
  while ((mailtoMatch = mailtoRe.exec(text)) !== null) {
    const target = (mailtoMatch[1] ?? '').toLowerCase();
    if (!allowMailtoContact || !allowedEmails.has(target)) {
      violations.push(`${location}: unapproved mailto address`);
      break;
    }
  }
}

function walkPayloadForLeaks(node, path, allowedEmails, violations) {
  if (node === null || node === undefined) return;
  if (typeof node === 'string') {
    inspectStringForLeaks(node, path, allowedEmails, false, violations);
    return;
  }
  if (typeof node === 'number') {
    if (!Number.isFinite(node)) {
      violations.push(`${path}: non-finite number`);
    }
    return;
  }
  if (typeof node === 'boolean') return;
  if (Array.isArray(node)) {
    for (let i = 0; i < node.length; i += 1) {
      walkPayloadForLeaks(node[i], `${path}[${i}]`, allowedEmails, violations);
    }
    return;
  }
  if (isPlainObject(node)) {
    for (const [key, value] of Object.entries(node)) {
      const normalizedKey = key.toLowerCase();
      if (FORBIDDEN_PUBLIC_KEYS.has(normalizedKey)) {
        violations.push(`${path}.${key}: forbidden internal field name`);
        continue;
      }
      inspectStringForLeaks(key, `${path} (key)`, allowedEmails, false, violations);
      walkPayloadForLeaks(value, `${path}.${key}`, allowedEmails, violations);
    }
    return;
  }
  violations.push(`${path}: unsupported non-JSON value type`);
}

export function assertPublicSafePayload(payload, options = {}) {
  const allowedEmails = new Set();
  if (Array.isArray(options.allowedEmails)) {
    for (const entry of options.allowedEmails) {
      if (typeof entry === 'string' && EMAIL_EXACT_RE.test(entry.trim())) {
        allowedEmails.add(entry.trim().toLowerCase());
      }
    }
  }
  if (typeof options.contact === 'string' && EMAIL_EXACT_RE.test(options.contact.trim())) {
    allowedEmails.add(options.contact.trim().toLowerCase());
  }
  if (isPlainObject(payload)) {
    const orgContact =
      isPlainObject(payload.organization) &&
      typeof payload.organization.security_contact === 'string'
        ? payload.organization.security_contact
        : null;
    if (
      orgContact &&
      EMAIL_EXACT_RE.test(orgContact.trim()) &&
      !isPrivateOrInternalHostname(orgContact.trim().slice(orgContact.trim().indexOf('@') + 1))
    ) {
      allowedEmails.add(orgContact.trim().toLowerCase());
    }
  }

  const violations = [];
  if (typeof payload === 'string') {
    inspectStringForLeaks(
      payload,
      options.label ?? 'html',
      allowedEmails,
      options.allowMailtoContact === true,
      violations
    );
  } else if (isPlainObject(payload) || Array.isArray(payload)) {
    walkPayloadForLeaks(payload, '$', allowedEmails, violations);
  } else {
    throw new TrustCenterError(
      'INVALID_INPUT',
      'Payload passed to assertPublicSafePayload must be an object, array, or string.'
    );
  }

  if (violations.length > 0) {
    throw new TrustCenterError(
      'PUBLIC_LEAK_DETECTED',
      `Refusing to emit public Trust Center artifact: detected ${violations.length} potential sensitive leak(s) (${violations.slice(0, 3).join('; ')}).`,
      violations
    );
  }
  return true;
}

function normalizeFrameworkId(rawId, index) {
  if (typeof rawId !== 'string' || rawId.trim().length === 0) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `frameworks[${index}].framework (or id) must be a non-empty identifier.`
    );
  }
  const slug = rawId.trim().toLowerCase().replace(/\s+/g, '_');
  const aliased = FRAMEWORK_ALIASES[slug] ?? slug;
  if (!FRAMEWORK_ID_RE.test(aliased)) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `frameworks[${index}] has invalid framework identifier "${rawId}".`
    );
  }
  return aliased;
}

function deriveFrameworkStatus(total, pass, warn, fail, notRun) {
  if (total === 0 || notRun === total) return 'not_run';
  if (fail > 0) return 'fail';
  if (warn > 0 || notRun > 0) return 'warn';
  if (pass === total) return 'pass';
  return 'not_run';
}

function normalizeFrameworkEntry(entry, index) {
  if (!isPlainObject(entry)) {
    throw new TrustCenterError('INVALID_INPUT', `frameworks[${index}] must be an object.`);
  }
  const id = normalizeFrameworkId(entry.framework ?? entry.id, index);
  const canonical = SUPPORTED_FRAMEWORKS[id] ?? null;

  const rawName = entry.name ?? entry.title ?? canonical?.name;
  if (typeof rawName !== 'string' || rawName.trim().length === 0) {
    throw new TrustCenterError('INVALID_INPUT', `frameworks[${index}].name is required.`);
  }
  const name = validateText(rawName, `frameworks[${index}].name`, { min: 1, max: 160 });

  const rawVersion = entry.version ?? canonical?.version ?? null;
  const version =
    rawVersion === null || rawVersion === undefined || rawVersion === ''
      ? null
      : validateText(rawVersion, `frameworks[${index}].version`, { min: 1, max: 80 });

  const pass = validateNonNegativeInt(
    entry.pass_controls ?? entry.pass ?? 0,
    `frameworks[${index}].pass_controls`
  );
  const warn = validateNonNegativeInt(
    entry.warn_controls ?? entry.warn ?? 0,
    `frameworks[${index}].warn_controls`
  );
  const fail = validateNonNegativeInt(
    entry.fail_controls ?? entry.fail ?? 0,
    `frameworks[${index}].fail_controls`
  );
  const notRun = validateNonNegativeInt(
    entry.not_run_controls ?? entry.not_run ?? entry.notRun ?? 0,
    `frameworks[${index}].not_run_controls`
  );

  const sum = pass + warn + fail + notRun;
  const rawTotal = entry.total_controls ?? entry.total;
  const total =
    rawTotal === undefined
      ? sum
      : validateNonNegativeInt(rawTotal, `frameworks[${index}].total_controls`);

  if (total !== sum) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `frameworks[${index}] count mismatch: total_controls (${total}) must equal pass (${pass}) + warn (${warn}) + fail (${fail}) + not_run (${notRun}) = ${sum}.`
    );
  }

  const coveragePct = total === 0 ? 0 : Math.round((pass / total) * 1000) / 10;
  const status = deriveFrameworkStatus(total, pass, warn, fail, notRun);

  return {
    id,
    name,
    version,
    status,
    total_controls: total,
    pass_controls: pass,
    warn_controls: warn,
    fail_controls: fail,
    not_run_controls: notRun,
    coverage_pct: coveragePct,
  };
}

function summarizeControlEvidencePacket(packet) {
  if (!Array.isArray(packet.controls)) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      'control-evidence-v1 input must include a controls array.'
    );
  }
  let pass = 0;
  let warn = 0;
  let fail = 0;
  let notRun = 0;
  for (let i = 0; i < packet.controls.length; i += 1) {
    const ctrl = packet.controls[i];
    if (!isPlainObject(ctrl)) {
      throw new TrustCenterError('INVALID_INPUT', `controls[${i}] must be an object.`);
    }
    const evidence = Array.isArray(ctrl.evidence) ? ctrl.evidence : [];
    const statuses = evidence
      .filter((item) => isPlainObject(item) && typeof item.status === 'string')
      .map((item) => item.status);
    if (statuses.includes('approved')) {
      pass += 1;
    } else if (statuses.includes('changes_requested') || statuses.includes('expired')) {
      fail += 1;
    } else if (statuses.includes('pending')) {
      warn += 1;
    } else {
      notRun += 1;
    }
  }
  return [
    normalizeFrameworkEntry(
      {
        framework: packet.framework ?? 'nist_csf_2',
        total_controls: packet.controls.length,
        pass_controls: pass,
        warn_controls: warn,
        fail_controls: fail,
        not_run_controls: notRun,
      },
      0
    ),
  ];
}

function normalizeFrameworks(input) {
  if (input.format === 'control-evidence-v1') {
    return summarizeControlEvidencePacket(input);
  }

  const rawList = Array.isArray(input.frameworks)
    ? input.frameworks
    : isPlainObject(input.controls) && Array.isArray(input.controls.frameworks)
      ? input.controls.frameworks
      : null;

  if (!rawList || rawList.length === 0) {
    throw new TrustCenterError('INVALID_INPUT', 'Input must include a non-empty frameworks array.');
  }
  if (rawList.length > MAX_FRAMEWORKS) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `frameworks exceeds maximum supported limit (${MAX_FRAMEWORKS}).`
    );
  }

  const seen = new Set();
  const normalized = [];
  for (let i = 0; i < rawList.length; i += 1) {
    const item = normalizeFrameworkEntry(rawList[i], i);
    if (seen.has(item.id)) {
      throw new TrustCenterError(
        'INVALID_INPUT',
        `Duplicate framework identifier "${item.id}" in input.`
      );
    }
    seen.add(item.id);
    normalized.push(item);
  }

  normalized.sort((a, b) => {
    const orderA = SUPPORTED_FRAMEWORKS[a.id]?.order ?? 999;
    const orderB = SUPPORTED_FRAMEWORKS[b.id]?.order ?? 999;
    if (orderA !== orderB) return orderA - orderB;
    return a.id.localeCompare(b.id);
  });

  return normalized;
}

function normalizeEndpointEntry(entry, index, strictPublic) {
  if (!isPlainObject(entry)) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `pqc endpoint at index ${index} must be an object.`
    );
  }
  const rawHost = entry.hostname ?? entry.host ?? entry.domain;
  if (typeof rawHost !== 'string' || rawHost.trim().length === 0) {
    if (!strictPublic) return null;
    throw new TrustCenterError(
      'INVALID_INPUT',
      `pqc.public_endpoints[${index}].hostname must be a non-empty public hostname.`
    );
  }
  const cleanedHost = rawHost.trim().toLowerCase().replace(/\.$/, '');
  if (!strictPublic) {
    // Raw Panoptes probe feeds can include internal origins; strictly drop them from public output.
    if (
      cleanedHost.includes('://') ||
      cleanedHost.includes('/') ||
      cleanedHost.includes(':') ||
      cleanedHost.includes('@') ||
      isPrivateOrInternalHostname(cleanedHost)
    ) {
      return null;
    }
  }
  const hostname = validatePublicHostname(cleanedHost, `pqc.public_endpoints[${index}].hostname`);
  const tlsVersion =
    entry.tls_version === undefined || entry.tls_version === null
      ? 'TLS 1.3'
      : validateText(String(entry.tls_version), `pqc.public_endpoints[${index}].tls_version`, {
          min: 1,
          max: 32,
        });
  const hybridPqc = Boolean(entry.hybrid_pqc ?? entry.hybridPqc ?? entry.pqc_hybrid ?? false);
  const rawKex = entry.key_exchange ?? entry.keyExchange ?? entry.named_group ?? null;
  const keyExchange =
    rawKex === null || rawKex === undefined || rawKex === ''
      ? hybridPqc
        ? 'X25519MLKEM768'
        : 'Classical'
      : validateText(String(rawKex), `pqc.public_endpoints[${index}].key_exchange`, {
          min: 1,
          max: 64,
        });

  let status;
  if (entry.status !== undefined) {
    status = validateStatus(entry.status, `pqc.public_endpoints[${index}].status`);
  } else if (hybridPqc && tlsVersion.includes('1.3')) {
    status = 'pass';
  } else if (tlsVersion.includes('1.3')) {
    status = 'warn';
  } else {
    status = 'fail';
  }

  return {
    hostname,
    tls_version: tlsVersion,
    hybrid_pqc: hybridPqc,
    key_exchange: keyExchange,
    status,
  };
}

function normalizePqcSection(input, frameworks) {
  const raw = input.pqc;
  if (raw === undefined || raw === null) {
    // Derive honest aggregate posture from cnsa2_pqc framework if present; otherwise not_run.
    const cnsa = frameworks.find((fw) => fw.id === 'cnsa2_pqc');
    if (cnsa) {
      return {
        status: cnsa.status,
        readiness_pct: cnsa.total_controls === 0 ? null : cnsa.coverage_pct,
        tls_hybrid_ready_pct: null,
        summary: {
          assessed_assets: cnsa.total_controls,
          quantum_safe: cnsa.pass_controls,
          transition_planned: cnsa.warn_controls,
          action_required: cnsa.fail_controls,
          not_run: cnsa.not_run_controls,
        },
        public_endpoints: [],
      };
    }
    return {
      status: 'not_run',
      readiness_pct: null,
      tls_hybrid_ready_pct: null,
      summary: {
        assessed_assets: 0,
        quantum_safe: 0,
        transition_planned: 0,
        action_required: 0,
        not_run: 0,
      },
      public_endpoints: [],
    };
  }

  if (!isPlainObject(raw)) {
    throw new TrustCenterError('INVALID_INPUT', 'pqc must be an object when provided.');
  }

  const endpointMap = new Map();
  if (raw.public_endpoints !== undefined) {
    if (!Array.isArray(raw.public_endpoints)) {
      throw new TrustCenterError('INVALID_INPUT', 'pqc.public_endpoints must be an array.');
    }
    if (raw.public_endpoints.length > MAX_PUBLIC_ENDPOINTS) {
      throw new TrustCenterError(
        'INVALID_INPUT',
        `pqc.public_endpoints exceeds maximum limit (${MAX_PUBLIC_ENDPOINTS}).`
      );
    }
    for (let i = 0; i < raw.public_endpoints.length; i += 1) {
      const normalized = normalizeEndpointEntry(raw.public_endpoints[i], i, true);
      if (normalized) endpointMap.set(normalized.hostname, normalized);
    }
  }

  // Raw probe list from Panoptes exports: filter out all private/internal origins silently.
  const rawProbes = raw.tls_probes ?? raw.endpoints;
  if (rawProbes !== undefined) {
    if (!Array.isArray(rawProbes)) {
      throw new TrustCenterError('INVALID_INPUT', 'pqc.tls_probes must be an array when provided.');
    }
    for (let i = 0; i < rawProbes.length; i += 1) {
      const normalized = normalizeEndpointEntry(rawProbes[i], i, false);
      if (normalized && endpointMap.size < MAX_PUBLIC_ENDPOINTS) {
        endpointMap.set(normalized.hostname, normalized);
      }
    }
  }

  const publicEndpoints = [...endpointMap.values()].sort((a, b) =>
    a.hostname.localeCompare(b.hostname)
  );

  const rawSummary = isPlainObject(raw.summary) ? raw.summary : raw;
  const quantumSafe = validateNonNegativeInt(
    rawSummary.quantum_safe ?? rawSummary.quantumSafe ?? 0,
    'pqc.summary.quantum_safe'
  );
  const transitionPlanned = validateNonNegativeInt(
    rawSummary.transition_planned ?? rawSummary.transitionPlanned ?? 0,
    'pqc.summary.transition_planned'
  );
  const actionRequired = validateNonNegativeInt(
    rawSummary.action_required ?? rawSummary.actionRequired ?? 0,
    'pqc.summary.action_required'
  );
  const notRun = validateNonNegativeInt(
    rawSummary.not_run ?? rawSummary.notRun ?? 0,
    'pqc.summary.not_run'
  );
  const sumAssets = quantumSafe + transitionPlanned + actionRequired + notRun;
  const rawAssessed = rawSummary.assessed_assets ?? rawSummary.assessedAssets;
  const assessedAssets =
    rawAssessed === undefined
      ? sumAssets
      : validateNonNegativeInt(rawAssessed, 'pqc.summary.assessed_assets');
  if (assessedAssets < sumAssets) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `pqc.summary.assessed_assets (${assessedAssets}) cannot be less than component sum (${sumAssets}).`
    );
  }

  let readinessPct = null;
  if (raw.readiness_pct !== undefined && raw.readiness_pct !== null) {
    readinessPct = validatePercent(raw.readiness_pct, 'pqc.readiness_pct');
  } else if (assessedAssets > 0) {
    readinessPct = Math.round((quantumSafe / assessedAssets) * 1000) / 10;
  }

  let tlsHybridReadyPct = null;
  if (raw.tls_hybrid_ready_pct !== undefined && raw.tls_hybrid_ready_pct !== null) {
    tlsHybridReadyPct = validatePercent(raw.tls_hybrid_ready_pct, 'pqc.tls_hybrid_ready_pct');
  } else if (publicEndpoints.length > 0) {
    const readyCount = publicEndpoints.filter((e) => e.hybrid_pqc && e.status === 'pass').length;
    tlsHybridReadyPct = Math.round((readyCount / publicEndpoints.length) * 1000) / 10;
  }

  let status;
  if (raw.status !== undefined) {
    status = validateStatus(raw.status, 'pqc.status');
  } else if (assessedAssets === 0 && publicEndpoints.length === 0) {
    status = 'not_run';
  } else if (actionRequired > 0 || publicEndpoints.some((e) => e.status === 'fail')) {
    status = 'fail';
  } else if (
    transitionPlanned > 0 ||
    notRun > 0 ||
    publicEndpoints.some((e) => e.status === 'warn' || e.status === 'not_run')
  ) {
    status = 'warn';
  } else {
    status = 'pass';
  }

  return {
    status,
    readiness_pct: readinessPct,
    tls_hybrid_ready_pct: tlsHybridReadyPct,
    summary: {
      assessed_assets: assessedAssets,
      quantum_safe: quantumSafe,
      transition_planned: transitionPlanned,
      action_required: actionRequired,
      not_run: notRun,
    },
    public_endpoints: publicEndpoints,
  };
}

function normalizeSupplyChainItem(rawItem, fieldName, fallbackDetail) {
  if (rawItem === undefined || rawItem === null) {
    return { status: 'not_run', detail: fallbackDetail };
  }
  if (!isPlainObject(rawItem)) {
    throw new TrustCenterError('INVALID_INPUT', `${fieldName} must be an object.`);
  }
  const status = validateStatus(rawItem.status, `${fieldName}.status`);
  const detailSource = rawItem.detail ?? rawItem.summary ?? rawItem.level ?? rawItem.format;
  const detail =
    detailSource === undefined || detailSource === null || detailSource === ''
      ? fallbackDetail
      : validateText(String(detailSource), `${fieldName}.detail`, { min: 1, max: 240 });
  return { status, detail };
}

function normalizeSupplyChain(input) {
  const raw = input.supply_chain ?? input.supplyChain;
  if (raw !== undefined && raw !== null && !isPlainObject(raw)) {
    throw new TrustCenterError('INVALID_INPUT', 'supply_chain must be an object when provided.');
  }
  const src = raw ?? {};
  return {
    slsa_provenance: normalizeSupplyChainItem(
      src.slsa_provenance ?? src.slsaProvenance,
      'supply_chain.slsa_provenance',
      'SLSA build provenance was not included in this posture snapshot.'
    ),
    sbom: normalizeSupplyChainItem(
      src.sbom,
      'supply_chain.sbom',
      'CycloneDX SBOM publication was not included in this posture snapshot.'
    ),
    vex: normalizeSupplyChainItem(
      src.vex,
      'supply_chain.vex',
      'CycloneDX VEX advisory publication was not included in this posture snapshot.'
    ),
    signed_releases: normalizeSupplyChainItem(
      src.signed_releases ?? src.signedReleases,
      'supply_chain.signed_releases',
      'Release artifact signature status was not included in this posture snapshot.'
    ),
  };
}

function normalizeArchitecture(input) {
  const raw = input.architecture;
  if (raw !== undefined && raw !== null && !isPlainObject(raw)) {
    throw new TrustCenterError('INVALID_INPUT', 'architecture must be an object when provided.');
  }
  const src = raw ?? {};
  const optionalText = (val, field) => {
    if (val === undefined || val === null || val === '') return null;
    return validateText(val, field, { min: 1, max: 240 });
  };
  let highlights = [];
  if (src.highlights !== undefined) {
    if (!Array.isArray(src.highlights)) {
      throw new TrustCenterError('INVALID_INPUT', 'architecture.highlights must be an array.');
    }
    if (src.highlights.length > MAX_HIGHLIGHTS) {
      throw new TrustCenterError(
        'INVALID_INPUT',
        `architecture.highlights exceeds maximum limit (${MAX_HIGHLIGHTS}).`
      );
    }
    highlights = src.highlights.map((item, idx) =>
      validateText(item, `architecture.highlights[${idx}]`, { min: 1, max: 240 })
    );
  }
  return {
    encryption_in_transit: optionalText(
      src.encryption_in_transit,
      'architecture.encryption_in_transit'
    ),
    encryption_at_rest: optionalText(src.encryption_at_rest, 'architecture.encryption_at_rest'),
    access_control: optionalText(src.access_control, 'architecture.access_control'),
    vulnerability_management: optionalText(
      src.vulnerability_management,
      'architecture.vulnerability_management'
    ),
    highlights,
  };
}

function normalizeOrganizationAndDisclosure(input, options) {
  const rawOrg = isPlainObject(input.organization) ? input.organization : {};
  const rawDisclosure = isPlainObject(input.disclosure) ? input.disclosure : {};

  const orgNameSource =
    options.org ??
    rawOrg.name ??
    (typeof input.organization === 'string' ? input.organization : null) ??
    input.org;
  if (typeof orgNameSource !== 'string' || orgNameSource.trim().length === 0) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      'Organization name is required. Provide --org "<Organization>" or organization.name in the input JSON.'
    );
  }
  const name = validateText(orgNameSource, 'organization.name', { min: 1, max: 140 });

  const contactSource =
    options.contact ??
    rawOrg.security_contact ??
    rawOrg.contact ??
    rawDisclosure.contact ??
    input.contact;
  if (typeof contactSource !== 'string' || contactSource.trim().length === 0) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      'Public security contact email is required. Provide --contact security@example.com or organization.security_contact.'
    );
  }
  const securityContact = validatePublicEmail(contactSource, 'organization.security_contact');

  const websiteSource = options.website ?? rawOrg.website ?? null;
  const website =
    websiteSource === null || websiteSource === undefined || websiteSource === ''
      ? null
      : validatePublicHttpsUrl(websiteSource, 'organization.website');

  const policySource =
    options.securityPolicyUrl ??
    rawOrg.security_policy_url ??
    rawDisclosure.security_policy_url ??
    null;
  const securityPolicyUrl =
    policySource === null || policySource === undefined || policySource === ''
      ? null
      : validatePublicHttpsUrl(policySource, 'disclosure.security_policy_url');

  const securityTxtSource = rawDisclosure.security_txt_url ?? rawOrg.security_txt_url ?? null;
  const securityTxtUrl =
    securityTxtSource === null || securityTxtSource === undefined || securityTxtSource === ''
      ? null
      : validatePublicHttpsUrl(securityTxtSource, 'disclosure.security_txt_url');

  const descriptionSource = rawOrg.description ?? null;
  const description =
    descriptionSource === null || descriptionSource === undefined || descriptionSource === ''
      ? 'Public security posture summary generated deterministically from self-hosted Panoptes automated checks.'
      : validateText(descriptionSource, 'organization.description', { min: 1, max: 300 });

  const rawSla = rawDisclosure.response_sla_hours ?? rawDisclosure.disclosure_sla_hours ?? null;
  let responseSlaHours = null;
  if (rawSla !== null && rawSla !== undefined) {
    if (typeof rawSla !== 'number' || !Number.isInteger(rawSla) || rawSla < 1 || rawSla > 720) {
      throw new TrustCenterError(
        'INVALID_INPUT',
        'disclosure.response_sla_hours must be a whole number from 1 to 720.'
      );
    }
    responseSlaHours = rawSla;
  }

  return {
    organization: {
      name,
      security_contact: securityContact,
      website,
      security_policy_url: securityPolicyUrl,
      description,
    },
    disclosure: {
      contact: securityContact,
      security_policy_url: securityPolicyUrl,
      security_txt_url: securityTxtUrl,
      response_sla_hours: responseSlaHours,
    },
  };
}

export function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function statusMeta(status) {
  switch (status) {
    case 'pass':
      return { label: 'Pass', cls: 'status-pass' };
    case 'warn':
      return { label: 'Needs review', cls: 'status-warn' };
    case 'fail':
      return { label: 'Fail', cls: 'status-fail' };
    default:
      return { label: 'Not run', cls: 'status-not-run' };
  }
}

function frameworkStatusBadge(fw) {
  if (fw.status === 'warn' && fw.warn_controls === 0 && fw.not_run_controls > 0) {
    return { label: 'Partial', cls: 'status-warn' };
  }
  return statusMeta(fw.status);
}

function formatPercent(value) {
  if (value === null || value === undefined) return 'Not run';
  return `${Number.isInteger(value) ? value.toFixed(0) : value.toFixed(1)}%`;
}

function renderStatusPill(status, customLabel = null) {
  const meta = statusMeta(status);
  const label = customLabel ?? meta.label;
  return `<span class="status-pill ${meta.cls}"><span class="status-dot" aria-hidden="true"></span>${escapeHtml(label)}</span>`;
}

function renderSentinelSvg() {
  return [
    '<svg class="sentinel-mark" viewBox="0 0 64 64" width="24" height="24" fill="none" aria-hidden="true" focusable="false">',
    '  <polygon points="19,5 45,5 59,19 59,45 45,59 19,59 5,45 5,19" stroke="currentColor" stroke-width="3" stroke-linejoin="miter"/>',
    '  <line x1="32" y1="5" x2="32" y2="12" stroke="currentColor" stroke-width="3" stroke-linecap="butt"/>',
    '  <line x1="32" y1="52" x2="32" y2="59" stroke="currentColor" stroke-width="3" stroke-linecap="butt"/>',
    '  <path d="M 12 32 C 18 15 46 15 52 32 C 46 49 18 49 12 32 Z" stroke="currentColor" stroke-width="3" stroke-linejoin="round"/>',
    '  <circle cx="32" cy="32" r="9.5" stroke="currentColor" stroke-width="3"/>',
    '  <circle class="sentinel-pupil" cx="32" cy="32" r="4.5"/>',
    '</svg>',
  ].join('\n');
}

function renderStylesheet() {
  return `/* Panoptes Brand Guide tokens: Dark Ink default with Warm Paper light & print surfaces. */
:root {
  color-scheme: dark light;
  --ink-0: #0a0a0b;
  --ink-1: #111113;
  --ink-2: #1a1a1d;
  --ink-3: #2a2a2e;
  --ink-4: #3d3d43;
  --ink-fg: #f5f4f0;
  --ink-fg-2: #a7a6a1;
  --ink-fg-3: #8b8a85;
  --paper-0: #f5f4f0;
  --paper-1: #eceae3;
  --paper-2: #dcdad1;
  --paper-fg: #0a0a0b;
  --paper-fg-2: #4a4944;
  --paper-fg-3: #6c6a64;
  --signal: #ff6b35;
  --signal-hover: #ff7b4a;
  --signal-ink: #0a0a0b;
  --status-go: #74e0b5;
  --status-warn: #ffd166;
  --status-stop: #ff4d5e;
  --paper-signal: #a83708;
  --paper-status-go: #0e6346;
  --paper-status-warn: #7a4b00;
  --paper-status-stop: #a61425;

  --bg-canvas: var(--ink-0);
  --bg-panel: var(--ink-1);
  --bg-inset: var(--ink-2);
  --border-line: var(--ink-3);
  --border-strong: var(--ink-4);
  --fg-primary: var(--ink-fg);
  --fg-secondary: var(--ink-fg-2);
  --fg-muted: var(--ink-fg-3);
  --accent-link: var(--signal);
  --focus-ring: var(--signal);
  --pill-pass: var(--status-go);
  --pill-warn: var(--status-warn);
  --pill-fail: var(--status-stop);
  --pill-not-run: var(--ink-fg-3);

  --face-display: 'Bricolage Grotesque Variable', system-ui, -apple-system, 'Segoe UI', sans-serif;
  --face-body: 'Inter Variable', system-ui, -apple-system, 'Segoe UI', sans-serif;
  --face-data: 'JetBrains Mono Variable', ui-monospace, 'SFMono-Regular', Menlo, Consolas, monospace;
  --radius-sm: 4px;
  --radius-md: 8px;
  --radius-lg: 14px;
}

@media (prefers-color-scheme: light) {
  :root {
    --bg-canvas: var(--paper-0);
    --bg-panel: var(--paper-1);
    --bg-inset: var(--paper-0);
    --border-line: var(--paper-2);
    --border-strong: var(--paper-fg-3);
    --fg-primary: var(--paper-fg);
    --fg-secondary: var(--paper-fg-2);
    --fg-muted: var(--paper-fg-3);
    --accent-link: var(--paper-signal);
    --focus-ring: var(--paper-fg);
    --pill-pass: var(--paper-status-go);
    --pill-warn: var(--paper-status-warn);
    --pill-fail: var(--paper-status-stop);
    --pill-not-run: var(--paper-fg-3);
  }
}

*, *::before, *::after {
  box-sizing: border-box;
}

html {
  background: var(--bg-canvas);
  color: var(--fg-primary);
  font-family: var(--face-body);
  font-size: 16px;
  line-height: 1.5;
  -webkit-text-size-adjust: 100%;
}

body {
  margin: 0;
  background: var(--bg-canvas);
  color: var(--fg-primary);
}

.skip-link {
  position: absolute;
  left: -9999px;
  top: 8px;
  z-index: 100;
  padding: 10px 16px;
  border-radius: var(--radius-md);
  background: var(--signal);
  color: var(--signal-ink);
  font-weight: 600;
  text-decoration: none;
}

.skip-link:focus {
  left: 16px;
}

a {
  color: var(--accent-link);
  text-underline-offset: 3px;
}

a:focus-visible,
[tabindex]:focus-visible {
  outline: 2px solid var(--focus-ring);
  outline-offset: 2px;
  border-radius: var(--radius-sm);
}

.page-shell {
  max-width: 1120px;
  margin: 0 auto;
  padding: 24px 20px 64px;
}

.masthead {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px 20px;
  padding-bottom: 16px;
  border-bottom: 1px solid var(--border-line);
}

.brand-lockup {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  color: var(--fg-primary);
}

.sentinel-mark {
  display: block;
  flex-shrink: 0;
}

.sentinel-pupil {
  fill: var(--signal);
}

.brand-tag {
  font: 500 11px/1.4 var(--face-data);
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--fg-muted);
  padding-left: 10px;
  border-left: 1px solid var(--border-strong);
}

.section-nav {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 16px;
}

.section-nav a {
  display: inline-flex;
  align-items: center;
  min-height: 44px;
  font-size: 14px;
  font-weight: 500;
  color: var(--fg-secondary);
  text-decoration: none;
}

.section-nav a:hover {
  color: var(--fg-primary);
  text-decoration: underline;
}

.hero {
  display: grid;
  grid-template-columns: minmax(0, 1fr) auto;
  gap: 20px 28px;
  align-items: start;
  padding: 28px 0 24px;
}

.eyebrow {
  margin: 0 0 8px;
  font: 500 11px/1.5 var(--face-data);
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--fg-muted);
}

h1 {
  margin: 0 0 12px;
  font: 700 clamp(28px, 4vw, 38px)/1.08 var(--face-display);
  letter-spacing: -0.035em;
  color: var(--fg-primary);
  overflow-wrap: anywhere;
}

.hero-summary {
  margin: 0 0 16px;
  max-width: 68ch;
  font-size: 15px;
  color: var(--fg-secondary);
}

.meta-strip {
  display: flex;
  flex-wrap: wrap;
  gap: 8px 20px;
  margin: 0;
  padding: 0;
  list-style: none;
  font: 500 13px/1.5 var(--face-data);
  font-variant-numeric: tabular-nums;
  font-variant-ligatures: none;
  color: var(--fg-secondary);
}

.meta-label {
  color: var(--fg-muted);
}

.hero-actions {
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 10px;
  min-width: 220px;
}

.btn-primary,
.btn-secondary {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-height: 44px;
  padding: 10px 16px;
  border-radius: var(--radius-md);
  font-size: 14px;
  font-weight: 600;
  text-decoration: none;
  text-align: center;
}

.btn-primary {
  background: var(--signal);
  color: var(--signal-ink);
  border: 1px solid var(--signal);
}

.btn-primary:hover {
  background: var(--signal-hover);
}

.btn-secondary {
  background: var(--bg-panel);
  color: var(--fg-primary);
  border: 1px solid var(--border-strong);
}

.btn-secondary:hover {
  background: var(--bg-inset);
}

.notice-banner {
  margin: 0 0 28px;
  padding: 16px 18px;
  background: var(--bg-panel);
  border: 1px solid var(--border-line);
  border-left: 3px solid var(--signal);
  border-radius: var(--radius-md);
}

.notice-banner p {
  margin: 4px 0 0;
  font-size: 14px;
  color: var(--fg-secondary);
}

.notice-title {
  margin: 0;
  font: 500 11px/1.5 var(--face-data);
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--fg-primary);
}

.section {
  margin-top: 32px;
}

.section-head {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  justify-content: space-between;
  gap: 8px 16px;
  margin-bottom: 14px;
}

h2 {
  margin: 0;
  font: 700 22px/1.2 var(--face-display);
  letter-spacing: -0.025em;
  color: var(--fg-primary);
}

h3 {
  margin: 0 0 8px;
  font-size: 15px;
  font-weight: 600;
  line-height: 1.35;
  color: var(--fg-primary);
}

.kpi-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 12px;
  margin-bottom: 16px;
}

.kpi-card,
.card {
  background: var(--bg-panel);
  border: 1px solid var(--border-line);
  border-radius: var(--radius-lg);
  padding: 16px;
}

.kpi-label {
  margin: 0 0 6px;
  font: 500 11px/1.4 var(--face-data);
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--fg-muted);
}

.kpi-value {
  margin: 0;
  font: 600 24px/1.15 var(--face-data);
  font-variant-numeric: tabular-nums;
  font-variant-ligatures: none;
  color: var(--fg-primary);
}

.kpi-sub {
  margin: 6px 0 0;
  font-size: 12px;
  color: var(--fg-secondary);
}

.table-scroll {
  overflow-x: auto;
  background: var(--bg-panel);
  border: 1px solid var(--border-line);
  border-radius: var(--radius-lg);
}

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 14px;
}

caption {
  padding: 12px 16px;
  text-align: left;
  font-size: 13px;
  color: var(--fg-muted);
  border-bottom: 1px solid var(--border-line);
}

th, td {
  padding: 12px 14px;
  text-align: left;
  border-bottom: 1px solid var(--border-line);
  vertical-align: middle;
}

tbody tr:last-child th,
tbody tr:last-child td {
  border-bottom: 0;
}

thead th {
  font: 500 11px/1.4 var(--face-data);
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--fg-muted);
  white-space: nowrap;
}

.num {
  text-align: right;
  font-family: var(--face-data);
  font-size: 13px;
  font-variant-numeric: tabular-nums;
  font-variant-ligatures: none;
  white-space: nowrap;
}

.fw-name {
  font-weight: 600;
  color: var(--fg-primary);
  overflow-wrap: anywhere;
}

.fw-version {
  display: block;
  margin-top: 2px;
  font: 400 12px/1.4 var(--face-data);
  color: var(--fg-muted);
}

.status-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 9px;
  border-radius: 999px;
  border: 1px solid currentColor;
  font: 500 12px/1.3 var(--face-data);
  white-space: nowrap;
}

.status-dot {
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: currentColor;
  flex-shrink: 0;
}

.status-pass {
  color: var(--pill-pass);
}

.status-warn {
  color: var(--pill-warn);
}

.status-fail {
  color: var(--pill-fail);
}

.status-not-run {
  color: var(--pill-not-run);
}

.coverage-bar {
  display: flex;
  width: 112px;
  height: 8px;
  border-radius: 999px;
  overflow: hidden;
  background: var(--bg-inset);
  border: 1px solid var(--border-line);
}

.bar-pass { background: var(--pill-pass); }
.bar-warn { background: var(--pill-warn); }
.bar-fail { background: var(--pill-fail); }
.bar-not-run { background: var(--border-strong); }

.cards-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 14px;
}

.disclosure-grid {
  margin-top: 16px;
}

.digest-line {
  margin-top: 8px;
}

.card-header {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  margin-bottom: 10px;
}

.card p {
  margin: 0;
  font-size: 14px;
  color: var(--fg-secondary);
  overflow-wrap: anywhere;
}

.mono {
  font-family: var(--face-data);
  font-size: 13px;
  font-variant-numeric: tabular-nums;
  font-variant-ligatures: none;
  overflow-wrap: anywhere;
}

.definition-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
  gap: 14px;
  margin: 0;
}

.definition-item {
  background: var(--bg-panel);
  border: 1px solid var(--border-line);
  border-radius: var(--radius-lg);
  padding: 16px;
}

.definition-item dt {
  margin: 0 0 6px;
  font: 500 11px/1.4 var(--face-data);
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--fg-muted);
}

.definition-item dd {
  margin: 0;
  font-size: 14px;
  color: var(--fg-secondary);
  overflow-wrap: anywhere;
}

.highlights-list {
  margin: 14px 0 0;
  padding-left: 20px;
  color: var(--fg-secondary);
  font-size: 14px;
}

.highlights-list li + li {
  margin-top: 6px;
}

.empty-state {
  padding: 16px;
  background: var(--bg-panel);
  border: 1px solid var(--border-line);
  border-radius: var(--radius-lg);
  font-size: 14px;
  color: var(--fg-secondary);
}

.footer {
  margin-top: 40px;
  padding-top: 20px;
  border-top: 1px solid var(--border-line);
  font-size: 13px;
  color: var(--fg-muted);
  display: grid;
  gap: 8px;
}

.footer p {
  margin: 0;
}

@media (max-width: 720px) {
  .hero {
    grid-template-columns: 1fr;
  }
  .hero-actions {
    width: 100%;
  }
  .coverage-bar {
    width: 76px;
  }
}

@media (forced-colors: active) {
  .sentinel-pupil {
    fill: currentColor;
  }
  .status-pill,
  .card,
  .kpi-card,
  .notice-banner,
  .table-scroll {
    border: 1px solid CanvasText;
  }
}

@media print {
  @page {
    margin: 16mm;
  }
  :root {
    --bg-canvas: #ffffff;
    --bg-panel: #f5f4f0;
    --bg-inset: #eceae3;
    --border-line: #dcdad1;
    --border-strong: #6c6a64;
    --fg-primary: #0a0a0b;
    --fg-secondary: #4a4944;
    --fg-muted: #6c6a64;
    --accent-link: #0a0a0b;
    --pill-pass: #0e6346;
    --pill-warn: #7a4b00;
    --pill-fail: #a61425;
    --pill-not-run: #4a4944;
  }
  html, body {
    background: #ffffff;
    color: #0a0a0b;
    font-size: 11pt;
  }
  .skip-link,
  .section-nav,
  .hero-actions {
    display: none;
  }
  .page-shell {
    max-width: none;
    padding: 0;
  }
  .sentinel-pupil {
    fill: #0a0a0b;
  }
  .notice-banner,
  .kpi-card,
  .card,
  .definition-item,
  .table-scroll,
  tr {
    break-inside: avoid;
    page-break-inside: avoid;
  }
  a {
    color: #0a0a0b;
    text-decoration: underline;
  }
}`;
}

function renderTrustCenterHtml(summary, summarySha256, summaryHref) {
  const orgName = escapeHtml(summary.organization.name);
  const headingTitle = /\bsecurity$/i.test(summary.organization.name)
    ? `${orgName} Trust Center`
    : `${orgName} Security &amp; Trust Center`;
  const contact = escapeHtml(summary.organization.security_contact);
  const publishedAt = escapeHtml(summary.published_at);
  const summaryLink = escapeHtml(summaryHref);

  const policyLinkHtml = summary.disclosure.security_policy_url
    ? `<a class="btn-secondary" href="${escapeHtml(summary.disclosure.security_policy_url)}" rel="noopener noreferrer">Security disclosure policy</a>`
    : '';
  const websiteMetaHtml = summary.organization.website
    ? `<li><span class="meta-label">Website:</span> <a href="${escapeHtml(summary.organization.website)}" rel="noopener noreferrer">${escapeHtml(summary.organization.website)}</a></li>`
    : '';

  const frameworkRowsHtml = summary.controls.frameworks
    .map((fw) => {
      const badge = frameworkStatusBadge(fw);
      const total = fw.total_controls;
      const pct = (count) => (total === 0 ? 0 : Math.round((count / total) * 1000) / 10);
      const versionHtml = fw.version
        ? `<span class="fw-version">${escapeHtml(fw.version)}</span>`
        : '';
      return `          <tr>
            <th scope="row"><span class="fw-name">${escapeHtml(fw.name)}</span>${versionHtml}</th>
            <td>${renderStatusPill(fw.status, badge.label)}</td>
            <td class="num">${fw.pass_controls}</td>
            <td class="num">${fw.warn_controls}</td>
            <td class="num">${fw.fail_controls}</td>
            <td class="num">${fw.not_run_controls}</td>
            <td class="num">${fw.total_controls}</td>
            <td class="num">${escapeHtml(formatPercent(total === 0 ? null : fw.coverage_pct))}</td>
            <td>
              <div class="coverage-bar" aria-hidden="true">
                <span class="bar-pass" style="width:${pct(fw.pass_controls)}%"></span>
                <span class="bar-warn" style="width:${pct(fw.warn_controls)}%"></span>
                <span class="bar-fail" style="width:${pct(fw.fail_controls)}%"></span>
                <span class="bar-not-run" style="width:${pct(fw.not_run_controls)}%"></span>
              </div>
            </td>
          </tr>`;
    })
    .join('\n');

  const pqcEndpointsHtml =
    summary.pqc.public_endpoints.length > 0
      ? `      <div class="table-scroll" tabindex="0" role="region" aria-label="Public TLS 1.3 hybrid endpoints">
        <table>
          <caption>Publicly reachable hostnames verified for TLS 1.3 hybrid post-quantum key exchange. Internal and private origins are excluded.</caption>
          <thead>
            <tr>
              <th scope="col">Public hostname</th>
              <th scope="col">TLS version</th>
              <th scope="col">Key exchange</th>
              <th scope="col">Hybrid PQC</th>
              <th scope="col">Status</th>
            </tr>
          </thead>
          <tbody>
${summary.pqc.public_endpoints
  .map(
    (ep) => `            <tr>
              <th scope="row" class="mono">${escapeHtml(ep.hostname)}</th>
              <td class="mono">${escapeHtml(ep.tls_version)}</td>
              <td class="mono">${escapeHtml(ep.key_exchange)}</td>
              <td>${ep.hybrid_pqc ? renderStatusPill('pass', 'Hybrid enabled') : renderStatusPill('warn', 'Classical only')}</td>
              <td>${renderStatusPill(ep.status)}</td>
            </tr>`
  )
  .join('\n')}
          </tbody>
        </table>
      </div>`
      : `      <div class="empty-state">
        ${renderStatusPill('not_run', 'Not run')} No public TLS 1.3 hybrid endpoint probes were included in this posture snapshot.
      </div>`;

  const supplyCards = [
    { title: 'SLSA build provenance', item: summary.supply_chain.slsa_provenance },
    { title: 'CycloneDX SBOM', item: summary.supply_chain.sbom },
    { title: 'CycloneDX VEX advisories', item: summary.supply_chain.vex },
    { title: 'Signed releases', item: summary.supply_chain.signed_releases },
  ]
    .map(
      (entry) => `        <article class="card">
          <div class="card-header">
            <h3>${escapeHtml(entry.title)}</h3>
            ${renderStatusPill(entry.item.status)}
          </div>
          <p>${escapeHtml(entry.item.detail)}</p>
        </article>`
    )
    .join('\n');

  const archItems = [
    {
      label: 'Encryption in transit',
      value:
        summary.architecture.encryption_in_transit ?? 'Not specified in this posture snapshot.',
    },
    {
      label: 'Encryption at rest',
      value: summary.architecture.encryption_at_rest ?? 'Not specified in this posture snapshot.',
    },
    {
      label: 'Access control',
      value: summary.architecture.access_control ?? 'Not specified in this posture snapshot.',
    },
    {
      label: 'Vulnerability management',
      value:
        summary.architecture.vulnerability_management ?? 'Not specified in this posture snapshot.',
    },
  ]
    .map(
      (item) => `        <div class="definition-item">
          <dt>${escapeHtml(item.label)}</dt>
          <dd>${escapeHtml(item.value)}</dd>
        </div>`
    )
    .join('\n');

  const highlightsHtml =
    summary.architecture.highlights.length > 0
      ? `      <ul class="highlights-list">
${summary.architecture.highlights.map((line) => `        <li>${escapeHtml(line)}</li>`).join('\n')}
      </ul>`
      : '';

  const slaRowHtml =
    summary.disclosure.response_sla_hours !== null
      ? `          <p>Initial acknowledgment target: <span class="mono">${summary.disclosure.response_sla_hours} hours</span>.</p>`
      : '';
  const policyLineHtml = summary.disclosure.security_policy_url
    ? `          <p>Disclosure policy: <a href="${escapeHtml(summary.disclosure.security_policy_url)}" rel="noopener noreferrer">${escapeHtml(summary.disclosure.security_policy_url)}</a></p>`
    : '';
  const securityTxtLineHtml = summary.disclosure.security_txt_url
    ? `          <p>RFC 9116 security.txt: <a href="${escapeHtml(summary.disclosure.security_txt_url)}" rel="noopener noreferrer">${escapeHtml(summary.disclosure.security_txt_url)}</a></p>`
    : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'; script-src 'none'">
  <meta name="referrer" content="no-referrer">
  <title>${orgName} | Security &amp; Trust Center</title>
  <style>
${renderStylesheet()}
  </style>
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to main content</a>
  <div class="page-shell">
    <header class="masthead">
      <div class="brand-lockup">
${renderSentinelSvg()}
        <span class="fw-name">Panoptes</span>
        <span class="brand-tag">Trust Center</span>
      </div>
      <nav class="section-nav" aria-label="Trust center sections">
        <a href="#controls">Controls</a>
        <a href="#pqc">PQC &amp; TLS</a>
        <a href="#supply-chain">Supply chain</a>
        <a href="#disclosure">Disclosure</a>
      </nav>
    </header>

    <main id="main-content">
      <section class="hero" aria-labelledby="page-title">
        <div>
          <p class="eyebrow">Public security posture</p>
          <h1 id="page-title">${headingTitle}</h1>
          <p class="hero-summary">${escapeHtml(summary.organization.description)}</p>
          <ul class="meta-strip">
            <li><span class="meta-label">Published UTC:</span> <time datetime="${publishedAt}">${publishedAt}</time></li>
            <li><span class="meta-label">Security contact:</span> <a href="mailto:${contact}">${contact}</a></li>
            ${websiteMetaHtml}
          </ul>
        </div>
        <div class="hero-actions">
          <a class="btn-primary" href="${summaryLink}" download="${summaryLink}">Download trust-summary.json</a>
          ${policyLinkHtml}
        </div>
      </section>

      <aside class="notice-banner" role="note" aria-label="Scope and non-attestation notice">
        <p class="notice-title">Scope and audit boundary</p>
        <p>${escapeHtml(summary.disclaimer)}</p>
      </aside>

      <section class="section" id="controls" aria-labelledby="controls-heading">
        <div class="section-head">
          <h2 id="controls-heading">Automated control coverage</h2>
          <span class="mono">${summary.controls.totals.frameworks} framework(s) evaluated</span>
        </div>

        <div class="kpi-grid">
          <div class="kpi-card">
            <p class="kpi-label">Automated pass rate</p>
            <p class="kpi-value">${escapeHtml(formatPercent(summary.controls.totals.total_controls === 0 ? null : summary.controls.totals.coverage_pct))}</p>
            <p class="kpi-sub">${summary.controls.totals.pass_controls} of ${summary.controls.totals.total_controls} controls</p>
          </div>
          <div class="kpi-card">
            <p class="kpi-label">Pass</p>
            <p class="kpi-value">${summary.controls.totals.pass_controls}</p>
            <p class="kpi-sub">Automated evidence passing</p>
          </div>
          <div class="kpi-card">
            <p class="kpi-label">Needs review</p>
            <p class="kpi-value">${summary.controls.totals.warn_controls}</p>
            <p class="kpi-sub">Warnings or manual checks</p>
          </div>
          <div class="kpi-card">
            <p class="kpi-label">Fail</p>
            <p class="kpi-value">${summary.controls.totals.fail_controls}</p>
            <p class="kpi-sub">Controls requiring remediation</p>
          </div>
          <div class="kpi-card">
            <p class="kpi-label">Not run</p>
            <p class="kpi-value">${summary.controls.totals.not_run_controls}</p>
            <p class="kpi-sub">Never counted as a pass</p>
          </div>
        </div>

        <div class="table-scroll" tabindex="0" role="region" aria-label="Framework control coverage summary">
          <table>
            <caption>Aggregate automated control counts per compliance framework as of ${publishedAt}. Raw findings, file paths, and internal host identifiers are omitted.</caption>
            <thead>
              <tr>
                <th scope="col">Framework</th>
                <th scope="col">Status</th>
                <th scope="col" class="num">Pass</th>
                <th scope="col" class="num">Warn</th>
                <th scope="col" class="num">Fail</th>
                <th scope="col" class="num">Not run</th>
                <th scope="col" class="num">Total</th>
                <th scope="col" class="num">Pass %</th>
                <th scope="col">Distribution</th>
              </tr>
            </thead>
            <tbody>
${frameworkRowsHtml}
            </tbody>
          </table>
        </div>
      </section>

      <section class="section" id="pqc" aria-labelledby="pqc-heading">
        <div class="section-head">
          <h2 id="pqc-heading">Post-quantum cryptography (CNSA 2.0) &amp; TLS 1.3 hybrid readiness</h2>
          ${renderStatusPill(summary.pqc.status)}
        </div>

        <div class="kpi-grid">
          <div class="kpi-card">
            <p class="kpi-label">PQC readiness</p>
            <p class="kpi-value">${escapeHtml(formatPercent(summary.pqc.readiness_pct))}</p>
            <p class="kpi-sub">${summary.pqc.summary.quantum_safe} quantum-safe of ${summary.pqc.summary.assessed_assets} assessed</p>
          </div>
          <div class="kpi-card">
            <p class="kpi-label">TLS 1.3 hybrid edges</p>
            <p class="kpi-value">${escapeHtml(formatPercent(summary.pqc.tls_hybrid_ready_pct))}</p>
            <p class="kpi-sub">${summary.pqc.public_endpoints.length} public hostname(s) listed</p>
          </div>
          <div class="kpi-card">
            <p class="kpi-label">Transition planned</p>
            <p class="kpi-value">${summary.pqc.summary.transition_planned}</p>
            <p class="kpi-sub">Scheduled CNSA 2.0 migration</p>
          </div>
          <div class="kpi-card">
            <p class="kpi-label">Action required</p>
            <p class="kpi-value">${summary.pqc.summary.action_required}</p>
            <p class="kpi-sub">Legacy or HNDL-priority items</p>
          </div>
        </div>

${pqcEndpointsHtml}
      </section>

      <section class="section" id="supply-chain" aria-labelledby="supply-heading">
        <div class="section-head">
          <h2 id="supply-heading">Supply-chain &amp; provenance assurance</h2>
        </div>
        <div class="cards-grid">
${supplyCards}
        </div>
      </section>

      <section class="section" id="disclosure" aria-labelledby="disclosure-heading">
        <div class="section-head">
          <h2 id="disclosure-heading">Security architecture &amp; responsible disclosure</h2>
        </div>
        <dl class="definition-grid">
${archItems}
        </dl>
${highlightsHtml}

        <div class="cards-grid disclosure-grid">
          <article class="card">
            <h3>Responsible disclosure</h3>
            <p>Report suspected security vulnerabilities to <a href="mailto:${contact}">${contact}</a>.</p>
${slaRowHtml}
${policyLineHtml}
${securityTxtLineHtml}
          </article>
          <article class="card">
            <h3>Machine-readable verification</h3>
            <p>Download the allowlisted posture JSON (<a href="${summaryLink}" download="${summaryLink}">${summaryLink}</a>) matching schema <span class="mono">${escapeHtml(summary.format)}</span>.</p>
            <p class="digest-line">SHA-256: <span class="mono">${escapeHtml(summarySha256)}</span></p>
          </article>
        </div>
      </section>
    </main>

    <footer class="footer">
      <p>Generated statically by Panoptes with zero third-party scripts, zero analytics trackers, and zero external CDN requests.</p>
      <p>Print or save this page as a PDF for vendor security review packets. Format: <span class="mono">${escapeHtml(summary.format)}</span>.</p>
    </footer>
  </div>
</body>
</html>
`;
}

export function generateTrustCenter(input, options = {}) {
  if (!isPlainObject(input)) {
    throw new TrustCenterError('INVALID_INPUT', 'Trust center input must be a JSON object.');
  }
  if (!isPlainObject(options)) {
    throw new TrustCenterError('INVALID_INPUT', 'Trust center options must be an object.');
  }

  const summaryHref = options.summaryHref ?? DEFAULT_JSON_FILENAME;
  if (typeof summaryHref !== 'string' || !SAFE_RELATIVE_FILE_RE.test(summaryHref)) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      'summaryHref must be a simple relative filename such as trust-summary.json.'
    );
  }

  const nowFn = typeof options.now === 'function' ? options.now : () => new Date();
  const rawTimestamp =
    options.publishedAt ?? input.published_at ?? input.as_of ?? nowFn().toISOString();
  const publishedAt = validateIsoUtc(rawTimestamp, 'published_at');

  const { organization, disclosure } = normalizeOrganizationAndDisclosure(input, options);
  const frameworks = normalizeFrameworks(input);

  const totals = {
    frameworks: frameworks.length,
    total_controls: frameworks.reduce((acc, fw) => acc + fw.total_controls, 0),
    pass_controls: frameworks.reduce((acc, fw) => acc + fw.pass_controls, 0),
    warn_controls: frameworks.reduce((acc, fw) => acc + fw.warn_controls, 0),
    fail_controls: frameworks.reduce((acc, fw) => acc + fw.fail_controls, 0),
    not_run_controls: frameworks.reduce((acc, fw) => acc + fw.not_run_controls, 0),
    coverage_pct: 0,
  };
  totals.coverage_pct =
    totals.total_controls === 0
      ? 0
      : Math.round((totals.pass_controls / totals.total_controls) * 1000) / 10;

  const pqc = normalizePqcSection(input, frameworks);
  const supplyChain = normalizeSupplyChain(input);
  const architecture = normalizeArchitecture(input);

  const summary = {
    format: TRUST_CENTER_FORMAT,
    schema_version: TRUST_CENTER_SCHEMA_VERSION,
    generated_by: 'panoptes-trust-center',
    published_at: publishedAt,
    disclaimer: NON_AUDIT_ATTESTATION_NOTICE,
    organization,
    controls: {
      totals,
      frameworks,
    },
    pqc,
    supply_chain: supplyChain,
    architecture,
    disclosure,
  };

  const allowedEmails = [organization.security_contact];

  // Gate 1: Verify the machine-readable JSON object strictly before serialization.
  assertPublicSafePayload(summary, { allowedEmails });

  const summaryJson = `${JSON.stringify(summary, null, 2)}\n`;
  const summarySha256 = createHash('sha256').update(summaryJson, 'utf8').digest('hex');

  const html = renderTrustCenterHtml(summary, summarySha256, summaryHref);

  // Gate 2: Verify the serialized JSON string and rendered HTML before returning.
  assertPublicSafePayload(summaryJson, { allowedEmails, label: 'trust-summary.json' });
  assertPublicSafePayload(html, {
    allowedEmails,
    allowMailtoContact: true,
    label: 'trust-center.html',
  });

  const htmlSha256 = createHash('sha256').update(html, 'utf8').digest('hex');

  return {
    format: TRUST_CENTER_FORMAT,
    schemaVersion: TRUST_CENTER_SCHEMA_VERSION,
    summary,
    summaryJson,
    summarySha256,
    html,
    htmlSha256,
    files: {
      html: DEFAULT_HTML_FILENAME,
      json: basename(summaryHref),
    },
  };
}

function readRegularFileNoFollow(filePath, maxBytes) {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let fd;
  try {
    fd = openSync(filePath, flags);
  } catch (err) {
    const code = err && typeof err === 'object' && 'code' in err ? err.code : null;
    if (code === 'ENOENT') {
      throw new TrustCenterError('INVALID_INPUT', `Input file not found: ${filePath}`);
    }
    if (code === 'ELOOP') {
      throw new TrustCenterError('UNSAFE_PATH', `Refusing to read symbolic link: ${filePath}`);
    }
    throw new TrustCenterError(
      'INVALID_INPUT',
      `Failed to open input file: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  try {
    const stats = fstatSync(fd);
    if (!stats.isFile()) {
      throw new TrustCenterError('INVALID_INPUT', `Input path is not a regular file: ${filePath}`);
    }
    if (stats.size > maxBytes) {
      throw new TrustCenterError(
        'INVALID_INPUT',
        `Input file exceeds maximum allowed size of ${maxBytes} bytes.`
      );
    }
    return readFileSync(fd, 'utf8');
  } finally {
    closeSync(fd);
  }
}

function writeRegularFileNoFollow(filePath, content) {
  const flags =
    fsConstants.O_WRONLY |
    fsConstants.O_CREAT |
    fsConstants.O_TRUNC |
    (fsConstants.O_NOFOLLOW ?? 0);
  let fd;
  try {
    fd = openSync(filePath, flags, 0o644);
  } catch (err) {
    const code = err && typeof err === 'object' && 'code' in err ? err.code : null;
    if (code === 'ELOOP') {
      throw new TrustCenterError('UNSAFE_PATH', `Refusing to overwrite symbolic link: ${filePath}`);
    }
    throw new TrustCenterError(
      'UNSAFE_PATH',
      `Failed to open output file for writing: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  try {
    const stats = fstatSync(fd);
    if (!stats.isFile()) {
      throw new TrustCenterError('UNSAFE_PATH', `Refusing to write non-regular file: ${filePath}`);
    }
    writeFileSync(fd, content, 'utf8');
  } finally {
    closeSync(fd);
  }
}

export function writeTrustCenter(outDir, generated) {
  if (typeof outDir !== 'string' || outDir.trim().length === 0 || outDir.includes('\0')) {
    throw new TrustCenterError('INVALID_INPUT', 'Output directory must be a valid path.');
  }
  if (
    !isPlainObject(generated) ||
    typeof generated.html !== 'string' ||
    typeof generated.summaryJson !== 'string'
  ) {
    throw new TrustCenterError('INVALID_INPUT', 'Expected output from generateTrustCenter().');
  }
  const allowedEmails =
    isPlainObject(generated.summary?.organization) &&
    typeof generated.summary.organization.security_contact === 'string'
      ? [generated.summary.organization.security_contact]
      : [];

  assertPublicSafePayload(generated.summary, { allowedEmails });
  assertPublicSafePayload(generated.html, {
    allowedEmails,
    allowMailtoContact: true,
    label: 'trust-center.html',
  });

  const resolvedOut = resolve(outDir);
  mkdirSync(resolvedOut, { recursive: true });

  const jsonPath = join(resolvedOut, generated.files?.json ?? DEFAULT_JSON_FILENAME);
  const htmlPath = join(resolvedOut, generated.files?.html ?? DEFAULT_HTML_FILENAME);

  writeRegularFileNoFollow(jsonPath, generated.summaryJson);
  writeRegularFileNoFollow(htmlPath, generated.html);

  return {
    outDir: resolvedOut,
    htmlPath,
    jsonPath,
    htmlSha256: generated.htmlSha256,
    summarySha256: generated.summarySha256,
  };
}

export function usageText() {
  return [
    'Usage: node scripts/trust-center.mjs --input <export.json> --out <dir> [options]',
    '',
    'Generate a zero-tracking, static public Security & Trust Center (trust-center.html',
    'and trust-summary.json) from a Panoptes compliance or posture JSON export.',
    '',
    'Required flags:',
    '  --input <file>               Path to Panoptes compliance or posture JSON export',
    '  --out <dir>                  Output directory for trust-center.html & trust-summary.json',
    '',
    'Public metadata flags (override or supply fields missing from input JSON):',
    '  --org <name>                 Public organization display name',
    '  --contact <email>            Public security contact email (e.g. security@example.com)',
    '  --website <https-url>        Public organization website URL (https:// only)',
    '  --security-policy-url <url>  Public SECURITY.md or disclosure policy URL (https:// only)',
    '  --published-at <iso-utc>     Override UTC publication timestamp (YYYY-MM-DDTHH:MM:SSZ)',
    '  --json                       Print machine-readable build summary to stdout',
    '  -h, --help                   Show this help message',
  ].join('\n');
}

export function parseTrustCenterArgs(argv, cwd = process.cwd()) {
  if (!Array.isArray(argv)) {
    throw new TrustCenterError('INVALID_ARGS', 'argv must be an array of strings.');
  }
  const opts = {
    help: false,
    json: false,
    input: null,
    out: null,
    org: undefined,
    contact: undefined,
    website: undefined,
    securityPolicyUrl: undefined,
    publishedAt: undefined,
  };

  const requireValue = (flag, index) => {
    const val = argv[index + 1];
    if (val === undefined || val.startsWith('--')) {
      throw new TrustCenterError('INVALID_ARGS', `Missing value for ${flag}.`);
    }
    return val;
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '-h' || arg === '--help') {
      opts.help = true;
    } else if (arg === '--json') {
      opts.json = true;
    } else if (arg === '--input') {
      opts.input = resolve(cwd, requireValue('--input', i));
      i += 1;
    } else if (arg === '--out') {
      opts.out = resolve(cwd, requireValue('--out', i));
      i += 1;
    } else if (arg === '--org') {
      opts.org = requireValue('--org', i);
      i += 1;
    } else if (arg === '--contact') {
      opts.contact = requireValue('--contact', i);
      i += 1;
    } else if (arg === '--website') {
      opts.website = requireValue('--website', i);
      i += 1;
    } else if (arg === '--security-policy-url') {
      opts.securityPolicyUrl = requireValue('--security-policy-url', i);
      i += 1;
    } else if (arg === '--published-at') {
      opts.publishedAt = requireValue('--published-at', i);
      i += 1;
    } else {
      throw new TrustCenterError('INVALID_ARGS', `Unknown argument: ${arg}`);
    }
  }

  if (!opts.help) {
    if (!opts.input) {
      throw new TrustCenterError('INVALID_ARGS', 'Missing required --input <file> argument.');
    }
    if (!opts.out) {
      throw new TrustCenterError('INVALID_ARGS', 'Missing required --out <dir> argument.');
    }
  }

  return opts;
}

export function runTrustCenterCli(argv, deps = {}) {
  const cwd = deps.cwd ?? process.cwd();
  const stdout = deps.stdout ?? ((msg) => console.log(msg));
  const opts = parseTrustCenterArgs(argv, cwd);
  if (opts.help) {
    stdout(usageText());
    return { exitCode: 0, help: true };
  }

  const rawText = readRegularFileNoFollow(opts.input, MAX_INPUT_BYTES);
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch (err) {
    throw new TrustCenterError(
      'INVALID_INPUT',
      `Failed to parse JSON input: ${err instanceof Error ? err.message : String(err)}`
    );
  }

  const generated = generateTrustCenter(parsed, {
    ...(opts.org !== undefined ? { org: opts.org } : {}),
    ...(opts.contact !== undefined ? { contact: opts.contact } : {}),
    ...(opts.website !== undefined ? { website: opts.website } : {}),
    ...(opts.securityPolicyUrl !== undefined ? { securityPolicyUrl: opts.securityPolicyUrl } : {}),
    ...(opts.publishedAt !== undefined ? { publishedAt: opts.publishedAt } : {}),
    ...(typeof deps.now === 'function' ? { now: deps.now } : {}),
  });

  const written = writeTrustCenter(opts.out, generated);
  const report = {
    ok: true,
    format: generated.format,
    published_at: generated.summary.published_at,
    frameworks: generated.summary.controls.totals.frameworks,
    html_path: written.htmlPath,
    json_path: written.jsonPath,
    html_sha256: written.htmlSha256,
    summary_sha256: written.summarySha256,
  };

  if (opts.json) {
    stdout(JSON.stringify(report, null, 2));
  } else {
    stdout(
      [
        `Generated Panoptes static Trust Center (${generated.format})`,
        `  HTML: ${written.htmlPath} (sha256:${written.htmlSha256.slice(0, 16)}...)`,
        `  JSON: ${written.jsonPath} (sha256:${written.summarySha256.slice(0, 16)}...)`,
        `  Published UTC: ${generated.summary.published_at}`,
        `  Frameworks: ${generated.summary.controls.totals.frameworks} (${generated.summary.controls.totals.pass_controls}/${generated.summary.controls.totals.total_controls} controls passing automated checks)`,
      ].join('\n')
    );
  }

  return { exitCode: 0, report, generated, written };
}

if (isCommand(import.meta)) {
  try {
    const result = runTrustCenterCli(process.argv.slice(2));
    process.exitCode = result.exitCode;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const code = err instanceof TrustCenterError ? err.code : 'ERROR';
    console.error(`trust-center [${code}]: ${message}`);
    process.exitCode = code === 'INVALID_ARGS' ? 2 : 1;
  }
}
