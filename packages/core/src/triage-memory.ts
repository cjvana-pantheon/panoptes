// Deterministic institutional triage memory, precedent matching, and compensating-control
// drift detection. Strictly advisory: never auto-closes or auto-suppresses findings.

import { z } from 'zod';
import { SEVERITIES, type Severity } from './enums.js';

export const PRECEDENT_STATUSES = ['false_positive', 'accepted_risk', 'fixed'] as const;
export type PrecedentStatus = (typeof PRECEDENT_STATUSES)[number];

export const PRECEDENT_MATCH_SIGNALS = [
  'exact_rule_id',
  'same_rule_family',
  'same_repo',
  'same_asset',
  'same_path',
  'same_directory',
  'same_path_pattern',
  'same_top_level_module',
  'token_overlap',
] as const;
export type PrecedentMatchSignal = (typeof PRECEDENT_MATCH_SIGNALS)[number];

export const PRECEDENT_SUGGESTION_KINDS = [
  'promote_suppression_rule',
  'likely_real_regression',
  'prior_risk_acceptance',
] as const;
export type PrecedentSuggestionKind = (typeof PRECEDENT_SUGGESTION_KINDS)[number];

export const DRIFT_SEVERITIES = ['none', 'medium', 'high'] as const;
export type DriftSeverity = (typeof DRIFT_SEVERITIES)[number];

export const DEFAULT_PRECEDENT_MIN_SCORE = 45;
export const DEFAULT_PRECEDENT_LIMIT = 5;
export const HIGH_SIMILARITY_THRESHOLD = 70;
export const SUPPRESSION_PROMOTION_MIN_FP_COUNT = 3;

export const TRIAGE_MEMORY_ADVISORY_NOTE =
  'Institutional triage memory is advisory only and never auto-closes or auto-suppresses findings. Verify local code and evidence before recording a triage decision.';

export const precedentStatusSchema = z.enum(PRECEDENT_STATUSES);
export const precedentMatchSignalSchema = z.enum(PRECEDENT_MATCH_SIGNALS);
export const precedentSuggestionKindSchema = z.enum(PRECEDENT_SUGGESTION_KINDS);
export const driftSeveritySchema = z.enum(DRIFT_SEVERITIES);

export const precedentSuggestionSchema = z.object({
  kind: precedentSuggestionKindSchema,
  message: z.string(),
});
export type PrecedentSuggestion = z.output<typeof precedentSuggestionSchema>;

export const triagePrecedentMatchSchema = z.object({
  finding_id: z.string(),
  title: z.string(),
  status: precedentStatusSchema,
  severity: z.enum(SEVERITIES),
  repo: z.string().nullable(),
  path: z.string().nullable(),
  similarity_score: z.int().min(0).max(100),
  matched_signals: z.array(precedentMatchSignalSchema),
  rationale: z.string().nullable(),
  decided_at: z.string().nullable(),
});
export type TriagePrecedentMatch = z.output<typeof triagePrecedentMatchSchema>;

export const matchTriagePrecedentsResultSchema = z.object({
  precedents: z.array(triagePrecedentMatchSchema),
  suggestion: precedentSuggestionSchema.nullable(),
  advisory_note: z.string(),
});
export type MatchTriagePrecedentsResult = z.output<typeof matchTriagePrecedentsResultSchema>;

export const compensatingControlDriftResultSchema = z.object({
  drifted: z.boolean(),
  severity: driftSeveritySchema,
  drift_signals: z.array(z.string()),
  recommendation: z.string(),
});
export type CompensatingControlDriftResult = z.output<typeof compensatingControlDriftResultSchema>;

export interface TriagePrecedentTarget {
  readonly finding_id?: string | null | undefined;
  readonly rule_id: string;
  readonly repo?: string | null | undefined;
  readonly asset_key?: string | null | undefined;
  readonly path?: string | null | undefined;
  readonly title: string;
  readonly anchor?: string | null | undefined;
  readonly snippet?: string | null | undefined;
}

export interface TriagePrecedentCandidate {
  readonly finding_id: string;
  readonly status: string;
  readonly severity: Severity;
  readonly rule_id: string;
  readonly repo?: string | null | undefined;
  readonly asset_key?: string | null | undefined;
  readonly path?: string | null | undefined;
  readonly title: string;
  readonly anchor?: string | null | undefined;
  readonly snippet?: string | null | undefined;
  readonly rationale?: string | null | undefined;
  readonly decided_at?: Date | string | null | undefined;
}

export interface MatchTriagePrecedentsOptions {
  readonly minScore?: number | undefined;
  readonly limit?: number | undefined;
}

export interface CompensatingControlReferences {
  readonly paths: readonly string[];
  readonly filenames: readonly string[];
  readonly headers: readonly string[];
  readonly controls: readonly string[];
  readonly identifiers: readonly string[];
}

export interface CompensatingControlExceptionInput {
  readonly exception_id?: string | null | undefined;
  readonly finding_id: string;
  readonly severity: Severity;
  readonly current_finding_severity?: Severity | null | undefined;
  readonly repo?: string | null | undefined;
  readonly asset_key?: string | null | undefined;
  readonly compensating_controls: string | null;
  readonly decided_at: Date | string | null;
  readonly expires_at?: Date | string | null | undefined;
}

export interface CompensatingControlDriftSignal {
  readonly kind?: 'finding' | 'severity_change' | 'config_change' | 'observation' | undefined;
  readonly finding_id?: string | null | undefined;
  readonly rule_id?: string | null | undefined;
  readonly title?: string | null | undefined;
  readonly severity?: Severity | null | undefined;
  readonly previous_severity?: Severity | null | undefined;
  readonly status?: string | null | undefined;
  readonly repo?: string | null | undefined;
  readonly asset_key?: string | null | undefined;
  readonly path?: string | null | undefined;
  readonly paths?: readonly string[] | undefined;
  readonly detail?: string | null | undefined;
  readonly observed_at: Date | string;
}

const PRECEDENT_STATUS_SET: ReadonlySet<string> = new Set(PRECEDENT_STATUSES);

const STOPWORDS: ReadonlySet<string> = new Set([
  'a',
  'an',
  'and',
  'are',
  'as',
  'at',
  'be',
  'by',
  'for',
  'from',
  'has',
  'have',
  'had',
  'in',
  'into',
  'is',
  'it',
  'its',
  'no',
  'not',
  'of',
  'on',
  'or',
  'that',
  'the',
  'this',
  'to',
  'was',
  'were',
  'with',
]);

const MONOREPO_ROOT_DIRS: ReadonlySet<string> = new Set([
  'apps',
  'packages',
  'services',
  'libs',
  'modules',
  'workspaces',
  'crates',
]);

const ADVISORY_ID_PATTERN = /^(?:cve|ghsa|osv|rustsec|pysec|go)-[a-z0-9-]+$/i;

const KNOWN_CODE_CONFIG_EXTENSIONS: ReadonlySet<string> = new Set([
  'ts',
  'tsx',
  'js',
  'jsx',
  'mjs',
  'cjs',
  'py',
  'go',
  'rs',
  'java',
  'kt',
  'rb',
  'php',
  'cs',
  'c',
  'cpp',
  'h',
  'sql',
  'conf',
  'cfg',
  'ini',
  'yaml',
  'yml',
  'json',
  'toml',
  'tf',
  'tfvars',
  'hcl',
  'xml',
  'env',
  'sh',
  'bash',
  'zsh',
  'rego',
  'vcl',
  'htaccess',
  'nginx',
  'caddy',
  'properties',
  'policy',
]);

const KNOWN_PATH_ROOTS: ReadonlySet<string> = new Set([
  'src',
  'app',
  'apps',
  'packages',
  'services',
  'libs',
  'modules',
  'infra',
  'nginx',
  'envoy',
  'haproxy',
  'caddy',
  'traefik',
  'k8s',
  'kubernetes',
  'helm',
  'charts',
  'terraform',
  'policies',
  'config',
  'configs',
  'middleware',
  'routes',
  'db',
  'migrations',
  'supabase',
  'scripts',
  'docker',
  'deploy',
  'security',
  '.github',
]);

const KNOWN_EXTENSIONLESS_FILENAMES: ReadonlySet<string> = new Set([
  'caddyfile',
  'dockerfile',
  'containerfile',
  'makefile',
  'procfile',
  'jenkinsfile',
  'vagrantfile',
]);

const KNOWN_SECURITY_HEADERS: readonly string[] = [
  'strict-transport-security',
  'content-security-policy',
  'content-security-policy-report-only',
  'x-frame-options',
  'x-content-type-options',
  'x-xss-protection',
  'x-forwarded-for',
  'x-forwarded-proto',
  'x-real-ip',
  'x-cf-access-jwt-assertion',
  'x-api-key',
  'referrer-policy',
  'permissions-policy',
  'cross-origin-opener-policy',
  'cross-origin-embedder-policy',
  'cross-origin-resource-policy',
  'access-control-allow-origin',
  'access-control-allow-credentials',
  'set-cookie',
  'www-authenticate',
];

const CONTROL_PHRASES: readonly string[] = [
  'cloudflare access',
  'cloudflare waf',
  'aws waf',
  'google iap',
  'oauth2 proxy',
  'zero trust',
  'row level security',
  'rate limit',
  'rate limiting',
  'ip allowlist',
  'ip whitelist',
  'network policy',
  'network segmentation',
  'private vpc',
  'feature flag',
  'mutual tls',
  'client certificate',
  'security group',
  'content security policy',
  'prepared statement',
  'parameterized query',
  'input validation',
  'output encoding',
  'csrf protection',
  'token rotation',
  'secret rotation',
  'least privilege',
  'read only',
  'egress filter',
  'egress proxy',
  'ssrf guard',
  'cors allowlist',
  'jwt verification',
  'session timeout',
  'access gateway',
  'forward auth',
];

const CONTROL_KEYWORDS: ReadonlySet<string> = new Set([
  'waf',
  'rls',
  'mtls',
  'tls',
  'ssl',
  'hsts',
  'csp',
  'cors',
  'csrf',
  'ssrf',
  'rbac',
  'abac',
  'iam',
  'oidc',
  'sso',
  'mfa',
  'jwt',
  'oauth',
  'webauthn',
  'passkey',
  'nginx',
  'envoy',
  'haproxy',
  'caddy',
  'traefik',
  'cloudflare',
  'cloudfront',
  'tailscale',
  'pomerium',
  'authelia',
  'authentik',
  'istio',
  'cilium',
  'calico',
  'iptables',
  'firewall',
  'vpc',
  'vpn',
  'bastion',
  'proxy',
  'gateway',
  'middleware',
  'ratelimit',
  'throttle',
  'allowlist',
  'denylist',
  'auth',
  'authn',
  'authz',
  'encryption',
  'kms',
  'vault',
  'hsm',
  'helmet',
  'seccomp',
  'apparmor',
  'selinux',
  'networkpolicy',
  'ingress',
  'egress',
  'sandbox',
]);

const INACTIVE_DRIFT_FINDING_STATUSES: ReadonlySet<string> = new Set([
  'false_positive',
  'fixed',
  'retired',
]);

const MAX_CONTROLS_SCAN_CHARS = 4000;
const MAX_DRIFT_SIGNALS = 10;

function sanitizeAsciiSnippet(raw: string, maxLen = 220): string {
  const cleaned = raw
    .replace(/[^\x20-\x7e]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (cleaned.length <= maxLen) return cleaned;
  return `${cleaned.slice(0, maxLen - 3)}...`;
}

function normalizeRuleId(ruleId: string): string {
  return ruleId.trim().toLowerCase();
}

function parseRuleParts(ruleId: string): { engine: string | null; body: string } {
  const normalized = normalizeRuleId(ruleId);
  const colonIdx = normalized.indexOf(':');
  if (colonIdx > 0 && colonIdx < normalized.length - 1) {
    return {
      engine: normalized.slice(0, colonIdx),
      body: normalized.slice(colonIdx + 1),
    };
  }
  return { engine: null, body: normalized };
}

function extractBodyFamilySegments(
  body: string
): { mode: 'hierarchy' | 'flat'; segments: string[]; parent: string | null } | null {
  if (!body || ADVISORY_ID_PATTERN.test(body)) return null;
  if (body.includes('.') || body.includes('/')) {
    const segments = body.split(/[./]+/).filter((seg) => seg.length > 0);
    if (segments.length < 2) return null;
    const parent = segments.slice(0, -1).join('.');
    if (parent.length < 3) return null;
    return { mode: 'hierarchy', segments, parent };
  }
  if (body.includes('_') || body.includes('-')) {
    const segments = body.split(/[-_]+/).filter((seg) => seg.length > 0);
    if (segments.length < 2) return null;
    const parent = segments.slice(0, -1).join('-');
    if (parent.length < 3) return null;
    return { mode: 'flat', segments, parent };
  }
  return null;
}

/**
 * Extracts a lowercase rule-family prefix suitable for SQL `starts_with(lower(rule_id), prefix)`
 * candidate pre-filtering. Returns null for advisory IDs (CVE/GHSA/OSV) or ungrouped rules.
 */
export function extractRuleFamilySqlPrefix(ruleId: string): string | null {
  const { engine, body } = parseRuleParts(ruleId);
  if (!body || ADVISORY_ID_PATTERN.test(body)) return null;
  const prefix = engine ? `${engine}:` : '';

  if (body.includes('.') || body.includes('/')) {
    const firstSep = body.search(/[./]/);
    const lastSep = Math.max(body.lastIndexOf('.'), body.lastIndexOf('/'));
    if (lastSep <= 0) return null;
    // Use the leading parent segment when there are 3+ segments so sibling sub-families are fetched.
    const parent = body.slice(0, lastSep);
    const rootSeg = firstSep > 0 ? body.slice(0, firstSep) : parent;
    const candidate = parent.includes('.') || parent.includes('/') ? rootSeg : parent;
    if (candidate.length < 3) return null;
    return `${prefix}${candidate}`;
  }

  const lastFlatSep = Math.max(body.lastIndexOf('-'), body.lastIndexOf('_'));
  if (lastFlatSep > 0) {
    const parent = body.slice(0, lastFlatSep);
    if (parent.length < 3) return null;
    return `${prefix}${parent}`;
  }

  return null;
}

/** Returns true when two distinct rule IDs belong to the same non-advisory rule family. */
export function sameRuleFamily(ruleA: string, ruleB: string): boolean {
  const normA = normalizeRuleId(ruleA);
  const normB = normalizeRuleId(ruleB);
  if (!normA || !normB || normA === normB) return false;

  const a = parseRuleParts(normA);
  const b = parseRuleParts(normB);
  if (a.engine !== b.engine) return false;
  if (ADVISORY_ID_PATTERN.test(a.body) || ADVISORY_ID_PATTERN.test(b.body)) return false;

  // Parent/child hierarchy check (e.g. `opengrep:sql-injection` vs `opengrep:sql-injection.raw`).
  if (
    (a.body.length >= 3 && (b.body.startsWith(`${a.body}.`) || b.body.startsWith(`${a.body}/`))) ||
    (b.body.length >= 3 && (a.body.startsWith(`${b.body}.`) || a.body.startsWith(`${b.body}/`)))
  ) {
    return true;
  }

  const famA = extractBodyFamilySegments(a.body);
  const famB = extractBodyFamilySegments(b.body);
  if (famA === null || famB === null) return false;
  if (famA.mode !== famB.mode) return false;
  if (famA.parent === null || famB.parent === null) return false;

  if (famA.parent === famB.parent) return true;

  if (famA.mode === 'hierarchy') {
    const sepA = `${famA.parent}.`;
    const sepB = `${famB.parent}.`;
    if (famB.parent.startsWith(sepA) || famA.parent.startsWith(sepB)) return true;
    // Share at least 2 leading hierarchical segments (e.g. javascript.express.security.xss vs
    // javascript.express.audit.csrf).
    let shared = 0;
    const minLen = Math.min(famA.segments.length - 1, famB.segments.length - 1);
    for (let i = 0; i < minLen; i += 1) {
      if (famA.segments[i] === famB.segments[i]) shared += 1;
      else break;
    }
    return shared >= 2;
  }

  const flatSepA = `${famA.parent}-`;
  const flatSepB = `${famB.parent}-`;
  return famB.parent.startsWith(flatSepA) || famA.parent.startsWith(flatSepB);
}

/** Extracts canonical lowercase `owner/repo` from an explicit repo name or asset key. */
export function normalizeTriageRepo(repo?: string | null, assetKey?: string | null): string | null {
  if (typeof repo === 'string') {
    const trimmed = repo.trim();
    if (trimmed.length > 0) {
      const stripped = trimmed.toLowerCase().startsWith('repo:') ? trimmed.slice(5) : trimmed;
      return stripped.toLowerCase();
    }
  }
  if (typeof assetKey === 'string') {
    const trimmed = assetKey.trim();
    if (trimmed.toLowerCase().startsWith('repo:') && trimmed.length > 5) {
      return trimmed.slice(5).toLowerCase();
    }
    const pullMatch = /^pull:([^#]+)#[0-9]+$/i.exec(trimmed);
    if (pullMatch?.[1]) {
      return pullMatch[1].toLowerCase();
    }
  }
  return null;
}

export function normalizeTriageAssetIdentity(
  repo?: string | null,
  assetKey?: string | null
): { kind: 'repo' | 'asset'; value: string } | null {
  const normalizedRepo = normalizeTriageRepo(repo, assetKey);
  if (normalizedRepo !== null) {
    return { kind: 'repo', value: normalizedRepo };
  }
  if (typeof assetKey === 'string') {
    const trimmed = assetKey.trim().toLowerCase();
    if (trimmed.length > 0) {
      return { kind: 'asset', value: trimmed };
    }
  }
  return null;
}

/** Normalizes a repository-relative file path to lowercase POSIX form with no leading `./` or `/`. */
export function normalizeTriagePath(rawPath?: string | null): string | null {
  if (typeof rawPath !== 'string') return null;
  let value = rawPath.trim().replaceAll('\\', '/');
  while (value.startsWith('./') || value.startsWith('/')) {
    value = value.startsWith('./') ? value.slice(2) : value.slice(1);
  }
  value = value.replace(/\/{2,}/g, '/').replace(/\/+$/, '');
  if (value.length === 0) return null;
  return value.toLowerCase();
}

function directoryOf(normalizedPath: string): string {
  const idx = normalizedPath.lastIndexOf('/');
  return idx > 0 ? normalizedPath.slice(0, idx) : '';
}

function basenameOf(normalizedPath: string): string {
  const idx = normalizedPath.lastIndexOf('/');
  return idx >= 0 ? normalizedPath.slice(idx + 1) : normalizedPath;
}

function topLevelModuleOf(normalizedPath: string): string | null {
  const segments = normalizedPath.split('/').filter((s) => s.length > 0);
  if (segments.length <= 1) return null;
  const first = segments[0];
  const second = segments[1];
  if (first === undefined) return null;
  if (MONOREPO_ROOT_DIRS.has(first) && second !== undefined && segments.length >= 3) {
    return `${first}/${second}`;
  }
  return first;
}

function normalizedDirPattern(dir: string): string {
  if (!dir) return '';
  return dir
    .split('/')
    .map((seg) => {
      if (/^v[0-9]+(?:\.[0-9]+)*$/.test(seg)) return '<ver>';
      if (/^[0-9]+$/.test(seg)) return '<num>';
      if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(seg)) {
        return '<uuid>';
      }
      return seg;
    })
    .join('/');
}

function globMatchesPath(pattern: string, targetPath: string): boolean {
  if (!pattern.includes('*')) return false;
  // Convert simple POSIX glob (`**`, `*`) into a linear anchored matcher without nested quantifiers.
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&');
  const regexBody = escaped.replaceAll('\\*\\*', '.*').replaceAll('\\*', '[^/]*');
  try {
    return new RegExp(`^${regexBody}$`).test(targetPath);
  } catch {
    return false;
  }
}

function scorePathMatch(
  targetPath: string | null,
  candidatePath: string | null
): { score: number; signal: PrecedentMatchSignal | null } {
  if (targetPath === null || candidatePath === null) return { score: 0, signal: null };
  if (targetPath === candidatePath) return { score: 20, signal: 'same_path' };

  if (globMatchesPath(candidatePath, targetPath) || globMatchesPath(targetPath, candidatePath)) {
    return { score: 20, signal: 'same_path_pattern' };
  }

  const targetDir = directoryOf(targetPath);
  const candidateDir = directoryOf(candidatePath);
  if (targetDir !== '' && targetDir === candidateDir) {
    return { score: 20, signal: 'same_directory' };
  }

  if (targetDir !== '' && candidateDir !== '') {
    const targetPattern = normalizedDirPattern(targetDir);
    const candidatePattern = normalizedDirPattern(candidateDir);
    if (targetPattern === candidatePattern && targetPattern.includes('<')) {
      return { score: 20, signal: 'same_path_pattern' };
    }
  }

  const targetMod = topLevelModuleOf(targetPath);
  const candidateMod = topLevelModuleOf(candidatePath);
  if (targetMod !== null && targetMod === candidateMod) {
    return { score: 10, signal: 'same_top_level_module' };
  }

  return { score: 0, signal: null };
}

/** Extracts normalized lowercase non-stopword tokens for deterministic Jaccard comparison. */
export function extractTriageTokens(parts: readonly (string | null | undefined)[]): Set<string> {
  const tokens = new Set<string>();
  for (const part of parts) {
    if (typeof part !== 'string' || part.length === 0) continue;
    const matches = part.toLowerCase().match(/[a-z0-9]{2,}/g);
    if (!matches) continue;
    for (const token of matches) {
      if (STOPWORDS.has(token)) continue;
      if (/^[0-9]+$/.test(token)) continue;
      tokens.add(token);
    }
  }
  return tokens;
}

function scoreTokenJaccard(a: ReadonlySet<string>, b: ReadonlySet<string>): number {
  if (a.size === 0 || b.size === 0) return 0;
  let intersection = 0;
  for (const token of a) {
    if (b.has(token)) intersection += 1;
  }
  if (intersection === 0) return 0;
  const union = a.size + b.size - intersection;
  return Math.round((intersection / union) * 15);
}

function toTimestampMs(value: Date | string | null | undefined): number | null {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) {
    const ms = value.getTime();
    return Number.isNaN(ms) ? null : ms;
  }
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? null : parsed;
}

function toIsoOrNull(value: Date | string | null | undefined): string | null {
  const ms = toTimestampMs(value);
  return ms === null ? null : new Date(ms).toISOString();
}

function isPrecedentStatus(status: string): status is PrecedentStatus {
  return PRECEDENT_STATUS_SET.has(status);
}

interface ScoredPrecedent {
  readonly match: TriagePrecedentMatch;
  readonly decidedAtMs: number;
  readonly hasExactOrFamilyRule: boolean;
  readonly hasSameRepoOrAsset: boolean;
  readonly hasExactRule: boolean;
}

/**
 * Pure deterministic weighted similarity scorer (0..100) comparing an active finding against
 * historical human-decided findings (`false_positive`, `accepted_risk`, `fixed`).
 *
 * Weights:
 * - Exact `rule_id`: +45, or same rule prefix/family: +20
 * - Same repository or asset: +20
 * - Normalized file path/directory/pattern: +20, or same top-level module: +10
 * - Title + anchor/snippet token Jaccard overlap: up to +15
 */
export function matchTriagePrecedents(
  target: TriagePrecedentTarget,
  candidates: readonly TriagePrecedentCandidate[],
  options: MatchTriagePrecedentsOptions = {}
): MatchTriagePrecedentsResult {
  const minScore = Math.max(0, Math.min(100, options.minScore ?? DEFAULT_PRECEDENT_MIN_SCORE));
  const limit = Math.max(0, Math.floor(options.limit ?? DEFAULT_PRECEDENT_LIMIT));

  const targetRule = normalizeRuleId(target.rule_id);
  const targetIdentity = normalizeTriageAssetIdentity(target.repo, target.asset_key);
  const targetPath = normalizeTriagePath(target.path);
  const targetTokens = extractTriageTokens([target.title, target.anchor, target.snippet]);

  const scored: ScoredPrecedent[] = [];

  for (const candidate of candidates) {
    if (!isPrecedentStatus(candidate.status)) continue;
    if (
      target.finding_id !== undefined &&
      target.finding_id !== null &&
      candidate.finding_id === target.finding_id
    ) {
      continue;
    }

    const signals: PrecedentMatchSignal[] = [];
    let score = 0;

    // 1. Rule similarity (+45 exact, +20 same prefix/family).
    const candidateRule = normalizeRuleId(candidate.rule_id);
    let hasExactRule = false;
    let hasExactOrFamilyRule = false;
    if (targetRule.length > 0 && candidateRule === targetRule) {
      score += 45;
      signals.push('exact_rule_id');
      hasExactRule = true;
      hasExactOrFamilyRule = true;
    } else if (sameRuleFamily(targetRule, candidateRule)) {
      score += 20;
      signals.push('same_rule_family');
      hasExactOrFamilyRule = true;
    }

    // 2. Repository / asset match (+20).
    const candidateIdentity = normalizeTriageAssetIdentity(candidate.repo, candidate.asset_key);
    let hasSameRepoOrAsset = false;
    if (
      targetIdentity !== null &&
      candidateIdentity !== null &&
      targetIdentity.kind === candidateIdentity.kind &&
      targetIdentity.value === candidateIdentity.value
    ) {
      score += 20;
      signals.push(targetIdentity.kind === 'repo' ? 'same_repo' : 'same_asset');
      hasSameRepoOrAsset = true;
    }

    // 3. Normalized directory / path-pattern / top-level module (+20 / +10).
    const candidatePath = normalizeTriagePath(candidate.path);
    const pathResult = scorePathMatch(targetPath, candidatePath);
    if (pathResult.score > 0 && pathResult.signal !== null) {
      score += pathResult.score;
      signals.push(pathResult.signal);
    }

    // 4. Title + anchor/snippet token Jaccard overlap (0..15).
    const candidateTokens = extractTriageTokens([
      candidate.title,
      candidate.anchor,
      candidate.snippet,
    ]);
    const tokenScore = scoreTokenJaccard(targetTokens, candidateTokens);
    if (tokenScore > 0) {
      score += tokenScore;
      signals.push('token_overlap');
    }

    const boundedScore = Math.min(100, Math.max(0, score));
    if (boundedScore < minScore) continue;

    const decidedIso = toIsoOrNull(candidate.decided_at);
    const decidedMs = toTimestampMs(candidate.decided_at) ?? Number.NEGATIVE_INFINITY;
    const trimmedRationale =
      typeof candidate.rationale === 'string' && candidate.rationale.trim().length > 0
        ? candidate.rationale.trim()
        : null;

    scored.push({
      match: {
        finding_id: candidate.finding_id,
        title: candidate.title,
        status: candidate.status,
        severity: candidate.severity,
        repo:
          candidateIdentity?.kind === 'repo'
            ? candidateIdentity.value
            : (candidate.repo?.trim() ?? null),
        path: candidatePath,
        similarity_score: boundedScore,
        matched_signals: signals,
        rationale: trimmedRationale,
        decided_at: decidedIso,
      },
      decidedAtMs: decidedMs,
      hasExactOrFamilyRule,
      hasSameRepoOrAsset,
      hasExactRule,
    });
  }

  scored.sort((a, b) => {
    if (b.match.similarity_score !== a.match.similarity_score) {
      return b.match.similarity_score - a.match.similarity_score;
    }
    if (b.decidedAtMs !== a.decidedAtMs) {
      return b.decidedAtMs - a.decidedAtMs;
    }
    return a.match.finding_id < b.match.finding_id
      ? -1
      : a.match.finding_id > b.match.finding_id
        ? 1
        : 0;
  });

  // Evaluate advisory suggestions across qualifying high-similarity matches before page slicing.
  const highFpSameScope = scored.filter(
    (entry) =>
      entry.match.status === 'false_positive' &&
      entry.match.similarity_score >= HIGH_SIMILARITY_THRESHOLD &&
      entry.hasExactOrFamilyRule &&
      (targetIdentity !== null ? entry.hasSameRepoOrAsset : entry.hasExactRule)
  );

  let suggestion: PrecedentSuggestion | null = null;
  const top = scored[0]?.match;

  if (highFpSameScope.length >= SUPPRESSION_PROMOTION_MIN_FP_COUNT) {
    suggestion = {
      kind: 'promote_suppression_rule',
      message: `${String(highFpSameScope.length)} similar findings were marked false positive; consider creating a scoped workspace suppression rule.`,
    };
  } else if (top !== undefined && top.similarity_score >= HIGH_SIMILARITY_THRESHOLD) {
    if (top.status === 'fixed') {
      suggestion = {
        kind: 'likely_real_regression',
        message:
          'A highly similar finding was previously confirmed and fixed; prioritize verification.',
      };
    } else if (top.status === 'accepted_risk') {
      suggestion = {
        kind: 'prior_risk_acceptance',
        message: 'A similar finding has an existing or prior formal risk exception.',
      };
    }
  }

  return {
    precedents: scored.slice(0, limit).map((entry) => entry.match),
    suggestion,
    advisory_note: TRIAGE_MEMORY_ADVISORY_NOTE,
  };
}

// ---------------------------------------------------------------------------
// Compensating-control reference extraction and drift detection
// ---------------------------------------------------------------------------

function tokenizeWords(text: string): string[] {
  const matches = text.toLowerCase().match(/[a-z0-9]+/g);
  return matches ?? [];
}

function containsTokenSequence(haystack: readonly string[], needle: readonly string[]): boolean {
  if (needle.length === 0 || needle.length > haystack.length) return false;
  const first = needle[0];
  for (let i = 0; i <= haystack.length - needle.length; i += 1) {
    if (haystack[i] !== first) continue;
    let matched = true;
    for (let j = 1; j < needle.length; j += 1) {
      if (haystack[i + j] !== needle[j]) {
        matched = false;
        break;
      }
    }
    if (matched) return true;
  }
  return false;
}

function fileExtensionOf(name: string): string | null {
  const dot = name.lastIndexOf('.');
  if (dot <= 0 || dot === name.length - 1) return null;
  return name.slice(dot + 1).toLowerCase();
}

function looksLikePathToken(raw: string): boolean {
  const normalized = normalizeTriagePath(raw);
  if (normalized === null || !normalized.includes('/')) return false;
  const segments = normalized.split('/');
  if (segments.length < 2) return false;
  const first = segments[0] ?? '';
  const last = segments[segments.length - 1] ?? '';
  const ext = fileExtensionOf(last);
  if (ext !== null && KNOWN_CODE_CONFIG_EXTENSIONS.has(ext)) return true;
  if (KNOWN_EXTENSIONLESS_FILENAMES.has(last)) return true;
  if (segments.length >= 3 && /^[a-z0-9._-]+$/.test(first)) return true;
  if (KNOWN_PATH_ROOTS.has(first)) return true;
  return false;
}

/**
 * Extracts referenced paths, filenames, HTTP security headers, compensating-control keywords,
 * and config/middleware identifiers from free-text `compensating_controls`.
 */
export function extractCompensatingControlReferences(
  controlsText: string | null | undefined
): CompensatingControlReferences {
  if (typeof controlsText !== 'string' || controlsText.trim().length === 0) {
    return {
      paths: [],
      filenames: [],
      headers: [],
      controls: [],
      identifiers: [],
    };
  }

  const bounded = controlsText.slice(0, MAX_CONTROLS_SCAN_CHARS);
  // Strip explicit URLs before scanning for repository-relative paths so host/paths do not collide.
  const withoutUrls = bounded.replace(/https?:\/\/[^\s"'`<>)]+/gi, ' ');

  const paths = new Set<string>();
  const filenames = new Set<string>();
  const headers = new Set<string>();
  const controls = new Set<string>();
  const identifiers = new Set<string>();

  // 1. Extract slash-delimited file/directory paths (e.g. nginx/tls.conf, src/middleware/auth.ts).
  for (const match of withoutUrls.matchAll(
    /(?:^|[\s(`'"[,;=])((?:\.?\/)?[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)+)/g
  )) {
    const raw = match[1];
    if (!raw) continue;
    const stripped = raw.replace(/[.,:;!?)'"\]]+$/, '');
    if (!looksLikePathToken(stripped)) continue;
    const normalized = normalizeTriagePath(stripped);
    if (normalized === null) continue;
    paths.add(normalized);
    const base = basenameOf(normalized);
    const ext = fileExtensionOf(base);
    if (
      (ext !== null && KNOWN_CODE_CONFIG_EXTENSIONS.has(ext)) ||
      KNOWN_EXTENSIONLESS_FILENAMES.has(base)
    ) {
      filenames.add(base);
    }
  }

  // 2. Extract standalone config/code filenames (e.g. tls.conf, auth.ts, Caddyfile).
  for (const match of withoutUrls.matchAll(
    /(?:^|[\s(`'"[,;=])([A-Za-z0-9._-]+\.[A-Za-z0-9]{1,10})(?=$|[\s)`'",;!?\]])/g
  )) {
    const raw = match[1];
    if (!raw || raw.includes('/')) continue;
    const lower = raw.toLowerCase();
    const ext = fileExtensionOf(lower);
    if (ext !== null && KNOWN_CODE_CONFIG_EXTENSIONS.has(ext)) {
      filenames.add(lower);
    }
  }
  const wordTokens = tokenizeWords(bounded);
  for (const token of wordTokens) {
    if (KNOWN_EXTENSIONLESS_FILENAMES.has(token)) {
      filenames.add(token);
    }
  }

  // 3. Extract security HTTP headers (explicit X-* headers and canonical security headers).
  for (const header of KNOWN_SECURITY_HEADERS) {
    if (containsTokenSequence(wordTokens, tokenizeWords(header))) {
      headers.add(header);
    }
  }
  for (const match of withoutUrls.matchAll(/\b(X-[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+)\b/gi)) {
    const hdr = match[1]?.toLowerCase();
    if (hdr && hdr.length >= 5 && hdr.length <= 64) {
      headers.add(hdr);
    }
  }

  // 4. Extract compensating-control phrases and curated security keywords.
  for (const phrase of CONTROL_PHRASES) {
    if (containsTokenSequence(wordTokens, tokenizeWords(phrase))) {
      controls.add(phrase);
    }
  }
  const hasSpecificCloudflare = controls.has('cloudflare access') || controls.has('cloudflare waf');
  for (const token of wordTokens) {
    if (token === 'cloudflare' && hasSpecificCloudflare) continue;
    if (CONTROL_KEYWORDS.has(token)) {
      controls.add(token);
    }
  }

  // 5. Extract explicit config/middleware/module identifiers:
  //    - Backtick-quoted identifiers (e.g. `requireAuth`, `TLS_MIN_VERSION`)
  //    - UPPER_SNAKE_CASE config vars (e.g. ENABLE_WAF, AUTH_STRICT_MODE)
  //    - camelCase / PascalCase code symbols (e.g. authMiddleware, CloudflareAccessGuard)
  for (const match of withoutUrls.matchAll(/`([A-Za-z_][A-Za-z0-9_.-]{2,63})`/g)) {
    const raw = match[1];
    if (!raw) continue;
    const lower = raw.toLowerCase();
    if (!paths.has(lower) && !filenames.has(lower) && !headers.has(lower)) {
      identifiers.add(lower);
    }
  }
  for (const match of withoutUrls.matchAll(/\b([A-Z][A-Z0-9]{1,20}(?:_[A-Z0-9]{2,20})+)\b/g)) {
    const raw = match[1];
    if (raw && raw.length >= 5) {
      identifiers.add(raw.toLowerCase());
    }
  }
  for (const match of withoutUrls.matchAll(/\b([a-z][a-z0-9]{1,24}[A-Z][A-Za-z0-9]{1,32})\b/g)) {
    const raw = match[1];
    if (raw && raw.length >= 5) {
      identifiers.add(raw.toLowerCase());
    }
  }
  for (const match of withoutUrls.matchAll(
    /\b([A-Z][a-z0-9]{1,24}[A-Z][a-z0-9][A-Za-z0-9]{1,32})\b/g
  )) {
    const raw = match[1];
    if (raw && raw.length >= 6) {
      identifiers.add(raw.toLowerCase());
    }
  }

  return {
    paths: [...paths].sort(),
    filenames: [...filenames].sort(),
    headers: [...headers].sort(),
    controls: [...controls].sort(),
    identifiers: [...identifiers].sort(),
  };
}

function severityRank(severity: Severity | null | undefined): number {
  if (severity === null || severity === undefined) return -1;
  return SEVERITIES.indexOf(severity);
}

function pathMatchesReference(
  signalPath: string,
  refPaths: readonly string[],
  refFilenames: readonly string[]
): string | null {
  for (const refPath of refPaths) {
    if (signalPath === refPath) return refPath;
    if (signalPath.endsWith(`/${refPath}`) || refPath.endsWith(`/${signalPath}`)) {
      return refPath;
    }
    // Referenced directory prefix (e.g. `src/middleware` matching `src/middleware/auth.ts`).
    if (signalPath.startsWith(`${refPath}/`)) {
      return refPath;
    }
  }
  const base = basenameOf(signalPath);
  for (const refFile of refFilenames) {
    if (base === refFile) return refFile;
  }
  return null;
}

function textMentionsPath(text: string, refPaths: readonly string[]): string | null {
  const lower = text.toLowerCase().replaceAll('\\', '/');
  for (const refPath of refPaths) {
    const idx = lower.indexOf(refPath);
    if (idx < 0) continue;
    const before = idx === 0 ? ' ' : (lower[idx - 1] ?? ' ');
    const after = idx + refPath.length >= lower.length ? ' ' : (lower[idx + refPath.length] ?? ' ');
    if (!/[a-z0-9_-]/.test(before) && !/[a-z0-9_-]/.test(after)) {
      return refPath;
    }
  }
  return null;
}

/**
 * Evaluates whether an approved formal risk exception's compensating controls may have drifted
 * based on post-approval findings, severity escalations, or config/path observations on the
 * same asset/repo.
 */
export function evaluateCompensatingControlDrift(
  exception: CompensatingControlExceptionInput,
  signals: readonly CompensatingControlDriftSignal[]
): CompensatingControlDriftResult {
  const driftSignals: string[] = [];
  const seenSignals = new Set<string>();
  const state: { maxSeverity: DriftSeverity } = { maxSeverity: 'none' };

  const recordDrift = (level: 'high' | 'medium', message: string): void => {
    const sanitized = sanitizeAsciiSnippet(message);
    if (!sanitized || seenSignals.has(sanitized)) return;
    seenSignals.add(sanitized);
    if (driftSignals.length < MAX_DRIFT_SIGNALS) {
      driftSignals.push(sanitized);
    }
    if (level === 'high' || state.maxSeverity === 'none') {
      state.maxSeverity = level;
    }
  };

  // 1. Check direct severity escalation on the excepted finding itself.
  if (
    exception.current_finding_severity !== undefined &&
    exception.current_finding_severity !== null &&
    severityRank(exception.current_finding_severity) > severityRank(exception.severity)
  ) {
    recordDrift(
      'high',
      `Finding severity escalated from ${exception.severity} to ${exception.current_finding_severity} after exception approval.`
    );
  }

  const decidedAtMs = toTimestampMs(exception.decided_at);
  const exceptionIdentity = normalizeTriageAssetIdentity(exception.repo, exception.asset_key);
  const refs = extractCompensatingControlReferences(exception.compensating_controls);
  const hasControlRefs =
    refs.paths.length > 0 ||
    refs.filenames.length > 0 ||
    refs.headers.length > 0 ||
    refs.controls.length > 0 ||
    refs.identifiers.length > 0;

  for (const signal of signals) {
    const observedMs = toTimestampMs(signal.observed_at);
    if (observedMs === null) continue;
    if (decidedAtMs !== null && observedMs <= decidedAtMs) continue;

    // Restrict comparison to the same repository/asset when both sides carry an identity.
    const signalIdentity = normalizeTriageAssetIdentity(signal.repo, signal.asset_key);
    if (
      exceptionIdentity !== null &&
      signalIdentity !== null &&
      (exceptionIdentity.kind !== signalIdentity.kind ||
        exceptionIdentity.value !== signalIdentity.value)
    ) {
      continue;
    }

    const kind = signal.kind ?? 'finding';

    // Explicit severity-change signal on the excepted finding.
    if (kind === 'severity_change' && signal.finding_id === exception.finding_id) {
      const prevRank = severityRank(signal.previous_severity ?? exception.severity);
      const nextRank = severityRank(signal.severity);
      if (nextRank > prevRank && signal.severity) {
        const fromSev = signal.previous_severity ?? exception.severity;
        recordDrift(
          'high',
          `Excepted finding severity increased from ${fromSev} to ${signal.severity} after approval.`
        );
      }
      continue;
    }

    // Do not self-trigger on the excepted finding itself for ordinary finding signals.
    if (signal.finding_id === exception.finding_id && kind === 'finding') {
      continue;
    }

    // Closed or dismissed findings do not indicate active compensating-control drift.
    if (
      kind === 'finding' &&
      typeof signal.status === 'string' &&
      INACTIVE_DRIFT_FINDING_STATUSES.has(signal.status.toLowerCase())
    ) {
      continue;
    }

    if (!hasControlRefs) continue;

    const signalPaths: string[] = [];
    const primaryPath = normalizeTriagePath(signal.path);
    if (primaryPath !== null) signalPaths.push(primaryPath);
    if (signal.paths) {
      for (const extra of signal.paths) {
        const norm = normalizeTriagePath(extra);
        if (norm !== null && !signalPaths.includes(norm)) {
          signalPaths.push(norm);
        }
      }
    }

    const combinedText = [signal.rule_id, signal.title, signal.detail]
      .filter((v): v is string => typeof v === 'string' && v.trim().length > 0)
      .join(' ');
    const combinedTokens = tokenizeWords(combinedText);
    const signalLabel = signal.rule_id
      ? `${signal.severity ?? 'active'} finding (${signal.rule_id})`
      : kind === 'config_change'
        ? 'post-approval configuration change'
        : 'post-approval observation';

    // 2. Direct path or filename overlap with compensating controls -> HIGH drift.
    let matchedPath: string | null = null;
    for (const sp of signalPaths) {
      matchedPath = pathMatchesReference(sp, refs.paths, refs.filenames);
      if (matchedPath !== null) break;
    }
    if (matchedPath === null && refs.paths.length > 0 && combinedText.length > 0) {
      matchedPath = textMentionsPath(combinedText, refs.paths);
    }
    if (matchedPath !== null) {
      recordDrift(
        'high',
        `Post-approval ${signalLabel} touches referenced compensating control path "${matchedPath}".`
      );
      continue;
    }

    // 3. Referenced security header or config/middleware identifier match.
    const highImpact = signal.severity === 'critical' || signal.severity === 'high';
    let matchedHeader: string | null = null;
    for (const header of refs.headers) {
      if (containsTokenSequence(combinedTokens, tokenizeWords(header))) {
        matchedHeader = header;
        break;
      }
    }
    if (matchedHeader !== null) {
      recordDrift(
        highImpact ? 'high' : 'medium',
        `Post-approval ${signalLabel} affects referenced security header "${matchedHeader}".`
      );
      continue;
    }

    let matchedIdentifier: string | null = null;
    for (const ident of refs.identifiers) {
      if (containsTokenSequence(combinedTokens, tokenizeWords(ident))) {
        matchedIdentifier = ident;
        break;
      }
    }
    if (matchedIdentifier !== null) {
      recordDrift(
        highImpact ? 'high' : 'medium',
        `Post-approval ${signalLabel} affects referenced control identifier "${matchedIdentifier}".`
      );
      continue;
    }

    // 4. Referenced compensating-control keyword/phrase match (whole-token boundary only).
    let matchedControl: string | null = null;
    for (const control of refs.controls) {
      if (containsTokenSequence(combinedTokens, tokenizeWords(control))) {
        matchedControl = control;
        break;
      }
    }
    if (matchedControl !== null) {
      recordDrift(
        highImpact ? 'high' : 'medium',
        `Post-approval ${signalLabel} impacts referenced compensating control "${matchedControl}".`
      );
    }
  }

  if (driftSignals.length === 0) {
    return {
      drifted: false,
      severity: 'none',
      drift_signals: [],
      recommendation: hasControlRefs
        ? 'No compensating-control drift detected from post-approval findings on this asset.'
        : 'No compensating-control drift detected; document specific control paths or mechanisms to enable path-level drift monitoring.',
    };
  }

  return {
    drifted: true,
    severity: state.maxSeverity,
    drift_signals: driftSignals,
    recommendation:
      state.maxSeverity === 'high'
        ? 'Compensating control assumptions may be invalidated by post-approval findings or severity escalation. Re-verify the control immediately and revoke or renew this exception if exposure increased.'
        : 'Post-approval findings overlap referenced compensating controls. Review the related findings to confirm the documented controls remain effective.',
  };
}
