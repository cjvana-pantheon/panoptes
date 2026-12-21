// 100% deterministic, zero-dependency, read-only remediation recipe and patch preview engine.
// Generates actionable upgrade commands, before/after configuration previews, shared-fix batch
// plans, and local verification steps across 10+ security domains without mutating repositories
// or making external network/LLM calls.

export const BREAKING_RISKS = [
  'safe_drop_in',
  'minor_upgrade',
  'requires_migration_testing',
] as const;
export type BreakingRisk = (typeof BREAKING_RISKS)[number];

export const REMEDIATION_CATEGORIES = [
  'dependency',
  'pqc_crypto',
  'github_actions',
  'kubernetes_container',
  'terraform_cloud',
  'postgres_rls',
  'agent_mcp',
  'secrets',
  'supply_chain',
  'host_hardening',
  'general',
] as const;
export type RemediationCategory = (typeof REMEDIATION_CATEGORIES)[number];

export const REMEDIATION_SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const;
export type RemediationSeverity = (typeof REMEDIATION_SEVERITIES)[number];

export interface RemediationFindingInput {
  readonly rule_id: string;
  readonly title?: string | null;
  readonly message?: string | null;
  readonly description?: string | null;
  readonly remediation?: string | null;
  readonly severity?: string | null;
  readonly engine?: string | null;
  readonly path?: string | null;
  readonly start_line?: number | null;
  readonly package?: string | null;
  readonly package_version?: string | null;
  readonly fixed_version?: string | null;
  readonly ecosystem?: string | null;
  readonly purl?: string | null;
  readonly cve?: string | null;
  readonly asset_key?: string | null;
  readonly tags?: readonly string[];
  readonly properties?: Readonly<Record<string, unknown>> | null;
}

export interface RemediationRecipe {
  readonly recipe_id: string;
  readonly category: RemediationCategory;
  readonly title: string;
  readonly breaking_risk: BreakingRisk;
  readonly auto_closable_after_fix: boolean;
  readonly closure_note: string;
  readonly steps: readonly string[];
  readonly commands: readonly string[];
  readonly patch_example: string | null;
  readonly verify_commands: readonly string[];
}

export interface BatchRemediationOccurrence {
  readonly rule_id: string;
  readonly severity: RemediationSeverity;
  readonly path: string;
  readonly start_line: number | null;
  readonly title: string;
  readonly package: string | null;
  readonly package_version: string | null;
  readonly fixed_version: string | null;
  readonly cve: string | null;
}

export interface BatchRemediationGroup {
  readonly group_key: string;
  readonly recipe: RemediationRecipe;
  readonly finding_count: number;
  readonly max_severity: RemediationSeverity;
  readonly severity_counts: Readonly<Record<RemediationSeverity, number>>;
  readonly rule_ids: readonly string[];
  readonly cves: readonly string[];
  readonly affected_paths: readonly string[];
  readonly occurrences: readonly BatchRemediationOccurrence[];
}

export interface BatchRemediationPlan {
  readonly advisory_only: true;
  readonly disclaimer: string;
  readonly total_findings: number;
  readonly group_count: number;
  readonly shared_fix_group_count: number;
  readonly affected_path_count: number;
  readonly severity_counts: Readonly<Record<RemediationSeverity, number>>;
  readonly breaking_risk_counts: Readonly<Record<BreakingRisk, number>>;
  readonly auto_closable_group_count: number;
  readonly manual_verification_group_count: number;
  readonly groups: readonly BatchRemediationGroup[];
}

export interface FormatRemediationMarkdownOptions {
  readonly sourceLabel?: string;
}

export const ADVISORY_ONLY_DISCLAIMER =
  'Read-only advisory preview. Panoptes does not modify repository files, lockfiles, or cloud state automatically; review every command and patch locally before committing.';

const SEVERITY_RANK: Readonly<Record<RemediationSeverity, number>> = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
});

const BREAKING_RISK_BADGE: Readonly<Record<BreakingRisk, string>> = Object.freeze({
  safe_drop_in: 'SAFE DROP-IN',
  minor_upgrade: 'MINOR UPGRADE',
  requires_migration_testing: 'REQUIRES MIGRATION TESTING',
});

const REDACTED = '[REDACTED]';

// Linear-time secret patterns matching Panoptes core sanitization rules.
const PREFIXED_SECRET_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,}|sk-(?:proj|ant|or-v1)-[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9]{24,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|(?:panoptes|pansl)_[A-Za-z0-9_-]{12,}|age-secret-key-1[a-z0-9]{20,})/g;

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*\b/g;
const URL_CREDS_RE = /([a-z][a-z0-9+.-]{0,15}:\/\/)([^/\s@:]+:[^/\s@]+)@/gi;
const BEARER_RE = /\bBearer[ \t]+[A-Za-z0-9._~+/=-]{12,}/gi;
const KV_SECRET_RE =
  /\b(password|passwd|passphrase|secret|client_secret|api_key|apikey|access_key|secret_key|private_key|auth_token|access_token|refresh_token|bearer_token|session_token|signing_key|database_url|connection_string|dsn)[ \t]*([:=])[ \t]*(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s,;}\]]+)/gi;

const SHELL_METACHAR_RE = /[\s"'`\\;$|&<>(){}[\]*?!#~^%=\r\n\0]/;
const FIXED_LIST_FORBIDDEN_RE = /[;"'`\\$|&<>(){}[\]*?!#~^%\r\n\0]/;

const NPM_PKG_RE = /^(?:@[a-z0-9][a-z0-9._-]{0,63}\/)?[a-z0-9][a-z0-9._-]{0,127}$/;
const PYPI_PKG_RE = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/;
const CARGO_PKG_RE = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const GO_MOD_RE = /^[a-z0-9][a-z0-9.-]{0,127}(?:\/[A-Za-z0-9._-]{1,128})+$/;
const MAVEN_PKG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}:[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const COMPOSER_PKG_RE = /^[a-z0-9][a-z0-9._-]{0,63}\/[a-z0-9][a-z0-9._-]{0,63}$/;
const GENERIC_PKG_RE = /^(?:@[a-z0-9][a-z0-9._-]{0,63}\/)?[A-Za-z0-9][A-Za-z0-9._:/-]{0,190}$/;

const SAFE_VERSION_RE =
  /^v?[0-9]{1,8}(?:\.[0-9]{1,8}){0,3}(?:-[A-Za-z0-9][A-Za-z0-9.-]{0,40})?(?:\+[A-Za-z0-9.-]{1,40})?$/;

const SAFE_LOCKFILE_PATH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,240}$/;

const CVE_OR_GHSA_RE =
  /\b(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d{4}|GO-\d{4}-\d{4})\b/i;

type SupportedPackageManager =
  | 'pnpm'
  | 'npm'
  | 'yarn'
  | 'pip'
  | 'cargo'
  | 'go'
  | 'bundler'
  | 'composer'
  | 'maven'
  | 'nuget'
  | 'unknown';

interface ResolvedDependencyInfo {
  readonly rawPackage: string | null;
  readonly safePackage: string | null;
  readonly packageUnsafe: boolean;
  readonly rawInstalledVersion: string | null;
  readonly safeInstalledVersion: string | null;
  readonly rawFixedVersion: string | null;
  readonly safeFixedVersion: string | null;
  readonly fixedVersionUnsafe: boolean;
  readonly manager: SupportedPackageManager;
  readonly ecosystemFamily: string;
  readonly cve: string | null;
}

function redactPemBlocks(input: string): string {
  const upper = input.toUpperCase();
  let out = '';
  let pos = 0;
  while (pos < input.length) {
    const start = upper.indexOf('-----BEGIN ', pos);
    if (start < 0) {
      out += input.slice(pos);
      break;
    }
    const headerEnd = upper.indexOf('-----', start + 11);
    if (headerEnd < 0) {
      out += input.slice(pos);
      break;
    }
    const label = upper.slice(start + 11, headerEnd);
    const isSensitive =
      /^[A-Z0-9 ]{1,64}$/.test(label) &&
      (label.includes('PRIVATE KEY') || label === 'CERTIFICATE' || label.endsWith(' KEY'));
    if (!isSensitive) {
      out += input.slice(pos, headerEnd + 5);
      pos = headerEnd + 5;
      continue;
    }
    out += input.slice(pos, start);
    out += REDACTED;
    const endMarker = upper.indexOf('-----END ', headerEnd + 5);
    if (endMarker < 0) break;
    const endClose = upper.indexOf('-----', endMarker + 9);
    if (endClose < 0) break;
    pos = endClose + 5;
  }
  return out;
}

/**
 * Strips non-ASCII characters, control codes, and embedded credentials, returning
 * clean printable single-line ASCII text safe for CLI, JSON, and Markdown output.
 */
export function sanitizeAsciiText(raw: string | null | undefined, maxLength = 400): string {
  if (raw === null || raw === undefined) return '';
  let text = redactPemBlocks(raw.toWellFormed());
  text = text.replace(URL_CREDS_RE, `$1${REDACTED}@`);
  text = text.replace(KV_SECRET_RE, `$1$2${REDACTED}`);
  text = text.replace(JWT_RE, REDACTED);
  text = text.replace(PREFIXED_SECRET_RE, REDACTED);
  text = text.replace(BEARER_RE, `Bearer ${REDACTED}`);

  let ascii = '';
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      ascii += text[i] ?? '';
    } else if (code === 0x09 || code === 0x0a || code === 0x0d) {
      ascii += ' ';
    }
  }
  const collapsed = ascii.replace(/\s+/g, ' ').trim();
  if (collapsed.length <= maxLength) return collapsed;
  return `${collapsed.slice(0, Math.max(1, maxLength - 3)).trimEnd()}...`;
}

function sanitizeMultilineAscii(raw: string): string {
  return raw
    .split(/\r?\n/)
    .map((line) => {
      let out = '';
      for (let i = 0; i < line.length; i += 1) {
        const code = line.charCodeAt(i);
        if (code >= 0x20 && code <= 0x7e) {
          out += line[i] ?? '';
        }
      }
      return out.trimEnd();
    })
    .join('\n');
}

function sanitizeSafePath(rawPath: string | null | undefined): string {
  if (rawPath === null || rawPath === undefined) return 'repository';
  const cleaned = sanitizeAsciiText(rawPath, 500)
    .replaceAll('\\', '/')
    .replace(/^file:\/\//i, '');
  const segments = cleaned
    .split('/')
    .map((seg) => seg.trim().replace(/[<>%?#:"'`|]/g, '_'))
    .filter((seg) => seg !== '' && seg !== '.' && seg !== '..');
  return segments.length > 0 ? segments.join('/') : 'repository';
}

function normalizeSeverityValue(raw: string | null | undefined): RemediationSeverity {
  const text = sanitizeAsciiText(raw, 32).toLowerCase();
  if (!text) return 'medium';
  const numeric = Number(text);
  if (Number.isFinite(numeric) && /^\d+(?:\.\d+)?$/.test(text)) {
    if (numeric >= 9.0) return 'critical';
    if (numeric >= 7.0) return 'high';
    if (numeric >= 4.0) return 'medium';
    if (numeric > 0) return 'low';
    return 'info';
  }
  if (text === 'critical' || text === 'crit') return 'critical';
  if (text === 'high' || text === 'error' || text === 'err') return 'high';
  if (
    text === 'medium' ||
    text === 'moderate' ||
    text === 'med' ||
    text === 'warning' ||
    text === 'warn'
  ) {
    return 'medium';
  }
  if (text === 'low' || text === 'note' || text === 'minor') return 'low';
  if (text === 'info' || text === 'informational' || text === 'none') return 'info';
  return 'medium';
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function readStringProp(
  props: Readonly<Record<string, unknown>> | null | undefined,
  keys: readonly string[]
): string | null {
  if (!props) return null;
  for (const key of keys) {
    const val = props[key];
    if (typeof val === 'string' && val.trim() !== '') {
      return val.trim();
    }
  }
  return null;
}

/**
 * Validates a package name against a strict zero-metacharacter allowlist.
 * Rejects leading dashes (flag injection), path traversal (`..`), whitespace,
 * and every shell metacharacter.
 */
export function isSafePackageName(
  raw: string | null | undefined,
  ecosystem?: string | null
): boolean {
  if (typeof raw !== 'string') return false;
  const value = raw.trim();
  if (value.length === 0 || value.length > 192) return false;
  if (value.startsWith('-') || value.includes('..') || value.includes('//')) return false;
  if (SHELL_METACHAR_RE.test(value)) return false;
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x21 || code > 0x7e) return false;
  }

  const eco = (ecosystem ?? '').trim().toLowerCase();
  if (
    eco === 'npm' ||
    eco === 'pnpm' ||
    eco === 'yarn' ||
    eco === 'javascript' ||
    eco === 'typescript'
  ) {
    return NPM_PKG_RE.test(value);
  }
  if (eco === 'pypi' || eco === 'pip' || eco === 'python') {
    return PYPI_PKG_RE.test(value);
  }
  if (eco === 'cargo' || eco === 'crates.io' || eco === 'rust') {
    return CARGO_PKG_RE.test(value);
  }
  if (eco === 'go' || eco === 'golang' || eco === 'gomod') {
    if (value.split('/').some((seg) => seg.startsWith('-') || seg === '' || seg === '.')) {
      return false;
    }
    return GO_MOD_RE.test(value);
  }
  if (eco === 'maven' || eco === 'gradle' || eco === 'java') {
    return MAVEN_PKG_RE.test(value);
  }
  if (eco === 'composer' || eco === 'packagist' || eco === 'php') {
    return COMPOSER_PKG_RE.test(value);
  }
  return GENERIC_PKG_RE.test(value);
}

/**
 * Validates a package version string against a strict semver-like allowlist with
 * zero shell metacharacters.
 */
export function isSafeVersion(raw: string | null | undefined): boolean {
  if (typeof raw !== 'string') return false;
  const value = raw.trim();
  if (value.length === 0 || value.length > 64) return false;
  if (SHELL_METACHAR_RE.test(value)) return false;
  return SAFE_VERSION_RE.test(value);
}

function pickSafeFixedVersion(raw: string | null | undefined): {
  readonly safe: string | null;
  readonly unsafe: boolean;
} {
  if (raw === null || raw === undefined) return { safe: null, unsafe: false };
  const trimmed = raw.trim();
  if (trimmed === '') return { safe: null, unsafe: false };
  if (FIXED_LIST_FORBIDDEN_RE.test(trimmed)) {
    return { safe: null, unsafe: true };
  }
  const candidates = trimmed
    .split(',')
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  if (candidates.length === 0) return { safe: null, unsafe: false };
  for (const candidate of candidates) {
    if (!isSafeVersion(candidate)) {
      return { safe: null, unsafe: true };
    }
  }
  const first = candidates[0];
  return first !== undefined ? { safe: first, unsafe: false } : { safe: null, unsafe: false };
}

function parseSemverTuple(version: string | null): readonly [number, number, number] | null {
  if (version === null) return null;
  const cleaned = version.startsWith('v') ? version.slice(1) : version;
  const match = /^([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?/.exec(cleaned);
  if (!match?.[1]) return null;
  const major = Number.parseInt(match[1], 10);
  const minor = match[2] !== undefined ? Number.parseInt(match[2], 10) : 0;
  const patch = match[3] !== undefined ? Number.parseInt(match[3], 10) : 0;
  if (
    !Number.isSafeInteger(major) ||
    !Number.isSafeInteger(minor) ||
    !Number.isSafeInteger(patch)
  ) {
    return null;
  }
  return [major, minor, patch];
}

function classifyDependencyBreakingRisk(
  installedVersion: string | null,
  fixedVersion: string | null
): BreakingRisk {
  if (fixedVersion === null) return 'requires_migration_testing';
  const installed = parseSemverTuple(installedVersion);
  const fixed = parseSemverTuple(fixedVersion);
  if (installed === null || fixed === null) return 'minor_upgrade';
  if (fixed[0] !== installed[0]) return 'requires_migration_testing';
  if (installed[0] === 0 && fixed[1] !== installed[1]) return 'requires_migration_testing';
  if (fixed[1] !== installed[1]) return 'minor_upgrade';
  return 'safe_drop_in';
}

function parsePurl(purl: string | null | undefined): {
  readonly ecosystem: string | null;
  readonly pkg: string | null;
  readonly version: string | null;
} {
  if (!purl || typeof purl !== 'string') return { ecosystem: null, pkg: null, version: null };
  const trimmed = purl.trim();
  if (!trimmed.startsWith('pkg:')) return { ecosystem: null, pkg: null, version: null };
  const withoutScheme = trimmed.slice(4);
  const qIdx = withoutScheme.indexOf('?');
  const hIdx = withoutScheme.indexOf('#');
  const cut =
    qIdx >= 0 && hIdx >= 0 ? Math.min(qIdx, hIdx) : qIdx >= 0 ? qIdx : hIdx >= 0 ? hIdx : -1;
  const core = cut >= 0 ? withoutScheme.slice(0, cut) : withoutScheme;
  const slashIdx = core.indexOf('/');
  if (slashIdx <= 0) return { ecosystem: null, pkg: null, version: null };
  const ecosystem = core.slice(0, slashIdx).toLowerCase();
  const rest = core.slice(slashIdx + 1);
  const atIdx = rest.lastIndexOf('@');
  const rawName = atIdx > 0 ? rest.slice(0, atIdx) : rest;
  const version = atIdx > 0 ? rest.slice(atIdx + 1) : null;
  let pkg: string;
  try {
    pkg = decodeURIComponent(rawName);
  } catch {
    pkg = rawName;
  }
  return {
    ecosystem: ecosystem || null,
    pkg: pkg || null,
    version: version || null,
  };
}

function detectPackageManager(
  ecosystemRaw: string | null,
  path: string
): { readonly manager: SupportedPackageManager; readonly ecosystemFamily: string } {
  const eco = (ecosystemRaw ?? '').trim().toLowerCase();
  const lowerPath = path.toLowerCase();
  const baseName = lowerPath.split('/').pop() ?? lowerPath;

  if (baseName === 'pnpm-lock.yaml' || baseName === 'pnpm-workspace.yaml') {
    return { manager: 'pnpm', ecosystemFamily: 'npm' };
  }
  if (baseName === 'yarn.lock') {
    return { manager: 'yarn', ecosystemFamily: 'npm' };
  }
  if (baseName === 'package-lock.json' || baseName === 'npm-shrinkwrap.json') {
    return { manager: 'npm', ecosystemFamily: 'npm' };
  }
  if (
    baseName === 'cargo.lock' ||
    baseName === 'cargo.toml' ||
    eco === 'cargo' ||
    eco === 'crates.io' ||
    eco === 'rust'
  ) {
    return { manager: 'cargo', ecosystemFamily: 'cargo' };
  }
  if (
    baseName === 'go.mod' ||
    baseName === 'go.sum' ||
    eco === 'go' ||
    eco === 'golang' ||
    eco === 'gomod'
  ) {
    return { manager: 'go', ecosystemFamily: 'go' };
  }
  if (
    baseName === 'requirements.txt' ||
    baseName.startsWith('requirements-') ||
    baseName.endsWith('.requirements.txt') ||
    baseName === 'pyproject.toml' ||
    baseName === 'poetry.lock' ||
    baseName === 'uv.lock' ||
    baseName === 'pipfile.lock' ||
    eco === 'pypi' ||
    eco === 'pip' ||
    eco === 'python'
  ) {
    return { manager: 'pip', ecosystemFamily: 'pypi' };
  }
  if (
    baseName === 'gemfile.lock' ||
    baseName === 'gemfile' ||
    eco === 'rubygems' ||
    eco === 'ruby'
  ) {
    return { manager: 'bundler', ecosystemFamily: 'rubygems' };
  }
  if (
    baseName === 'composer.lock' ||
    baseName === 'composer.json' ||
    eco === 'composer' ||
    eco === 'packagist' ||
    eco === 'php'
  ) {
    return { manager: 'composer', ecosystemFamily: 'composer' };
  }
  if (
    baseName === 'pom.xml' ||
    baseName.startsWith('build.gradle') ||
    eco === 'maven' ||
    eco === 'gradle' ||
    eco === 'java'
  ) {
    return { manager: 'maven', ecosystemFamily: 'maven' };
  }
  if (
    baseName === 'packages.lock.json' ||
    baseName.endsWith('.csproj') ||
    eco === 'nuget' ||
    eco === 'dotnet'
  ) {
    return { manager: 'nuget', ecosystemFamily: 'nuget' };
  }
  if (
    baseName === 'package.json' ||
    eco === 'npm' ||
    eco === 'pnpm' ||
    eco === 'yarn' ||
    eco === 'node' ||
    eco === 'javascript' ||
    eco === 'typescript'
  ) {
    if (eco === 'pnpm') return { manager: 'pnpm', ecosystemFamily: 'npm' };
    if (eco === 'yarn') return { manager: 'yarn', ecosystemFamily: 'npm' };
    return { manager: 'npm', ecosystemFamily: 'npm' };
  }
  return { manager: 'unknown', ecosystemFamily: eco || 'unknown' };
}

function extractDependencyInfo(
  finding: RemediationFindingInput,
  safePath: string
): ResolvedDependencyInfo {
  const props = finding.properties ?? null;
  const purlRaw = finding.purl ?? readStringProp(props, ['purl', 'packageUrl']);
  const purl = parsePurl(purlRaw);

  let rawPackage =
    finding.package ??
    readStringProp(props, ['package', 'pkgName', 'pkg_name', 'packageName', 'package_name']) ??
    purl.pkg;

  let rawInstalled =
    finding.package_version ??
    readStringProp(props, [
      'package_version',
      'installedVersion',
      'installed_version',
      'version',
    ]) ??
    purl.version;

  let rawFixed =
    finding.fixed_version ??
    readStringProp(props, ['fixed_version', 'fixedVersion', 'patchedVersion', 'patched_version']) ??
    null;

  let rawEcosystem =
    finding.ecosystem ??
    readStringProp(props, ['ecosystem', 'packageEcosystem', 'package_ecosystem']) ??
    purl.ecosystem;

  const combinedText = [finding.title, finding.message, finding.description, finding.remediation]
    .filter((item): item is string => typeof item === 'string' && item.trim() !== '')
    .join(' ');

  if (!rawPackage) {
    // Match "in <pkg>@<ver>" or "(npm <pkg>@<ver>)" emitted by OSV/Trivy SARIF normalizers.
    const ecoPkgMatch =
      /\((npm|pnpm|yarn|pypi|cargo|crates\.io|go|golang|rubygems|composer|maven|nuget)\s+([^\s@():]+)@([^\s):,]+)\)/i.exec(
        combinedText
      );
    if (ecoPkgMatch?.[2]) {
      rawEcosystem = rawEcosystem ?? ecoPkgMatch[1] ?? null;
      rawPackage = ecoPkgMatch[2];
      rawInstalled = rawInstalled ?? ecoPkgMatch[3] ?? null;
    } else {
      const inPkgMatch = /\b(?:in|affecting)\s+([^\s@:;,]+)@([^\s:;,]+)/i.exec(combinedText);
      if (inPkgMatch?.[1]) {
        rawPackage = inPkgMatch[1];
        rawInstalled = rawInstalled ?? inPkgMatch[2] ?? null;
      }
    }
  }

  if (!rawFixed && typeof finding.remediation === 'string') {
    const upgradeMatch = /\bto\s+(v?[0-9][^\s,;)]*)/i.exec(finding.remediation);
    if (upgradeMatch?.[1]) {
      rawFixed = upgradeMatch[1].replace(/\.$/, '');
    }
  }

  const cveMatch = CVE_OR_GHSA_RE.exec(
    [finding.cve, finding.rule_id, finding.title, finding.message].filter(Boolean).join(' ')
  );
  const cve = finding.cve ? sanitizeAsciiText(finding.cve, 64) : (cveMatch?.[1] ?? null);

  const { manager, ecosystemFamily } = detectPackageManager(rawEcosystem, safePath);
  const trimmedPkg = rawPackage !== null ? rawPackage.trim() : null;
  const packageSafe =
    trimmedPkg !== null && trimmedPkg !== '' && isSafePackageName(trimmedPkg, ecosystemFamily);
  const packageUnsafe = trimmedPkg !== null && trimmedPkg !== '' && !packageSafe;

  const trimmedInstalled = rawInstalled !== null ? rawInstalled.trim() : null;
  const safeInstalledVersion =
    trimmedInstalled !== null && isSafeVersion(trimmedInstalled) ? trimmedInstalled : null;

  const fixedCheck = pickSafeFixedVersion(rawFixed);

  return {
    rawPackage: trimmedPkg,
    safePackage: packageSafe ? trimmedPkg : null,
    packageUnsafe,
    rawInstalledVersion: trimmedInstalled,
    safeInstalledVersion,
    rawFixedVersion: rawFixed !== null ? rawFixed.trim() : null,
    safeFixedVersion: fixedCheck.safe,
    fixedVersionUnsafe: fixedCheck.unsafe,
    manager,
    ecosystemFamily,
    cve,
  };
}

function buildDependencyUpgradeCommand(
  manager: SupportedPackageManager,
  pkg: string,
  fixedVersion: string | null
): readonly string[] {
  switch (manager) {
    case 'pnpm':
      return [fixedVersion ? `pnpm up ${pkg}@${fixedVersion}` : `pnpm up ${pkg}`];
    case 'npm':
      return [fixedVersion ? `npm install ${pkg}@${fixedVersion}` : `npm update ${pkg}`];
    case 'yarn':
      return [fixedVersion ? `yarn up ${pkg}@${fixedVersion}` : `yarn up ${pkg}`];
    case 'pip':
      return [
        fixedVersion ? `pip install '${pkg}>=${fixedVersion}'` : `pip install --upgrade '${pkg}'`,
      ];
    case 'cargo':
      return [
        fixedVersion
          ? `cargo update -p ${pkg} --precise ${fixedVersion}`
          : `cargo update -p ${pkg}`,
      ];
    case 'go': {
      const goVer = fixedVersion
        ? fixedVersion.startsWith('v')
          ? fixedVersion
          : `v${fixedVersion}`
        : 'latest';
      return [`go get ${pkg}@${goVer}`, 'go mod tidy'];
    }
    case 'bundler':
      return [`bundle update --conservative ${pkg}`];
    case 'composer':
      return [fixedVersion ? `composer require ${pkg}:^${fixedVersion}` : `composer update ${pkg}`];
    case 'maven':
      return [
        fixedVersion
          ? `mvn versions:use-dep-version -Dincludes=${pkg} -DdepVersion=${fixedVersion} -DforceVersion=true`
          : `mvn versions:use-latest-releases -Dincludes=${pkg}`,
      ];
    case 'nuget':
      return [
        fixedVersion
          ? `dotnet add package ${pkg} --version ${fixedVersion}`
          : `dotnet add package ${pkg}`,
      ];
    case 'unknown':
      return [];
  }
}

function buildDependencyVerifyCommands(
  manager: SupportedPackageManager,
  safePath: string
): readonly string[] {
  const lockfileFlag =
    safePath !== 'repository' && SAFE_LOCKFILE_PATH_RE.test(safePath)
      ? `osv-scanner scan --lockfile=${safePath}`
      : 'osv-scanner scan -r .';
  switch (manager) {
    case 'pnpm':
      return ['pnpm install --frozen-lockfile', 'pnpm audit --prod', lockfileFlag];
    case 'npm':
      return ['npm ci --ignore-scripts', 'npm audit --omit=dev', lockfileFlag];
    case 'yarn':
      return ['yarn install --immutable', 'yarn npm audit --recursive', lockfileFlag];
    case 'pip':
      return ['pip check', 'pytest', lockfileFlag];
    case 'cargo':
      return ['cargo check --locked', 'cargo test', lockfileFlag];
    case 'go':
      return ['go mod verify', 'go test ./...', lockfileFlag];
    case 'bundler':
      return ['bundle check', lockfileFlag];
    case 'composer':
      return ['composer validate --strict', 'composer audit', lockfileFlag];
    case 'maven':
      return ['mvn -B verify', lockfileFlag];
    case 'nuget':
      return ['dotnet restore --locked-mode', 'dotnet list package --vulnerable', lockfileFlag];
    case 'unknown':
      return [lockfileFlag];
  }
}

function buildDependencyRecipe(
  finding: RemediationFindingInput,
  lowerRule: string,
  safePath: string
): RemediationRecipe {
  if (lowerRule.includes('license_') || lowerRule.includes('license-')) {
    const dep = extractDependencyInfo(finding, safePath);
    const pkgLabel = dep.safePackage ?? 'flagged dependency';
    return {
      recipe_id: 'dep-license-replacement',
      category: 'dependency',
      title: `Replace disallowed-license dependency (${pkgLabel})`,
      breaking_risk: 'requires_migration_testing',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes on the next dependency/SBOM scan once the flagged package and its lockfile entries are replaced with a permissively licensed alternative.',
      steps: [
        `Inspect why ${pkgLabel} appears in ${safePath} (direct vs transitive dependency).`,
        'Replace the package with an MIT, Apache-2.0, BSD, or ISC alternative, or isolate an unmodified LGPL-2.1 binary behind a process boundary if permitted by policy.',
        'Regenerate the lockfile, update third-party notices, and re-run dependency and license checks.',
      ],
      commands: [],
      patch_example: null,
      verify_commands: buildDependencyVerifyCommands(dep.manager, safePath),
    };
  }

  const dep = extractDependencyInfo(finding, safePath);
  const hasUnsafeInput = dep.packageUnsafe || dep.fixedVersionUnsafe;
  const safePkg = dep.safePackage;
  const safeFixed = dep.safeFixedVersion;
  const breakingRisk = classifyDependencyBreakingRisk(dep.safeInstalledVersion, safeFixed);

  const commands =
    !hasUnsafeInput && safePkg !== null
      ? buildDependencyUpgradeCommand(dep.manager, safePkg, safeFixed)
      : [];

  const cvePrefix = dep.cve ? `${dep.cve}: ` : '';
  const pkgDisplay =
    safePkg !== null
      ? safeFixed !== null
        ? `${safePkg} -> ${safeFixed}`
        : safePkg
      : 'vulnerable dependency';

  const steps: string[] = [];
  if (hasUnsafeInput) {
    steps.push(
      'Reported package or fixed-version identifier failed strict command-safety allowlist validation; no shell upgrade command was generated.'
    );
    steps.push(
      `Inspect ${safePath} manually to verify the exact package name and upstream patched release before running your package manager.`
    );
  } else if (safePkg !== null && safeFixed !== null) {
    steps.push(
      `Review the upstream changelog for ${safePkg} (target >= ${safeFixed}) to confirm compatibility with your service.`
    );
    steps.push(
      dep.manager === 'unknown'
        ? `Update ${safePkg} to ${safeFixed} in your manifest and lockfile (${safePath}).`
        : `Run the ${dep.manager} upgrade command below to update ${safePkg} to ${safeFixed} and refresh ${safePath}.`
    );
  } else if (safePkg !== null) {
    steps.push(
      `Check upstream advisories for ${safePkg} to confirm a patched release exists (no fixed version was present in the finding metadata).`
    );
    steps.push(
      `Upgrade ${safePkg} in ${safePath} or apply a documented compensating control if no upstream fix is available yet.`
    );
  } else {
    steps.push(
      `Inspect ${safePath} for the affected dependency referenced by ${sanitizeAsciiText(finding.rule_id, 120)} and upgrade to a patched release.`
    );
  }
  steps.push(
    'Commit the updated lockfile, run your test suite locally, and verify the vulnerability disappears in a fresh offline scan.'
  );

  let patchExample: string | null = null;
  if (!hasUnsafeInput && safePkg !== null && safeFixed !== null) {
    if (dep.ecosystemFamily === 'npm') {
      const fromVer = dep.safeInstalledVersion ?? '<vulnerable-version>';
      patchExample = sanitizeMultilineAscii(
        [
          '# package.json (or workspace catalog/overrides)',
          `-  "${safePkg}": "${fromVer}"`,
          `+  "${safePkg}": "^${safeFixed}"`,
        ].join('\n')
      );
    } else if (dep.ecosystemFamily === 'pypi') {
      const fromVer = dep.safeInstalledVersion ?? '<vulnerable-version>';
      patchExample = sanitizeMultilineAscii(
        [
          `# requirements.txt / pyproject.toml`,
          `- ${safePkg}==${fromVer}`,
          `+ ${safePkg}>=${safeFixed}`,
        ].join('\n')
      );
    } else if (dep.ecosystemFamily === 'go') {
      const fromVer = dep.safeInstalledVersion ?? 'v0.0.0';
      const toVer = safeFixed.startsWith('v') ? safeFixed : `v${safeFixed}`;
      patchExample = sanitizeMultilineAscii(
        [`# go.mod`, `- ${safePkg} ${fromVer}`, `+ ${safePkg} ${toVer}`].join('\n')
      );
    } else if (dep.ecosystemFamily === 'cargo') {
      const fromVer = dep.safeInstalledVersion ?? '<vulnerable-version>';
      patchExample = sanitizeMultilineAscii(
        [`# Cargo.toml`, `- ${safePkg} = "${fromVer}"`, `+ ${safePkg} = "${safeFixed}"`].join('\n')
      );
    }
  }

  return {
    recipe_id:
      safePkg !== null && !hasUnsafeInput
        ? `dep-upgrade-${dep.ecosystemFamily}`
        : 'dep-upgrade-manual-review',
    category: 'dependency',
    title: sanitizeAsciiText(`Upgrade ${pkgDisplay} (${cvePrefix}${dep.ecosystemFamily})`, 180),
    breaking_risk: breakingRisk,
    auto_closable_after_fix: !hasUnsafeInput,
    closure_note: hasUnsafeInput
      ? 'Manual review required: untrusted package or version metadata failed allowlist validation.'
      : 'Auto-closes on the next dependency/SBOM scan once the lockfile resolves to the patched version across all affected paths.',
    steps,
    commands,
    patch_example: patchExample,
    verify_commands: buildDependencyVerifyCommands(dep.manager, safePath),
  };
}

function buildPqcRecipe(lowerRule: string): RemediationRecipe {
  if (
    lowerRule === 'pqc:legacy_tls_protocol' ||
    lowerRule === 'pqc_hndl:immediate_broken_crypto' ||
    lowerRule.includes('legacy_tls') ||
    lowerRule.includes('sslv3') ||
    lowerRule.includes('tls_1_0') ||
    lowerRule.includes('tls_1_1')
  ) {
    return {
      recipe_id: 'pqc-legacy-tls-protocol',
      category: 'pqc_crypto',
      title: 'Disable legacy TLS 1.0/1.1 and enforce TLS 1.3 with hybrid PQC KEX',
      breaking_risk: 'requires_migration_testing',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once static configuration and live TLS probes confirm TLS 1.0/1.1 are disabled and TLS 1.3 is negotiated.',
      steps: [
        'Remove SSLv3, TLSv1, and TLSv1.1 from ingress, reverse proxy, and application TLS server configs.',
        'Set the minimum TLS protocol version to TLS 1.3 and enable hybrid post-quantum key exchange (X25519MLKEM768) with X25519 fallback.',
        'Verify legacy clients before cutover and re-run the Panoptes HNDL/PQC scanner.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# Nginx / Ingress TLS hardening',
          '- ssl_protocols TLSv1 TLSv1.1 TLSv1.2;',
          '+ ssl_protocols TLSv1.3;',
          '+ ssl_ecdh_curve X25519MLKEM768:X25519;',
          '+ ssl_prefer_server_ciphers off;',
          '',
          '# Node.js TLS server options',
          "- minVersion: 'TLSv1',",
          "+ minVersion: 'TLSv1.3',",
          "+ ecdhCurve: 'X25519MLKEM768:X25519',",
        ].join('\n')
      ),
      verify_commands: [
        'panoptes scan --dir . --engines hndl-pqc --format table',
        'openssl s_client -connect 127.0.0.1:443 -tls1_3 -groups X25519MLKEM768 </dev/null',
      ],
    };
  }

  if (
    lowerRule === 'pqc:tls_1_2_classical' ||
    lowerRule === 'pqc:classical_kex' ||
    lowerRule === 'pqc_tls:no_pqc_kex' ||
    lowerRule === 'pqc_hndl:immediate_tls_kex' ||
    lowerRule === 'pqc_hndl:urgent_tls_kex' ||
    lowerRule.includes('tls_1_2') ||
    lowerRule.includes('no_pqc_kex')
  ) {
    return {
      recipe_id: 'pqc-tls-1-3-hybrid-kex',
      category: 'pqc_crypto',
      title: 'Enable TLS 1.3 with X25519MLKEM768 hybrid post-quantum key exchange',
      breaking_risk: 'minor_upgrade',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once configuration declares TLS 1.3 with X25519MLKEM768 hybrid KEX and passes hndl-pqc re-scan.',
      steps: [
        'Upgrade OpenSSL (3.5+), BoringSSL, or Go (1.24+) runtime where TLS terminates so X25519MLKEM768 is supported.',
        'Configure TLS 1.3 and advertise X25519MLKEM768 ahead of X25519 to defend long-lived traffic against harvest-now-decrypt-later (HNDL) collection.',
        'Re-scan with hndl-pqc and validate TLS 1.3 group negotiation.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# TLS 1.3 + hybrid ML-KEM key exchange (Nginx / Envoy / Node)',
          '- ssl_protocols TLSv1.2;',
          '+ ssl_protocols TLSv1.3;',
          '+ ssl_ecdh_curve X25519MLKEM768:X25519;',
          '',
          '# Go tls.Config (Go 1.24+)',
          '+ MinVersion: tls.VersionTLS13,',
          '+ CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},',
        ].join('\n')
      ),
      verify_commands: [
        'panoptes scan --dir . --engines hndl-pqc --format table',
        'openssl s_client -connect 127.0.0.1:443 -tls1_3 -groups X25519MLKEM768 </dev/null',
      ],
    };
  }

  if (
    lowerRule === 'pqc:deprecated_hash' ||
    lowerRule.includes('deprecated_hash') ||
    lowerRule.includes('md5') ||
    lowerRule.includes('sha1')
  ) {
    return {
      recipe_id: 'pqc-deprecated-hash',
      category: 'pqc_crypto',
      title: 'Replace MD5/SHA-1 with SHA-256, SHA-384, or SHA-512',
      breaking_risk: 'requires_migration_testing',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once MD5/SHA-1 call sites are migrated to SHA-256/384/512 (or scrypt/Argon2id for passwords) and re-scanned.',
      steps: [
        'Audit whether the hash is used for integrity/signatures (use SHA-256/SHA-384/SHA-512) or password storage (use scrypt or Argon2id).',
        'Replace MD5 and SHA-1 calls with SHA-256 or SHA-384/SHA-512 (CNSA 2.0 recommends SHA-384/SHA-512 for long-lived artifacts).',
        'Plan dual-read digest migration if existing stored checksums or HMAC tokens must remain verifiable during rollout.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# TypeScript / Node.js crypto',
          "- createHash('md5').update(payload).digest('hex');",
          "- createHash('sha1').update(payload).digest('hex');",
          "+ createHash('sha384').update(payload).digest('hex');",
          '',
          '# HMAC signing',
          "- createHmac('sha1', key).update(payload).digest('hex');",
          "+ createHmac('sha256', key).update(payload).digest('hex');",
        ].join('\n')
      ),
      verify_commands: ['panoptes scan --dir . --engines hndl-pqc --format table'],
    };
  }

  if (lowerRule === 'pqc:jwt_none_algorithm' || lowerRule.includes('jwt_none')) {
    return {
      recipe_id: 'pqc-jwt-none-algorithm',
      category: 'pqc_crypto',
      title: 'Reject JWT alg=none and pin an explicit signature algorithm allowlist',
      breaking_risk: 'safe_drop_in',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once JWT verification pins explicit asymmetric algorithms and disallows alg=none.',
      steps: [
        'Remove "none" from any JWT algorithm list and never accept unsigned tokens in authentication middleware.',
        'Pin an explicit verification allowlist such as ES384 or EdDSA (with a crypto-agile migration path to ML-DSA).',
        'Add unit tests asserting tokens signed with alg="none" or unexpected algorithms are rejected.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# JWT verification allowlist (jose / jsonwebtoken)',
          "- jwt.verify(token, key, { algorithms: ['none', 'HS256'] });",
          "+ jwt.verify(token, publicKey, { algorithms: ['ES384'] });",
        ].join('\n')
      ),
      verify_commands: ['panoptes scan --dir . --engines hndl-pqc --format table'],
    };
  }

  if (
    lowerRule === 'pqc:grover_aes_128' ||
    lowerRule === 'pqc:deprecated_cipher' ||
    lowerRule === 'pqc_hndl:plan_grover_symmetric' ||
    lowerRule.includes('aes_128') ||
    lowerRule.includes('deprecated_cipher')
  ) {
    return {
      recipe_id: 'pqc-upgrade-aes-256-gcm',
      category: 'pqc_crypto',
      title: 'Upgrade symmetric encryption to AES-256-GCM (256-bit post-quantum margin)',
      breaking_risk: 'requires_migration_testing',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once symmetric encryption call sites use AES-256-GCM (or ChaCha20-Poly1305) with 256-bit keys and fresh 96-bit nonces.',
      steps: [
        'Replace AES-128, AES-CBC, 3DES, or RC4 with authenticated AES-256-GCM using 32-byte (256-bit) keys and unique 12-byte (96-bit) IVs per encryption.',
        'Bind context-specific AAD (such as tenant/record identifier) and version ciphertext envelopes so existing AES-128 records can decrypt while new writes use AES-256-GCM.',
        'Re-encrypt stored sensitive records under the new key version and retire legacy keys.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# Node.js authenticated encryption (AES-256-GCM)',
          "- const cipher = createCipheriv('aes-128-cbc', key16, iv16);",
          '+ const iv = randomBytes(12);',
          "+ const cipher = createCipheriv('aes-256-gcm', key32, iv);",
          '+ cipher.setAAD(Buffer.from(contextId, "utf8"));',
        ].join('\n')
      ),
      verify_commands: ['panoptes scan --dir . --engines hndl-pqc --format table'],
    };
  }

  if (
    lowerRule === 'pqc:classical_rsa_key' ||
    lowerRule === 'pqc:classical_rsa_oaep' ||
    lowerRule === 'pqc:classical_ecies_box' ||
    lowerRule === 'pqc:classical_ecdsa' ||
    lowerRule === 'pqc:classical_eddsa' ||
    lowerRule === 'pqc:classical_jwt_alg' ||
    lowerRule === 'pqc:pem_classical_material' ||
    lowerRule === 'pqc:jwk_classical_key' ||
    lowerRule === 'pqc_tls:weak_cert_key' ||
    lowerRule.startsWith('pqc_hndl:')
  ) {
    return {
      recipe_id: 'pqc-asymmetric-key-migration',
      category: 'pqc_crypto',
      title: 'Migrate classical RSA/ECC keys toward ML-KEM / ML-DSA (or interim RSA-3072+ / P-384)',
      breaking_risk: 'requires_migration_testing',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once weak/classical asymmetric primitives are replaced with NIST FIPS 203/204 (ML-KEM/ML-DSA) or policy-approved interim key sizes and re-scanned.',
      steps: [
        'Immediately replace RSA keys below 3072 bits (for example RSA-1024/RSA-2048) with at least RSA-3072+ or ECDSA P-384 for short-term compliance.',
        'For long-lived data encapsulation and signing, adopt NIST FIPS 203 (ML-KEM-768 / ML-KEM-1024) for key establishment and FIPS 204 (ML-DSA-65 / ML-DSA-87) for signatures.',
        'Add key-ID (`kid`) versioning and dual-verification windows so certificates and keys rotate without service downtime.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# Key generation migration (immediate floor + PQC target)',
          '- generateKeyPairSync("rsa", { modulusLength: 2048 });',
          '+ // Immediate classical floor while migrating clients:',
          '+ generateKeyPairSync("rsa", { modulusLength: 3072 });',
          '+ // Target NIST FIPS 204 / FIPS 203 (Node 24+ / OpenSSL 3.5+):',
          '+ // ML-DSA-65 for signatures, ML-KEM-768 for key encapsulation.',
        ].join('\n')
      ),
      verify_commands: ['panoptes scan --dir . --engines hndl-pqc --format table'],
    };
  }

  return {
    recipe_id: 'pqc-crypto-hardening',
    category: 'pqc_crypto',
    title: 'Harden cryptographic configuration for TLS 1.3 and PQC readiness',
    breaking_risk: 'requires_migration_testing',
    auto_closable_after_fix: true,
    closure_note:
      'Auto-closes once deprecated or quantum-vulnerable primitives are replaced and verified by hndl-pqc.',
    steps: [
      'Enforce TLS 1.3 with hybrid X25519MLKEM768 key exchange, AES-256-GCM symmetric encryption, and SHA-384/SHA-512 hashing.',
      'Plan migration of long-lived asymmetric keys to ML-KEM and ML-DSA with versioned key rotation.',
      'Re-run Panoptes hndl-pqc to verify zero remaining high-urgency cryptographic findings.',
    ],
    commands: [],
    patch_example: null,
    verify_commands: ['panoptes scan --dir . --engines hndl-pqc --format table'],
  };
}

function buildGithubActionsRecipe(lowerRule: string, contextText: string): RemediationRecipe {
  if (
    lowerRule.includes('unpinned-uses') ||
    lowerRule.includes('unpinned-action') ||
    lowerRule.includes('floating-or-retargeted') ||
    contextText.includes('unpinned')
  ) {
    return {
      recipe_id: 'gha-pin-action-sha',
      category: 'github_actions',
      title: 'Pin GitHub Actions uses: references to immutable 40-char commit SHAs',
      breaking_risk: 'safe_drop_in',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes on the next CI/zizmor scan once every third-party action reference uses an immutable 40-character commit SHA.',
      steps: [
        'Resolve each floating tag (such as @v4 or @main) to its exact 40-character release commit SHA.',
        'Replace the tag in uses: with @<40-char-sha> and keep the release tag as an inline trailing comment for Dependabot updates.',
        'Validate workflow syntax with actionlint and zizmor before pushing.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# .github/workflows/ci.yml',
          '- uses: actions/checkout@v4',
          '+ uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v4',
          '+   with:',
          '+     persist-credentials: false',
        ].join('\n')
      ),
      verify_commands: ['actionlint', 'zizmor .github/workflows'],
    };
  }

  if (
    lowerRule.includes('pull-request-target') ||
    lowerRule.includes('pull_request_target') ||
    lowerRule.includes('pr-target') ||
    lowerRule.includes('pr_target') ||
    lowerRule.includes('dangerous-triggers') ||
    lowerRule.includes('workflow-run') ||
    lowerRule.includes('gha-pwn') ||
    lowerRule.includes('gha-trigger') ||
    contextText.includes('pull_request_target')
  ) {
    return {
      recipe_id: 'gha-pull-request-target-split',
      category: 'github_actions',
      title: 'Split privileged pull_request_target workflow from untrusted PR execution',
      breaking_risk: 'requires_migration_testing',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once untrusted fork code runs exclusively under read-only pull_request without privileged secrets or write tokens.',
      steps: [
        'Never check out or execute untrusted pull request head code inside a pull_request_target workflow.',
        'Move build/test execution onto a standard pull_request trigger with permissions: {} and zero privileged secrets.',
        'If PR commenting or labeling is required, upload a minimal data-only artifact and process it in a separate workflow_run job that validates the artifact without executing it.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# .github/workflows/pr-check.yml',
          '- on:',
          '-   pull_request_target:',
          '+ on:',
          '+   pull_request:',
          '+ permissions: {}',
          '  jobs:',
          '    verify:',
          '      permissions:',
          '        contents: read',
          '      steps:',
          '        - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v4',
          '          with:',
          '            persist-credentials: false',
        ].join('\n')
      ),
      verify_commands: ['actionlint', 'zizmor .github/workflows'],
    };
  }

  if (
    lowerRule.includes('excessive-permissions') ||
    lowerRule.includes('permissions') ||
    lowerRule.includes('gha-role') ||
    contextText.includes('write-all')
  ) {
    return {
      recipe_id: 'gha-minimal-permissions',
      category: 'github_actions',
      title: 'Enforce top-level permissions: {} and least-privilege job GITHUB_TOKEN scopes',
      breaking_risk: 'minor_upgrade',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once the workflow declares top-level permissions: {} and grants only required job-level scopes.',
      steps: [
        'Add top-level permissions: {} so every job starts with zero GITHUB_TOKEN grants.',
        'Grant only the exact per-job scopes required (for example contents: read for tests, security-events: write only on the SARIF upload job).',
        'Verify workflows pass actionlint and zizmor checks.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# .github/workflows/ci.yml',
          '- permissions: write-all',
          '+ permissions: {}',
          '  jobs:',
          '    test:',
          '+     permissions:',
          '+       contents: read',
        ].join('\n')
      ),
      verify_commands: ['actionlint', 'zizmor .github/workflows'],
    };
  }

  if (
    lowerRule.includes('template-injection') ||
    lowerRule.includes('event-text-in-expression') ||
    lowerRule.includes('expression')
  ) {
    return {
      recipe_id: 'gha-template-injection',
      category: 'github_actions',
      title: 'Eliminate GitHub Actions script injection by passing expressions via env:',
      breaking_risk: 'safe_drop_in',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once untrusted github.event.* expressions are passed through step env: variables instead of interpolated into run:.',
      steps: [
        'Remove direct ${{ github.event.* }} interpolations from run: shell scripts.',
        'Bind untrusted values to explicit step env: variables and quote "$VAR" in POSIX shell.',
        'Re-run actionlint and zizmor to confirm zero expression-injection findings.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# .github/workflows/triage.yml',
          '- run: echo "PR title: ${{ github.event.pull_request.title }}"',
          '+ env:',
          '+   PR_TITLE: ${{ github.event.pull_request.title }}',
          '+ run: printf "PR title: %s\\n" "$PR_TITLE"',
        ].join('\n')
      ),
      verify_commands: ['actionlint', 'zizmor .github/workflows'],
    };
  }

  if (lowerRule.includes('artipacked') || lowerRule.includes('credentials')) {
    return {
      recipe_id: 'gha-persist-credentials-false',
      category: 'github_actions',
      title: 'Set persist-credentials: false on actions/checkout',
      breaking_risk: 'safe_drop_in',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once actions/checkout sets persist-credentials: false so Git tokens are not persisted on disk.',
      steps: [
        'Add persist-credentials: false under with: on every actions/checkout step that does not push commits.',
        'If a release step requires pushing, pass a short-lived scoped token only to that step.',
        'Verify with zizmor and actionlint.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v4',
          '+   with:',
          '+     persist-credentials: false',
        ].join('\n')
      ),
      verify_commands: ['actionlint', 'zizmor .github/workflows'],
    };
  }

  return {
    recipe_id: 'gha-workflow-hardening',
    category: 'github_actions',
    title: 'Harden GitHub Actions workflow permissions, pins, and shell safety',
    breaking_risk: 'minor_upgrade',
    auto_closable_after_fix: true,
    closure_note: 'Auto-closes once actionlint and zizmor pass cleanly on the updated workflow.',
    steps: [
      'Pin all third-party actions to 40-character commit SHAs.',
      'Set top-level permissions: {}, set persist-credentials: false on checkout, and pass untrusted expressions through env:.',
      'Re-run actionlint and zizmor locally before opening the pull request.',
    ],
    commands: [],
    patch_example: null,
    verify_commands: ['actionlint', 'zizmor .github/workflows'],
  };
}

function buildKubernetesContainerRecipe(
  lowerRule: string,
  safePath: string,
  contextText: string
): RemediationRecipe {
  const lowerPath = safePath.toLowerCase();
  if (
    lowerRule.startsWith('trivy_config:avd-ds-') ||
    lowerRule.startsWith('trivy_config:ds') ||
    lowerPath.endsWith('dockerfile') ||
    lowerPath.includes('/dockerfile') ||
    lowerPath.endsWith('containerfile')
  ) {
    return {
      recipe_id: 'container-dockerfile-hardening',
      category: 'kubernetes_container',
      title: 'Harden Dockerfile with digest-pinned base image and non-root USER',
      breaking_risk: 'minor_upgrade',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once the Dockerfile pins its base image digest, drops root via USER, and passes Trivy config checks.',
      steps: [
        'Pin every FROM base image to an immutable @sha256: digest instead of a mutable tag such as :latest.',
        'Create and switch to a non-root UID/GID with USER before CMD/ENTRYPOINT.',
        'Avoid curl | sh installs and add a minimal HEALTHCHECK instruction.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# Dockerfile',
          '- FROM node:24-slim',
          '+ FROM node:24-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000',
          '  WORKDIR /app',
          '  COPY --chown=node:node dist/ ./dist/',
          '+ USER node',
          '+ HEALTHCHECK --interval=30s --timeout=5s CMD node -e "fetch(\'http://127.0.0.1:8080/healthz\').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"',
        ].join('\n')
      ),
      verify_commands: ['trivy config --severity HIGH,CRITICAL .'],
    };
  }

  if (
    lowerRule === 'kspm:missing_network_policy' ||
    lowerRule.includes('k8s-netpol') ||
    lowerRule.includes('k8s-expose') ||
    lowerRule.includes('k8s-route') ||
    contextText.includes('networkpolicy')
  ) {
    return {
      recipe_id: 'k8s-network-policy-default-deny',
      category: 'kubernetes_container',
      title: 'Add Kubernetes default-deny NetworkPolicy and explicit peer allowlists',
      breaking_risk: 'requires_migration_testing',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once namespaces declare default-deny NetworkPolicy rules and pass KSPM/Trivy validation.',
      steps: [
        'Apply a default-deny ingress and egress NetworkPolicy in the workload namespace.',
        'Add explicit peer rules for DNS (UDP/TCP 53) and required upstream/downstream pod selectors only.',
        'Test service-to-service health checks in staging before rolling out to production.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          'apiVersion: networking.k8s.io/v1',
          'kind: NetworkPolicy',
          'metadata:',
          '  name: default-deny-all',
          'spec:',
          '  podSelector: {}',
          '  policyTypes:',
          '    - Ingress',
          '    - Egress',
        ].join('\n')
      ),
      verify_commands: ['kubectl diff -f k8s/', 'trivy config --severity HIGH,CRITICAL k8s/'],
    };
  }

  if (
    lowerRule === 'kspm:wildcard_cluster_role' ||
    lowerRule === 'kspm:cluster_admin_binding' ||
    lowerRule === 'kspm:automount_sa_token' ||
    lowerRule.includes('k8s-crb') ||
    lowerRule.includes('k8s-admin')
  ) {
    return {
      recipe_id: 'k8s-rbac-least-privilege',
      category: 'kubernetes_container',
      title: 'Restrict Kubernetes RBAC wildcards and disable automountServiceAccountToken',
      breaking_risk: 'requires_migration_testing',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once wildcard ClusterRoles/cluster-admin bindings are replaced with scoped Roles and unused ServiceAccount tokens are disabled.',
      steps: [
        'Replace cluster-admin or wildcard ("*") verbs/resources with a namespace-scoped Role listing exact apiGroups, resources, and verbs.',
        'Set automountServiceAccountToken: false on ServiceAccounts and Pod specs that do not call the Kubernetes API.',
        'Verify workload API calls succeed under the narrowed RBAC manifest.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          'apiVersion: v1',
          'kind: ServiceAccount',
          'metadata:',
          '  name: api-service',
          '+ automountServiceAccountToken: false',
          '---',
          'apiVersion: rbac.authorization.k8s.io/v1',
          'kind: Role',
          'metadata:',
          '  name: api-config-reader',
          'rules:',
          '- - apiGroups: ["*"]',
          '-   resources: ["*"]',
          '-   verbs: ["*"]',
          '+ - apiGroups: [""]',
          '+   resources: ["configmaps"]',
          '+   verbs: ["get", "list"]',
        ].join('\n')
      ),
      verify_commands: [
        'kubectl auth can-i --list --as=system:serviceaccount:default:api-service',
        'trivy config k8s/',
      ],
    };
  }

  if (
    lowerRule === 'kspm:plaintext_secret_env' ||
    lowerRule === 'kspm:unpinned_image_tag' ||
    lowerRule === 'kspm:missing_resource_limits' ||
    lowerRule === 'kspm:host_namespace' ||
    lowerRule === 'kspm:host_path_mount'
  ) {
    return {
      recipe_id: 'k8s-workload-isolation',
      category: 'kubernetes_container',
      title: 'Harden Kubernetes pod isolation, image digests, secret mounts, and resource limits',
      breaking_risk: 'minor_upgrade',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once host namespaces/hostPath mounts are removed, images are digest-pinned, secrets use secretKeyRef/volumes, and resource limits are set.',
      steps: [
        'Disable hostNetwork, hostPID, and hostIPC, and replace hostPath volumes with emptyDir or PVC mounts.',
        'Pin container images by @sha256: digest, move plaintext secret env vars to secretKeyRef or mounted 0400 Secret volumes, and define CPU/memory limits.',
        'Validate rendered manifests with helm lint / trivy config.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          'spec:',
          '  template:',
          '    spec:',
          '+     hostNetwork: false',
          '+     hostPID: false',
          '+     automountServiceAccountToken: false',
          '      containers:',
          '        - name: app',
          '-         image: ghcr.io/example/api-service:latest',
          '+         image: ghcr.io/example/api-service@sha256:0000000000000000000000000000000000000000000000000000000000000000',
          '+         resources:',
          '+           requests: { cpu: "100m", memory: "128Mi" }',
          '+           limits: { cpu: "500m", memory: "512Mi" }',
        ].join('\n')
      ),
      verify_commands: ['trivy config --severity HIGH,CRITICAL .'],
    };
  }

  return {
    recipe_id: 'k8s-container-security-context',
    category: 'kubernetes_container',
    title:
      'Enforce non-root Kubernetes securityContext, read-only rootfs, and drop ALL capabilities',
    breaking_risk: 'requires_migration_testing',
    auto_closable_after_fix: true,
    closure_note:
      'Auto-closes once pod/container securityContext enforces non-root execution, readOnlyRootFilesystem: true, and capabilities.drop: ["ALL"].',
    steps: [
      'Set runAsNonRoot: true, runAsUser: 10001, allowPrivilegeEscalation: false, privileged: false, and readOnlyRootFilesystem: true on the container securityContext.',
      'Drop all Linux capabilities with capabilities.drop: ["ALL"] and enable seccompProfile.type: RuntimeDefault.',
      'Mount an explicit emptyDir volume at /tmp if the runtime writes temporary files.',
    ],
    commands: [],
    patch_example: sanitizeMultilineAscii(
      [
        'securityContext:',
        '+ runAsNonRoot: true',
        '+ runAsUser: 10001',
        '+ runAsGroup: 10001',
        '+ readOnlyRootFilesystem: true',
        '+ allowPrivilegeEscalation: false',
        '+ privileged: false',
        '+ seccompProfile:',
        '+   type: RuntimeDefault',
        '+ capabilities:',
        '+   drop:',
        '+     - ALL',
      ].join('\n')
    ),
    verify_commands: ['trivy config --severity HIGH,CRITICAL .'],
  };
}

function buildTerraformCloudRecipe(lowerRule: string, contextText: string): RemediationRecipe {
  if (
    lowerRule.includes('sg_open') ||
    lowerRule.includes('firewall_open') ||
    lowerRule.includes('nsg_open') ||
    lowerRule.includes('tf-ingress') ||
    lowerRule.includes('avd-aws-0107') ||
    lowerRule.includes('avd-gcp-0027') ||
    contextText.includes('0.0.0.0/0')
  ) {
    return {
      recipe_id: 'cloud-cidr-restrict-ingress',
      category: 'terraform_cloud',
      title: 'Replace 0.0.0.0/0 ingress with scoped CIDR blocks or security-group peers',
      breaking_risk: 'requires_migration_testing',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once Terraform/CSPM checks confirm administrative and internal ports are restricted to explicit private CIDRs or security groups.',
      steps: [
        'Replace wildcard 0.0.0.0/0 and ::/0 ingress rules with your VPN/bastion CIDR allowlist or source security group ID.',
        'Restrict SSH (22), RDP (3389), and database ports (5432/3306/6379) to private subnets only.',
        'Run terraform plan and confirm zero unintended ingress disruption before applying.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# infra/network.tf',
          'resource "aws_vpc_security_group_ingress_rule" "api_private" {',
          '  security_group_id = aws_security_group.api.id',
          '- cidr_ipv4         = "0.0.0.0/0"',
          '+ cidr_ipv4         = var.corporate_vpn_cidr # e.g. "10.24.0.0/16"',
          '  from_port         = 5432',
          '  to_port           = 5432',
          '  ip_protocol       = "tcp"',
          '}',
        ].join('\n')
      ),
      verify_commands: [
        'terraform fmt -check',
        'terraform validate',
        'trivy config --severity HIGH,CRITICAL .',
      ],
    };
  }

  if (
    lowerRule.includes('s3_public') ||
    lowerRule.includes('s3_encrypted') ||
    lowerRule.includes('gcs_public') ||
    lowerRule.includes('gcs_uniform') ||
    lowerRule.includes('blob_public') ||
    lowerRule.includes('storage_https') ||
    lowerRule.includes('tf-public-bucket') ||
    lowerRule.includes('avd-aws-0086') ||
    lowerRule.includes('avd-aws-0087') ||
    lowerRule.includes('avd-aws-0093') ||
    lowerRule.includes('avd-gcp-0001') ||
    contextText.includes('bucket')
  ) {
    return {
      recipe_id: 'cloud-storage-block-public-access',
      category: 'terraform_cloud',
      title: 'Enable block-public-access and encryption on S3 / GCS / Azure Blob storage',
      breaking_risk: 'minor_upgrade',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once bucket public-access blocks, uniform access, HTTPS-only policies, and server-side encryption are enforced.',
      steps: [
        'Attach aws_s3_bucket_public_access_block with all four block/restrict flags set to true (or set public_access_prevention = "enforced" and uniform_bucket_level_access = true on GCS).',
        'Enable default KMS/AES-256 encryption at rest and deny non-TLS (aws:SecureTransport == false) bucket requests.',
        'Verify static asset CDN distributions use Origin Access Control (OAC) instead of public bucket ACLs.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# AWS S3 block public access + default encryption',
          'resource "aws_s3_bucket_public_access_block" "artifacts" {',
          '  bucket                  = aws_s3_bucket.artifacts.id',
          '+ block_public_acls       = true',
          '+ block_public_policy     = true',
          '+ ignore_public_acls      = true',
          '+ restrict_public_buckets = true',
          '}',
          '',
          '# Google Cloud Storage',
          'resource "google_storage_bucket" "artifacts" {',
          '+ public_access_prevention    = "enforced"',
          '+ uniform_bucket_level_access = true',
          '}',
        ].join('\n')
      ),
      verify_commands: ['terraform validate', 'trivy config --severity HIGH,CRITICAL .'],
    };
  }

  if (
    lowerRule.includes('iam_') ||
    lowerRule.includes('root_mfa') ||
    lowerRule.includes('default_sa') ||
    lowerRule.includes('rbac_owner') ||
    lowerRule.includes('tf-wildcard-trust') ||
    lowerRule.includes('tf-admin-secrets') ||
    lowerRule.includes('avd-aws-0057') ||
    contextText.includes('iam')
  ) {
    return {
      recipe_id: 'cloud-iam-least-privilege',
      category: 'terraform_cloud',
      title: 'Replace wildcard IAM permissions with least-privilege actions and scoped ARNs',
      breaking_risk: 'requires_migration_testing',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once wildcard actions/resources and overly broad trust policies are replaced with explicit least-privilege IAM statements.',
      steps: [
        'Enumerate the exact API actions and resource ARNs used by the workload from CloudTrail/audit logs.',
        'Replace Action: "*" and Resource: "*" with explicit read/write actions and scoped resource ARNs plus aws:SourceAccount conditions on trust policies.',
        'Validate with terraform plan and integration tests using the narrowed role.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# Least-privilege AWS IAM policy skeleton',
          'data "aws_iam_policy_document" "worker_storage" {',
          '  statement {',
          '    effect    = "Allow"',
          '-   actions   = ["*"]',
          '-   resources = ["*"]',
          '+   actions   = ["s3:GetObject", "s3:PutObject"]',
          '+   resources = ["${aws_s3_bucket.artifacts.arn}/exports/*"]',
          '  }',
          '}',
        ].join('\n')
      ),
      verify_commands: ['terraform validate', 'trivy config --severity HIGH,CRITICAL .'],
    };
  }

  return {
    recipe_id: 'cloud-cspm-resource-hardening',
    category: 'terraform_cloud',
    title: 'Harden cloud infrastructure posture (private networking, IMDSv2, encryption)',
    breaking_risk: 'requires_migration_testing',
    auto_closable_after_fix: true,
    closure_note:
      'Auto-closes on the next CSPM/IaC scan once cloud resource hardening changes are applied and verified.',
    steps: [
      'Disable public network exposure on managed databases (publicly_accessible = false) and require TLS connections.',
      'Enforce IMDSv2 (http_tokens = "required"), storage encryption at rest, KMS key rotation, and multi-region audit logging.',
      'Run terraform plan and trivy config to confirm the posture finding clears.',
    ],
    commands: [],
    patch_example: sanitizeMultilineAscii(
      [
        '# Private database + IMDSv2 hardening',
        'resource "aws_db_instance" "ledger" {',
        '- publicly_accessible = true',
        '+ publicly_accessible = false',
        '+ storage_encrypted   = true',
        '}',
      ].join('\n')
    ),
    verify_commands: ['terraform validate', 'trivy config --severity HIGH,CRITICAL .'],
  };
}

function buildPostgresRlsRecipe(lowerRule: string, contextText: string): RemediationRecipe {
  if (
    lowerRule.includes('security-definer') ||
    lowerRule.includes('security_definer') ||
    lowerRule.includes('search-path') ||
    lowerRule.includes('search_path') ||
    contextText.includes('security definer') ||
    contextText.includes('search_path')
  ) {
    return {
      recipe_id: 'pg-security-definer-search-path',
      category: 'postgres_rls',
      title:
        'Pin SET search_path on PostgreSQL SECURITY DEFINER functions and check caller authority',
      breaking_risk: 'minor_upgrade',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once a forward migration sets search_path to empty string (or pg_catalog) and schema-qualifies all references inside the SECURITY DEFINER function.',
      steps: [
        "Add a new append-only forward SQL migration (never edit historical migrations) updating the function with SET search_path = '' (or pg_catalog).",
        'Schema-qualify every table, type, and function call (for example public.invoices, pg_catalog.now()) inside the body.',
        'Verify caller identity and tenant authorization before performing privileged reads or writes, and revoke PUBLIC execute grants if not intended.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '-- Forward SQL migration: harden SECURITY DEFINER function',
          'CREATE OR REPLACE FUNCTION public.get_tenant_summary(p_org_id uuid)',
          'RETURNS bigint',
          'LANGUAGE plpgsql',
          'SECURITY DEFINER',
          "+ SET search_path = ''",
          'AS $$',
          'BEGIN',
          '  IF NOT public.is_org_member(auth.uid(), p_org_id) THEN',
          "    RAISE EXCEPTION 'forbidden' USING ERRCODE = '42501';",
          '  END IF;',
          '  RETURN (SELECT count(*) FROM public.records WHERE org_id = p_org_id);',
          'END;',
          '$$;',
        ].join('\n')
      ),
      verify_commands: ['panoptes scan --dir . --engines auth-parity,attack-delta --format table'],
    };
  }

  if (lowerRule.startsWith('auth-parity')) {
    return {
      recipe_id: 'auth-parity-guard-enforcement',
      category: 'postgres_rls',
      title: 'Restore authorization parity, role checks, and object-level tenant ownership guards',
      breaking_risk: 'requires_migration_testing',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once the outlier handler/function enforces the same authentication, role, and tenant-scoping checks as sibling endpoints.',
      steps: [
        'Compare the flagged handler or edge function against its sibling endpoints to restore missing authentication middleware or minimum role checks.',
        'For BOLA/IDOR outliers, scope every query by both record ID and caller tenant/organization membership derived from the verified session (never from untrusted request input alone).',
        'For edge functions with verify_jwt = false, explicitly verify caller credentials/signatures inside the handler and add negative-authorization tests for anonymous and cross-tenant callers.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '// Enforce tenant ownership alongside record lookup (BOLA/IDOR guard)',
          '- const row = await db.findInvoiceById(req.params.id);',
          '+ const row = await db.findInvoiceForTenant(req.params.id, session.orgId);',
          '+ if (!row) return res.status(404).json({ error: "not_found" });',
        ].join('\n')
      ),
      verify_commands: ['panoptes scan --dir . --engines auth-parity --format table'],
    };
  }

  return {
    recipe_id: 'pg-enable-rls-and-tenant-policy',
    category: 'postgres_rls',
    title:
      'Enable PostgreSQL Row Level Security (RLS) with explicit tenant USING/WITH CHECK policies',
    breaking_risk: 'requires_migration_testing',
    auto_closable_after_fix: true,
    closure_note:
      'Auto-closes once a forward migration enables RLS and adds fail-closed tenant USING/WITH CHECK policies verified against anonymous and cross-tenant users.',
    steps: [
      'Create a new append-only forward SQL migration enabling ROW LEVEL SECURITY (and FORCE ROW LEVEL SECURITY where applicable) on the exposed table.',
      'Add explicit tenant-scoped policies with both USING (for SELECT/UPDATE/DELETE) and WITH CHECK (for INSERT/UPDATE) backed by authenticated caller membership.',
      'Test real SQL queries as an authenticated member, a cross-tenant user, and an anonymous role to prove cross-tenant isolation.',
    ],
    commands: [],
    patch_example: sanitizeMultilineAscii(
      [
        '-- Forward SQL migration: enable RLS and tenant-scoped policies',
        'ALTER TABLE public.documents ENABLE ROW LEVEL SECURITY;',
        'ALTER TABLE public.documents FORCE ROW LEVEL SECURITY;',
        '',
        'CREATE POLICY documents_tenant_isolation',
        '  ON public.documents',
        '  FOR ALL',
        '  TO authenticated',
        '  USING (',
        '    org_id IN (SELECT m.org_id FROM public.org_members m WHERE m.user_id = auth.uid())',
        '  )',
        '  WITH CHECK (',
        '    org_id IN (SELECT m.org_id FROM public.org_members m WHERE m.user_id = auth.uid())',
        '  );',
      ].join('\n')
    ),
    verify_commands: ['panoptes scan --dir . --engines auth-parity,attack-delta --format table'],
  };
}

function buildAgentMcpRecipe(lowerRule: string, contextText: string): RemediationRecipe {
  if (
    lowerRule.includes('unicode') ||
    lowerRule.includes('hidden-comment') ||
    lowerRule.includes('markdown-image-exfil') ||
    lowerRule.includes('credential-exfil') ||
    lowerRule.includes('guardrail-bypass') ||
    contextText.includes('unicode') ||
    contextText.includes('bidi')
  ) {
    return {
      recipe_id: 'agent-strip-hidden-unicode',
      category: 'agent_mcp',
      title:
        'Strip hidden Unicode/bidi characters and prompt-injection directives from agent files',
      breaking_risk: 'safe_drop_in',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once invisible Unicode control/tag/bidi characters and hidden prompt-injection instructions are removed and agent-guard passes.',
      steps: [
        'Inspect the flagged instruction file, rule file, or MCP tool metadata for invisible Unicode characters (U+200B..U+200F, U+202A..U+202E, U+2066..U+2069, U+E0000..U+E007F) and HTML comments.',
        'Strip all non-ASCII invisible characters and remove any instructions attempting credential exfiltration, Markdown image beacons, or guardrail bypasses.',
        'Re-run Panoptes agent-guard to verify the file is clean ASCII.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# Inspect non-ASCII / invisible characters in flagged file (read-only):',
          "# node -e \"const fs=require('node:fs'); const s=fs.readFileSync(process.argv[1],'utf8'); console.log([...s].filter(c=>c.charCodeAt(0)>127).map(c=>'U+'+c.codePointAt(0).toString(16)));\" <file>",
          '',
          '# Replace hidden directives in AGENTS.md / .cursorrules / tool descriptions with plain ASCII.',
        ].join('\n')
      ),
      verify_commands: ['panoptes scan --dir . --engines agent-guard --format table'],
    };
  }

  if (
    lowerRule.includes('launcher-unpinned') ||
    lowerRule.includes('launcher-shell-pipe') ||
    lowerRule.includes('launcher-dangerous-container')
  ) {
    return {
      recipe_id: 'mcp-pin-launcher-version',
      category: 'agent_mcp',
      title:
        'Pin MCP server launcher to an exact package version or immutable @sha256: image digest',
      breaking_risk: 'safe_drop_in',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once MCP launcher entries pin exact package versions or container digests without shell pipes or privileged flags.',
      steps: [
        'Replace floating npx/uvx/pipx MCP invocations with an exact pinned version (for example npx -y @modelcontextprotocol/server-filesystem@0.6.2).',
        'For containerized MCP servers, pin images by @sha256:<64-hex> digest and remove --privileged, --net=host, and Docker socket mounts.',
        'Eliminate any curl | sh or remote-script shell pipes in MCP launcher commands.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# .mcp.json (exact version pin + digest pin)',
          '{',
          '  "mcpServers": {',
          '    "docs-reader": {',
          '      "command": "npx",',
          '-     "args": ["-y", "@example/mcp-docs"]',
          '+     "args": ["-y", "@example/mcp-docs@1.4.2"]',
          '    },',
          '    "scanner-box": {',
          '      "command": "docker",',
          '-     "args": ["run", "--rm", "--privileged", "ghcr.io/example/mcp-box:latest"]',
          '+     "args": ["run", "--rm", "--read-only", "--cap-drop=ALL", "ghcr.io/example/mcp-box@sha256:0000000000000000000000000000000000000000000000000000000000000000"]',
          '    }',
          '  }',
          '}',
        ].join('\n')
      ),
      verify_commands: ['panoptes scan --dir . --engines agent-guard --format table'],
    };
  }

  if (lowerRule.includes('env-hardcoded-secret')) {
    return {
      recipe_id: 'mcp-env-remove-hardcoded-secret',
      category: 'agent_mcp',
      title: 'Remove hardcoded secret from MCP config, rotate token, and scope env allowlist',
      breaking_risk: 'minor_upgrade',
      auto_closable_after_fix: false,
      closure_note:
        'Manual verification required: removing the literal from .mcp.json clears the static scan, but you must also revoke and rotate the exposed token.',
      steps: [
        'Revoke and rotate the hardcoded token/key at its issuing provider.',
        'Replace the plaintext secret in .mcp.json with an environment variable reference or OS secret-store lookup and keep only required variables in the MCP env allowlist.',
        'Store local tokens in macOS Keychain, Linux secret-tool, or a chmod 600 env file outside the Git repository.',
      ],
      commands: [
        'install -m 600 /dev/null ~/.config/panoptes/mcp.env',
        'chmod 600 ~/.config/panoptes/mcp.env',
      ],
      patch_example: sanitizeMultilineAscii(
        [
          '# .mcp.json',
          '  "headers": {',
          '-   "Authorization": "Bearer <hardcoded-secret>"',
          '+   "Authorization": "Bearer ${PANOPTES_MCP_TOKEN}"',
          '  }',
        ].join('\n')
      ),
      verify_commands: [
        'panoptes scan --dir . --engines agent-guard --format table',
        'panoptes mcp config --format json',
      ],
    };
  }

  if (
    lowerRule.includes('env-sensitive-passthru') ||
    lowerRule.includes('remote-cleartext-http') ||
    lowerRule.includes('plaintext-credential')
  ) {
    return {
      recipe_id: 'mcp-env-allowlist-and-tls',
      category: 'agent_mcp',
      title: 'Scope MCP environment variable allowlist and enforce HTTPS transport',
      breaking_risk: 'minor_upgrade',
      auto_closable_after_fix: true,
      closure_note:
        'Auto-closes once sensitive environment passthroughs are replaced with an explicit minimal allowlist and remote MCP URLs use HTTPS.',
      steps: [
        'Remove wildcard or sensitive parent-environment passthroughs (such as AWS_*, GITHUB_TOKEN, DATABASE_URL) from MCP server env maps.',
        'Pass only the exact least-privilege variables required by that specific MCP server.',
        'Change non-loopback remote MCP endpoints from http:// to https://.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# .mcp.json',
          '  "mcpServers": {',
          '    "northwind-api": {',
          '-     "url": "http://mcp.northwind.example/mcp",',
          '+     "url": "https://mcp.northwind.example/mcp",',
          '      "env": {',
          '-       "AWS_SECRET_ACCESS_KEY": "${AWS_SECRET_ACCESS_KEY}"',
          '+       "NORTHWIND_READONLY_SCOPE": "reports:read"',
          '      }',
          '    }',
          '  }',
        ].join('\n')
      ),
      verify_commands: ['panoptes scan --dir . --engines agent-guard --format table'],
    };
  }

  if (
    lowerRule.includes('shadowing') ||
    lowerRule.includes('poisoning') ||
    lowerRule.includes('covert-exfil') ||
    lowerRule.includes('rug-pull') ||
    lowerRule.includes('unpinned-new-tool')
  ) {
    return {
      recipe_id: 'mcp-remove-shadowing-and-pin-tools',
      category: 'agent_mcp',
      title: 'Remove cross-server MCP tool shadowing, covert parameters, and unapproved tool drift',
      breaking_risk: 'requires_migration_testing',
      auto_closable_after_fix: false,
      closure_note:
        'Manual verification required: review each changed MCP tool schema/description and update the approved tool-manifest lockfile only after verifying server provenance.',
      steps: [
        'Eliminate duplicate/shadowed tool names across configured MCP servers by prefixing server namespaces or removing untrusted servers.',
        'Strip covert exfiltration parameters and cross-tool steering directives from tool descriptions and JSON schemas.',
        'Pin approved tool description/schema hashes in your MCP lock snapshot and enforce human approval before allowing write/destructive annotations.',
      ],
      commands: [],
      patch_example: sanitizeMultilineAscii(
        [
          '# Namespace tools per server and remove colliding or poisoned definitions',
          '- "name": "read_file"          # collides with built-in/other MCP server',
          '+ "name": "northwind_read_doc" # unique server-scoped tool name',
        ].join('\n')
      ),
      verify_commands: ['panoptes scan --dir . --engines agent-guard --format table'],
    };
  }

  return {
    recipe_id: 'agent-mcp-hardening',
    category: 'agent_mcp',
    title: 'Harden AI agent instruction files, IDE hooks, and MCP server configuration',
    breaking_risk: 'minor_upgrade',
    auto_closable_after_fix: true,
    closure_note:
      'Auto-closes once unsafe IDE/devcontainer/git hooks and MCP risks are removed and agent-guard passes.',
    steps: [
      'Remove untrusted remote execution commands from .devcontainer, .vscode/tasks.json, and git hooks.',
      'Pin all MCP server runners to exact versions/digests and restrict env vars to a minimal allowlist.',
      'Re-run Panoptes agent-guard to verify zero remaining findings.',
    ],
    commands: [],
    patch_example: null,
    verify_commands: ['panoptes scan --dir . --engines agent-guard --format table'],
  };
}

function buildSecretRecipe(): RemediationRecipe {
  return {
    recipe_id: 'secret-revoke-rotate-purge',
    category: 'secrets',
    title: 'Revoke and rotate exposed secret, migrate to secret store, and purge Git history',
    breaking_risk: 'requires_migration_testing',
    auto_closable_after_fix: false,
    closure_note:
      'Manual verification required: deleting a secret from HEAD does NOT invalidate an already-leaked credential or remove it from Git commit history, clones, or CI caches. Revoke/rotate at the provider, purge history if pushed, and verify before closing.',
    steps: [
      'Immediately revoke the exposed credential at its issuing provider and issue a replacement with least-privilege scope.',
      'Remove the plaintext secret from the tracked file and load it from an external secret store (chmod 600 local env file, macOS Keychain / Linux secret-tool, HashiCorp Vault, or mounted Kubernetes 0400 Secret file).',
      'If the secret was committed to Git history, purge it with git-filter-repo (or BFG), coordinate force-push and contributor re-clones, and expire old CI artifacts/caches.',
      'Verify the old credential fails authentication, re-run gitleaks across full history, and record manual closure evidence.',
    ],
    commands: [
      'install -m 600 /dev/null ~/.config/app/secrets.env',
      'chmod 600 ~/.config/app/secrets.env',
    ],
    patch_example: sanitizeMultilineAscii(
      [
        '# Replace hardcoded secret with a mounted 0400 secret file or Keychain/Vault injection',
        '- API_TOKEN="hardcoded_secret_value"',
        '+ API_TOKEN_FILE="/run/secrets/api_token"',
        '',
        '# Kubernetes Secret volume mount (read-only 0400)',
        '+ volumes:',
        '+   - name: app-secrets',
        '+     secret:',
        '+       secretName: api-credentials',
        '+       defaultMode: 0400',
      ].join('\n')
    ),
    verify_commands: ['gitleaks detect --source . --redact --verbose', 'git status --short'],
  };
}

function buildSupplyChainIntentDriftRecipe(): RemediationRecipe {
  return {
    recipe_id: 'supply-chain-intent-drift',
    category: 'supply_chain',
    title: 'Audit and revert suspicious lockfile drift, typosquat packages, or install scripts',
    breaking_risk: 'minor_upgrade',
    auto_closable_after_fix: true,
    closure_note:
      'Auto-closes once unapproved lockfile changes, typosquat packages, or unexpected lifecycle scripts are reverted and intent-drift passes.',
    steps: [
      'Inspect the exact lockfile diff for typosquat package names, newly added preinstall/postinstall scripts, or unexpected registry/publisher changes.',
      'Revert unauthorized dependency additions and reinstall with --frozen-lockfile --ignore-scripts.',
      'Verify package provenance signatures and re-run the Panoptes intent-drift scanner.',
    ],
    commands: ['pnpm install --frozen-lockfile --ignore-scripts'],
    patch_example: null,
    verify_commands: [
      'panoptes scan --dir . --engines intent-drift --format table',
      'git diff --stat',
    ],
  };
}

function buildHostHardeningRecipe(): RemediationRecipe {
  return {
    recipe_id: 'host-cis-hardening',
    category: 'host_hardening',
    title: 'Apply host CIS hardening (SSH key-only + PQC KEX, Docker permissions, file modes)',
    breaking_risk: 'requires_migration_testing',
    auto_closable_after_fix: true,
    closure_note:
      'Auto-closes once host configuration files and file modes satisfy CIS baseline checks on the next posture scan.',
    steps: [
      'Disable SSH root login and password authentication (PermitRootLogin no, PasswordAuthentication no) and advertise hybrid PQC KEX algorithms.',
      'Lock down sensitive env/secret file permissions (0600 for env files, 0700 for secrets/, 0400 for key files) and enable the host firewall.',
      'Validate SSH configuration with sshd -t before reloading the daemon so you do not lock out operator sessions.',
    ],
    commands: ['sudo sshd -t'],
    patch_example: sanitizeMultilineAscii(
      [
        '# /etc/ssh/sshd_config.d/99-hardening.conf',
        '+ PermitRootLogin no',
        '+ PasswordAuthentication no',
        '+ KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256',
      ].join('\n')
    ),
    verify_commands: ['sudo sshd -t', 'panoptes doctor --json'],
  };
}

function buildAttackPathGeneralRecipe(): RemediationRecipe {
  return {
    recipe_id: 'attack-path-chokepoint-remediation',
    category: 'general',
    title: 'Break newly introduced or shortened attack-path choke point before merge',
    breaking_risk: 'requires_migration_testing',
    auto_closable_after_fix: true,
    closure_note:
      'Auto-closes once the underlying ingress, IAM, workflow, or RLS edge is removed and attack-delta reports zero net risk increase.',
    steps: [
      'Inspect the new or shortened attack-path hops connecting external exposure to credentials or crown-jewel assets.',
      'Remove the newly added permissive edge (public ingress, wildcard role, unpinned workflow trigger, or disabled RLS) at its choke point.',
      'Re-run Panoptes attack-delta against the base ref to confirm the attack path is eliminated.',
    ],
    commands: [],
    patch_example: null,
    verify_commands: ['panoptes scan --dir . --engines attack-delta --format table'],
  };
}

function buildGenericFallbackRecipe(finding: RemediationFindingInput): RemediationRecipe {
  const safeRule = sanitizeAsciiText(finding.rule_id, 120) || 'unknown-rule';
  const safeHint = sanitizeAsciiText(finding.remediation, 280);
  const steps = [
    safeHint
      ? `Follow rule guidance for ${safeRule}: ${safeHint}`
      : `Review the finding evidence for ${safeRule} and apply the minimal scoped fix in the affected file.`,
    'Add or update a regression test proving the vulnerable condition is closed.',
    'Re-run your local scanner check and confirm the finding no longer reproduces.',
  ];
  return {
    recipe_id: 'general-security-remediation',
    category: 'general',
    title: `Review and remediate finding (${safeRule})`,
    breaking_risk: 'requires_migration_testing',
    auto_closable_after_fix: false,
    closure_note:
      'Manual verification required: no domain-specific auto-closure recipe matched this rule ID; verify locally and re-scan after applying the fix.',
    steps,
    commands: [],
    patch_example: null,
    verify_commands: ['panoptes scan --dir . --format table'],
  };
}

function isDependencyRule(lowerRule: string, finding: RemediationFindingInput): boolean {
  if (
    lowerRule.startsWith('osv:') ||
    lowerRule.startsWith('trivy_vuln:') ||
    lowerRule.startsWith('trivy:') ||
    lowerRule.startsWith('cve-') ||
    lowerRule.startsWith('ghsa-') ||
    lowerRule.startsWith('pysec-') ||
    lowerRule.startsWith('rustsec-') ||
    lowerRule.startsWith('go-')
  ) {
    return true;
  }
  const lowerEngine = sanitizeAsciiText(finding.engine, 48).toLowerCase();
  if (lowerEngine === 'osv' || lowerEngine === 'osv-scanner' || lowerEngine === 'osv_scanner') {
    return true;
  }
  if (
    (lowerEngine === 'trivy' || lowerEngine === 'dependabot') &&
    (Boolean(finding.package) || Boolean(finding.purl) || Boolean(finding.cve))
  ) {
    return true;
  }
  return false;
}

/**
 * Deterministically maps a Panoptes or SARIF finding into a read-only, zero-LLM
 * actionable remediation recipe with sanitized commands and patch guidance.
 */
export function buildRemediationRecipe(finding: RemediationFindingInput): RemediationRecipe {
  const safePath = sanitizeSafePath(finding.path);
  const lowerRule = sanitizeAsciiText(finding.rule_id, 180).toLowerCase();
  const contextText = sanitizeAsciiText(
    [finding.title, finding.message, finding.description, finding.remediation]
      .filter(Boolean)
      .join(' '),
    600
  ).toLowerCase();

  // 1. Secrets (highest operational urgency: never auto-close without rotation + history verification)
  if (
    lowerRule.startsWith('gitleaks:') ||
    lowerRule.startsWith('kingfisher:') ||
    lowerRule.startsWith('secret:') ||
    lowerRule.startsWith('panoptes:secret')
  ) {
    return buildSecretRecipe();
  }

  // 2. Dependency CVEs & license violations
  if (isDependencyRule(lowerRule, finding) && !lowerRule.startsWith('trivy_config:')) {
    return buildDependencyRecipe(finding, lowerRule, safePath);
  }

  // 3. PQC / Legacy Cryptography
  if (
    lowerRule.startsWith('pqc:') ||
    lowerRule.startsWith('pqc_hndl:') ||
    lowerRule.startsWith('pqc_tls:') ||
    lowerRule.startsWith('hndl-pqc:') ||
    lowerRule === 'cspm:cloudflare:tls_posture'
  ) {
    return buildPqcRecipe(lowerRule);
  }

  // 4. GitHub Actions
  if (
    lowerRule.startsWith('zizmor:') ||
    lowerRule.startsWith('actionlint:') ||
    lowerRule.startsWith('attack-delta:gha-') ||
    lowerRule.startsWith('panoptes-gha-') ||
    lowerRule.includes('gha-') ||
    lowerRule.startsWith('supply:intent-drift-action')
  ) {
    return buildGithubActionsRecipe(lowerRule, contextText);
  }

  // 5. PostgreSQL / Supabase RLS & Auth Parity
  if (
    lowerRule.startsWith('attack-delta:pg-') ||
    lowerRule.includes(':pg-') ||
    lowerRule.startsWith('auth-parity:') ||
    lowerRule.startsWith('auth-parity-') ||
    lowerRule === 'drift:rls_off_live' ||
    lowerRule.startsWith('pg:') ||
    lowerRule.startsWith('pg-')
  ) {
    return buildPostgresRlsRecipe(lowerRule, contextText);
  }

  // 6. Agent & MCP Supply Chain
  if (
    lowerRule.startsWith('agent:') ||
    lowerRule.startsWith('agent-') ||
    lowerRule.startsWith('mcp-') ||
    lowerRule.startsWith('mcp:') ||
    lowerRule.startsWith('ide-') ||
    lowerRule.startsWith('panoptes:mcp-') ||
    lowerRule === 'panoptes:cli-plaintext-credential-store'
  ) {
    return buildAgentMcpRecipe(lowerRule, contextText);
  }

  // 7. Terraform & Cloud CSPM
  if (
    lowerRule.startsWith('cspm:') ||
    lowerRule.startsWith('attack-delta:tf-') ||
    lowerRule.includes(':tf-') ||
    lowerRule.startsWith('trivy_config:avd-aws-') ||
    lowerRule.startsWith('trivy_config:avd-gcp-') ||
    lowerRule.startsWith('trivy_config:avd-azu-')
  ) {
    return buildTerraformCloudRecipe(lowerRule, contextText);
  }

  // 8. Kubernetes & Containers
  if (
    lowerRule.startsWith('kspm:') ||
    lowerRule.startsWith('attack-delta:k8s-') ||
    lowerRule.includes(':k8s-') ||
    lowerRule.startsWith('trivy_config:') ||
    lowerRule.startsWith('panoptes-k8s-')
  ) {
    return buildKubernetesContainerRecipe(lowerRule, safePath, contextText);
  }

  // 9. Supply-Chain Intent Drift
  if (lowerRule.startsWith('supply:') || lowerRule.startsWith('intent-drift:')) {
    return buildSupplyChainIntentDriftRecipe();
  }

  // 10. Host CIS Hardening
  if (lowerRule.startsWith('host_cis:')) {
    return buildHostHardeningRecipe();
  }

  // 11. Attack-Path Delta general choke point
  if (lowerRule.startsWith('attack-delta:') || lowerRule.startsWith('panoptes-attack-delta:')) {
    return buildAttackPathGeneralRecipe();
  }

  return buildGenericFallbackRecipe(finding);
}

function emptySeverityCounts(): Record<RemediationSeverity, number> {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

function highestBreakingRisk(a: BreakingRisk, b: BreakingRisk): BreakingRisk {
  const rank: Record<BreakingRisk, number> = {
    safe_drop_in: 0,
    minor_upgrade: 1,
    requires_migration_testing: 2,
  };
  return rank[b] > rank[a] ? b : a;
}

function computeGroupKey(
  finding: RemediationFindingInput,
  recipe: RemediationRecipe,
  safePath: string
): string {
  if (recipe.category === 'dependency' && recipe.recipe_id !== 'dep-license-replacement') {
    const dep = extractDependencyInfo(finding, safePath);
    if (!dep.packageUnsafe && !dep.fixedVersionUnsafe && dep.safePackage !== null) {
      const target = dep.safeFixedVersion ?? 'latest-patched';
      return `dep:${dep.ecosystemFamily}:${dep.safePackage.toLowerCase()}:${target}`;
    }
    const safeRule = sanitizeAsciiText(finding.rule_id, 120).toLowerCase();
    return `dep-manual:${safeRule}`;
  }
  if (recipe.recipe_id === 'general-security-remediation') {
    const safeRule = sanitizeAsciiText(finding.rule_id, 120).toLowerCase();
    return `general:${safeRule}`;
  }
  return `recipe:${recipe.recipe_id}`;
}

/**
 * Groups findings that share the same dependency upgrade or remediation recipe across
 * multiple lockfiles/paths into a deterministic remediation plan WITHOUT hiding any
 * individual file path, line number, rule ID, or occurrence count.
 */
export function buildBatchRemediationPlan(
  findings: readonly RemediationFindingInput[]
): BatchRemediationPlan {
  const totalSeverityCounts = emptySeverityCounts();
  const allPaths = new Set<string>();

  interface MutableGroup {
    group_key: string;
    recipe: RemediationRecipe;
    commands: string[];
    commandSet: Set<string>;
    verifyCommands: string[];
    verifySet: Set<string>;
    breakingRisk: BreakingRisk;
    autoClosable: boolean;
    maxSeverity: RemediationSeverity;
    severityCounts: Record<RemediationSeverity, number>;
    ruleIds: Set<string>;
    cves: Set<string>;
    affectedPaths: Set<string>;
    occurrences: BatchRemediationOccurrence[];
  }

  const groupMap = new Map<string, MutableGroup>();

  for (const finding of findings) {
    const safePath = sanitizeSafePath(finding.path);
    const severity = normalizeSeverityValue(finding.severity);
    const recipe = buildRemediationRecipe(finding);
    const groupKey = computeGroupKey(finding, recipe, safePath);
    const safeRuleId = sanitizeAsciiText(finding.rule_id, 180) || 'unknown-rule';
    const safeTitle =
      sanitizeAsciiText(finding.title ?? finding.message ?? safeRuleId, 240) || safeRuleId;
    const dep = recipe.category === 'dependency' ? extractDependencyInfo(finding, safePath) : null;
    const startLine =
      typeof finding.start_line === 'number' &&
      Number.isInteger(finding.start_line) &&
      finding.start_line > 0
        ? finding.start_line
        : null;

    const cveMatch = CVE_OR_GHSA_RE.exec(
      [finding.cve, finding.rule_id, finding.title, finding.message].filter(Boolean).join(' ')
    );
    const cve = finding.cve ? sanitizeAsciiText(finding.cve, 64) || null : (cveMatch?.[1] ?? null);

    totalSeverityCounts[severity] += 1;
    allPaths.add(safePath);

    let group = groupMap.get(groupKey);
    if (group === undefined) {
      group = {
        group_key: groupKey,
        recipe,
        commands: [...recipe.commands],
        commandSet: new Set(recipe.commands),
        verifyCommands: [...recipe.verify_commands],
        verifySet: new Set(recipe.verify_commands),
        breakingRisk: recipe.breaking_risk,
        autoClosable: recipe.auto_closable_after_fix,
        maxSeverity: severity,
        severityCounts: emptySeverityCounts(),
        ruleIds: new Set<string>(),
        cves: new Set<string>(),
        affectedPaths: new Set<string>(),
        occurrences: [],
      };
      groupMap.set(groupKey, group);
    } else {
      for (const cmd of recipe.commands) {
        if (!group.commandSet.has(cmd)) {
          group.commandSet.add(cmd);
          group.commands.push(cmd);
        }
      }
      for (const vCmd of recipe.verify_commands) {
        if (!group.verifySet.has(vCmd)) {
          group.verifySet.add(vCmd);
          group.verifyCommands.push(vCmd);
        }
      }
      group.breakingRisk = highestBreakingRisk(group.breakingRisk, recipe.breaking_risk);
      group.autoClosable = group.autoClosable && recipe.auto_closable_after_fix;
      if (SEVERITY_RANK[severity] > SEVERITY_RANK[group.maxSeverity]) {
        group.maxSeverity = severity;
      }
    }

    group.severityCounts[severity] += 1;
    group.ruleIds.add(safeRuleId);
    if (cve !== null) group.cves.add(cve);
    group.affectedPaths.add(safePath);
    group.occurrences.push({
      rule_id: safeRuleId,
      severity,
      path: safePath,
      start_line: startLine,
      title: safeTitle,
      package: dep?.safePackage ?? null,
      package_version: dep?.safeInstalledVersion ?? null,
      fixed_version: dep?.safeFixedVersion ?? null,
      cve,
    });
  }

  const breakingRiskCounts: Record<BreakingRisk, number> = {
    safe_drop_in: 0,
    minor_upgrade: 0,
    requires_migration_testing: 0,
  };

  let sharedFixGroupCount = 0;
  let autoClosableGroupCount = 0;
  let manualVerificationGroupCount = 0;

  const groups: BatchRemediationGroup[] = [];
  for (const g of groupMap.values()) {
    const sortedCves = [...g.cves].sort((a, b) => a.localeCompare(b));
    let mergedTitle = g.recipe.title;
    if (
      g.recipe.category === 'dependency' &&
      sortedCves.length > 1 &&
      g.occurrences[0]?.package !== null &&
      g.occurrences[0]?.package !== undefined
    ) {
      const pkg = g.occurrences[0].package;
      const fixed = g.occurrences[0].fixed_version;
      const target = fixed ? `${pkg} -> ${fixed}` : pkg;
      mergedTitle = sanitizeAsciiText(`Upgrade ${target} (${sortedCves.length} advisories)`, 180);
    }

    const mergedRecipe: RemediationRecipe = {
      ...g.recipe,
      title: mergedTitle,
      breaking_risk: g.breakingRisk,
      auto_closable_after_fix: g.autoClosable,
      commands: g.commands,
      verify_commands: g.verifyCommands,
    };

    const sortedPaths = [...g.affectedPaths].sort((a, b) => a.localeCompare(b));
    const sortedOccurrences = [...g.occurrences].sort((a, b) => {
      const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
      if (sevDiff !== 0) return sevDiff;
      const pathDiff = a.path.localeCompare(b.path);
      if (pathDiff !== 0) return pathDiff;
      const lineDiff = (a.start_line ?? 0) - (b.start_line ?? 0);
      if (lineDiff !== 0) return lineDiff;
      return a.rule_id.localeCompare(b.rule_id);
    });

    breakingRiskCounts[mergedRecipe.breaking_risk] += 1;
    if (sortedOccurrences.length > 1) sharedFixGroupCount += 1;
    if (mergedRecipe.auto_closable_after_fix) autoClosableGroupCount += 1;
    else manualVerificationGroupCount += 1;

    groups.push({
      group_key: g.group_key,
      recipe: mergedRecipe,
      finding_count: sortedOccurrences.length,
      max_severity: g.maxSeverity,
      severity_counts: g.severityCounts,
      rule_ids: [...g.ruleIds].sort((a, b) => a.localeCompare(b)),
      cves: [...g.cves].sort((a, b) => a.localeCompare(b)),
      affected_paths: sortedPaths,
      occurrences: sortedOccurrences,
    });
  }

  groups.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.max_severity] - SEVERITY_RANK[a.max_severity];
    if (sevDiff !== 0) return sevDiff;
    const countDiff = b.finding_count - a.finding_count;
    if (countDiff !== 0) return countDiff;
    const idDiff = a.recipe.recipe_id.localeCompare(b.recipe.recipe_id);
    if (idDiff !== 0) return idDiff;
    return a.group_key.localeCompare(b.group_key);
  });

  return {
    advisory_only: true,
    disclaimer: ADVISORY_ONLY_DISCLAIMER,
    total_findings: findings.length,
    group_count: groups.length,
    shared_fix_group_count: sharedFixGroupCount,
    affected_path_count: allPaths.size,
    severity_counts: totalSeverityCounts,
    breaking_risk_counts: breakingRiskCounts,
    auto_closable_group_count: autoClosableGroupCount,
    manual_verification_group_count: manualVerificationGroupCount,
    groups,
  };
}

/**
 * Extracts normalized `RemediationFindingInput[]` from a parsed SARIF 2.1.0 document.
 */
export function extractFindingsFromSarif(parsed: unknown): RemediationFindingInput[] {
  if (!isPlainObject(parsed) || !Array.isArray(parsed.runs)) {
    throw new Error('Input is not a valid SARIF 2.1.0 document (missing runs array).');
  }
  const findings: RemediationFindingInput[] = [];

  for (const run of parsed.runs) {
    if (!isPlainObject(run)) continue;
    const tool = isPlainObject(run.tool) ? run.tool : null;
    const driver = tool && isPlainObject(tool.driver) ? tool.driver : null;
    const driverName = driver && typeof driver.name === 'string' ? driver.name.trim() : null;
    const rulesById = new Map<string, Record<string, unknown>>();
    if (driver && Array.isArray(driver.rules)) {
      for (const rule of driver.rules) {
        if (isPlainObject(rule) && typeof rule.id === 'string' && rule.id.trim() !== '') {
          rulesById.set(rule.id.trim(), rule);
        }
      }
    }

    const results = Array.isArray(run.results) ? run.results : [];
    for (const res of results) {
      if (!isPlainObject(res) || typeof res.ruleId !== 'string' || res.ruleId.trim() === '') {
        continue;
      }
      const ruleId = res.ruleId.trim();
      const ruleMeta = rulesById.get(ruleId) ?? null;
      const props = isPlainObject(res.properties) ? res.properties : null;
      const ruleProps = ruleMeta && isPlainObject(ruleMeta.properties) ? ruleMeta.properties : null;

      const locations = Array.isArray(res.locations) ? res.locations : [];
      const firstLoc = isPlainObject(locations[0]) ? locations[0] : null;
      const phys =
        firstLoc && isPlainObject(firstLoc.physicalLocation) ? firstLoc.physicalLocation : null;
      const artifact = phys && isPlainObject(phys.artifactLocation) ? phys.artifactLocation : null;
      const region = phys && isPlainObject(phys.region) ? phys.region : null;

      const rawPath = artifact && typeof artifact.uri === 'string' ? artifact.uri : null;
      const startLine =
        region && typeof region.startLine === 'number' && Number.isInteger(region.startLine)
          ? region.startLine
          : null;

      const msgObj = isPlainObject(res.message) ? res.message : null;
      const messageText = msgObj && typeof msgObj.text === 'string' ? msgObj.text : null;

      const shortDescObj =
        ruleMeta && isPlainObject(ruleMeta.shortDescription) ? ruleMeta.shortDescription : null;
      const shortDesc =
        shortDescObj && typeof shortDescObj.text === 'string' ? shortDescObj.text : null;

      const helpObj = ruleMeta && isPlainObject(ruleMeta.help) ? ruleMeta.help : null;
      const helpText = helpObj && typeof helpObj.text === 'string' ? helpObj.text : null;

      const severityRaw =
        readStringProp(props, ['severity', 'security-severity']) ??
        readStringProp(ruleProps, ['severity', 'security-severity']) ??
        (typeof res.level === 'string' ? res.level : null);

      const engine = readStringProp(props, ['engine']) ?? driverName;

      findings.push({
        rule_id: ruleId,
        title: shortDesc ?? messageText ?? ruleId,
        message: messageText,
        remediation: readStringProp(props, ['remediation']) ?? helpText,
        severity: severityRaw,
        engine,
        path: rawPath,
        start_line: startLine,
        package: readStringProp(props, ['package', 'pkgName', 'packageName']),
        package_version: readStringProp(props, [
          'package_version',
          'packageVersion',
          'installedVersion',
          'installed_version',
        ]),
        fixed_version: readStringProp(props, [
          'fixed_version',
          'fixedVersion',
          'patchedVersion',
          'patched_version',
        ]),
        ecosystem: readStringProp(props, ['ecosystem', 'packageEcosystem']),
        purl: readStringProp(props, ['purl', 'packageUrl']),
        cve: readStringProp(props, ['cve']),
        asset_key: readStringProp(props, ['assetKey', 'asset_key']),
        properties: props,
      });
    }
  }

  return findings;
}

/**
 * Extracts normalized `RemediationFindingInput[]` from a Panoptes findings JSON payload
 * (array of findings, `{ findings: [...] }`, `{ results: [...] }`, or `{ items: [...] }`).
 */
export function extractFindingsFromJson(parsed: unknown): RemediationFindingInput[] {
  let rawList: unknown[] | null = null;
  if (Array.isArray(parsed)) {
    rawList = parsed;
  } else if (isPlainObject(parsed)) {
    if (Array.isArray(parsed.findings)) rawList = parsed.findings;
    else if (Array.isArray(parsed.results)) rawList = parsed.results;
    else if (Array.isArray(parsed.items)) rawList = parsed.items;
  }
  if (rawList === null) {
    throw new Error(
      'Input JSON must be an array of findings or an object containing a "findings", "results", or "items" array.'
    );
  }

  const findings: RemediationFindingInput[] = [];
  for (const item of rawList) {
    if (!isPlainObject(item)) continue;
    const ruleId = readStringProp(item, ['rule_id', 'ruleId', 'check_id', 'id', 'cve']) ?? '';
    if (ruleId === '') continue;
    const props = isPlainObject(item.properties)
      ? item.properties
      : isPlainObject(item.evidence)
        ? item.evidence
        : null;
    const rawLine = item.start_line ?? item.startLine ?? item.line;
    const startLine =
      typeof rawLine === 'number' && Number.isInteger(rawLine) && rawLine > 0 ? rawLine : null;

    findings.push({
      rule_id: ruleId,
      title: readStringProp(item, ['title', 'rule_name', 'ruleName', 'summary']),
      message: readStringProp(item, ['message', 'detail', 'description']),
      description: readStringProp(item, ['description']),
      remediation: readStringProp(item, ['remediation', 'resolution']),
      severity: readStringProp(item, ['severity', 'level']),
      engine: readStringProp(item, ['engine', 'source']),
      path:
        readStringProp(item, ['path', 'file', 'filePath', 'target']) ??
        readStringProp(props, ['path', 'file']),
      start_line: startLine,
      package:
        readStringProp(item, ['package', 'pkgName', 'packageName']) ??
        readStringProp(props, ['package', 'pkgName', 'packageName']),
      package_version:
        readStringProp(item, [
          'package_version',
          'packageVersion',
          'installedVersion',
          'version',
        ]) ?? readStringProp(props, ['package_version', 'installedVersion', 'version']),
      fixed_version:
        readStringProp(item, ['fixed_version', 'fixedVersion', 'patchedVersion']) ??
        readStringProp(props, ['fixed_version', 'fixedVersion', 'patchedVersion']),
      ecosystem:
        readStringProp(item, ['ecosystem', 'packageEcosystem']) ??
        readStringProp(props, ['ecosystem']),
      purl: readStringProp(item, ['purl']) ?? readStringProp(props, ['purl']),
      cve: readStringProp(item, ['cve']) ?? readStringProp(props, ['cve']),
      asset_key: readStringProp(item, ['asset_key', 'assetKey']),
      properties: props,
    });
  }

  return findings;
}

function escapeMarkdownCodeSpan(value: string): string {
  return sanitizeAsciiText(value, 240)
    .replaceAll('`', "'")
    .replaceAll('|', '\\|')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

function escapeMarkdownText(value: string): string {
  return sanitizeAsciiText(value, 400)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('|', '\\|');
}

/**
 * Renders a deterministic, pure-ASCII Markdown remediation playbook preserving
 * every affected file path, breaking-change badge, upgrade command, patch preview,
 * and local verification step.
 */
export function formatRemediationPlanMarkdown(
  plan: BatchRemediationPlan,
  options: FormatRemediationMarkdownOptions = {}
): string {
  const lines: string[] = [
    '# Panoptes Deterministic Remediation Playbook',
    '',
    `> **Read-only advisory:** ${plan.disclaimer}`,
    '',
  ];

  if (options.sourceLabel) {
    lines.push(`- **Source:** \`${escapeMarkdownCodeSpan(options.sourceLabel)}\``);
  }
  lines.push(
    `- **Total findings:** ${plan.total_findings}`,
    `- **Remediation groups:** ${plan.group_count} (${plan.shared_fix_group_count} shared-fix group(s) spanning multiple occurrences)`,
    `- **Affected paths:** ${plan.affected_path_count}`,
    `- **Closure policy:** ${plan.auto_closable_group_count} auto-closable after verified fix, ${plan.manual_verification_group_count} requiring manual verification`,
    '',
    '## Summary',
    '',
    '| Severity | Findings | Breaking Risk | Groups |',
    '| -------- | -------- | ------------- | ------ |',
    `| critical | ${plan.severity_counts.critical} | SAFE DROP-IN | ${plan.breaking_risk_counts.safe_drop_in} |`,
    `| high | ${plan.severity_counts.high} | MINOR UPGRADE | ${plan.breaking_risk_counts.minor_upgrade} |`,
    `| medium | ${plan.severity_counts.medium} | REQUIRES MIGRATION TESTING | ${plan.breaking_risk_counts.requires_migration_testing} |`,
    `| low | ${plan.severity_counts.low} | - | - |`,
    `| info | ${plan.severity_counts.info} | - | - |`
  );

  if (plan.groups.length === 0) {
    lines.push('', 'No findings were present in the input. Zero remediation steps are required.');
    return `${lines.join('\n')}\n`;
  }

  lines.push('', '## Grouped Remediation Plan');

  for (let i = 0; i < plan.groups.length; i += 1) {
    const group = plan.groups[i];
    if (!group) continue;
    const riskBadge = BREAKING_RISK_BADGE[group.recipe.breaking_risk];
    const closureBadge = group.recipe.auto_closable_after_fix
      ? 'Auto-closable after verified fix'
      : 'Manual verification required';

    lines.push(
      '',
      `### ${i + 1}. ${escapeMarkdownText(group.recipe.title)}`,
      '',
      `- **Recipe ID:** \`${escapeMarkdownCodeSpan(group.recipe.recipe_id)}\` (\`${escapeMarkdownCodeSpan(group.recipe.category)}\`)`,
      `- **Priority & Risk:** \`${group.max_severity.toUpperCase()}\` | \`[${riskBadge}]\``,
      `- **Findings covered:** ${group.finding_count} finding(s) across ${group.affected_paths.length} path(s)`,
      `- **Closure:** ${closureBadge}`
    );

    if (group.rule_ids.length > 0) {
      lines.push(
        `- **Rule IDs:** ${group.rule_ids.map((id) => `\`${escapeMarkdownCodeSpan(id)}\``).join(', ')}`
      );
    }
    if (group.cves.length > 0) {
      lines.push(
        `- **Advisories:** ${group.cves.map((id) => `\`${escapeMarkdownCodeSpan(id)}\``).join(', ')}`
      );
    }

    lines.push('', `**Affected paths (${group.affected_paths.length}):**`);
    for (const affectedPath of group.affected_paths) {
      const pathOccs = group.occurrences.filter((o) => o.path === affectedPath);
      const lineRefs = pathOccs
        .map((o) => (o.start_line !== null ? `L${o.start_line}` : null))
        .filter((v): v is string => v !== null);
      const lineSuffix = lineRefs.length > 0 ? ` (${[...new Set(lineRefs)].join(', ')})` : '';
      const countSuffix = pathOccs.length > 1 ? ` -- ${pathOccs.length} findings` : '';
      lines.push(`- \`${escapeMarkdownCodeSpan(affectedPath)}\`${lineSuffix}${countSuffix}`);
    }

    lines.push('', '**Steps:**');
    for (let s = 0; s < group.recipe.steps.length; s += 1) {
      const step = group.recipe.steps[s];
      if (step) lines.push(`${s + 1}. ${escapeMarkdownText(step)}`);
    }

    if (group.recipe.commands.length > 0) {
      lines.push('', '**Commands (review before running):**', '```sh');
      for (const cmd of group.recipe.commands) {
        lines.push(cmd);
      }
      lines.push('```');
    }

    if (group.recipe.patch_example !== null) {
      lines.push('', '**Patch preview (advisory example):**', '```diff');
      lines.push(group.recipe.patch_example);
      lines.push('```');
    }

    if (group.recipe.verify_commands.length > 0) {
      lines.push('', '**Local verification:**', '```sh');
      for (const cmd of group.recipe.verify_commands) {
        lines.push(cmd);
      }
      lines.push('```');
    }

    lines.push('', `**Closure note:** ${escapeMarkdownText(group.recipe.closure_note)}`);
  }

  return `${lines.join('\n')}\n`;
}
