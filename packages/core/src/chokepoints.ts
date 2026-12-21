// Pure deterministic Chokepoint & Fix-Impact Ranking ("Minimum Fixes to Eliminate Maximum Risk").
// Zero LLM calls, zero database or network side effects. Clusters active findings into concrete
// remediation actions, weights each finding by composite risk + severity + CISA KEV boost +
// attack-path chokepoint multiplier, and runs a greedy marginal-gain Weighted Set-Cover solver
// that never double-counts already-broken attack paths.

import type { FindingSource, FindingStatus, Severity } from './enums.js';
import { extractFindingReachability } from './reachability.js';
import {
  type BreakingRisk,
  type RemediationFindingInput,
  buildRemediationRecipe,
  isSafePackageName,
  isSafeVersion,
  sanitizeAsciiText,
} from './remediation-recipes.js';
import {
  type ReachabilityState,
  computeFindingRiskScore,
  normalizeFindingPath,
} from './triage-score.js';

export const FIX_ACTION_KINDS = [
  'dependency_upgrade',
  'route_auth_guard',
  'secret_rotation',
  'cloud_posture_hardening',
  'code_rule_remediation',
] as const;
export type FixActionKind = (typeof FIX_ACTION_KINDS)[number];

export const FIX_EFFORT_TIERS = ['quick', 'moderate', 'involved'] as const;
export type FixEffortTier = (typeof FIX_EFFORT_TIERS)[number];

export const ACTIVE_CHOKEPOINT_FINDING_STATUSES = [
  'open',
  'triaged',
  'awaiting_promotion',
] as const;
export type ActiveChokepointFindingStatus = (typeof ACTIVE_CHOKEPOINT_FINDING_STATUSES)[number];

const ACTIVE_STATUS_SET: ReadonlySet<string> = new Set(ACTIVE_CHOKEPOINT_FINDING_STATUSES);

export const CHOKEPOINT_SEVERITY_WEIGHTS: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 40,
  high: 25,
  medium: 12,
  low: 4,
  info: 1,
});

const SEVERITY_ORDER: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
});

const EFFORT_ORDER: Readonly<Record<FixEffortTier, number>> = Object.freeze({
  quick: 1,
  moderate: 2,
  involved: 3,
});

export const CHOKEPOINT_WEIGHTS = Object.freeze({
  kevBoost: 35,
  publicExploitBoost: 15,
  crownJewelChainMultiplierStep: 0.6,
  standardChainMultiplierStep: 0.3,
  maxChokepointMultiplierBonus: 3.0,
  crownJewelChainBreakBonus: 60,
  standardChainBreakBonus: 30,
  chainScoreBonusScale: 4,
  maxChainScoreBonus: 40,
});

export const FIX_IMPACT_DEFAULT_LIMIT = 10;
export const FIX_IMPACT_MAX_LIMIT = 25;

export interface ChokepointFindingInput {
  readonly id: string;
  readonly rule_id: string;
  readonly source: FindingSource;
  readonly severity: Severity;
  readonly status: FindingStatus;
  readonly title: string;
  readonly asset_key: string;
  readonly asset_kind?: string | null;
  readonly repo?: string | null;
  readonly path?: string | null;
  readonly start_line?: number | null;
  readonly package_name?: string | null;
  readonly package_version?: string | null;
  readonly fixed_version?: string | null;
  readonly ecosystem?: string | null;
  readonly purl?: string | null;
  readonly cve?: string | null;
  readonly remediation?: string | null;
  readonly evidence?: Readonly<Record<string, unknown>> | null;
  readonly location?: Readonly<Record<string, unknown>> | null;
  /** Optional pre-computed composite risk score (0..100), e.g., from ctem_risk_scores. */
  readonly composite_risk_score?: number | null;
  readonly in_kev?: boolean;
  readonly public_exploit?: boolean;
  readonly malicious_package?: boolean;
  readonly epss?: number | null;
  readonly internet_exposed?: boolean;
  readonly crown_jewel?: boolean;
  readonly sla_breached?: boolean;
  readonly sla_at_risk?: boolean;
  readonly reachability?: ReachabilityState | null;
  /** Optional graph node IDs or natural keys this finding attaches to. */
  readonly graph_node_ids?: readonly string[];
}

export interface ChokepointChainInput {
  readonly id: string;
  readonly repo?: string | null;
  /** Only active ('open' or omitted) chains are counted as unbroken attack paths. */
  readonly status?: string | null;
  readonly severity?: Severity | null;
  readonly score?: number | null;
  /** Defaults to true for active attack chains leading to a target/crown jewel. */
  readonly crown_jewel?: boolean;
  /** Finding IDs explicitly referenced in chain steps. */
  readonly finding_ids?: readonly string[];
  /** Graph node IDs or natural keys traversed by this chain. */
  readonly node_ids?: readonly string[];
  /** Optional specific asset keys touched by this chain. */
  readonly asset_keys?: readonly string[];
}

export interface FixImpactPlanInput {
  readonly findings: readonly ChokepointFindingInput[];
  readonly chains?: readonly ChokepointChainInput[];
  /** Maximum ranked actions to return (clamped to 1..25, default 10). */
  readonly limit?: number;
  /** Optional scope note suffix (e.g. when the caller truncated database input rows). */
  readonly truncated_note?: string | null;
}

export interface FixImpactAction {
  readonly rank: number;
  readonly action_id: string;
  readonly kind: FixActionKind;
  readonly title: string;
  readonly effort_tier: FixEffortTier;
  readonly findings_resolved: number;
  readonly attack_paths_broken: number;
  readonly kev_findings: number;
  readonly max_severity: Severity;
  readonly repos_affected: readonly string[];
  readonly finding_ids: readonly string[];
  readonly attack_path_ids: readonly string[];
  readonly rule_ids: readonly string[];
  readonly filter_query: string | null;
  readonly marginal_weighted_risk: number;
  readonly marginal_risk_reduction_pct: number;
  readonly cumulative_risk_reduction_pct: number;
  readonly recipe_id: string | null;
  readonly fix_hint: string;
}

export interface FixImpactPlan {
  readonly total_active_findings: number;
  readonly total_attack_paths: number;
  readonly total_weighted_risk: number;
  readonly headline: string;
  readonly top_actions: readonly FixImpactAction[];
  readonly coverage_note: string;
}

const SECRET_RULE_PREFIXES = [
  'gitleaks:',
  'kingfisher:',
  'trivy_secret:',
  'secret:',
  'history:',
  'panoptes:secret',
  'dspm:exposed_credentials',
  'dspm:plaintext_credentials',
  'panoptes:cli-plaintext-credential',
] as const;

const ROUTE_AUTH_RULE_PREFIXES = [
  'auth-parity:',
  'auth-parity-',
  'panoptes:supabase-verify-jwt',
  'panoptes:supabase-rls',
  'panoptes:supabase-auth',
  'panoptes:supabase-secret-compare',
  'panoptes:supabase-definer',
  'attack-delta:pg-',
  'drift:rls_',
  'pg:',
  'pg-',
  'ciem:',
] as const;

const ROUTE_AUTH_KEYWORDS = [
  'missing-auth',
  'missing_auth',
  'unauthenticated',
  'auth-bypass',
  'auth_bypass',
  'broken-access',
  'broken_access',
  'no-auth',
  'no_auth',
  'rls-disabled',
  'rls_disabled',
  'rls_off',
  'verify-jwt',
  'verify_jwt',
  'idor',
] as const;

const CLOUD_POSTURE_RULE_PREFIXES = [
  'cspm:',
  'kspm:',
  'trivy_config:',
  'checkov:',
  'tfsec:',
  'host_cis:',
  'attack-delta:tf-',
  'attack-delta:k8s-',
  'panoptes-k8s-',
  'dspm:',
  'github:',
  'dependabot:',
  'surface:',
  'nuclei_passive:',
  'hosted:',
] as const;

const DEPENDENCY_RULE_PREFIXES = [
  'osv:',
  'trivy_vuln:',
  'trivy:',
  'cve-',
  'ghsa-',
  'pysec-',
  'rustsec-',
  'go-',
  'mal-',
] as const;

const PUBLIC_ASSET_KINDS = new Set(['domain', 'site', 'edge_function']);
const PUBLIC_RULE_PREFIXES = ['surface:', 'nuclei_passive:', 'pqc_tls:', 'crawl:'] as const;

const CVE_OR_ADVISORY_RE =
  /\b(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d{4}|GO-\d{4}-\d{4}|MAL-\d{4}-\d+)\b/i;

function round1(value: number): number {
  return Math.round(value * 10) / 10;
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

function readString(
  obj: Readonly<Record<string, unknown>> | null | undefined,
  keys: readonly string[]
): string | null {
  if (!obj) return null;
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim() !== '') {
      return val.trim();
    }
  }
  return null;
}

function readPositiveInt(
  obj: Readonly<Record<string, unknown>> | null | undefined,
  keys: readonly string[]
): number | null {
  if (!obj) return null;
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'number' && Number.isInteger(val) && val > 0) {
      return val;
    }
  }
  return null;
}

function parseEpss(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value) && value >= 0) {
    return Math.min(1, value);
  }
  if (typeof value === 'string') {
    const parsed = Number(value);
    if (Number.isFinite(parsed) && parsed >= 0) return Math.min(1, parsed);
  }
  return null;
}

function isMaliciousAdvisory(
  ruleId: string,
  evidence: Readonly<Record<string, unknown>> | null | undefined
): boolean {
  if (ruleId.toUpperCase().startsWith('MAL-')) return true;
  const aliases = evidence?.aliases;
  if (Array.isArray(aliases)) {
    return aliases.some((a) => typeof a === 'string' && a.toUpperCase().startsWith('MAL-'));
  }
  return false;
}

function parsePurl(purl: string | null): {
  readonly ecosystem: string | null;
  readonly pkg: string | null;
  readonly version: string | null;
} {
  if (!purl) return { ecosystem: null, pkg: null, version: null };
  const trimmed = purl.trim();
  if (!trimmed.startsWith('pkg:')) return { ecosystem: null, pkg: null, version: null };
  const body = trimmed.slice(4);
  const qIdx = body.indexOf('?');
  const hIdx = body.indexOf('#');
  const cut =
    qIdx >= 0 && hIdx >= 0 ? Math.min(qIdx, hIdx) : qIdx >= 0 ? qIdx : hIdx >= 0 ? hIdx : -1;
  const core = cut >= 0 ? body.slice(0, cut) : body;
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

function normalizeEcosystem(raw: string | null, path: string | null): string {
  const eco = (raw ?? '').trim().toLowerCase();
  if (
    eco === 'npm' ||
    eco === 'pnpm' ||
    eco === 'yarn' ||
    eco === 'node' ||
    eco === 'javascript' ||
    eco === 'typescript'
  ) {
    return 'npm';
  }
  if (eco === 'pypi' || eco === 'pip' || eco === 'python') return 'pypi';
  if (eco === 'cargo' || eco === 'crates.io' || eco === 'rust') return 'cargo';
  if (eco === 'go' || eco === 'golang' || eco === 'gomod') return 'go';
  if (eco === 'maven' || eco === 'gradle' || eco === 'java') return 'maven';
  if (eco === 'composer' || eco === 'packagist' || eco === 'php') return 'composer';
  if (eco === 'rubygems' || eco === 'bundler' || eco === 'ruby') return 'rubygems';
  if (eco === 'nuget' || eco === 'dotnet') return 'nuget';

  const base = (path ?? '').toLowerCase().split('/').pop() ?? '';
  if (
    base === 'pnpm-lock.yaml' ||
    base === 'package-lock.json' ||
    base === 'yarn.lock' ||
    base === 'package.json'
  ) {
    return 'npm';
  }
  if (base === 'cargo.lock' || base === 'cargo.toml') return 'cargo';
  if (base === 'go.mod' || base === 'go.sum') return 'go';
  if (
    base === 'requirements.txt' ||
    base === 'pyproject.toml' ||
    base === 'poetry.lock' ||
    base === 'uv.lock' ||
    base === 'pipfile.lock'
  ) {
    return 'pypi';
  }
  if (base === 'gemfile.lock' || base === 'gemfile') return 'rubygems';
  if (base === 'composer.lock' || base === 'composer.json') return 'composer';
  if (base === 'pom.xml' || base.startsWith('build.gradle')) return 'maven';
  if (base === 'packages.lock.json' || base.endsWith('.csproj')) return 'nuget';
  return eco || 'pkg';
}

function extractRepo(finding: ChokepointFindingInput): string | null {
  if (typeof finding.repo === 'string' && finding.repo.trim() !== '') {
    return sanitizeAsciiText(finding.repo, 200) || null;
  }
  const key = finding.asset_key.trim();
  if (key.startsWith('repo:') && key.length > 5) {
    return sanitizeAsciiText(key.slice(5), 200) || null;
  }
  if (key.startsWith('pull:')) {
    const hash = key.indexOf('#');
    if (hash > 5) return sanitizeAsciiText(key.slice(5, hash), 200) || null;
  }
  const fromLoc = readString(finding.location, ['repo', 'repository']);
  if (fromLoc) return sanitizeAsciiText(fromLoc, 200) || null;
  const fromEv = readString(finding.evidence, ['repo', 'repository']);
  if (fromEv) return sanitizeAsciiText(fromEv, 200) || null;
  return null;
}

function extractPath(finding: ChokepointFindingInput): string | null {
  const raw =
    finding.path ??
    readString(finding.location, ['path', 'file', 'filePath']) ??
    readString(finding.evidence, ['path', 'file', 'filePath']);
  if (!raw) return null;
  const normalized = normalizeFindingPath(sanitizeAsciiText(raw, 400));
  return normalized === '' ? null : normalized;
}

interface ExtractedDep {
  readonly ecosystem: string;
  readonly packageName: string | null;
  readonly installedVersion: string | null;
  readonly fixedVersion: string | null;
  readonly cve: string | null;
  readonly purl: string | null;
}

function extractDependencyMeta(finding: ChokepointFindingInput, path: string | null): ExtractedDep {
  const ev = finding.evidence ?? null;
  const purlRaw = finding.purl ?? readString(ev, ['purl', 'packageUrl', 'package_url']);
  const purl = parsePurl(purlRaw);

  let rawPkg =
    finding.package_name ??
    readString(ev, ['package', 'pkgName', 'pkg_name', 'packageName', 'package_name']) ??
    purl.pkg;
  let rawInstalled =
    finding.package_version ??
    readString(ev, ['package_version', 'installedVersion', 'installed_version', 'version']) ??
    purl.version;
  let rawFixed =
    finding.fixed_version ??
    readString(ev, ['fixed_version', 'fixedVersion', 'patchedVersion', 'patched_version']);
  let rawEco =
    finding.ecosystem ??
    readString(ev, ['ecosystem', 'packageEcosystem', 'package_ecosystem']) ??
    purl.ecosystem;

  const textBlob = [finding.title, finding.remediation].filter(Boolean).join(' ');
  if (!rawPkg) {
    const ecoPkg =
      /\((npm|pnpm|yarn|pypi|cargo|crates\.io|go|golang|rubygems|composer|maven|nuget)\s+([^\s@():]+)@([^\s):,]+)\)/i.exec(
        textBlob
      );
    if (ecoPkg?.[2]) {
      rawEco = rawEco ?? ecoPkg[1] ?? null;
      rawPkg = ecoPkg[2];
      rawInstalled = rawInstalled ?? ecoPkg[3] ?? null;
    } else {
      const inPkg = /\b(?:in|affecting)\s+([^\s@:;,]+)@([^\s:;,]+)/i.exec(textBlob);
      if (inPkg?.[1]) {
        rawPkg = inPkg[1];
        rawInstalled = rawInstalled ?? inPkg[2] ?? null;
      }
    }
  }
  if (!rawFixed && typeof finding.remediation === 'string') {
    const match = /\bto\s+(v?[0-9][^\s,;)]*)/i.exec(finding.remediation);
    if (match?.[1]) rawFixed = match[1].replace(/\.$/, '');
  }

  const ecosystem = normalizeEcosystem(rawEco, path);
  const pkgCandidate = rawPkg ? sanitizeAsciiText(rawPkg, 192) : null;
  const packageName =
    pkgCandidate && isSafePackageName(pkgCandidate, ecosystem) ? pkgCandidate : null;

  const fixedFirst = rawFixed
    ? (rawFixed
        .split(',')
        .map((part) => part.trim())
        .find((part) => part.length > 0) ?? null)
    : null;
  const fixedVersion = fixedFirst && isSafeVersion(fixedFirst) ? fixedFirst : null;
  const installedVersion =
    rawInstalled && isSafeVersion(rawInstalled.trim()) ? rawInstalled.trim() : null;

  const cveMatch = CVE_OR_ADVISORY_RE.exec(
    [finding.cve, finding.rule_id, finding.title].filter(Boolean).join(' ')
  );
  const cve = finding.cve ? sanitizeAsciiText(finding.cve, 64) || null : (cveMatch?.[1] ?? null);

  return {
    ecosystem,
    packageName,
    installedVersion,
    fixedVersion,
    cve,
    purl: purlRaw ? sanitizeAsciiText(purlRaw, 240) || null : null,
  };
}

function parseSemver(version: string): readonly [number, number, number] | null {
  const clean = version.startsWith('v') ? version.slice(1) : version;
  const match = /^([0-9]+)(?:\.([0-9]+))?(?:\.([0-9]+))?/.exec(clean);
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

function compareVersionsDesc(a: string, b: string): number {
  const sa = parseSemver(a);
  const sb = parseSemver(b);
  if (sa && sb) {
    if (sb[0] !== sa[0]) return sb[0] - sa[0];
    if (sb[1] !== sa[1]) return sb[1] - sa[1];
    if (sb[2] !== sa[2]) return sb[2] - sa[2];
  }
  return b.localeCompare(a);
}

function bareGraphKey(raw: string): string {
  const lower = raw.trim().toLowerCase();
  const lastPipe = lower.lastIndexOf('|');
  return lastPipe >= 0 ? lower.slice(lastPipe + 1) : lower;
}

function isNonRepoAssetKey(assetKey: string): boolean {
  const lower = assetKey.trim().toLowerCase();
  return lower !== '' && !lower.startsWith('repo:') && !lower.startsWith('pull:');
}

function deriveFindingGraphKeys(
  finding: ChokepointFindingInput,
  dep: ExtractedDep,
  path: string | null
): Set<string> {
  const keys = new Set<string>();
  const add = (value: string | null | undefined) => {
    if (!value) return;
    const trimmed = value.trim().toLowerCase();
    if (!trimmed) return;
    keys.add(trimmed);
    const bare = bareGraphKey(trimmed);
    if (bare) keys.add(bare);
  };

  if (finding.graph_node_ids) {
    for (const nodeId of finding.graph_node_ids) add(nodeId);
  }
  add(`finding:${finding.id}`);

  const ev = finding.evidence ?? null;
  if (dep.packageName) {
    add(`package:${dep.ecosystem}:${dep.packageName}`);
    add(`package:${dep.packageName}`);
  }
  const fn = readString(ev, ['function', 'edge_function']);
  if (fn) add(`edge_function:${fn}`);

  const obj = readString(ev, ['object', 'table', 'view']);
  if (obj) {
    if (obj.includes(':')) {
      add(obj);
    } else {
      add(`table:${obj}`);
      add(`view:${obj}`);
      add(`function:${obj}`);
    }
  }
  const secretVar = readString(ev, ['variable', 'secret', 'secret_name']);
  if (secretVar) add(`secret:${secretVar}`);

  if (path && path.startsWith('.github/workflows/')) {
    add(`workflow:${path}`);
  }
  if (isNonRepoAssetKey(finding.asset_key)) {
    add(finding.asset_key);
  }
  return keys;
}

interface NormalizedFinding {
  readonly raw: ChokepointFindingInput;
  readonly repo: string | null;
  readonly path: string | null;
  readonly startLine: number | null;
  readonly dep: ExtractedDep;
  readonly inKev: boolean;
  readonly malicious: boolean;
  readonly publicExploit: boolean;
  readonly epss: number | null;
  readonly reachability: ReachabilityState | undefined;
  readonly internetExposed: boolean;
  readonly graphKeys: ReadonlySet<string>;
  readonly chainIds: ReadonlySet<string>;
  readonly weightedRisk: number;
}

interface NormalizedChain {
  readonly id: string;
  readonly repo: string | null;
  readonly score: number;
  readonly crownJewel: boolean;
  readonly findingIds: ReadonlySet<string>;
  readonly nodeKeys: ReadonlySet<string>;
  readonly assetKeys: ReadonlySet<string>;
  readonly breakBonus: number;
}

function normalizeActiveChains(
  chains: readonly ChokepointChainInput[] | undefined
): NormalizedChain[] {
  if (!chains || chains.length === 0) return [];
  const seen = new Set<string>();
  const out: NormalizedChain[] = [];
  for (const chain of chains) {
    if (!chain.id || seen.has(chain.id)) continue;
    const status = chain.status ?? 'open';
    if (status !== 'open') continue;
    seen.add(chain.id);

    const findingIds = new Set<string>();
    if (chain.finding_ids) {
      for (const fid of chain.finding_ids) {
        if (fid) findingIds.add(fid);
      }
    }
    const nodeKeys = new Set<string>();
    if (chain.node_ids) {
      for (const nid of chain.node_ids) {
        const lower = nid.trim().toLowerCase();
        if (!lower) continue;
        nodeKeys.add(lower);
        const bare = bareGraphKey(lower);
        if (bare) nodeKeys.add(bare);
      }
    }
    const assetKeys = new Set<string>();
    if (chain.asset_keys) {
      for (const ak of chain.asset_keys) {
        const lower = ak.trim().toLowerCase();
        if (lower) assetKeys.add(lower);
      }
    }

    const score =
      typeof chain.score === 'number' && Number.isFinite(chain.score) && chain.score >= 0
        ? chain.score
        : 5;
    const crownJewel = chain.crown_jewel ?? true;
    const baseBonus = crownJewel
      ? CHOKEPOINT_WEIGHTS.crownJewelChainBreakBonus
      : CHOKEPOINT_WEIGHTS.standardChainBreakBonus;
    const scoreBonus = Math.min(
      CHOKEPOINT_WEIGHTS.maxChainScoreBonus,
      round2(score * CHOKEPOINT_WEIGHTS.chainScoreBonusScale)
    );

    out.push({
      id: chain.id,
      repo: chain.repo ? sanitizeAsciiText(chain.repo, 200) || null : null,
      score,
      crownJewel,
      findingIds,
      nodeKeys,
      assetKeys,
      breakBonus: round2(baseBonus + scoreBonus),
    });
  }
  return out;
}

function chainMatchesFinding(
  chain: NormalizedChain,
  finding: ChokepointFindingInput,
  repo: string | null,
  graphKeys: ReadonlySet<string>
): boolean {
  if (chain.findingIds.has(finding.id)) return true;
  if (chain.repo !== null && repo !== null && chain.repo.toLowerCase() !== repo.toLowerCase()) {
    return false;
  }
  if (chain.assetKeys.has(finding.asset_key.trim().toLowerCase())) {
    return true;
  }
  for (const key of graphKeys) {
    if (chain.nodeKeys.has(key)) return true;
  }
  return false;
}

interface ActionClassification {
  readonly kind: FixActionKind;
  readonly actionId: string;
  readonly targetLabel: string;
  readonly subLabel: string | null;
}

function extractSecretProvider(finding: ChokepointFindingInput, lowerRule: string): string {
  const ev = finding.evidence ?? null;
  const fromEv = readString(ev, ['variable', 'secret_name', 'provider', 'secret_type', 'detector']);
  if (fromEv) return sanitizeAsciiText(fromEv, 80);
  const colonIdx = lowerRule.indexOf(':');
  if (colonIdx >= 0 && colonIdx + 1 < lowerRule.length) {
    return sanitizeAsciiText(lowerRule.slice(colonIdx + 1).replaceAll('-', '_'), 80);
  }
  return 'leaked_secret';
}

function extractRouteOrAuthTarget(
  finding: ChokepointFindingInput,
  path: string | null
): { readonly key: string; readonly label: string; readonly isDatabase: boolean } {
  const ev = finding.evidence ?? null;
  const route = readString(ev, ['route', 'endpoint', 'controller', 'handler']);
  if (route) {
    const clean = sanitizeAsciiText(route, 120);
    return { key: clean.toLowerCase(), label: clean, isDatabase: false };
  }
  const edgeFn = readString(ev, ['function', 'edge_function']);
  if (edgeFn) {
    const clean = sanitizeAsciiText(edgeFn, 120);
    return { key: `edge_function:${clean.toLowerCase()}`, label: clean, isDatabase: false };
  }
  const dbObj = readString(ev, ['object', 'table', 'view']);
  if (dbObj) {
    const clean = sanitizeAsciiText(dbObj, 120);
    return { key: `db:${clean.toLowerCase()}`, label: clean, isDatabase: true };
  }
  if (path) {
    return { key: `path:${path.toLowerCase()}`, label: path, isDatabase: path.endsWith('.sql') };
  }
  if (isNonRepoAssetKey(finding.asset_key)) {
    const clean = sanitizeAsciiText(finding.asset_key, 120);
    return {
      key: clean.toLowerCase(),
      label: clean,
      isDatabase: clean.startsWith('database_object:') || clean.startsWith('table:'),
    };
  }
  const rule = sanitizeAsciiText(finding.rule_id, 120);
  return {
    key: `rule:${rule.toLowerCase()}`,
    label: rule,
    isDatabase: rule.includes('rls') || rule.includes('pg'),
  };
}

function extractCloudPostureFamily(lowerRule: string): {
  readonly key: string;
  readonly label: string;
} {
  const parts = lowerRule.split(':').filter(Boolean);
  if (parts.length >= 2) {
    const prefix = `${parts[0]}:${parts[1]}`;
    if (parts[0] === 'cspm' && parts.length >= 3) {
      const fam = `${parts[0]}:${parts[1]}:${parts[2]}`;
      return { key: fam, label: fam };
    }
    return { key: prefix, label: prefix };
  }
  const clean = sanitizeAsciiText(lowerRule, 80) || 'cloud_posture';
  return { key: clean, label: clean };
}

function extractModuleDir(path: string | null): string | null {
  if (!path) return null;
  const segments = path.split('/').filter(Boolean);
  if (segments.length <= 1) return null;
  if (segments.length === 2) return segments[0] ?? null;
  return `${segments[0]}/${segments[1]}`;
}

function classifyFinding(
  finding: ChokepointFindingInput,
  repo: string | null,
  path: string | null,
  dep: ExtractedDep
): ActionClassification {
  const lowerRule = sanitizeAsciiText(finding.rule_id, 180).toLowerCase();
  const lowerTitle = sanitizeAsciiText(finding.title, 200).toLowerCase();
  const scope = repo ?? sanitizeAsciiText(finding.asset_key, 140);

  // 1. Secret rotation
  if (SECRET_RULE_PREFIXES.some((prefix) => lowerRule.startsWith(prefix))) {
    const provider = extractSecretProvider(finding, lowerRule);
    return {
      kind: 'secret_rotation',
      actionId: `secret:${scope.toLowerCase()}:${provider.toLowerCase()}`,
      targetLabel: provider,
      subLabel: scope,
    };
  }

  // 2. Route / DB auth guard
  const isAuthRule =
    ROUTE_AUTH_RULE_PREFIXES.some((prefix) => lowerRule.startsWith(prefix)) ||
    ROUTE_AUTH_KEYWORDS.some((kw) => lowerRule.includes(kw) || lowerTitle.includes(kw));
  if (isAuthRule) {
    const target = extractRouteOrAuthTarget(finding, path);
    return {
      kind: 'route_auth_guard',
      actionId: `auth:${(repo ?? 'global').toLowerCase()}:${target.key}`,
      targetLabel: target.label,
      subLabel: target.isDatabase ? 'db' : 'route',
    };
  }

  // 3. Dependency upgrade (excluding repository settings posture checks and IaC config checks)
  const isPostureOrIac =
    finding.source === 'posture' ||
    finding.source === 'cloud_posture' ||
    lowerRule.startsWith('trivy_config:');
  const isDepRule =
    !isPostureOrIac &&
    (finding.source === 'intel' ||
      DEPENDENCY_RULE_PREFIXES.some((prefix) => lowerRule.startsWith(prefix)) ||
      dep.packageName !== null);
  if (isDepRule) {
    if (dep.packageName !== null) {
      return {
        kind: 'dependency_upgrade',
        actionId: `dep:${dep.ecosystem}:${dep.packageName.toLowerCase()}`,
        targetLabel: `${dep.ecosystem}/${dep.packageName}`,
        subLabel: dep.packageName,
      };
    }
    return {
      kind: 'dependency_upgrade',
      actionId: `dep:${dep.ecosystem}:rule:${lowerRule}`,
      targetLabel: sanitizeAsciiText(finding.rule_id, 120),
      subLabel: null,
    };
  }

  // 4. Cloud / K8s / Host / Repository posture hardening
  if (
    finding.source === 'cloud_posture' ||
    finding.source === 'posture' ||
    CLOUD_POSTURE_RULE_PREFIXES.some((prefix) => lowerRule.startsWith(prefix))
  ) {
    const family = extractCloudPostureFamily(lowerRule);
    const ev = finding.evidence ?? null;
    const resource =
      readString(ev, ['resource_uid', 'resource', 'resource_kind', 'service']) ??
      (isNonRepoAssetKey(finding.asset_key) ? sanitizeAsciiText(finding.asset_key, 120) : null) ??
      scope;
    return {
      kind: 'cloud_posture_hardening',
      actionId: `posture:${family.key}:${resource.toLowerCase()}`,
      targetLabel: family.label,
      subLabel: sanitizeAsciiText(resource, 120),
    };
  }

  // 5. Code / PQC / Agent-Guard / GHA rule remediation clustered per repo & rule
  const cleanRule = sanitizeAsciiText(finding.rule_id, 140) || 'security-rule';
  return {
    kind: 'code_rule_remediation',
    actionId: `code:${scope.toLowerCase()}:${cleanRule.toLowerCase()}`,
    targetLabel: cleanRule,
    subLabel: extractModuleDir(path),
  };
}

function toRemediationInput(
  nf: NormalizedFinding,
  overrideFixedVersion: string | null
): RemediationFindingInput {
  return {
    rule_id: nf.raw.rule_id,
    title: nf.raw.title,
    remediation: nf.raw.remediation ?? null,
    severity: nf.raw.severity,
    engine: nf.raw.source,
    path: nf.path,
    start_line: nf.startLine,
    package: nf.dep.packageName,
    package_version: nf.dep.installedVersion,
    fixed_version: overrideFixedVersion ?? nf.dep.fixedVersion,
    ecosystem: nf.dep.ecosystem,
    purl: nf.dep.purl,
    cve: nf.dep.cve,
    asset_key: nf.raw.asset_key,
    properties: nf.raw.evidence ?? null,
  };
}

function determineEffortTier(
  kind: FixActionKind,
  breakingRisk: BreakingRisk,
  findingsCount: number,
  reposCount: number
): FixEffortTier {
  switch (kind) {
    case 'dependency_upgrade':
      if (breakingRisk === 'requires_migration_testing' || reposCount >= 4) return 'involved';
      if (breakingRisk === 'safe_drop_in' && reposCount <= 2) return 'quick';
      return 'moderate';
    case 'secret_rotation':
      if (reposCount >= 2 || findingsCount >= 4) return 'involved';
      if (findingsCount === 1) return 'quick';
      return 'moderate';
    case 'route_auth_guard':
      if (breakingRisk === 'safe_drop_in' && findingsCount === 1 && reposCount <= 1) return 'quick';
      if (findingsCount >= 3 || reposCount >= 2) return 'involved';
      return 'moderate';
    case 'cloud_posture_hardening':
      if (breakingRisk === 'safe_drop_in' && findingsCount <= 2 && reposCount <= 1) return 'quick';
      if (breakingRisk === 'requires_migration_testing' || findingsCount >= 5 || reposCount >= 3) {
        return 'involved';
      }
      return 'moderate';
    case 'code_rule_remediation':
      if (breakingRisk === 'safe_drop_in' && findingsCount <= 3 && reposCount <= 1) return 'quick';
      if (breakingRisk === 'requires_migration_testing' || findingsCount >= 6 || reposCount >= 3) {
        return 'involved';
      }
      return 'moderate';
  }
}

function buildActionTitle(
  classification: ActionClassification,
  repos: readonly string[],
  targetFixedVersion: string | null,
  commonModule: string | null
): string {
  const repoCount = repos.length;
  const singleRepo = repoCount === 1 ? (repos[0] ?? null) : null;

  switch (classification.kind) {
    case 'dependency_upgrade': {
      const target = targetFixedVersion
        ? `${classification.targetLabel} to ${targetFixedVersion}`
        : classification.targetLabel;
      if (repoCount > 1)
        return sanitizeAsciiText(`Upgrade ${target} across ${repoCount} repos`, 200);
      if (singleRepo) return sanitizeAsciiText(`Upgrade ${target} in ${singleRepo}`, 200);
      return sanitizeAsciiText(`Upgrade ${target}`, 200);
    }
    case 'route_auth_guard': {
      const verb =
        classification.subLabel === 'db' ? 'Enforce RLS / auth guard on' : 'Add auth guard on';
      if (singleRepo) {
        return sanitizeAsciiText(`${verb} ${classification.targetLabel} in ${singleRepo}`, 200);
      }
      if (repoCount > 1) {
        return sanitizeAsciiText(
          `${verb} ${classification.targetLabel} across ${repoCount} repos`,
          200
        );
      }
      return sanitizeAsciiText(`${verb} ${classification.targetLabel}`, 200);
    }
    case 'secret_rotation': {
      const scope =
        singleRepo ?? (repoCount > 1 ? `${repoCount} repos` : (classification.subLabel ?? 'asset'));
      return sanitizeAsciiText(`Rotate ${classification.targetLabel} credentials in ${scope}`, 200);
    }
    case 'cloud_posture_hardening': {
      const scope = classification.subLabel ?? singleRepo ?? 'cloud resources';
      return sanitizeAsciiText(`Harden ${classification.targetLabel} on ${scope}`, 200);
    }
    case 'code_rule_remediation': {
      const scopeParts: string[] = [];
      if (singleRepo) scopeParts.push(singleRepo);
      else if (repoCount > 1) scopeParts.push(`${repoCount} repos`);
      if (commonModule) scopeParts.push(`(${commonModule})`);
      const suffix = scopeParts.length > 0 ? ` in ${scopeParts.join(' ')}` : '';
      return sanitizeAsciiText(`Remediate ${classification.targetLabel}${suffix}`, 200);
    }
  }
}

function buildFixHint(
  kind: FixActionKind,
  representative: NormalizedFinding,
  targetFixedVersion: string | null,
  reposCount: number
): {
  readonly recipeId: string | null;
  readonly breakingRisk: BreakingRisk;
  readonly hint: string;
} {
  const recipe = buildRemediationRecipe(toRemediationInput(representative, targetFixedVersion));
  const matched = recipe.recipe_id !== 'general-security-remediation';
  const recipeId = matched ? recipe.recipe_id : null;

  if (matched) {
    const firstCmd = recipe.commands[0];
    const firstVerify = recipe.verify_commands[0];
    const firstStep = recipe.steps[0];
    if (firstCmd) {
      const repoSuffix = reposCount > 1 ? ` across all ${reposCount} affected repositories` : '';
      const verifySuffix = firstVerify ? ` Then verify with: ${firstVerify}.` : '';
      return {
        recipeId,
        breakingRisk: recipe.breaking_risk,
        hint: sanitizeAsciiText(`Run \`${firstCmd}\`${repoSuffix}.${verifySuffix}`, 320),
      };
    }
    if (firstStep) {
      const verifySuffix = firstVerify ? ` Verify with: ${firstVerify}.` : '';
      return {
        recipeId,
        breakingRisk: recipe.breaking_risk,
        hint: sanitizeAsciiText(`${firstStep}${verifySuffix}`, 320),
      };
    }
  }

  // Deterministic zero-LLM fallback hints when no dedicated recipe matched.
  switch (kind) {
    case 'dependency_upgrade':
      return {
        recipeId: null,
        breakingRisk: recipe.breaking_risk,
        hint: sanitizeAsciiText(
          `Update the affected lockfile(s) to a patched release${targetFixedVersion ? ` (>= ${targetFixedVersion})` : ''} and re-run dependency scanning.`,
          320
        ),
      };
    case 'route_auth_guard':
      return {
        recipeId: null,
        breakingRisk: 'minor_upgrade',
        hint: sanitizeAsciiText(
          'Enforce server-side authentication and authorization middleware or row-level security on the exposed route or table, then add a negative access test.',
          320
        ),
      };
    case 'secret_rotation':
      return {
        recipeId: null,
        breakingRisk: 'requires_migration_testing',
        hint: sanitizeAsciiText(
          'Revoke and rotate the exposed credential at the issuing provider first, remove hardcoded references from source and history, and store secrets in a vault.',
          320
        ),
      };
    case 'cloud_posture_hardening':
      return {
        recipeId: null,
        breakingRisk: 'minor_upgrade',
        hint: sanitizeAsciiText(
          'Restrict public exposure and excessive IAM/RBAC privileges in infrastructure-as-code definitions, then re-run posture checks to verify.',
          320
        ),
      };
    case 'code_rule_remediation': {
      const rawRem = representative.raw.remediation
        ? sanitizeAsciiText(representative.raw.remediation, 280)
        : '';
      return {
        recipeId: null,
        breakingRisk: recipe.breaking_risk,
        hint:
          rawRem !== ''
            ? rawRem
            : sanitizeAsciiText(
                `Apply the remediation for ${representative.raw.rule_id} across the affected files and re-run the scanner to confirm closure.`,
                320
              ),
      };
    }
  }
}

function chooseFilterQuery(
  classification: ActionClassification,
  findings: readonly NormalizedFinding[],
  ruleIds: readonly string[]
): string | null {
  if (ruleIds.length === 1 && ruleIds[0]) {
    return sanitizeAsciiText(ruleIds[0], 120) || null;
  }
  if (classification.kind === 'dependency_upgrade' && classification.subLabel) {
    const pkgLower = classification.subLabel.toLowerCase();
    const matchesAll = findings.every(
      (f) =>
        f.raw.title.toLowerCase().includes(pkgLower) ||
        f.raw.rule_id.toLowerCase().includes(pkgLower)
    );
    if (matchesAll) return sanitizeAsciiText(classification.subLabel, 120) || null;
  }
  // Longest common rule_id prefix (at least up to a delimiter) when multiple rules share a family.
  if (ruleIds.length > 1 && ruleIds[0]) {
    let prefix = ruleIds[0];
    for (let i = 1; i < ruleIds.length; i += 1) {
      const next = ruleIds[i] ?? '';
      let j = 0;
      while (j < prefix.length && j < next.length && prefix[j] === next[j]) j += 1;
      prefix = prefix.slice(0, j);
    }
    const trimmed = prefix.replace(/[-_:.]+$/, '');
    if (trimmed.length >= 4) return sanitizeAsciiText(trimmed, 120) || null;
  }
  return ruleIds[0] ? sanitizeAsciiText(ruleIds[0], 120) || null : null;
}

function formatHeadlinePct(pct: number): string {
  const rounded = Math.round(pct);
  return String(Math.max(0, Math.min(100, rounded)));
}

function buildExecutiveHeadline(
  totalActiveFindings: number,
  totalAttackPaths: number,
  actions: readonly FixImpactAction[]
): string {
  if (totalActiveFindings === 0 || actions.length === 0) {
    return 'No active findings require remediation right now.';
  }
  const topK = Math.min(3, actions.length);
  const lastOfTopK = actions[topK - 1];
  const cumPct = lastOfTopK ? formatHeadlinePct(lastOfTopK.cumulative_risk_reduction_pct) : '0';
  const pathsBrokenTopK = actions
    .slice(0, topK)
    .reduce((sum, item) => sum + item.attack_paths_broken, 0);

  const fixWord = topK === 1 ? 'fix' : 'fixes';
  const elimVerb = topK === 1 ? 'eliminates' : 'eliminate';
  const breakVerb = topK === 1 ? 'breaks' : 'break';

  if (totalAttackPaths > 0) {
    const pathWord = totalAttackPaths === 1 ? 'path' : 'paths';
    return `Top ${topK} ${fixWord} ${elimVerb} ${cumPct}% of weighted risk and ${breakVerb} ${pathsBrokenTopK} of ${totalAttackPaths} active attack ${pathWord}.`;
  }
  const findingWord = totalActiveFindings === 1 ? 'finding' : 'findings';
  return `Top ${topK} ${fixWord} ${elimVerb} ${cumPct}% of weighted risk across ${totalActiveFindings} active ${findingWord}.`;
}

/**
 * Computes a deterministic, zero-LLM Fix-Impact Plan ranking the minimum set of concrete
 * fix actions that eliminate maximum weighted risk and break the most active attack paths.
 */
export function computeFixImpactPlan(input: FixImpactPlanInput): FixImpactPlan {
  const rawLimit = input.limit ?? FIX_IMPACT_DEFAULT_LIMIT;
  const limit = Math.max(
    1,
    Math.min(
      FIX_IMPACT_MAX_LIMIT,
      Number.isFinite(rawLimit) ? Math.trunc(rawLimit) : FIX_IMPACT_DEFAULT_LIMIT
    )
  );

  const activeChains = normalizeActiveChains(input.chains);
  const chainById = new Map(activeChains.map((c) => [c.id, c]));

  // Deduplicate active findings by id.
  const seenFindings = new Set<string>();
  const activeRaw: ChokepointFindingInput[] = [];
  for (const finding of input.findings) {
    if (!finding.id || seenFindings.has(finding.id)) continue;
    if (!ACTIVE_STATUS_SET.has(finding.status)) continue;
    seenFindings.add(finding.id);
    activeRaw.push(finding);
  }

  if (activeRaw.length === 0) {
    const noteSuffix = input.truncated_note
      ? ` ${sanitizeAsciiText(input.truncated_note, 200)}`
      : '';
    return {
      total_active_findings: 0,
      total_attack_paths: activeChains.length,
      total_weighted_risk: 0,
      headline: buildExecutiveHeadline(0, activeChains.length, []),
      top_actions: [],
      coverage_note: `Deterministic weighted set-cover evaluated 0 active findings and ${activeChains.length} open attack ${activeChains.length === 1 ? 'path' : 'paths'}. Zero LLM calls.${noteSuffix}`,
    };
  }

  // Score and map every active finding to active attack chains.
  const normalizedFindings: NormalizedFinding[] = [];
  for (const f of activeRaw) {
    const repo = extractRepo(f);
    const path = extractPath(f);
    const startLine =
      typeof f.start_line === 'number' && Number.isInteger(f.start_line) && f.start_line > 0
        ? f.start_line
        : (readPositiveInt(f.location, ['start_line', 'line']) ??
          readPositiveInt(f.evidence, ['start_line', 'line']));
    const dep = extractDependencyMeta(f, path);
    const graphKeys = deriveFindingGraphKeys(f, dep, path);

    const matchedChains = new Set<string>();
    let crownJewelChains = 0;
    let standardChains = 0;
    for (const chain of activeChains) {
      if (chainMatchesFinding(chain, f, repo, graphKeys)) {
        matchedChains.add(chain.id);
        if (chain.crownJewel) crownJewelChains += 1;
        else standardChains += 1;
      }
    }

    const ev = f.evidence ?? null;
    const inKev = f.in_kev === true || ev?.kev === true;
    const malicious = f.malicious_package === true || isMaliciousAdvisory(f.rule_id, ev);
    const publicExploit =
      f.public_exploit === true || ev?.public_exploit === true || ev?.has_exploit === true;
    const epss = parseEpss(f.epss ?? ev?.epss ?? ev?.epss_score);
    const reachability = f.reachability ?? extractFindingReachability(ev)?.status ?? undefined;
    const lowerRule = f.rule_id.toLowerCase();
    const internetExposed =
      f.internet_exposed === true ||
      ev?.exposure === 'public' ||
      (typeof f.asset_kind === 'string' && PUBLIC_ASSET_KINDS.has(f.asset_kind)) ||
      PUBLIC_RULE_PREFIXES.some((prefix) => lowerRule.startsWith(prefix));

    let compositeScore: number;
    if (
      typeof f.composite_risk_score === 'number' &&
      Number.isFinite(f.composite_risk_score) &&
      f.composite_risk_score >= 0
    ) {
      compositeScore = Math.max(1, Math.min(100, f.composite_risk_score));
    } else {
      const scored = computeFindingRiskScore({
        severity: f.severity,
        inKev,
        epss,
        publicExploit,
        internetExposed,
        attackPathChokePoint: matchedChains.size > 0,
        crownJewel: f.crown_jewel === true || crownJewelChains > 0,
        ...(reachability === undefined ? {} : { reachability }),
        ...(inKev || malicious || matchedChains.size > 0
          ? { nonShippedPath: false }
          : { filePath: path }),
        slaStatus: f.sla_breached ? 'breached' : f.sla_at_risk ? 'at_risk' : 'none',
      });
      compositeScore = Math.max(1, scored.score);
    }

    const severityWeight = CHOKEPOINT_SEVERITY_WEIGHTS[f.severity];
    const kevBoost =
      inKev || malicious
        ? CHOKEPOINT_WEIGHTS.kevBoost
        : publicExploit
          ? CHOKEPOINT_WEIGHTS.publicExploitBoost
          : 0;
    const rawMultiplierBonus =
      crownJewelChains * CHOKEPOINT_WEIGHTS.crownJewelChainMultiplierStep +
      standardChains * CHOKEPOINT_WEIGHTS.standardChainMultiplierStep;
    const chokepointMultiplier = round2(
      1 + Math.min(CHOKEPOINT_WEIGHTS.maxChokepointMultiplierBonus, rawMultiplierBonus)
    );
    const weightedRisk = round2(
      (compositeScore + severityWeight + kevBoost) * chokepointMultiplier
    );

    normalizedFindings.push({
      raw: f,
      repo,
      path,
      startLine,
      dep,
      inKev,
      malicious,
      publicExploit,
      epss,
      reachability,
      internetExposed,
      graphKeys,
      chainIds: matchedChains,
      weightedRisk,
    });
  }

  const totalWeightedRisk = round2(
    normalizedFindings.reduce((sum, nf) => sum + nf.weightedRisk, 0)
  );

  // Cluster active findings into concrete candidate Fix Actions.
  interface CandidateCluster {
    readonly classification: ActionClassification;
    readonly findings: NormalizedFinding[];
    readonly chainIds: Set<string>;
    readonly repos: Set<string>;
    readonly ruleIds: Set<string>;
    readonly modules: Set<string>;
    readonly fixedVersions: Set<string>;
  }

  const clusters = new Map<string, CandidateCluster>();
  for (const nf of normalizedFindings) {
    const classification = classifyFinding(nf.raw, nf.repo, nf.path, nf.dep);
    let cluster = clusters.get(classification.actionId);
    if (!cluster) {
      cluster = {
        classification,
        findings: [],
        chainIds: new Set<string>(),
        repos: new Set<string>(),
        ruleIds: new Set<string>(),
        modules: new Set<string>(),
        fixedVersions: new Set<string>(),
      };
      clusters.set(classification.actionId, cluster);
    }
    cluster.findings.push(nf);
    for (const cid of nf.chainIds) cluster.chainIds.add(cid);
    if (nf.repo) cluster.repos.add(nf.repo);
    cluster.ruleIds.add(sanitizeAsciiText(nf.raw.rule_id, 140) || nf.raw.rule_id);
    const mod = extractModuleDir(nf.path);
    if (mod) cluster.modules.add(mod);
    if (nf.dep.fixedVersion) cluster.fixedVersions.add(nf.dep.fixedVersion);
  }

  // Precompute deterministic static metadata for each candidate cluster.
  interface PreparedCandidate {
    readonly cluster: CandidateCluster;
    readonly title: string;
    readonly effortTier: FixEffortTier;
    readonly recipeId: string | null;
    readonly fixHint: string;
    readonly reposAffected: readonly string[];
    readonly ruleIds: readonly string[];
    readonly filterQuery: string | null;
  }

  const preparedCandidates: PreparedCandidate[] = [];
  for (const cluster of clusters.values()) {
    const sortedRepos = [...cluster.repos].sort((a, b) => a.localeCompare(b));
    const sortedRuleIds = [...cluster.ruleIds].sort((a, b) => a.localeCompare(b));
    const sortedFixed = [...cluster.fixedVersions].sort(compareVersionsDesc);
    const targetFixedVersion = sortedFixed[0] ?? null;
    const commonModule = cluster.modules.size === 1 ? ([...cluster.modules][0] ?? null) : null;

    // Pick highest-weighted finding as representative for recipe lookup.
    const sortedMembers = [...cluster.findings].sort((a, b) => {
      if (b.weightedRisk !== a.weightedRisk) return b.weightedRisk - a.weightedRisk;
      return a.raw.id.localeCompare(b.raw.id);
    });
    const representative = sortedMembers[0];
    if (!representative) continue;

    const hintInfo = buildFixHint(
      cluster.classification.kind,
      representative,
      targetFixedVersion,
      sortedRepos.length
    );
    const effortTier = determineEffortTier(
      cluster.classification.kind,
      hintInfo.breakingRisk,
      cluster.findings.length,
      sortedRepos.length
    );
    const title = buildActionTitle(
      cluster.classification,
      sortedRepos,
      targetFixedVersion,
      commonModule
    );
    const filterQuery = chooseFilterQuery(cluster.classification, sortedMembers, sortedRuleIds);

    preparedCandidates.push({
      cluster,
      title,
      effortTier,
      recipeId: hintInfo.recipeId,
      fixHint: hintInfo.hint,
      reposAffected: sortedRepos,
      ruleIds: sortedRuleIds,
      filterQuery,
    });
  }

  // Greedy marginal-gain Weighted Set-Cover:
  // At each step choose the candidate maximizing remaining weighted risk eliminated + newly broken
  // attack paths. Once a finding is resolved or an attack path is broken, it is removed from the
  // remaining sets so later actions never double-count it.
  const uncoveredFindings = new Set(normalizedFindings.map((nf) => nf.raw.id));
  const unbrokenChains = new Set(activeChains.map((c) => c.id));
  const usedCandidates = new Set<string>();
  const topActions: FixImpactAction[] = [];
  let cumulativeWeightedRisk = 0;

  while (topActions.length < limit && uncoveredFindings.size > 0) {
    let best: {
      candidate: PreparedCandidate;
      marginalFindings: NormalizedFinding[];
      marginalRisk: number;
      newlyBrokenChainIds: string[];
      kevCount: number;
      objective: number;
    } | null = null;

    for (const candidate of preparedCandidates) {
      if (usedCandidates.has(candidate.cluster.classification.actionId)) continue;
      const marginalFindings = candidate.cluster.findings.filter((nf) =>
        uncoveredFindings.has(nf.raw.id)
      );
      if (marginalFindings.length === 0) continue;

      let marginalRisk = 0;
      let kevCount = 0;
      const touchedChains = new Set<string>();
      for (const nf of marginalFindings) {
        marginalRisk += nf.weightedRisk;
        if (nf.inKev || nf.malicious) kevCount += 1;
        for (const cid of nf.chainIds) {
          if (unbrokenChains.has(cid)) touchedChains.add(cid);
        }
      }
      marginalRisk = round2(marginalRisk);

      const newlyBrokenChainIds = [...touchedChains].sort((a, b) => a.localeCompare(b));
      let chainBonus = 0;
      for (const cid of newlyBrokenChainIds) {
        chainBonus += chainById.get(cid)?.breakBonus ?? CHOKEPOINT_WEIGHTS.standardChainBreakBonus;
      }
      const objective = round2(marginalRisk + chainBonus);

      if (best === null) {
        best = {
          candidate,
          marginalFindings,
          marginalRisk,
          newlyBrokenChainIds,
          kevCount,
          objective,
        };
        continue;
      }

      const isBetter =
        objective !== best.objective
          ? objective > best.objective
          : newlyBrokenChainIds.length !== best.newlyBrokenChainIds.length
            ? newlyBrokenChainIds.length > best.newlyBrokenChainIds.length
            : marginalRisk !== best.marginalRisk
              ? marginalRisk > best.marginalRisk
              : kevCount !== best.kevCount
                ? kevCount > best.kevCount
                : marginalFindings.length !== best.marginalFindings.length
                  ? marginalFindings.length > best.marginalFindings.length
                  : EFFORT_ORDER[candidate.effortTier] !== EFFORT_ORDER[best.candidate.effortTier]
                    ? EFFORT_ORDER[candidate.effortTier] < EFFORT_ORDER[best.candidate.effortTier]
                    : candidate.cluster.classification.actionId.localeCompare(
                        best.candidate.cluster.classification.actionId
                      ) < 0;

      if (isBetter) {
        best = {
          candidate,
          marginalFindings,
          marginalRisk,
          newlyBrokenChainIds,
          kevCount,
          objective,
        };
      }
    }

    if (best === null) break;

    usedCandidates.add(best.candidate.cluster.classification.actionId);
    for (const nf of best.marginalFindings) uncoveredFindings.delete(nf.raw.id);
    for (const cid of best.newlyBrokenChainIds) unbrokenChains.delete(cid);

    cumulativeWeightedRisk = round2(cumulativeWeightedRisk + best.marginalRisk);
    const marginalPct =
      totalWeightedRisk > 0
        ? Math.min(100, round1((best.marginalRisk / totalWeightedRisk) * 100))
        : 0;
    const cumulativePct =
      totalWeightedRisk > 0
        ? Math.min(100, round1((cumulativeWeightedRisk / totalWeightedRisk) * 100))
        : 0;

    let maxSeverity: Severity = 'info';
    for (const nf of best.marginalFindings) {
      if (SEVERITY_ORDER[nf.raw.severity] > SEVERITY_ORDER[maxSeverity]) {
        maxSeverity = nf.raw.severity;
      }
    }

    const sortedFindingIds = best.marginalFindings
      .map((nf) => nf.raw.id)
      .sort((a, b) => a.localeCompare(b));

    topActions.push({
      rank: topActions.length + 1,
      action_id: best.candidate.cluster.classification.actionId,
      kind: best.candidate.cluster.classification.kind,
      title: best.candidate.title,
      effort_tier: best.candidate.effortTier,
      findings_resolved: best.marginalFindings.length,
      attack_paths_broken: best.newlyBrokenChainIds.length,
      kev_findings: best.kevCount,
      max_severity: maxSeverity,
      repos_affected: best.candidate.reposAffected,
      finding_ids: sortedFindingIds,
      attack_path_ids: best.newlyBrokenChainIds,
      rule_ids: best.candidate.ruleIds,
      filter_query: best.candidate.filterQuery,
      marginal_weighted_risk: best.marginalRisk,
      marginal_risk_reduction_pct: marginalPct,
      cumulative_risk_reduction_pct: cumulativePct,
      recipe_id: best.candidate.recipeId,
      fix_hint: best.candidate.fixHint,
    });
  }

  const headline = buildExecutiveHeadline(
    normalizedFindings.length,
    activeChains.length,
    topActions
  );
  const noteSuffix = input.truncated_note ? ` ${sanitizeAsciiText(input.truncated_note, 200)}` : '';
  const coverageNote = `Deterministic weighted set-cover over ${normalizedFindings.length} active ${normalizedFindings.length === 1 ? 'finding' : 'findings'} and ${activeChains.length} open attack ${activeChains.length === 1 ? 'path' : 'paths'} (${clusters.size} candidate fix ${clusters.size === 1 ? 'action' : 'actions'}). Zero LLM calls; review every fix locally before applying.${noteSuffix}`;

  return {
    total_active_findings: normalizedFindings.length,
    total_attack_paths: activeChains.length,
    total_weighted_risk: totalWeightedRisk,
    headline,
    top_actions: topActions,
    coverage_note: coverageNote,
  };
}
