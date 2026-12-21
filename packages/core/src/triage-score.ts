// Deterministic, zero-dependency composite risk scoring and canonical finding deduplication.
// Every point added or subtracted is recorded in a human-readable factor ledger so operators
// and investigation drafts can cite the exact priority calculation.

import type { Severity } from './enums.js';
import { REACHABILITY_RISK_DELTAS, type ReachabilityStatus } from './reachability.js';

export const RISK_TIERS = ['p0_immediate', 'p1_urgent', 'p2_scheduled', 'p3_backlog'] as const;
export type RiskTier = (typeof RISK_TIERS)[number];

export const RISK_TIER_THRESHOLDS: Readonly<Record<RiskTier, number>> = Object.freeze({
  p0_immediate: 80,
  p1_urgent: 55,
  p2_scheduled: 25,
  p3_backlog: 0,
});

export const SEVERITY_BASE_SCORES: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 55,
  high: 38,
  medium: 20,
  low: 8,
  info: 2,
});

export const RISK_WEIGHTS = Object.freeze({
  kev: 25,
  epssMax: 18,
  publicExploit: 14,
  internetExposed: 12,
  attackPathChokePoint: 12,
  crownJewel: 10,
  directReachable: 6,
  unreachableTransitive: -14,
  directProdImported: REACHABILITY_RISK_DELTAS.direct_prod_imported,
  devOrTestOnly: REACHABILITY_RISK_DELTAS.dev_or_test_only,
  notImportedInSource: REACHABILITY_RISK_DELTAS.not_imported_in_source,
  transitiveOrUnknown: REACHABILITY_RISK_DELTAS.transitive_or_unknown,
  nonShippedPath: -28,
  slaBreached: 12,
  slaAtRisk: 6,
});

export type ReachabilityState =
  'direct_reachable' | 'unreachable_transitive' | 'unknown' | ReachabilityStatus;
export type SlaStatus = 'breached' | 'at_risk' | 'on_track' | 'none';

export interface RiskScoreFactor {
  readonly code: string;
  readonly delta: number;
  readonly reason: string;
}

export interface RiskScoreInput {
  readonly severity: Severity;
  /** Listed in CISA Known Exploited Vulnerabilities (KEV) catalog. */
  readonly inKev?: boolean;
  /** EPSS exploitation probability in [0, 1]. */
  readonly epss?: number | null;
  /** Public exploit or proof-of-concept is known. */
  readonly publicExploit?: boolean;
  /** Asset is internet-exposed or reachable from a public entry point. */
  readonly internetExposed?: boolean;
  /** Finding participates in an attack-path choke point. */
  readonly attackPathChokePoint?: boolean;
  /** Finding affects a crown-jewel or business-critical asset. */
  readonly crownJewel?: boolean;
  /** Code reachability classification for dependencies or vulnerable symbols. */
  readonly reachability?: ReachabilityState;
  /**
   * Explicit non-shipped/dev/test indicator. When omitted, `filePath` is checked with
   * `isNonShippedPath`. Set `false` to explicitly prevent path-based attenuation.
   */
  readonly nonShippedPath?: boolean;
  /** Marks a dev-only dependency that does not ship in production bundles. */
  readonly isDevDependency?: boolean;
  /** Optional repository-relative path inspected when `nonShippedPath` is omitted. */
  readonly filePath?: string | null;
  /** Operational SLA deadline state. */
  readonly slaStatus?: SlaStatus;
  /** Total duplicate instances observed across branches or repositories (1 = single instance). */
  readonly duplicateInstances?: number | null;
}

export interface RiskScoreResult {
  readonly score: number;
  readonly rawScore: number;
  readonly tier: RiskTier;
  readonly factors: readonly RiskScoreFactor[];
}

const NON_SHIPPED_DIR_SEGMENTS = new Set([
  'test',
  'tests',
  '__tests__',
  '__mocks__',
  '__fixtures__',
  'spec',
  'specs',
  'fixture',
  'fixtures',
  'mock',
  'mocks',
  'example',
  'examples',
  'sample',
  'samples',
  'demo',
  'demos',
  'benchmark',
  'benchmarks',
  'bench',
  'docs',
  'doc',
  'storybook',
  '.storybook',
  'cypress',
  'e2e',
  'playwright',
]);

const NON_SHIPPED_DOT_SUFFIX_RE = /\.(?:test|spec|stories|story|e2e|cy|mock|fixture)\.[a-z0-9]+$/i;
const NON_SHIPPED_UNDERSCORE_SUFFIX_RE = /_test\.(?:go|py|rb|rs)$/i;

/**
 * Deterministically identifies dev, test, fixture, example, or documentation paths that are
 * not shipped in production runtime artifacts.
 */
export function isNonShippedPath(rawPath: string): boolean {
  const normalized = normalizeFindingPath(rawPath).toLowerCase();
  if (normalized === '') return false;
  const segments = normalized.split('/');
  for (let i = 0; i < segments.length - 1; i += 1) {
    const seg = segments[i];
    if (seg !== undefined && NON_SHIPPED_DIR_SEGMENTS.has(seg)) return true;
  }
  const base = segments[segments.length - 1] ?? '';
  if (
    NON_SHIPPED_DOT_SUFFIX_RE.test(base) ||
    NON_SHIPPED_UNDERSCORE_SUFFIX_RE.test(base) ||
    (base.startsWith('test_') && base.endsWith('.py'))
  ) {
    return true;
  }
  return false;
}

function clampUnit(value: number): number {
  if (value <= 0) return 0;
  if (value >= 1) return 1;
  return value;
}

function duplicateInstanceBoost(instances: number): number {
  if (!Number.isFinite(instances) || instances < 2) return 0;
  const whole = Math.floor(instances);
  if (whole < 2) return 0;
  if (whole === 2) return 3;
  if (whole <= 4) return 4;
  if (whole <= 9) return 5;
  return 6;
}

export function riskTierForScore(score: number): RiskTier {
  if (score >= RISK_TIER_THRESHOLDS.p0_immediate) return 'p0_immediate';
  if (score >= RISK_TIER_THRESHOLDS.p1_urgent) return 'p1_urgent';
  if (score >= RISK_TIER_THRESHOLDS.p2_scheduled) return 'p2_scheduled';
  return 'p3_backlog';
}

/**
 * Computes a deterministic, 100% explainable 0..100 composite risk score and priority tier
 * from severity, threat intelligence, exposure/graph context, code reachability, and
 * operational urgency signals.
 */
export function computeFindingRiskScore(input: RiskScoreInput): RiskScoreResult {
  const factors: RiskScoreFactor[] = [];

  const base = SEVERITY_BASE_SCORES[input.severity];
  factors.push({
    code: 'base_severity',
    delta: base,
    reason: `Base severity anchor for ${input.severity} finding.`,
  });

  if (input.inKev === true) {
    factors.push({
      code: 'threat_intel_kev',
      delta: RISK_WEIGHTS.kev,
      reason: 'Listed in CISA Known Exploited Vulnerabilities (KEV) catalog.',
    });
  }

  if (typeof input.epss === 'number' && Number.isFinite(input.epss) && input.epss > 0) {
    const prob = clampUnit(input.epss);
    const epssDelta = Math.round(prob * RISK_WEIGHTS.epssMax);
    if (epssDelta > 0) {
      factors.push({
        code: 'threat_intel_epss',
        delta: epssDelta,
        reason: `EPSS 30-day exploitation probability ${(prob * 100).toFixed(1)}%.`,
      });
    }
  }

  if (input.publicExploit === true) {
    factors.push({
      code: 'threat_intel_public_exploit',
      delta: RISK_WEIGHTS.publicExploit,
      reason: 'Public proof-of-concept or functional exploit is known.',
    });
  }

  if (input.internetExposed === true) {
    factors.push({
      code: 'exposure_internet_facing',
      delta: RISK_WEIGHTS.internetExposed,
      reason: 'Asset is internet-exposed or reachable from a public entry point.',
    });
  }

  if (input.attackPathChokePoint === true) {
    factors.push({
      code: 'graph_attack_path_choke_point',
      delta: RISK_WEIGHTS.attackPathChokePoint,
      reason: 'Finding sits on an attack-path choke point connecting multiple hops.',
    });
  }

  if (input.crownJewel === true) {
    factors.push({
      code: 'asset_crown_jewel',
      delta: RISK_WEIGHTS.crownJewel,
      reason: 'Affects a crown-jewel or high-business-impact asset.',
    });
  }

  const highThreatActive = input.inKev === true || input.publicExploit === true;
  if (input.reachability === 'direct_reachable') {
    factors.push({
      code: 'reachability_direct',
      delta: RISK_WEIGHTS.directReachable,
      reason: 'Vulnerable package or symbol is directly imported and reachable.',
    });
  } else if (input.reachability === 'unreachable_transitive') {
    factors.push({
      code: 'reachability_unreachable_transitive',
      delta: RISK_WEIGHTS.unreachableTransitive,
      reason: 'Transitive dependency has no reachable call path from application code.',
    });
  } else if (input.reachability === 'direct_prod_imported') {
    factors.push({
      code: 'reachability_direct_prod_imported',
      delta: RISK_WEIGHTS.directProdImported,
      reason: 'Vulnerable package is directly imported in production source code (+10).',
    });
  } else if (input.reachability === 'dev_or_test_only') {
    const delta = highThreatActive ? 0 : RISK_WEIGHTS.devOrTestOnly;
    factors.push({
      code: 'reachability_dev_or_test_only',
      delta,
      reason: highThreatActive
        ? 'Package is only referenced in dev/test code; negative attenuation suppressed to preserve KEV/active-exploit priority.'
        : 'Package is only referenced in dev or test code (-15).',
    });
  } else if (input.reachability === 'not_imported_in_source') {
    const delta = highThreatActive ? 0 : RISK_WEIGHTS.notImportedInSource;
    factors.push({
      code: 'reachability_not_imported_in_source',
      delta,
      reason: highThreatActive
        ? 'Direct dependency has no static source import; negative attenuation suppressed to preserve KEV/active-exploit priority.'
        : 'Declared direct dependency has no static source import (-8; dynamic loading remains possible).',
    });
  } else if (input.reachability === 'transitive_or_unknown') {
    factors.push({
      code: 'reachability_transitive_or_unknown',
      delta: RISK_WEIGHTS.transitiveOrUnknown,
      reason:
        'Package is transitive or static reachability could not be confirmed (no score adjustment).',
    });
  }

  const inferredNonShipped =
    input.nonShippedPath === undefined &&
    typeof input.filePath === 'string' &&
    isNonShippedPath(input.filePath);

  if (input.nonShippedPath === true || input.isDevDependency === true || inferredNonShipped) {
    const detail =
      input.isDevDependency === true && input.nonShippedPath !== true && !inferredNonShipped
        ? 'Dev-only dependency excluded from shipped production artifacts.'
        : inferredNonShipped && typeof input.filePath === 'string'
          ? `Located in non-shipped dev/test path (${normalizeFindingPath(input.filePath)}).`
          : 'Located in a non-shipped development, test, or build-only path.';
    factors.push({
      code: 'deployment_non_shipped',
      delta: RISK_WEIGHTS.nonShippedPath,
      reason: detail,
    });
  }

  if (input.slaStatus === 'breached') {
    factors.push({
      code: 'sla_breached',
      delta: RISK_WEIGHTS.slaBreached,
      reason: 'Remediation SLA deadline has been breached.',
    });
  } else if (input.slaStatus === 'at_risk') {
    factors.push({
      code: 'sla_at_risk',
      delta: RISK_WEIGHTS.slaAtRisk,
      reason: 'Remediation SLA deadline is approaching (at risk).',
    });
  }

  if (typeof input.duplicateInstances === 'number' && Number.isFinite(input.duplicateInstances)) {
    const dupDelta = duplicateInstanceBoost(input.duplicateInstances);
    if (dupDelta > 0) {
      const count = Math.floor(input.duplicateInstances);
      factors.push({
        code: 'operational_duplicate_instances',
        delta: dupDelta,
        reason: `Observed across ${String(count)} duplicate instances across branches or repositories.`,
      });
    }
  }

  const rawScore = factors.reduce((total, factor) => total + factor.delta, 0);
  const score = Math.max(0, Math.min(100, Math.round(rawScore)));
  const tier = riskTierForScore(score);

  return {
    score,
    rawScore,
    tier,
    factors,
  };
}

/**
 * Comparator for descending priority ordering (highest risk score first, then raw score).
 */
export function compareRiskScores(a: RiskScoreResult, b: RiskScoreResult): number {
  if (b.score !== a.score) return b.score - a.score;
  if (b.rawScore !== a.rawScore) return b.rawScore - a.rawScore;
  return b.factors.length - a.factors.length;
}

/**
 * Normalizes a finding file path for canonical correlation: converts backslashes, strips
 * leading `./` or `/`, collapses redundant slashes, and trims whitespace.
 */
export function normalizeFindingPath(rawPath: string | null | undefined): string {
  if (rawPath === null || rawPath === undefined) return '';
  let value = rawPath.trim().replaceAll('\\', '/');
  value = value.replace(/\/+/g, '/');
  while (value.startsWith('./')) value = value.slice(2);
  while (value.startsWith('/')) value = value.slice(1);
  while (value.endsWith('/') && value.length > 1) value = value.slice(0, -1);
  if (value === '.' || value === '/') return '';
  return value;
}

export interface DeduplicatableFinding {
  readonly id?: string;
  readonly rule_id: string;
  readonly path?: string | null;
  readonly asset_key?: string | null;
  readonly package?: string | null;
  readonly ecosystem?: string | null;
  readonly branch?: string | null;
  readonly repo?: string | null;
  readonly source?: string | null;
  readonly severity?: Severity;
  readonly line?: number | null;
}

export interface FindingOccurrence<T extends DeduplicatableFinding = DeduplicatableFinding> {
  readonly finding: T;
  readonly id: string | null;
  readonly branch: string | null;
  readonly repo: string | null;
  readonly source: string | null;
  readonly path: string | null;
  readonly line: number | null;
}

export interface DeduplicatedFindingGroup<T extends DeduplicatableFinding = DeduplicatableFinding> {
  readonly correlationKey: string;
  readonly ruleId: string;
  readonly normalizedPath: string;
  readonly assetOrPackage: string;
  readonly primary: T;
  readonly count: number;
  readonly branches: readonly string[];
  readonly repos: readonly string[];
  readonly sources: readonly string[];
  readonly occurrences: readonly FindingOccurrence<T>[];
}

const SEVERITY_RANK: Readonly<Record<Severity, number>> = Object.freeze({
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
});

function normalizeToken(value: string | null | undefined): string {
  return value === null || value === undefined ? '' : value.trim().toLowerCase();
}

function canonicalAssetOrPackage(finding: DeduplicatableFinding): string {
  const eco = normalizeToken(finding.ecosystem);
  const pkg = normalizeToken(finding.package);
  const asset = normalizeToken(finding.asset_key);
  const pkgKey = pkg !== '' ? (eco !== '' ? `${eco}:${pkg}` : pkg) : '';
  if (asset !== '' && pkgKey !== '') return `${asset}|pkg:${pkgKey}`;
  if (pkgKey !== '') return `pkg:${pkgKey}`;
  if (asset !== '') return asset;
  return '';
}

/**
 * Builds the canonical deduplication key from `rule_id + normalized path + asset/package`.
 */
export function canonicalCorrelationKey(finding: DeduplicatableFinding): string {
  const rule = normalizeToken(finding.rule_id);
  const path = normalizeFindingPath(finding.path);
  const subject = canonicalAssetOrPackage(finding);
  return `${rule}\u0000${path}\u0000${subject}`;
}

/**
 * Groups findings by canonical correlation key (`rule_id + normalized path + asset/package`)
 * while preserving every branch, repository, and source occurrence deterministically.
 */
export function deduplicateFindings<T extends DeduplicatableFinding>(
  findings: readonly T[]
): DeduplicatedFindingGroup<T>[] {
  interface MutableGroup {
    correlationKey: string;
    ruleId: string;
    normalizedPath: string;
    assetOrPackage: string;
    primary: T;
    primaryRank: number;
    branches: Set<string>;
    repos: Set<string>;
    sources: Set<string>;
    occurrences: FindingOccurrence<T>[];
  }

  const groups = new Map<string, MutableGroup>();

  for (const finding of findings) {
    const correlationKey = canonicalCorrelationKey(finding);
    const normalizedPath = normalizeFindingPath(finding.path);
    const assetOrPackage = canonicalAssetOrPackage(finding);
    const rank = finding.severity === undefined ? 0 : SEVERITY_RANK[finding.severity];

    const occurrence: FindingOccurrence<T> = {
      finding,
      id: finding.id ?? null,
      branch:
        finding.branch !== undefined && finding.branch !== null ? finding.branch.trim() : null,
      repo: finding.repo !== undefined && finding.repo !== null ? finding.repo.trim() : null,
      source:
        finding.source !== undefined && finding.source !== null ? finding.source.trim() : null,
      path: normalizedPath === '' ? null : normalizedPath,
      line: finding.line ?? null,
    };

    let group = groups.get(correlationKey);
    if (group === undefined) {
      group = {
        correlationKey,
        ruleId: finding.rule_id.trim(),
        normalizedPath,
        assetOrPackage,
        primary: finding,
        primaryRank: rank,
        branches: new Set<string>(),
        repos: new Set<string>(),
        sources: new Set<string>(),
        occurrences: [],
      };
      groups.set(correlationKey, group);
    } else if (rank > group.primaryRank) {
      group.primary = finding;
      group.primaryRank = rank;
    }

    if (occurrence.branch !== null && occurrence.branch !== '')
      group.branches.add(occurrence.branch);
    if (occurrence.repo !== null && occurrence.repo !== '') group.repos.add(occurrence.repo);
    if (occurrence.source !== null && occurrence.source !== '')
      group.sources.add(occurrence.source);
    group.occurrences.push(occurrence);
  }

  const result: DeduplicatedFindingGroup<T>[] = [];
  for (const group of groups.values()) {
    result.push({
      correlationKey: group.correlationKey,
      ruleId: group.ruleId,
      normalizedPath: group.normalizedPath,
      assetOrPackage: group.assetOrPackage,
      primary: group.primary,
      count: group.occurrences.length,
      branches: [...group.branches].sort(),
      repos: [...group.repos].sort(),
      sources: [...group.sources].sort(),
      occurrences: group.occurrences,
    });
  }

  return result;
}
