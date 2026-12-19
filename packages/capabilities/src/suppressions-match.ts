// Pure, linear/bounded matching for workspace finding suppressions and fixture manifest paths.
// Never constructs regular expressions from untrusted rule patterns or path globs.

import {
  SEVERITIES,
  type Severity,
  type SuppressionAction,
  type SuppressionTargetSeverity,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';

/** Fixture directories whose manifests hold test data rather than shipped dependencies. */
export const FIXTURE_MANIFEST_PATTERN = /(^|\/)(fixtures|__fixtures__|testdata)\//i;

/** Whether a manifest path sits inside a test fixture directory. */
export function isFixtureManifestPath(filePath: string | null | undefined): boolean {
  if (filePath === null || filePath === undefined || filePath === '') return false;
  const normalized = filePath.replaceAll('\\', '/').replace(/^\.\//, '');
  return FIXTURE_MANIFEST_PATTERN.test(normalized);
}

/** Upper bound on matching steps per glob evaluation to guarantee linear bounded execution. */
export const MATCHER_MAX_STEPS = 50_000;
const RULE_PATTERN_MAX = 200;
const RULE_ID_MAX = 300;
const PATH_GLOB_MAX = 300;
const PATH_MAX = 1_000;

const PRIVATE_KEY_RULE = /(?:^|[:_-])private[-_]?key(?:$|[:_-])/i;
const STRIPE_LIVE_RULE = /(?:^|[:_-])stripe[-_]?live[-_]?secret(?:$|[:_-])/i;

/**
 * Fail-closed check: critical findings, Stripe live secrets and private key rules cannot be
 * suppressed unless the rule explicitly opts in with `allow_critical = true`.
 */
export function isProtectedCriticalCandidate(candidate: {
  ruleId: string;
  severity?: Severity | null | undefined;
  secretFormat?: string | null | undefined;
}): boolean {
  if (candidate.severity === 'critical') return true;
  if (candidate.secretFormat === 'stripe_live_secret') return true;
  if (PRIVATE_KEY_RULE.test(candidate.ruleId)) return true;
  if (STRIPE_LIVE_RULE.test(candidate.ruleId)) return true;
  return false;
}

/** Iterative two-pointer wildcard matcher (`*` and `?`) with a step budget (zero ReDoS risk). */
function matchWildcardSegment(pattern: string, value: string, budget: { left: number }): boolean {
  let p = 0;
  let v = 0;
  let star = -1;
  let match = 0;
  while (v < value.length) {
    budget.left -= 1;
    if (budget.left < 0) return false;
    const ch = pattern[p];
    if (p < pattern.length && (ch === '?' || ch === value[v])) {
      p += 1;
      v += 1;
    } else if (p < pattern.length && ch === '*') {
      star = p;
      match = v;
      p += 1;
    } else if (star !== -1) {
      p = star + 1;
      match += 1;
      v = match;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === '*') {
    p += 1;
  }
  return p === pattern.length;
}

/** Matches a finding rule_id against an exact rule id or bounded `*`/`?` glob pattern. */
export function matchesRulePattern(pattern: string, ruleId: string): boolean {
  if (
    pattern.length === 0 ||
    pattern.length > RULE_PATTERN_MAX ||
    ruleId.length === 0 ||
    ruleId.length > RULE_ID_MAX
  ) {
    return false;
  }
  if (!pattern.includes('*') && !pattern.includes('?')) return pattern === ruleId;
  return matchWildcardSegment(pattern, ruleId, { left: MATCHER_MAX_STEPS });
}

function normalizePath(raw: string): string {
  return raw
    .replaceAll('\\', '/')
    .replace(/\/{2,}/g, '/')
    .replace(/^(?:\.\/)+/, '')
    .replace(/^\/+/, '');
}

/**
 * Matches a repository file path against a bounded glob (`**` crosses segments including zero
 * segments, `*` and `?` stay within one segment). Trailing `/` acts as `/**`.
 */
export function matchesPathGlob(glob: string, filePath: string): boolean {
  if (
    glob.length === 0 ||
    glob.length > PATH_GLOB_MAX ||
    filePath.length === 0 ||
    filePath.length > PATH_MAX
  ) {
    return false;
  }
  const normalizedGlob = normalizePath(glob);
  const effectiveGlob = normalizedGlob.endsWith('/') ? `${normalizedGlob}**` : normalizedGlob;
  const normalizedPath = normalizePath(filePath);
  if (effectiveGlob === '' || normalizedPath === '') return false;
  if (!effectiveGlob.includes('*') && !effectiveGlob.includes('?')) {
    return effectiveGlob === normalizedPath;
  }
  const patSegs = effectiveGlob.split('/');
  const pathSegs = normalizedPath.split('/');
  const budget = { left: MATCHER_MAX_STEPS };
  let reach = new Array<boolean>(pathSegs.length + 1).fill(false);
  reach[0] = true;
  for (const patSeg of patSegs) {
    const next = new Array<boolean>(pathSegs.length + 1).fill(false);
    if (patSeg === '**') {
      let open = false;
      for (let j = 0; j <= pathSegs.length; j += 1) {
        budget.left -= 1;
        if (budget.left < 0) return false;
        if (reach[j] === true) open = true;
        if (open) next[j] = true;
      }
    } else {
      for (let j = 0; j < pathSegs.length; j += 1) {
        if (reach[j] === true && matchWildcardSegment(patSeg, pathSegs[j] ?? '', budget)) {
          next[j + 1] = true;
        }
      }
    }
    reach = next;
  }
  return reach[pathSegs.length] === true;
}

/** Active suppression rule loaded from `finding_suppressions`. */
export interface ActiveSuppressionRule {
  id: string;
  name: string;
  repo_name: string | null;
  source: string | null;
  rule_pattern: string;
  path_glob: string | null;
  action: SuppressionAction;
  target_severity: SuppressionTargetSeverity | null;
  reason: string;
  expires_at: Date;
  allow_critical: boolean;
}

/** Shape of a candidate finding evaluated against workspace suppression rules. */
export interface SuppressionCandidate {
  repoName: string | null;
  source: string;
  ruleId: string;
  path: string | null;
  severity: Severity;
  secretFormat?: string | null | undefined;
}

function normalizeRepoName(repo: string | null | undefined): string | null {
  if (repo === null || repo === undefined) return null;
  const trimmed = repo.trim();
  if (trimmed === '') return null;
  return trimmed.startsWith('repo:') ? trimmed.slice('repo:'.length) : trimmed;
}

/** Whether a single rule matches a candidate finding (enforcing fail-closed critical safety). */
export function matchesSuppressionRule(
  rule: Pick<
    ActiveSuppressionRule,
    'repo_name' | 'source' | 'rule_pattern' | 'path_glob' | 'allow_critical'
  >,
  candidate: SuppressionCandidate
): boolean {
  if (isProtectedCriticalCandidate(candidate) && !rule.allow_critical) return false;
  if (rule.repo_name !== null) {
    const wantedRepo = normalizeRepoName(rule.repo_name);
    const actualRepo = normalizeRepoName(candidate.repoName);
    if (wantedRepo === null || actualRepo === null || wantedRepo !== actualRepo) return false;
  }
  if (rule.source !== null && rule.source !== candidate.source) return false;
  if (!matchesRulePattern(rule.rule_pattern, candidate.ruleId)) return false;
  if (rule.path_glob !== null) {
    if (candidate.path === null || candidate.path === '') return false;
    if (!matchesPathGlob(rule.path_glob, candidate.path)) return false;
  }
  return true;
}

function actionPrecedence(rule: Pick<ActiveSuppressionRule, 'action' | 'target_severity'>): number {
  if (rule.action === 'suppress_at_scan') return 0;
  if (rule.action === 'auto_false_positive') return 1;
  return rule.target_severity === 'info' ? 2 : 3;
}

/**
 * Selects the highest-precedence matching active suppression rule for a finding, or null when no
 * active rule matches. Unexpired/unrevoked filtering is also checked against `at` when given.
 */
export function matchWorkspaceSuppression(
  candidate: SuppressionCandidate,
  rules: readonly ActiveSuppressionRule[],
  at?: Date
): ActiveSuppressionRule | null {
  let best: ActiveSuppressionRule | null = null;
  let bestRank = Number.POSITIVE_INFINITY;
  for (const rule of rules) {
    if (at !== undefined && rule.expires_at.getTime() <= at.getTime()) continue;
    if (!matchesSuppressionRule(rule, candidate)) continue;
    const rank = actionPrecedence(rule);
    if (rank < bestRank) {
      best = rule;
      bestRank = rank;
    }
  }
  return best;
}

/** Lowers `current` to `target` without ever raising severity. */
export function loweredSeverity(current: Severity, target: SuppressionTargetSeverity): Severity {
  return SEVERITIES.indexOf(target) < SEVERITIES.indexOf(current) ? target : current;
}

const activeRuleRowSchema = z.object({
  id: z.guid(),
  name: z.string(),
  repo_name: z.string().nullable(),
  source: z.string().nullable(),
  rule_pattern: z.string(),
  path_glob: z.string().nullable(),
  action: z.enum(['suppress_at_scan', 'auto_false_positive', 'lower_severity']),
  target_severity: z.enum(['low', 'info']).nullable(),
  reason: z.string(),
  expires_at: z.date(),
  allow_critical: z.boolean(),
});

/** Loads active, unexpired, non-revoked suppression rules for scanner or ingestion paths. */
export async function loadActiveSuppressions(
  db: Sql | TransactionSql,
  at: Date
): Promise<ActiveSuppressionRule[]> {
  const rows = await db`
    select id, name, repo_name, source, rule_pattern, path_glob, action,
           target_severity, reason, expires_at, allow_critical
    from finding_suppressions
    where revoked_at is null and expires_at > ${at}
    order by created_at asc, id asc
    limit 500`;
  return rows.map((row) => activeRuleRowSchema.parse(row));
}

/**
 * Increments hit_count and updates last_hit_at for matched suppression rules using only the
 * column-scoped grant assigned to `panoptes_scanner` (and also permitted to `panoptes_app`).
 */
export async function recordSuppressionHits(
  db: Sql | TransactionSql,
  hits: ReadonlyMap<string, number>,
  at: Date
): Promise<void> {
  const ordered = [...hits.entries()]
    .filter(([, count]) => count > 0)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  for (const [id, count] of ordered) {
    await db`
      update finding_suppressions
      set hit_count = hit_count + ${count}::int,
          last_hit_at = greatest(coalesce(last_hit_at, ${at}::timestamptz), ${at}::timestamptz)
      where id = ${id}::uuid`;
  }
}
