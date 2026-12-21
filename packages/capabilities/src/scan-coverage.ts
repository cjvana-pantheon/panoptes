// Shared scan coverage status and last-good engine run queries used by scans.list, scans.get,
// repos.status, repos.list, and scans.engines_status.
import {
  SCANNER_ENGINES,
  SCAN_COVERAGE_STATUSES,
  type ScanCoverageStatus,
  type ScannerEngine,
  sanitizeEngineFailureReason,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';

const COMMIT_SHA_RE = /^[0-9a-f]{7,64}$/i;

export function sanitizeCommitSha(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  return COMMIT_SHA_RE.test(trimmed) ? trimmed.toLowerCase() : null;
}

/** Latest healthy (`outcome = 'ok'`, non-partial) run metadata for one engine on a target. */
export const lastGoodEngineRunSchema = z.object({
  finished_at: z.date(),
  job_id: z.guid().nullable(),
  commit: z.string().nullable(),
});
export type LastGoodEngineRun = z.output<typeof lastGoodEngineRunSchema>;

/** Map from scanner engine identifier to its latest healthy run on a repository/branch target. */
export const lastGoodEngineRunsMapSchema = z.record(z.string(), lastGoodEngineRunSchema);
export type LastGoodEngineRunsMap = z.output<typeof lastGoodEngineRunsMapSchema>;

/** Per-branch scanner engine coverage summary shared by repos.status and repos.list. */
export const branchEngineHealthSchema = z.object({
  /** When any scanner engine last executed on this branch, or null. */
  last_scan_at: z.date().nullable(),
  /** Aggregate branch coverage status: complete, degraded, failed, or not_run. */
  coverage_status: z.enum(SCAN_COVERAGE_STATUSES),
  /** True when the newest run for any enabled engine on this branch failed or had partial coverage. */
  partial_coverage: z.boolean(),
  /** Enabled engines whose newest run on this branch failed. */
  failed_engines: z.array(z.enum(SCANNER_ENGINES)),
  /** Enabled engines whose newest run on this branch completed with partial coverage. */
  partial_engines: z.array(z.enum(SCANNER_ENGINES)),
  /** Sanitized latest failure or partial-coverage reason per affected engine. */
  engine_failure_reasons: z.record(z.string(), z.string().max(240)),
  /** Latest healthy (`outcome = 'ok'`) run timestamp, job id, and commit per engine on this branch. */
  last_good_engine_runs: lastGoodEngineRunsMapSchema,
});
export type BranchEngineHealth = z.output<typeof branchEngineHealthSchema>;

export const repoBranchCoverageSchema = branchEngineHealthSchema.extend({
  branch: z.string(),
});
export type RepoBranchCoverage = z.output<typeof repoBranchCoverageSchema>;

export function emptyBranchEngineHealth(): BranchEngineHealth {
  return {
    last_scan_at: null,
    coverage_status: 'not_run',
    partial_coverage: false,
    failed_engines: [],
    partial_engines: [],
    engine_failure_reasons: {},
    last_good_engine_runs: {},
  };
}

export function targetCoverageKey(repo: string, branch: string | null): string {
  return JSON.stringify([repo, branch ?? '']);
}

/**
 * Loads the latest healthy (`outcome = 'ok'`, non-partial) engine run per `(repo, branch, engine)`
 * for the given repository names. Keys in the returned map match `targetCoverageKey(repo, branch)`.
 */
export async function loadLastGoodEngineRunsByTarget(
  db: Sql | TransactionSql,
  repoNames: readonly string[]
): Promise<Map<string, LastGoodEngineRunsMap>> {
  const uniqueRepos = [...new Set(repoNames)];
  const byTarget = new Map<string, LastGoodEngineRunsMap>();
  if (uniqueRepos.length === 0) return byTarget;

  const rows = await db<
    {
      repo: string;
      branch: string | null;
      engine: string;
      finished_at: Date;
      job_id: string | null;
      commit: string | null;
    }[]
  >`
    select distinct on (coalesce(r.name, ser.repo_name), coalesce(ser.branch, ''), ser.engine)
           coalesce(r.name, ser.repo_name) as repo,
           ser.branch,
           ser.engine,
           ser.finished_at,
           ser.job_id,
           coalesce(sj.result ->> 'commit', sj.result ->> 'commit_sha') as commit
    from scan_engine_runs ser
    left join repos r on r.id = ser.repo_id
    left join scan_jobs sj on sj.id = ser.job_id
    where ser.outcome = 'ok'
      and ser.partial_coverage = false
      and coalesce(r.name, ser.repo_name) = any(${uniqueRepos}::text[])
    order by coalesce(r.name, ser.repo_name), coalesce(ser.branch, ''), ser.engine,
             ser.finished_at desc, ser.id desc`;

  for (const row of rows) {
    const engineParsed = z.enum(SCANNER_ENGINES).safeParse(row.engine);
    if (!engineParsed.success) continue;
    const key = targetCoverageKey(row.repo, row.branch);
    const current = byTarget.get(key) ?? {};
    current[engineParsed.data] = {
      finished_at: row.finished_at,
      job_id: row.job_id,
      commit: sanitizeCommitSha(row.commit),
    };
    byTarget.set(key, current);
  }

  return byTarget;
}

/**
 * Loads per-branch scanner engine health and last-good engine runs for a set of watched
 * repositories from `scan_engine_runs`. Keys match `targetCoverageKey(repo, branch)`.
 */
export async function loadBranchEngineHealth(
  db: Sql | TransactionSql,
  repoNames: readonly string[]
): Promise<Map<string, BranchEngineHealth>> {
  const uniqueRepos = [...new Set(repoNames)];
  const result = new Map<string, BranchEngineHealth>();
  if (uniqueRepos.length === 0) return result;

  const [latestRows, lastGoodByTarget] = await Promise.all([
    db<
      {
        repo: string;
        branch: string;
        engine: string;
        outcome: string;
        partial_coverage: boolean;
        failure_reason: string | null;
        finished_at: Date;
      }[]
    >`
      select distinct on (r.name, ser.branch, ser.engine)
             r.name as repo, ser.branch, ser.engine, ser.outcome, ser.partial_coverage,
             ser.failure_reason, ser.finished_at
      from scan_engine_runs ser
      join repos r on r.id = ser.repo_id
      where r.name = any(${uniqueRepos}::text[])
        and ser.branch is not null
      order by r.name, ser.branch, ser.engine, ser.finished_at desc, ser.id desc`,
    loadLastGoodEngineRunsByTarget(db, uniqueRepos),
  ]);

  type Accumulator = {
    last_scan_at: Date | null;
    executed_count: number;
    failed_engines: ScannerEngine[];
    partial_engines: ScannerEngine[];
    engine_failure_reasons: Record<string, string>;
  };

  const accByBranch = new Map<string, Accumulator>();
  for (const row of latestRows) {
    if (row.outcome === 'not_run') continue;
    const engineParsed = z.enum(SCANNER_ENGINES).safeParse(row.engine);
    if (!engineParsed.success) continue;
    const engine = engineParsed.data;
    const key = targetCoverageKey(row.repo, row.branch);
    const current = accByBranch.get(key) ?? {
      last_scan_at: null,
      executed_count: 0,
      failed_engines: [],
      partial_engines: [],
      engine_failure_reasons: {},
    };
    current.executed_count += 1;
    if (current.last_scan_at === null || row.finished_at > current.last_scan_at) {
      current.last_scan_at = row.finished_at;
    }
    if (row.outcome === 'failed') {
      current.failed_engines.push(engine);
      current.engine_failure_reasons[engine] =
        sanitizeEngineFailureReason(row.failure_reason) ?? 'engine_failed';
    } else if (row.outcome === 'partial' || row.partial_coverage) {
      current.partial_engines.push(engine);
      current.engine_failure_reasons[engine] =
        sanitizeEngineFailureReason(row.failure_reason) ?? 'partial_coverage';
    }
    accByBranch.set(key, current);
  }

  for (const [key, acc] of accByBranch) {
    const failedSorted = [...acc.failed_engines].sort();
    const partialSorted = [...acc.partial_engines].sort();
    const partialCoverage = failedSorted.length > 0 || partialSorted.length > 0;
    const coverageStatus: ScanCoverageStatus =
      acc.executed_count === 0 ? 'not_run' : partialCoverage ? 'degraded' : 'complete';
    result.set(key, {
      last_scan_at: acc.last_scan_at,
      coverage_status: coverageStatus,
      partial_coverage: partialCoverage,
      failed_engines: failedSorted,
      partial_engines: partialSorted,
      engine_failure_reasons: acc.engine_failure_reasons,
      last_good_engine_runs: lastGoodByTarget.get(key) ?? {},
    });
  }

  // Ensure branches that only have historical healthy runs (unlikely, defensive) still keep them.
  for (const [key, goodRuns] of lastGoodByTarget) {
    if (!result.has(key) && Object.keys(goodRuns).length > 0) {
      result.set(key, {
        ...emptyBranchEngineHealth(),
        last_good_engine_runs: goodRuns,
      });
    }
  }

  return result;
}
