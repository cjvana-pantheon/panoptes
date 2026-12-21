// Per-engine execution health persistence for `scan_engine_runs`.
// Every scanner engine writes its own strictly sanitized execution outcome so
// `scans.engines_status` never infers engine health from a parent `scan_jobs.kind`.

import {
  type ScanEngineRunOutcome,
  type ScannerEngine,
  sanitizeEngineFailureReason,
  sanitizeEngineTargetLabel,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';

export interface ScanEngineRunRecord {
  jobId?: string | null;
  jobKind: string;
  repoId?: string | null;
  repoName?: string | null;
  branch?: string | null;
  engine: ScannerEngine;
  outcome: ScanEngineRunOutcome;
  findingsCount: number;
  failureReason?: string | null;
  partialCoverage?: boolean;
  startedAt: Date;
  finishedAt: Date;
}

/** Extracts a strictly sanitized short failure reason from an unknown thrown value. */
export function safeEngineErrorReason(error: unknown, fallback: string): string {
  const raw = error instanceof Error ? error.message : typeof error === 'string' ? error : fallback;
  return (
    sanitizeEngineFailureReason(raw) ?? sanitizeEngineFailureReason(fallback) ?? 'engine_failed'
  );
}

/**
 * Formats an engine-prefixed canonical failure reason (e.g. `trivy_exit_1`, `trivy_timeout`,
 * `trivy_db_unavailable`, `binary_missing`), always scrubbed by `sanitizeEngineFailureReason`.
 */
export function formatEngineReason(
  engine: ScannerEngine,
  rawReason: string | null | undefined,
  fallback: string
): string | null {
  const candidate = rawReason?.trim() ?? '';
  if (candidate === '') return sanitizeEngineFailureReason(fallback);
  if (
    candidate === 'binary_missing' ||
    candidate === 'not_configured' ||
    candidate === 'disabled'
  ) {
    return candidate;
  }
  const normalized =
    candidate.startsWith(`${engine}_`) || candidate.includes(' ')
      ? candidate
      : `${engine}_${candidate}`;
  return sanitizeEngineFailureReason(normalized) ?? sanitizeEngineFailureReason(fallback);
}

/**
 * Persists one or more per-engine execution outcomes into `scan_engine_runs`.
 * Resolves `job_id` safely against `scan_jobs` so out-of-band/direct invocations without a parent
 * queue row record `job_id = null` instead of failing a foreign-key check.
 */
export async function recordScanEngineRuns(
  db: Sql | TransactionSql,
  runs: readonly ScanEngineRunRecord[]
): Promise<void> {
  for (const run of runs) {
    const startedAt = run.startedAt;
    const finishedAt = new Date(Math.max(startedAt.getTime(), run.finishedAt.getTime()));
    const repoName = sanitizeEngineTargetLabel(run.repoName, 120);
    const branch = sanitizeEngineTargetLabel(run.branch, 100);
    const failureReason = sanitizeEngineFailureReason(run.failureReason);
    const findingsCount = Math.max(0, Math.trunc(run.findingsCount));
    const partialCoverage = Boolean(run.partialCoverage ?? run.outcome === 'partial');
    const rawJobId = run.jobId ?? null;

    if (rawJobId !== null) {
      await db`
        insert into scan_engine_runs
          (job_id, job_kind, repo_id, repo_name, branch, engine, outcome, findings_count,
           failure_reason, partial_coverage, started_at, finished_at)
        values
          ((select id from scan_jobs where id = ${rawJobId}::uuid),
           ${run.jobKind}, ${run.repoId ?? null}, ${repoName}, ${branch},
           ${run.engine}, ${run.outcome}, ${findingsCount}, ${failureReason},
           ${partialCoverage}, ${startedAt}, ${finishedAt})`;
    } else {
      await db`
        insert into scan_engine_runs
          (job_id, job_kind, repo_id, repo_name, branch, engine, outcome, findings_count,
           failure_reason, partial_coverage, started_at, finished_at)
        values
          (null, ${run.jobKind}, ${run.repoId ?? null}, ${repoName}, ${branch},
           ${run.engine}, ${run.outcome}, ${findingsCount}, ${failureReason},
           ${partialCoverage}, ${startedAt}, ${finishedAt})`;
    }
  }
}

export async function recordScanEngineRun(
  db: Sql | TransactionSql,
  run: ScanEngineRunRecord
): Promise<void> {
  await recordScanEngineRuns(db, [run]);
}
