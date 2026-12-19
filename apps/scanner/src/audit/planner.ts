// Scanner-side unit planner and risk ranker: loads repository blobs from a fetched git tree,
// queries Postgres for prior reviewed unit baselines and open high/critical findings, and
// delegates deterministic grouping, ranking and budget allocation to @panoptes/core.
import {
  type AuditInputFile,
  type DeepAuditBudgetPlan,
  type OpenFindingSignal,
  type RankedAuditUnit,
  classifyAuditFile,
  parseUnauthenticatedSupabaseFunctions,
  planAuditUnits,
  rankAuditUnits,
  selectUnitsForBudget,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import type { FetchedBranch } from '../inventory/git.js';

export {
  classifyAuditFile,
  parseUnauthenticatedSupabaseFunctions,
  planAuditUnits,
  rankAuditUnits,
  selectUnitsForBudget,
};

/** Largest single blob read into memory during unit planning. */
const AUDIT_BLOB_MAX_BYTES = 512 * 1024;
/** Maximum total bytes of repository text read for one branch audit plan. */
const AUDIT_TOTAL_READ_MAX_BYTES = 64 * 1024 * 1024;

export interface PriorAuditBaseline {
  readonly reviewedBlobs: Set<string>;
  readonly reviewedPaths: Set<string>;
}

/** Loads blob hashes and file paths from previously reviewed units of `(repo, branch, skillVersion)`. */
export async function loadPriorBaseline(
  db: Sql,
  repo: string,
  branch: string,
  skillVersion: string
): Promise<PriorAuditBaseline> {
  const rows = await db<{ blob_hash: string; files: unknown }[]>`
    select u.blob_hash, u.files
    from deep_audit_units u
    join deep_audit_runs r on r.id = u.run_id
    where r.repo = ${repo}
      and r.branch = ${branch}
      and r.skill_version = ${skillVersion}
      and u.status = 'reviewed'`;
  const reviewedBlobs = new Set<string>();
  const reviewedPaths = new Set<string>();
  for (const row of rows) {
    reviewedBlobs.add(row.blob_hash);
    if (Array.isArray(row.files)) {
      for (const entry of row.files) {
        if (typeof entry === 'string') reviewedPaths.add(entry);
      }
    }
  }
  return { reviewedBlobs, reviewedPaths };
}

/** Extracts file paths referenced by open high or critical findings on `repo:<repo>`. */
export async function loadOpenHighCriticalFindings(
  db: Sql,
  repo: string
): Promise<OpenFindingSignal[]> {
  const rows = await db<{ severity: string; location: unknown }[]>`
    select f.severity, f.location
    from findings f
    join assets a on a.id = f.asset_id
    where a.key = ${'repo:' + repo}
      and f.severity in ('critical', 'high')
      and f.status in ('open', 'triaged', 'awaiting_promotion')`;
  const signals: OpenFindingSignal[] = [];
  for (const row of rows) {
    if (row.severity !== 'critical' && row.severity !== 'high') continue;
    if (typeof row.location !== 'object' || row.location === null || Array.isArray(row.location))
      continue;
    const loc = row.location as Record<string, unknown>;
    const file =
      typeof loc.file === 'string' ? loc.file : typeof loc.path === 'string' ? loc.path : undefined;
    if (file !== undefined && file !== '') signals.push({ severity: row.severity, path: file });
  }
  return signals;
}

export interface RepositoryAuditPlan {
  readonly plan: DeepAuditBudgetPlan;
  readonly ranked: readonly RankedAuditUnit[];
  readonly contents: Map<string, string>;
  readonly skippedCount: number;
}

/**
 * Inspects a fetched git branch tree, filters to auditable code/config files, reads their blobs
 * in one `git cat-file --batch` pass, ranks units using platform signals and allocates the run
 * budget with reserved verification slots.
 */
export async function planRepositoryAudit(
  db: Sql,
  repo: string,
  branch: string,
  fetched: FetchedBranch,
  options: {
    skillVersion: string;
    budgetMicros: number;
    staleOnly: boolean;
    maxFiles: number;
    maxBytes: number;
    scope?: readonly string[];
    exclude?: readonly string[];
    changedFiles?: ReadonlySet<string>;
  }
): Promise<RepositoryAuditPlan> {
  // Pre-filter by path and size before reading any blob from git.
  const candidates = fetched.files.filter((entry) => {
    if (entry.size <= 0 || entry.size > AUDIT_BLOB_MAX_BYTES) return false;
    return classifyAuditFile({ path: entry.path, bytes: entry.size }).review;
  });

  const oidToPaths = new Map<string, string[]>();
  const uniqueOids: string[] = [];
  let totalQueuedBytes = 0;
  for (const file of candidates) {
    if (totalQueuedBytes + file.size > AUDIT_TOTAL_READ_MAX_BYTES) break;
    totalQueuedBytes += file.size;
    const existing = oidToPaths.get(file.oid);
    if (existing) existing.push(file.path);
    else {
      oidToPaths.set(file.oid, [file.path]);
      uniqueOids.push(file.oid);
    }
  }

  const contents = new Map<string, string>();
  await fetched.readBlobs(uniqueOids, AUDIT_BLOB_MAX_BYTES, (oid, data) => {
    const text = data.toString('utf8');
    for (const filePath of oidToPaths.get(oid) ?? []) contents.set(filePath, text);
    return Promise.resolve();
  });

  // Check supabase/config.toml even if it was excluded by --scope, so verify_jwt = false still ranks edge functions!
  const unauthenticatedFunctions = new Set<string>();
  for (const file of fetched.files) {
    if (
      (file.path === 'supabase/config.toml' || file.path.endsWith('/supabase/config.toml')) &&
      file.size > 0 &&
      file.size <= AUDIT_BLOB_MAX_BYTES
    ) {
      const text = contents.get(file.path) ?? (await fetched.read(file.oid)).toString('utf8');
      for (const fn of parseUnauthenticatedSupabaseFunctions(text))
        unauthenticatedFunctions.add(fn);
    }
  }

  const inputFiles: AuditInputFile[] = [];
  for (const file of candidates) {
    const text = contents.get(file.path);
    if (text === undefined) continue;
    inputFiles.push({ path: file.path, bytes: file.size, oid: file.oid, content: text });
  }

  const [baseline, openFindings] = await Promise.all([
    loadPriorBaseline(db, repo, branch, options.skillVersion),
    loadOpenHighCriticalFindings(db, repo),
  ]);

  const { units, skipped } = planAuditUnits(inputFiles, {
    maxFiles: options.maxFiles,
    maxBytes: options.maxBytes,
    ...(options.scope === undefined ? {} : { scope: options.scope }),
    ...(options.exclude === undefined ? {} : { exclude: options.exclude }),
    priorReviewedBlobs: baseline.reviewedBlobs,
    staleOnly: options.staleOnly,
  });

  const ranked = rankAuditUnits(units, {
    unauthenticatedFunctions,
    openFindings,
    ...(options.changedFiles === undefined ? {} : { changedFiles: options.changedFiles }),
    previouslyReviewedPaths: baseline.reviewedPaths,
  });

  const plan = selectUnitsForBudget(ranked, {
    budgetMicros: options.budgetMicros,
    staleOnly: options.staleOnly,
  });

  return {
    plan,
    ranked,
    contents,
    skippedCount: skipped.length + (fetched.files.length - candidates.length),
  };
}
