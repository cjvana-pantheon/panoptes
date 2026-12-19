// Deep audit operations: deterministic dry-run planning (`deep_audit.plan`), administrator launch
// (`deep_audit.launch`), run history (`deep_audit.runs`) and model-audited findings with
// provenance (`deep_audit.findings`). All model calls happen exclusively in the scanner service
// behind both PANOPTES_SCANNER_DEEP_AUDIT_ENABLED and model_settings.enabled.
import {
  type AuditInputFile,
  DEEP_AUDIT_DEFAULT_BUDGET_MICROS,
  DEEP_AUDIT_MODES,
  DEEP_AUDIT_RUN_STATES,
  DEEP_AUDIT_SKILL_COMMIT,
  DEEP_AUDIT_SKILL_VERSION,
  DEEP_AUDIT_UNIT_ID_PATTERN,
  DEEP_AUDIT_VERDICTS,
  DEFAULT_UNIT_MAX_BYTES,
  DEFAULT_UNIT_MAX_FILES,
  PanoptesError,
  JOB_STATES,
  MAX_UNIT_MAX_BYTES,
  MODEL_CAP_MAX_MICROS,
  type OpenFindingSignal,
  SEVERITIES,
  deepAuditFindingFromRow,
  deepAuditFindingSchema,
  deepAuditRunFromRow,
  deepAuditRunSchema,
  modelSettingsFromRow,
  planAuditUnits,
  rankAuditUnits,
  selectUnitsForBudget,
  untrustedJson,
  untrustedTextSchema,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { branchSchema, repoNameSchema } from './repos.js';
import { SCAN_KINDS, enqueueScanJob } from './scan-queue.js';
import { auditDiffReviewJob, auditUnitReviewJob } from './scans.js';

type Db = Sql | TransactionSql;

const planFileSchema = z.strictObject({
  path: storedTextSchema(1, 1000),
  bytes: z.int().min(0).max(10_000_000),
  oid: z
    .string()
    .regex(/^[0-9a-f]{40,64}$/)
    .optional(),
});

const plannedUnitOutput = z.object({
  unit_id: z.string().regex(DEEP_AUDIT_UNIT_ID_PATTERN),
  files: untrustedTextSchema,
  file_count: z.int().min(0),
  bytes: z.int().min(0),
  blob_hash: z.string().regex(/^[0-9a-f]{64}$/),
  stale: z.boolean(),
  risk_score: z.int().min(0),
  risk_reasons: untrustedTextSchema,
  decision: z.enum(['selected', 'skipped_unchanged', 'skipped_budget']),
});

async function openHighCriticalForRepo(db: Db, repo: string): Promise<OpenFindingSignal[]> {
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

async function priorBaselineForRepo(
  db: Db,
  repo: string,
  branch: string
): Promise<{ blobs: Set<string>; paths: Set<string> }> {
  const rows = await db<{ blob_hash: string; files: unknown }[]>`
    select u.blob_hash, u.files
    from deep_audit_units u
    join deep_audit_runs r on r.id = u.run_id
    where r.repo = ${repo}
      and r.branch = ${branch}
      and r.skill_version = ${DEEP_AUDIT_SKILL_VERSION}
      and u.status = 'reviewed'`;
  const blobs = new Set<string>();
  const paths = new Set<string>();
  for (const row of rows) {
    blobs.add(row.blob_hash);
    if (Array.isArray(row.files)) {
      for (const item of row.files) if (typeof item === 'string') paths.add(item);
    }
  }
  return { blobs, paths };
}

export const deepAuditPlan = defineCapability({
  name: 'deep_audit.plan',
  title: 'Preview a deep audit plan',
  description:
    'Deterministically plans and ranks auditable units for a watched repository and estimates review and second-pass verification cost inside a budget. Makes zero model calls and zero network requests. Pass files for an exact dry-run against a tree listing, or omit files to preview from the latest recorded audit units or stored inventory paths.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    repo: repoNameSchema,
    branch: branchSchema.optional(),
    budget_micros: z
      .int()
      .min(0)
      .max(MODEL_CAP_MAX_MICROS)
      .default(DEEP_AUDIT_DEFAULT_BUDGET_MICROS),
    stale_only: z.boolean().default(true),
    max_files: z.int().min(1).max(50).default(DEFAULT_UNIT_MAX_FILES),
    max_bytes: z.int().min(1024).max(MAX_UNIT_MAX_BYTES).default(DEFAULT_UNIT_MAX_BYTES),
    scope: z.array(storedTextSchema(1, 300)).max(50).optional(),
    exclude: z.array(storedTextSchema(1, 300)).max(50).optional(),
    changed_files: z.array(storedTextSchema(1, 1000)).max(500).optional(),
    unauthenticated_functions: z.array(storedTextSchema(1, 100)).max(200).optional(),
    files: z.array(planFileSchema).max(5000).optional(),
  }),
  output: z.object({
    repo: repoNameSchema,
    branch: z.string(),
    skill_commit: z.string(),
    skill_version: z.string(),
    source: z.enum(['provided_files', 'latest_run', 'inventory_paths']),
    budget_micros: z.int().min(0),
    total_units: z.int().min(0),
    stale_units: z.int().min(0),
    unchanged_units: z.int().min(0),
    selected_units: z.int().min(0),
    skipped_budget_units: z.int().min(0),
    reserved_verify_sessions: z.int().min(0),
    estimated_review_micros: z.int().min(0),
    estimated_verify_micros: z.int().min(0),
    estimated_total_micros: z.int().min(0),
    units: z.array(plannedUnitOutput),
  }),
  async handler(ctx, input) {
    const [repoRow] = await ctx.db<{ id: string; branches: string[] }[]>`
      select id, branches from repos where name = ${input.repo}`;
    if (!repoRow) throw new PanoptesError('not_found', 'No watched repository has this name.');
    const branch = input.branch ?? repoRow.branches[0] ?? 'main';

    const [openFindings, baseline] = await Promise.all([
      openHighCriticalForRepo(ctx.db, input.repo),
      priorBaselineForRepo(ctx.db, input.repo, branch),
    ]);

    let source: 'provided_files' | 'latest_run' | 'inventory_paths' = 'provided_files';
    let candidateFiles: AuditInputFile[] = [];

    if (input.files !== undefined) {
      candidateFiles = input.files.map((file) => ({
        path: file.path,
        bytes: file.bytes,
        ...(file.oid === undefined ? {} : { oid: file.oid }),
      }));
    } else {
      const latestUnits = await ctx.db<
        { unit_id: string; files: unknown; blob_hash: string; risk_score: number }[]
      >`
        select u.unit_id, u.files, u.blob_hash, u.risk_score
        from deep_audit_units u
        where u.run_id = (
          select id from deep_audit_runs
          where repo = ${input.repo} and branch = ${branch} and mode = 'unit'
          order by created_at desc, id desc limit 1
        )
        order by u.unit_id`;
      if (latestUnits.length > 0) {
        source = 'latest_run';
        for (const row of latestUnits) {
          if (!Array.isArray(row.files)) continue;
          for (const entry of row.files) {
            if (typeof entry === 'string') candidateFiles.push({ path: entry, bytes: 1024 });
          }
        }
      } else {
        source = 'inventory_paths';
        const paths = await ctx.db<{ source_path: string }[]>`
          select distinct source_path from inventory_items
          where repo_id = ${repoRow.id} and branch = ${branch}
          order by source_path limit 2000`;
        candidateFiles = paths.map((row) => ({ path: row.source_path, bytes: 1024 }));
      }
    }

    const { units } = planAuditUnits(candidateFiles, {
      maxFiles: input.max_files,
      maxBytes: input.max_bytes,
      ...(input.scope === undefined ? {} : { scope: input.scope }),
      ...(input.exclude === undefined ? {} : { exclude: input.exclude }),
      priorReviewedBlobs: baseline.blobs,
      staleOnly: input.stale_only,
    });

    const ranked = rankAuditUnits(units, {
      openFindings,
      ...(input.changed_files === undefined ? {} : { changedFiles: new Set(input.changed_files) }),
      ...(input.unauthenticated_functions === undefined
        ? {}
        : { unauthenticatedFunctions: new Set(input.unauthenticated_functions) }),
      previouslyReviewedPaths: baseline.paths,
    });

    const budgeted = selectUnitsForBudget(ranked, {
      budgetMicros: input.budget_micros,
      staleOnly: input.stale_only,
    });

    return {
      repo: input.repo,
      branch,
      skill_commit: DEEP_AUDIT_SKILL_COMMIT,
      skill_version: DEEP_AUDIT_SKILL_VERSION,
      source,
      budget_micros: budgeted.budgetMicros,
      total_units: budgeted.totalUnits,
      stale_units: budgeted.staleUnits,
      unchanged_units: budgeted.unchangedUnits,
      selected_units: budgeted.selectedUnits,
      skipped_budget_units: budgeted.skippedBudgetUnits,
      reserved_verify_sessions: budgeted.reservedVerifySessions,
      estimated_review_micros: budgeted.estimatedReviewMicros,
      estimated_verify_micros: budgeted.estimatedVerifyMicros,
      estimated_total_micros: budgeted.estimatedTotalMicros,
      units: budgeted.units.map((unit) => ({
        unit_id: unit.unitId,
        files: untrustedJson(unit.files.map((f) => f.path)),
        file_count: unit.files.length,
        bytes: unit.bytes,
        blob_hash: unit.blobHash,
        stale: unit.stale,
        risk_score: unit.riskScore,
        risk_reasons: untrustedJson([...unit.riskReasons]),
        decision: unit.decision,
      })),
    };
  },
});

const launchInput = z
  .strictObject({
    repo: repoNameSchema,
    branch: branchSchema.optional(),
    mode: z.enum(DEEP_AUDIT_MODES).default('unit'),
    base_branch: branchSchema.optional(),
    pr_number: z.int().min(1).max(2_147_483_647).optional(),
    budget_micros: z
      .int()
      .min(1)
      .max(MODEL_CAP_MAX_MICROS)
      .default(DEEP_AUDIT_DEFAULT_BUDGET_MICROS),
    stale_only: z.boolean().default(true),
    max_files: z.int().min(1).max(50).default(DEFAULT_UNIT_MAX_FILES),
    max_bytes: z.int().min(1024).max(MAX_UNIT_MAX_BYTES).default(DEFAULT_UNIT_MAX_BYTES),
    scope: z.array(storedTextSchema(1, 300)).max(50).optional(),
    exclude: z.array(storedTextSchema(1, 300)).max(50).optional(),
  })
  .refine(
    (value) => value.mode !== 'diff' || value.base_branch !== undefined,
    'base_branch is required when mode is diff'
  );

export const deepAuditLaunch = defineCapability({
  name: 'deep_audit.launch',
  title: 'Launch a budgeted deep audit',
  description:
    'Queues a budgeted deep security audit (unit review or PR diff review) for a watched repository. Requires a signed-in administrator and model_settings.enabled = true. The optional scanner executes the job only when PANOPTES_SCANNER_DEEP_AUDIT_ENABLED is also true. No model call runs during this request.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: launchInput,
  output: z.object({
    run: deepAuditRunSchema,
    job: z.object({
      id: z.guid(),
      kind: z.enum(SCAN_KINDS),
      state: z.enum(JOB_STATES),
      deduplicated: z.boolean(),
    }),
  }),
  async handler(ctx, input) {
    const actorId = ctx.actor.kind === 'account' ? ctx.actor.id : null;
    const [account] = await ctx.db<{ active: boolean }[]>`
      select role = 'admin' and disabled_at is null as active
      from accounts where id = ${actorId} for share`;
    if (account?.active !== true)
      throw new PanoptesError('forbidden', 'administrator access changed');

    const [settingsRaw] = await ctx.db`select * from model_settings`;
    const settings = modelSettingsFromRow(settingsRaw);
    if (!settings.enabled) {
      throw new PanoptesError(
        'conflict',
        'Model use is switched off. Enable it with models.settings_set before launching a deep audit.'
      );
    }

    const [repoRow] = await ctx.db<{ name: string; branches: string[]; enabled: boolean }[]>`
      select name, branches, enabled from repos where name = ${input.repo}`;
    if (!repoRow) throw new PanoptesError('not_found', 'No watched repository has this name.');
    if (!repoRow.enabled) throw new PanoptesError('conflict', 'This repository is paused.');

    const branch = input.branch ?? repoRow.branches[0] ?? 'main';
    const now = ctx.now();

    const dedupeKey =
      input.mode === 'unit'
        ? `audit.unit_review:${repoRow.name}:${branch}`
        : input.pr_number === undefined
          ? `audit.diff_review:${repoRow.name}:${branch}`
          : `audit.diff_review:${repoRow.name}:pr-${String(input.pr_number)}`;

    // Serialize concurrent launches on the same dedupe key so no orphaned deep_audit_runs row
    // can be inserted while a sibling launch is committing its scan_jobs row.
    await ctx.db`select pg_advisory_xact_lock(hashtextextended(${'deep_audit:' + dedupeKey}::text, 0))`;

    const live = await ctx.db<
      { id: string; kind: string; state: string; payload: Record<string, unknown> }[]
    >`
      select id, kind, state, payload from scan_jobs
      where dedupe_key = ${dedupeKey} and state in ('queued', 'claimed')
      limit 1`;
    if (live[0] !== undefined) {
      const existingRunId =
        typeof live[0].payload.run_id === 'string' ? live[0].payload.run_id : null;
      const existingRuns =
        existingRunId === null
          ? []
          : await ctx.db`select * from deep_audit_runs where id = ${existingRunId}`;
      if (existingRuns[0] !== undefined) {
        return {
          run: deepAuditRunFromRow(existingRuns[0]),
          job: {
            id: live[0].id,
            kind: z.enum(SCAN_KINDS).parse(live[0].kind),
            state: z.enum(JOB_STATES).parse(live[0].state),
            deduplicated: true,
          },
        };
      }
      throw new PanoptesError(
        'conflict',
        'A deep audit scan job is already active for this target without a matching run record.'
      );
    }

    const [createdRun] = await ctx.db`
      insert into deep_audit_runs (
        repo, branch, mode, pr_number, budget_micros, state, model_profile,
        skill_commit, skill_version, created_at
      )
      values (
        ${repoRow.name}, ${branch}, ${input.mode}, ${input.pr_number ?? null},
        ${input.budget_micros}, 'queued', 'audit_review',
        ${DEEP_AUDIT_SKILL_COMMIT}, ${DEEP_AUDIT_SKILL_VERSION}, ${now}
      )
      returning *`;
    const run = deepAuditRunFromRow(createdRun);

    const jobSpec =
      input.mode === 'unit'
        ? auditUnitReviewJob({
            run_id: run.id,
            repo: repoRow.name,
            branch,
            budget_micros: input.budget_micros,
            stale_only: input.stale_only,
            max_files: input.max_files,
            max_bytes: input.max_bytes,
            ...(input.scope === undefined ? {} : { scope: input.scope }),
            ...(input.exclude === undefined ? {} : { exclude: input.exclude }),
          })
        : auditDiffReviewJob({
            run_id: run.id,
            repo: repoRow.name,
            branch,
            base_branch: input.base_branch ?? 'main',
            ...(input.pr_number === undefined ? {} : { pr_number: input.pr_number }),
            budget_micros: input.budget_micros,
          });

    const job = await enqueueScanJob({ db: ctx.db, actor: ctx.actor, now }, jobSpec);
    return { run, job };
  },
});

const runSummarySchema = deepAuditRunSchema.extend({
  units_unchanged: z.int().min(0),
  units_skipped_budget: z.int().min(0),
  units_failed: z.int().min(0),
  findings_confirmed: z.int().min(0),
  findings_primitive: z.int().min(0),
  findings_refuted: z.int().min(0),
  findings_not_security: z.int().min(0),
  findings_unclear: z.int().min(0),
});

const runsCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

export const deepAuditRuns = defineCapability({
  name: 'deep_audit.runs',
  title: 'List deep audit runs',
  description:
    'Lists budgeted deep security audit runs newest first, with spend, planned and reviewed unit counts, skipped-unchanged and budget-capped counts, and verdict totals across confirmed, primitive, refuted, not_security and unclear findings.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
    branch: branchSchema.optional(),
    mode: z.enum(DEEP_AUDIT_MODES).optional(),
    state: z.enum(DEEP_AUDIT_RUN_STATES).optional(),
    limit: pageLimitSchema,
    cursor: runsCursorSchema.optional(),
  }),
  output: pageSchema(runSummarySchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select r.*,
        to_char(r.created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as created_at_cursor,
        coalesce((select count(*)::int from deep_audit_units u where u.run_id = r.id and u.status = 'skipped_unchanged'), 0) as units_unchanged,
        coalesce((select count(*)::int from deep_audit_units u where u.run_id = r.id and u.status = 'skipped_budget'), 0) as units_skipped_budget,
        coalesce((select count(*)::int from deep_audit_units u where u.run_id = r.id and u.status = 'failed'), 0) as units_failed,
        coalesce((select count(*)::int from deep_audit_findings f where f.run_id = r.id and f.verdict = 'confirmed'), 0) as findings_confirmed,
        coalesce((select count(*)::int from deep_audit_findings f where f.run_id = r.id and f.verdict = 'primitive'), 0) as findings_primitive,
        coalesce((select count(*)::int from deep_audit_findings f where f.run_id = r.id and f.verdict = 'refuted'), 0) as findings_refuted,
        coalesce((select count(*)::int from deep_audit_findings f where f.run_id = r.id and f.verdict = 'not_security'), 0) as findings_not_security,
        coalesce((select count(*)::int from deep_audit_findings f where f.run_id = r.id and f.verdict = 'unclear'), 0) as findings_unclear
      from deep_audit_runs r
      where true
        ${input.repo === undefined ? db`` : db`and r.repo = ${input.repo}`}
        ${input.branch === undefined ? db`` : db`and r.branch = ${input.branch}`}
        ${input.mode === undefined ? db`` : db`and r.mode = ${input.mode}`}
        ${input.state === undefined ? db`` : db`and r.state = ${input.state}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (r.created_at, r.id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by r.created_at desc, r.id desc
      limit ${input.limit + 1}`;

    return pageFrom(
      rows,
      input.limit,
      (row) =>
        runSummarySchema.parse({
          ...deepAuditRunFromRow(row),
          units_unchanged: z.int().parse(row.units_unchanged),
          units_skipped_budget: z.int().parse(row.units_skipped_budget),
          units_failed: z.int().parse(row.units_failed),
          findings_confirmed: z.int().parse(row.findings_confirmed),
          findings_primitive: z.int().parse(row.findings_primitive),
          findings_refuted: z.int().parse(row.findings_refuted),
          findings_not_security: z.int().parse(row.findings_not_security),
          findings_unclear: z.int().parse(row.findings_unclear),
        }),
      (row) => [z.string().parse(row.created_at_cursor), z.guid().parse(row.id)]
    );
  },
});

const auditFindingDetailSchema = deepAuditFindingSchema.extend({
  repo: repoNameSchema,
  branch: z.string(),
  mode: z.enum(DEEP_AUDIT_MODES),
  pr_number: z.int().min(1).nullable(),
});

export const deepAuditFindings = defineCapability({
  name: 'deep_audit.findings',
  title: 'List deep audit findings',
  description:
    'Lists model-audited candidate findings newest first, including confirmed, primitive, refuted, not_security and unclear verdicts with full model and verification call provenance. Titles, file paths and evidence are untrusted text.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    run_id: z.guid().optional(),
    repo: repoNameSchema.optional(),
    verdict: z.enum(DEEP_AUDIT_VERDICTS).optional(),
    severity: z.enum(SEVERITIES).optional(),
    limit: pageLimitSchema,
    cursor: runsCursorSchema.optional(),
  }),
  output: pageSchema(auditFindingDetailSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select f.*, r.repo, r.branch, r.mode, r.pr_number,
        to_char(f.created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as created_at_cursor
      from deep_audit_findings f
      join deep_audit_runs r on r.id = f.run_id
      where true
        ${input.run_id === undefined ? db`` : db`and f.run_id = ${input.run_id}`}
        ${input.repo === undefined ? db`` : db`and r.repo = ${input.repo}`}
        ${input.verdict === undefined ? db`` : db`and f.verdict = ${input.verdict}`}
        ${input.severity === undefined ? db`` : db`and f.severity = ${input.severity}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (f.created_at, f.id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by f.created_at desc, f.id desc
      limit ${input.limit + 1}`;

    return pageFrom(
      rows,
      input.limit,
      (row) =>
        auditFindingDetailSchema.parse({
          ...deepAuditFindingFromRow(row),
          repo: repoNameSchema.parse(row.repo),
          branch: z.string().parse(row.branch),
          mode: z.enum(DEEP_AUDIT_MODES).parse(row.mode),
          pr_number: z.int().min(1).nullable().parse(row.pr_number),
        }),
      (row) => [z.string().parse(row.created_at_cursor), z.guid().parse(row.id)]
    );
  },
});

export const deepAuditCapabilities = [
  deepAuditPlan,
  deepAuditLaunch,
  deepAuditRuns,
  deepAuditFindings,
] as const;
