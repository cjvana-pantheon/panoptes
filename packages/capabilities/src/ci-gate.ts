// Panoptes-configurable remote CI gate policies and budgeted cloudflare/security-audit-skill
// PR diff audit orchestration (`ci_gate.*`).
//
// Policies live under `ci_gate_policies` with desk-wide defaults stored at `repo = '*'`.
// CI workflows use a single `run`-scoped token to pull effective policy (`ci_gate.policy_get`),
// request a policy-governed, 3-tier-budgeted PR diff audit (`ci_gate.audit_request`), and poll
// verified status (`ci_gate.audit_status`) without holding any LLM API keys in CI.
import {
  CI_AUDIT_MONTHLY_BUDGET_MAX_MICROS,
  CI_AUDIT_PER_PR_BUDGET_MAX_MICROS,
  CI_GATE_ALLOWED_ENGINES,
  CI_GATE_AUDIT_VERDICTS,
  CI_GATE_FAIL_ON_LEVELS,
  CI_LLM_AUDIT_BLOCK_ON,
  CI_LLM_AUDIT_MODES,
  DEEP_AUDIT_CONFIDENCES,
  DEEP_AUDIT_RUN_STATES,
  DEEP_AUDIT_SKILL_COMMIT,
  DEEP_AUDIT_SKILL_VERSION,
  DEEP_AUDIT_TRIGGER_SOURCES,
  DEEP_AUDIT_VERDICTS,
  DEFAULT_CI_GATE_POLICY,
  PanoptesError,
  SEVERITIES,
  type CiGatePolicyRow,
  ciGatePolicyFromRow,
  ciGatePolicySchema,
  evaluateCiAuditGateVerdict,
  evaluateLlmAuditTrigger,
  licenseGatePolicy,
  licenseGatePolicySchema,
  licenseGateRuleSchema,
  licenseRulesInForce,
  modelSettingsFromRow,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import type { Environment } from '@panoptes/models';
import { z } from 'zod';
import { writeAudit } from './audit.js';
import { type HandlerCtx, defineCapability, storedTextSchema } from './define.js';
import { effectiveLicensePolicy } from './license-policies.js';
import { isProviderZdrEnforced } from './models.js';
import { branchSchema, repoNameSchema } from './repos.js';
import { AUDIT_DIFF_REVIEW, enqueueScanJob } from './scan-queue.js';
import { auditDiffReviewJob } from './scans.js';

type Db = Sql | TransactionSql;

const FALLBACK_DEFAULT_POLICY_ID = '00000000-0000-4000-8000-000000000000';
const ACTIVE_EXCEPTIONS_LIMIT = 500;
const VEX_NOT_AFFECTED_LIMIT = 2_000;
const AUDIT_FINDINGS_LIMIT = 500;

const sha40or64Schema = z.string().regex(/^[0-9a-f]{40}([0-9a-f]{24})?$/);
const sha64Schema = z.string().regex(/^[0-9a-f]{64}$/);
const policyTargetRepoSchema = z.union([z.literal('*'), repoNameSchema]);
const ciGateEngineSchema = z.enum(CI_GATE_ALLOWED_ENGINES);

export const ciGatePolicyViewSchema = ciGatePolicySchema.extend({
  monthly_spent_micros: z.int().min(0),
  monthly_remaining_micros: z.int().min(0),
  ci_runs_this_month: z.int().min(0),
});
export type CiGatePolicyView = z.output<typeof ciGatePolicyViewSchema>;

const activeExceptionSchema = z.object({
  finding_id: z.guid(),
  rule_id: z.string(),
  path: z.string().nullable(),
  expires_at: z.date(),
  reason: z.string(),
});

const deterministicSummaryItemSchema = z.strictObject({
  engine: storedTextSchema(1, 40),
  rule_id: storedTextSchema(1, 120),
  severity: z.enum(SEVERITIES),
  path: storedTextSchema(1, 400),
  line: z.int().min(1).max(10_000_000).optional(),
});

export const ciGateAuditFindingSchema = z.object({
  id: z.guid(),
  verdict: z.enum(DEEP_AUDIT_VERDICTS),
  severity: z.enum(SEVERITIES),
  confidence: z.enum(DEEP_AUDIT_CONFIDENCES),
  title: z.string(),
  file_path: z.string(),
  line: z.int().nullable(),
  category: z.string().nullable(),
  summary: z.string().nullable(),
});
export type CiGateAuditFinding = z.output<typeof ciGateAuditFindingSchema>;

const auditRequestOutputSchema = z.object({
  action: z.enum(['skipped', 'cached', 'budget_exhausted', 'in_progress', 'queued']),
  reason: z.string(),
  matched_paths: z.array(z.string()),
  run_id: z.guid().nullable(),
  verdict: z.enum(['not_run', ...CI_GATE_AUDIT_VERDICTS]),
  spent_micros: z.int().min(0),
  budget_micros: z.int().min(0),
  monthly_spent_micros: z.int().min(0),
  monthly_budget_micros: z.int().min(0),
  confirmed_count: z.int().min(0),
  findings: z.array(ciGateAuditFindingSchema),
});

const auditStatusOutputSchema = z.object({
  run_id: z.guid(),
  repo: repoNameSchema,
  branch: z.string(),
  commit: z
    .string()
    .nullable()
    .describe(
      'The commit recorded for this run: the requested one until the scanner records its checkout. A failed run may not have reviewed it.'
    ),
  pr_number: z.int().min(1).nullable(),
  state: z.enum(DEEP_AUDIT_RUN_STATES),
  trigger_source: z.enum(DEEP_AUDIT_TRIGGER_SOURCES),
  diff_hash: z.string().nullable(),
  skill_version: z.string(),
  skill_commit: z.string(),
  budget_micros: z.int().min(0),
  spent_micros: z.int().min(0),
  monthly_spent_micros: z.int().min(0),
  monthly_budget_micros: z.int().min(0),
  block_on: z.enum(CI_LLM_AUDIT_BLOCK_ON),
  verdict: z.enum(CI_GATE_AUDIT_VERDICTS),
  confirmed_count: z.int().min(0),
  primitive_count: z.int().min(0),
  refuted_count: z.int().min(0),
  unclear_count: z.int().min(0),
  findings: z.array(ciGateAuditFindingSchema),
  created_at: z.date(),
  finished_at: z.date().nullable(),
});

function utcMonthStart(now: Date): Date {
  return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1));
}

function dedupeTrimmed(values: readonly string[]): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const raw of values) {
    const trimmed = raw.trim();
    if (trimmed === '' || seen.has(trimmed)) continue;
    seen.add(trimmed);
    out.push(trimmed);
  }
  return out;
}

function cleanSingleLine(value: string, maxLength: number): string {
  let out = '';
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      out += ' ';
    } else {
      out += value[i];
    }
  }
  return out.replace(/\s+/g, ' ').trim().slice(0, maxLength);
}

function fallbackDefaultPolicyRow(now: Date): CiGatePolicyRow {
  return {
    id: FALLBACK_DEFAULT_POLICY_ID,
    repo: '*',
    enabled: DEFAULT_CI_GATE_POLICY.enabled,
    engines: [...DEFAULT_CI_GATE_POLICY.engines],
    fail_on: DEFAULT_CI_GATE_POLICY.fail_on,
    fail_on_partial_engine: DEFAULT_CI_GATE_POLICY.fail_on_partial_engine,
    fail_on_new_attack_paths: DEFAULT_CI_GATE_POLICY.fail_on_new_attack_paths,
    fail_on_toxic_combinations: DEFAULT_CI_GATE_POLICY.fail_on_toxic_combinations,
    fail_on_reachable_only: DEFAULT_CI_GATE_POLICY.fail_on_reachable_only,
    honor_risk_exceptions: DEFAULT_CI_GATE_POLICY.honor_risk_exceptions,
    honor_vex_not_affected: DEFAULT_CI_GATE_POLICY.honor_vex_not_affected,
    fail_on_license_violation: DEFAULT_CI_GATE_POLICY.fail_on_license_violation,
    post_pr_comment: DEFAULT_CI_GATE_POLICY.post_pr_comment,
    include_fix_hints: DEFAULT_CI_GATE_POLICY.include_fix_hints,
    llm_audit_mode: DEFAULT_CI_GATE_POLICY.llm_audit_mode,
    llm_audit_trigger_label: DEFAULT_CI_GATE_POLICY.llm_audit_trigger_label,
    llm_audit_sensitive_paths: [...DEFAULT_CI_GATE_POLICY.llm_audit_sensitive_paths],
    llm_audit_per_pr_budget_micros: DEFAULT_CI_GATE_POLICY.llm_audit_per_pr_budget_micros,
    llm_audit_monthly_budget_micros: DEFAULT_CI_GATE_POLICY.llm_audit_monthly_budget_micros,
    llm_audit_block_on: DEFAULT_CI_GATE_POLICY.llm_audit_block_on,
    llm_audit_allow_forks: DEFAULT_CI_GATE_POLICY.llm_audit_allow_forks,
    llm_audit_release_branches: [...DEFAULT_CI_GATE_POLICY.llm_audit_release_branches],
    updated_by_account_id: null,
    created_at: now,
    updated_at: now,
  };
}

function buildPolicyView(
  row: CiGatePolicyRow,
  usage: { spentMicros: number; runCount: number }
): CiGatePolicyView {
  return ciGatePolicyViewSchema.parse({
    ...row,
    monthly_spent_micros: usage.spentMicros,
    monthly_remaining_micros: Math.max(0, row.llm_audit_monthly_budget_micros - usage.spentMicros),
    ci_runs_this_month: usage.runCount,
  });
}

async function readDeskModelSummary(
  db: Db,
  env: Environment | undefined
): Promise<{
  model_ready: boolean;
  active_provider: string | null;
  desk_monthly_cap_micros: number;
  enabled: boolean;
  zdr_enforced: boolean;
}> {
  const [raw] = await db`select * from model_settings`;
  if (!raw) {
    return {
      model_ready: false,
      active_provider: null,
      desk_monthly_cap_micros: 0,
      enabled: false,
      zdr_enforced: false,
    };
  }
  const settings = modelSettingsFromRow(raw);
  const zdrEnforced = await isProviderZdrEnforced(db, settings.active_provider, { env });
  return {
    model_ready: settings.enabled && zdrEnforced,
    active_provider: settings.active_provider,
    desk_monthly_cap_micros: settings.monthly_cap_micros,
    enabled: settings.enabled,
    zdr_enforced: zdrEnforced,
  };
}

/**
 * What the CI audits of `repo` have spent this month, and what live runs may still spend. The
 * scanner ends a queued run without a model call once its branch has moved on, so of the queued runs
 * of a branch only those for one commit can spend: a burst of pushes reserves one run, not all.
 * `next` is the commit about to be queued, which makes every other queued commit of its branch stale.
 */
async function readRepoMonthlyUsage(
  db: Db,
  repo: string,
  now: Date,
  next?: { branch: string; headSha: string }
): Promise<{ spentMicros: number; committedMicros: number; runCount: number }> {
  const monthStart = utcMonthStart(now);
  const [row] = await db<{ spent_micros: string; committed_micros: string; run_count: number }[]>`
    with runs as (
      select state, branch, spent_micros, budget_micros,
        case when state = 'queued' then ci_context ->> 'head_sha' end as queued_for
      from deep_audit_runs
      where repo = ${repo}
        and trigger_source = 'ci_gate'
        and created_at >= ${monthStart}::timestamptz
    ),
    queued_commits as (
      select branch, sum(budget_micros) as reserved_micros
      from runs
      where queued_for is not null
        and (
          branch is distinct from ${next?.branch ?? null}::text
          or queued_for = ${next?.headSha ?? null}::text
        )
      group by branch, queued_for
    ),
    queued_branches as (
      select max(reserved_micros) as reserved_micros from queued_commits group by branch
    )
    select
      coalesce(sum(spent_micros), 0)::bigint as spent_micros,
      (
        coalesce(
          sum(
            case
              when queued_for is not null then 0
              when state in ('queued', 'running') then greatest(spent_micros, budget_micros)
              else spent_micros
            end
          ),
          0
        ) + (select coalesce(sum(reserved_micros), 0) from queued_branches)
      )::bigint as committed_micros,
      count(*)::int as run_count
    from runs`;
  return {
    spentMicros: Number(row?.spent_micros ?? 0),
    committedMicros: Number(row?.committed_micros ?? 0),
    runCount: row?.run_count ?? 0,
  };
}

/** Held while a CI audit of `repo` reserves or claims part of its monthly cap. */
async function lockCiAuditBudget(tx: Db, repo: string): Promise<void> {
  await tx`select pg_advisory_xact_lock(hashtextextended(${'ci_gate:audit:' + repo}::text, 0))`;
}

/**
 * What is left of the monthly cap for a CI audit about to make its first model call, or null for a
 * run the CI gate did not ask for. Queued runs share a reservation, so this is where the cap is
 * enforced: call it in the transaction that moves the run's units out of `planned`. Of the other
 * runs, those that have started to spend hold their whole budget and the rest hold nothing.
 */
export async function ciAuditBudgetLeft(
  tx: TransactionSql,
  runId: string,
  now: Date
): Promise<number | null> {
  const [run] = await tx<{ repo: string }[]>`
    select repo from deep_audit_runs where id = ${runId}::uuid and trigger_source = 'ci_gate'`;
  if (run === undefined) return null;
  await lockCiAuditBudget(tx, run.repo);
  const { row: policy } = await resolvePolicyForRepo(tx, run.repo, now);
  const [usage] = await tx<{ claimed_micros: string }[]>`
    select coalesce(
      sum(
        case
          when other.state = 'running' and exists (
            select from deep_audit_units unit
            where unit.run_id = other.id and unit.status not in ('planned', 'skipped_budget')
          ) then greatest(other.spent_micros, other.budget_micros)
          else other.spent_micros
        end
      ),
      0
    )::bigint as claimed_micros
    from deep_audit_runs this
    join deep_audit_runs other
      on other.repo = this.repo
      and other.trigger_source = 'ci_gate'
      and other.id <> this.id
      and date_trunc('month', other.created_at, 'UTC') = date_trunc('month', this.created_at, 'UTC')
    where this.id = ${runId}::uuid`;
  return Math.max(0, policy.llm_audit_monthly_budget_micros - Number(usage?.claimed_micros ?? 0));
}

async function readAllMonthlyUsage(
  db: Db,
  now: Date
): Promise<{
  byRepo: Map<string, { spentMicros: number; runCount: number }>;
  total: { spentMicros: number; runCount: number };
}> {
  const monthStart = utcMonthStart(now);
  const rows = await db<{ repo: string; spent_micros: string; run_count: number }[]>`
    select
      repo,
      coalesce(sum(spent_micros), 0)::bigint as spent_micros,
      count(*)::int as run_count
    from deep_audit_runs
    where trigger_source = 'ci_gate'
      and created_at >= ${monthStart}::timestamptz
    group by repo`;
  const byRepo = new Map<string, { spentMicros: number; runCount: number }>();
  let totalSpent = 0;
  let totalRuns = 0;
  for (const row of rows) {
    const spentMicros = Number(row.spent_micros);
    const runCount = row.run_count;
    byRepo.set(row.repo, { spentMicros, runCount });
    totalSpent += spentMicros;
    totalRuns += runCount;
  }
  return { byRepo, total: { spentMicros: totalSpent, runCount: totalRuns } };
}

async function resolvePolicyForRepo(
  db: Db,
  repo: string,
  now: Date
): Promise<{ row: CiGatePolicyRow; inherited: boolean }> {
  const rows = await db`
    select *
    from ci_gate_policies
    where repo in (${repo}, '*')`;
  let exact: CiGatePolicyRow | null = null;
  let deskDefault: CiGatePolicyRow | null = null;
  for (const raw of rows) {
    const parsed = ciGatePolicyFromRow(raw);
    if (parsed.repo === repo) exact = parsed;
    else if (parsed.repo === '*') deskDefault = parsed;
  }
  if (exact !== null) {
    return { row: exact, inherited: false };
  }
  return { row: deskDefault ?? fallbackDefaultPolicyRow(now), inherited: true };
}

async function requireActiveAdmin(ctx: HandlerCtx): Promise<string> {
  if (ctx.actor.kind !== 'account' || !ctx.actor.scopes.includes('admin')) {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  const [account] = await ctx.db<{ id: string; role: string }[]>`
    select id, role
    from accounts
    where id = ${ctx.actor.id}::uuid
      and disabled_at is null
    for share`;
  if (!account || account.role !== 'admin') {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  return account.id;
}

function extractLocationPath(location: unknown): string | null {
  if (typeof location !== 'object' || location === null || Array.isArray(location)) return null;
  const obj = location as Record<string, unknown>;
  const raw =
    typeof obj.path === 'string' ? obj.path : typeof obj.file === 'string' ? obj.file : null;
  if (raw === null) return null;
  const cleaned = cleanSingleLine(raw, 1000);
  return cleaned.length > 0 ? cleaned : null;
}

const rawAuditFindingRowSchema = z.object({
  id: z.guid(),
  verdict: z.enum(DEEP_AUDIT_VERDICTS),
  severity: z.enum(SEVERITIES),
  confidence: z.enum(DEEP_AUDIT_CONFIDENCES),
  title: z.string(),
  file_path: z.string(),
  evidence: z.record(z.string(), z.unknown()),
});

function toCiGateAuditFinding(raw: unknown): CiGateAuditFinding {
  const row = rawAuditFindingRowSchema.parse(raw);
  const ev = row.evidence;
  const line =
    typeof ev.line === 'number' && Number.isSafeInteger(ev.line) && ev.line >= 1 ? ev.line : null;
  const categoryRaw = typeof ev.category === 'string' ? cleanSingleLine(ev.category, 120) : '';
  const summaryCandidate =
    typeof ev.verify_reason === 'string' && ev.verify_reason.trim() !== ''
      ? ev.verify_reason
      : typeof ev.impact === 'string' && ev.impact.trim() !== ''
        ? ev.impact
        : typeof ev.missing_control === 'string' && ev.missing_control.trim() !== ''
          ? ev.missing_control
          : null;
  const summary = summaryCandidate === null ? null : cleanSingleLine(summaryCandidate, 500) || null;
  return {
    id: row.id,
    verdict: row.verdict,
    severity: row.severity,
    confidence: row.confidence,
    title: cleanSingleLine(row.title, 500),
    file_path: cleanSingleLine(row.file_path, 1000),
    line,
    category: categoryRaw.length > 0 ? categoryRaw : null,
    summary,
  };
}

async function loadAuditFindings(db: Db, runId: string): Promise<CiGateAuditFinding[]> {
  const rows = await db`
    select id, verdict, severity, confidence, title, file_path, evidence
    from deep_audit_findings
    where run_id = ${runId}::uuid
    order by
      case verdict
        when 'confirmed' then 1
        when 'primitive' then 2
        when 'unclear' then 3
        when 'refuted' then 4
        else 5
      end,
      case severity
        when 'critical' then 1
        when 'high' then 2
        when 'medium' then 3
        when 'low' then 4
        else 5
      end,
      created_at asc,
      id asc
    limit ${AUDIT_FINDINGS_LIMIT}`;
  return rows.map(toCiGateAuditFinding);
}

export const ciGatePolicyList = defineCapability({
  name: 'ci_gate.policy_list',
  title: 'List CI gate policies',
  description:
    'Lists the desk-wide default CI gate policy (`*`) and all per-repository policy overrides together with monthly CI LLM audit spend, active model provider readiness, desk monthly cap, and vendored cloudflare/security-audit-skill provenance.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({}),
  output: z.object({
    default_policy: ciGatePolicyViewSchema,
    policies: z.array(ciGatePolicyViewSchema),
    model_ready: z.boolean(),
    active_provider: z.string().nullable(),
    desk_monthly_cap_micros: z.int().min(0),
    skill_version: z.string(),
    skill_commit: z.string(),
  }),
  async handler(ctx) {
    const now = ctx.now();
    const [rawRows, usage, modelSummary] = await Promise.all([
      ctx.db`select * from ci_gate_policies order by repo collate "C" asc`,
      readAllMonthlyUsage(ctx.db, now),
      readDeskModelSummary(ctx.db, ctx.env),
    ]);

    let defaultRow: CiGatePolicyRow | null = null;
    const repoRows: CiGatePolicyRow[] = [];
    for (const raw of rawRows) {
      const parsed = ciGatePolicyFromRow(raw);
      if (parsed.repo === '*') defaultRow = parsed;
      else repoRows.push(parsed);
    }

    const defaultPolicy = buildPolicyView(defaultRow ?? fallbackDefaultPolicyRow(now), usage.total);
    const policies = repoRows.map((row) =>
      buildPolicyView(row, usage.byRepo.get(row.repo) ?? { spentMicros: 0, runCount: 0 })
    );

    return {
      default_policy: defaultPolicy,
      policies,
      model_ready: modelSummary.model_ready,
      active_provider: modelSummary.active_provider,
      desk_monthly_cap_micros: modelSummary.desk_monthly_cap_micros,
      skill_version: DEEP_AUDIT_SKILL_VERSION,
      skill_commit: DEEP_AUDIT_SKILL_COMMIT,
    };
  },
});

export const ciGatePolicyGet = defineCapability({
  name: 'ci_gate.policy_get',
  title: 'Get effective CI gate policy for a repository',
  description:
    'Returns the effective remote CI gate policy for a repository (inheriting from the desk-wide default `*` when no repository override exists), monthly CI audit usage, active unexpired approved Risk Exceptions for that repository, active VEX not_affected advisory identifiers, the open-source license policy and license ignore rules in force for the repository, and model readiness. Callable with a run-scoped CI token or signed-in session.',
  scope: 'run',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    repo: repoNameSchema,
  }),
  output: z.object({
    repo: repoNameSchema,
    inherited_from_default: z.boolean(),
    policy: ciGatePolicyViewSchema,
    active_exceptions: z.array(activeExceptionSchema),
    vex_not_affected_ids: z.array(z.string()),
    license_policy: licenseGatePolicySchema,
    license_ignore_rules: z.array(licenseGateRuleSchema),
    model_ready: z.boolean(),
    active_provider: z.string().nullable(),
    skill_version: z.string(),
    skill_commit: z.string(),
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const [resolved, usage, modelSummary, license, vexRows] = await Promise.all([
      resolvePolicyForRepo(ctx.db, input.repo, now),
      readRepoMonthlyUsage(ctx.db, input.repo, now),
      readDeskModelSummary(ctx.db, ctx.env),
      effectiveLicensePolicy(ctx.db, { repo: input.repo }, now),
      ctx.db<{ vuln_id: string }[]>`
        select distinct upper(vuln_id) as vuln_id
        from vex_statements
        where revoked_at is null
          and status = 'not_affected'
        order by upper(vuln_id) asc
        limit ${VEX_NOT_AFFECTED_LIMIT}`,
    ]);

    const licenseRulesHere = new Set(
      licenseRulesInForce(license.rules, 'code', { repo: input.repo, now })
    );

    const activeExceptions: z.output<typeof activeExceptionSchema>[] = [];
    if (resolved.row.honor_risk_exceptions) {
      const repoKey = 'repo:' + input.repo;
      const excRows = await ctx.db<
        {
          finding_id: string;
          rule_id: string;
          location: unknown;
          expires_at: Date;
          reason: string;
        }[]
      >`
        select
          f.id as finding_id,
          f.rule_id,
          f.location,
          we.expires_at,
          we.reason
        from workflow_exceptions we
        join findings f on f.id = we.finding_id
        join assets a on a.id = f.asset_id
        left join assets parent_a on parent_a.id = a.parent_id
        where we.state = 'approved'
          and we.revoked_at is null
          and we.expires_at is not null
          and we.expires_at > ${now}::timestamptz
          and (a.key = ${repoKey} or parent_a.key = ${repoKey})
        order by we.expires_at asc, we.id asc
        limit ${ACTIVE_EXCEPTIONS_LIMIT}`;
      for (const row of excRows) {
        activeExceptions.push({
          finding_id: row.finding_id,
          rule_id: row.rule_id,
          path: extractLocationPath(row.location),
          expires_at: row.expires_at,
          reason: cleanSingleLine(row.reason, 500),
        });
      }
    }

    return {
      repo: input.repo,
      inherited_from_default: resolved.inherited,
      policy: buildPolicyView(resolved.row, usage),
      active_exceptions: activeExceptions,
      vex_not_affected_ids: vexRows.map((row) => row.vuln_id),
      license_policy: licenseGatePolicy(license.source, license.policy_id, license.policy),
      license_ignore_rules: license.rules
        .filter((rule) => licenseRulesHere.has(rule.id))
        .map((rule) => licenseGateRuleSchema.parse(rule)),
      model_ready: modelSummary.model_ready,
      active_provider: modelSummary.active_provider,
      skill_version: DEEP_AUDIT_SKILL_VERSION,
      skill_commit: DEEP_AUDIT_SKILL_COMMIT,
    };
  },
});

export const ciGatePolicySet = defineCapability({
  name: 'ci_gate.policy_set',
  title: 'Configure CI gate policy',
  description:
    'Creates or updates the desk-wide default (`*`) or a repository-specific remote CI gate policy, including deterministic engine selection, risk exception and VEX handling, and budgeted cloudflare/security-audit-skill PR audit trigger, budget caps, fork safety, and confirmed-only blocking mode. Signed-in administrators only.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    repo: policyTargetRepoSchema,
    enabled: z.boolean().optional(),
    engines: z.array(ciGateEngineSchema).max(30).optional(),
    fail_on: z.enum(CI_GATE_FAIL_ON_LEVELS).optional(),
    fail_on_partial_engine: z.boolean().optional(),
    fail_on_new_attack_paths: z.boolean().optional(),
    fail_on_toxic_combinations: z.boolean().optional(),
    fail_on_reachable_only: z.boolean().optional(),
    honor_risk_exceptions: z.boolean().optional(),
    honor_vex_not_affected: z.boolean().optional(),
    fail_on_license_violation: z.boolean().optional(),
    post_pr_comment: z.boolean().optional(),
    include_fix_hints: z.boolean().optional(),
    llm_audit_mode: z.enum(CI_LLM_AUDIT_MODES).optional(),
    llm_audit_trigger_label: storedTextSchema(1, 80)
      .refine((v) => v.trim().length >= 1, 'Trigger label must not be blank.')
      .optional(),
    llm_audit_sensitive_paths: z
      .array(storedTextSchema(1, 120).refine((v) => v.trim().length >= 1))
      .max(50)
      .optional(),
    llm_audit_per_pr_budget_micros: z
      .int()
      .min(0)
      .max(CI_AUDIT_PER_PR_BUDGET_MAX_MICROS)
      .optional(),
    llm_audit_monthly_budget_micros: z
      .int()
      .min(0)
      .max(CI_AUDIT_MONTHLY_BUDGET_MAX_MICROS)
      .optional(),
    llm_audit_block_on: z.enum(CI_LLM_AUDIT_BLOCK_ON).optional(),
    llm_audit_allow_forks: z.boolean().optional(),
    llm_audit_release_branches: z
      .array(storedTextSchema(1, 100).refine((v) => v.trim().length >= 1))
      .max(50)
      .optional(),
  }),
  output: ciGatePolicyViewSchema,
  async handler(ctx, input) {
    const adminId = await requireActiveAdmin(ctx);
    const now = ctx.now();

    const base =
      input.repo === '*'
        ? (await resolvePolicyForRepo(ctx.db, '*', now)).row
        : (await resolvePolicyForRepo(ctx.db, input.repo, now)).row;

    const merged = {
      enabled: input.enabled ?? base.enabled,
      engines: input.engines === undefined ? [...base.engines] : dedupeTrimmed(input.engines),
      fail_on: input.fail_on ?? base.fail_on,
      fail_on_partial_engine: input.fail_on_partial_engine ?? base.fail_on_partial_engine,
      fail_on_new_attack_paths: input.fail_on_new_attack_paths ?? base.fail_on_new_attack_paths,
      fail_on_toxic_combinations:
        input.fail_on_toxic_combinations ?? base.fail_on_toxic_combinations,
      fail_on_reachable_only: input.fail_on_reachable_only ?? base.fail_on_reachable_only,
      honor_risk_exceptions: input.honor_risk_exceptions ?? base.honor_risk_exceptions,
      honor_vex_not_affected: input.honor_vex_not_affected ?? base.honor_vex_not_affected,
      fail_on_license_violation: input.fail_on_license_violation ?? base.fail_on_license_violation,
      post_pr_comment: input.post_pr_comment ?? base.post_pr_comment,
      include_fix_hints: input.include_fix_hints ?? base.include_fix_hints,
      llm_audit_mode: input.llm_audit_mode ?? base.llm_audit_mode,
      llm_audit_trigger_label:
        input.llm_audit_trigger_label === undefined
          ? base.llm_audit_trigger_label
          : input.llm_audit_trigger_label.trim(),
      llm_audit_sensitive_paths:
        input.llm_audit_sensitive_paths === undefined
          ? [...base.llm_audit_sensitive_paths]
          : dedupeTrimmed(input.llm_audit_sensitive_paths),
      llm_audit_per_pr_budget_micros:
        input.llm_audit_per_pr_budget_micros ?? base.llm_audit_per_pr_budget_micros,
      llm_audit_monthly_budget_micros:
        input.llm_audit_monthly_budget_micros ?? base.llm_audit_monthly_budget_micros,
      llm_audit_block_on: input.llm_audit_block_on ?? base.llm_audit_block_on,
      llm_audit_allow_forks: input.llm_audit_allow_forks ?? base.llm_audit_allow_forks,
      llm_audit_release_branches:
        input.llm_audit_release_branches === undefined
          ? [...base.llm_audit_release_branches]
          : dedupeTrimmed(input.llm_audit_release_branches),
    };

    const [savedRaw] = await ctx.db`
      insert into ci_gate_policies (
        repo,
        enabled,
        engines,
        fail_on,
        fail_on_partial_engine,
        fail_on_new_attack_paths,
        fail_on_toxic_combinations,
        fail_on_reachable_only,
        honor_risk_exceptions,
        honor_vex_not_affected,
        fail_on_license_violation,
        post_pr_comment,
        include_fix_hints,
        llm_audit_mode,
        llm_audit_trigger_label,
        llm_audit_sensitive_paths,
        llm_audit_per_pr_budget_micros,
        llm_audit_monthly_budget_micros,
        llm_audit_block_on,
        llm_audit_allow_forks,
        llm_audit_release_branches,
        updated_by_account_id,
        created_at,
        updated_at
      )
      values (
        ${input.repo},
        ${merged.enabled},
        ${ctx.db.json(merged.engines)},
        ${merged.fail_on},
        ${merged.fail_on_partial_engine},
        ${merged.fail_on_new_attack_paths},
        ${merged.fail_on_toxic_combinations},
        ${merged.fail_on_reachable_only},
        ${merged.honor_risk_exceptions},
        ${merged.honor_vex_not_affected},
        ${merged.fail_on_license_violation},
        ${merged.post_pr_comment},
        ${merged.include_fix_hints},
        ${merged.llm_audit_mode},
        ${merged.llm_audit_trigger_label},
        ${ctx.db.json(merged.llm_audit_sensitive_paths)},
        ${merged.llm_audit_per_pr_budget_micros},
        ${merged.llm_audit_monthly_budget_micros},
        ${merged.llm_audit_block_on},
        ${merged.llm_audit_allow_forks},
        ${ctx.db.json(merged.llm_audit_release_branches)},
        ${adminId}::uuid,
        ${now}::timestamptz,
        ${now}::timestamptz
      )
      on conflict (repo) do update set
        enabled = excluded.enabled,
        engines = excluded.engines,
        fail_on = excluded.fail_on,
        fail_on_partial_engine = excluded.fail_on_partial_engine,
        fail_on_new_attack_paths = excluded.fail_on_new_attack_paths,
        fail_on_toxic_combinations = excluded.fail_on_toxic_combinations,
        fail_on_reachable_only = excluded.fail_on_reachable_only,
        honor_risk_exceptions = excluded.honor_risk_exceptions,
        honor_vex_not_affected = excluded.honor_vex_not_affected,
        fail_on_license_violation = excluded.fail_on_license_violation,
        post_pr_comment = excluded.post_pr_comment,
        include_fix_hints = excluded.include_fix_hints,
        llm_audit_mode = excluded.llm_audit_mode,
        llm_audit_trigger_label = excluded.llm_audit_trigger_label,
        llm_audit_sensitive_paths = excluded.llm_audit_sensitive_paths,
        llm_audit_per_pr_budget_micros = excluded.llm_audit_per_pr_budget_micros,
        llm_audit_monthly_budget_micros = excluded.llm_audit_monthly_budget_micros,
        llm_audit_block_on = excluded.llm_audit_block_on,
        llm_audit_allow_forks = excluded.llm_audit_allow_forks,
        llm_audit_release_branches = excluded.llm_audit_release_branches,
        updated_by_account_id = excluded.updated_by_account_id,
        updated_at = excluded.updated_at
      returning *`;
    const saved = ciGatePolicyFromRow(savedRaw);

    await writeAudit(ctx.db, {
      actor: ctx.actor,
      capability: 'ci_gate.policy_updated',
      args: {
        repo: saved.repo,
        enabled: saved.enabled,
        fail_on: saved.fail_on,
        llm_audit_mode: saved.llm_audit_mode,
        llm_audit_per_pr_budget_micros: saved.llm_audit_per_pr_budget_micros,
        llm_audit_monthly_budget_micros: saved.llm_audit_monthly_budget_micros,
        llm_audit_block_on: saved.llm_audit_block_on,
        llm_audit_allow_forks: saved.llm_audit_allow_forks,
      },
      outcome: 'ok',
      errorCode: null,
    });

    const usage =
      saved.repo === '*'
        ? (await readAllMonthlyUsage(ctx.db, now)).total
        : await readRepoMonthlyUsage(ctx.db, saved.repo, now);

    return buildPolicyView(saved, usage);
  },
});

export const ciGateAuditRequest = defineCapability({
  name: 'ci_gate.audit_request',
  title: 'Request budgeted CI PR security audit',
  description:
    'Evaluates the repository CI gate policy, enforces fork-PR safety, checks the diff-hash cache at zero cost, enforces 3-tier spend caps (per-PR, repo monthly, and desk monthly), deduplicates in-flight runs, and queues a budgeted cloudflare/security-audit-skill PR diff review job on the Panoptes scanner. Send head_sha: a live or cached run is then shared only for that commit and base branch. No LLM API keys are needed in CI and no model call runs during this request.',
  scope: 'run',
  write: true,
  input: z.strictObject({
    repo: repoNameSchema,
    branch: branchSchema,
    base_branch: branchSchema,
    base_sha: sha40or64Schema.optional(),
    head_sha: sha40or64Schema.optional(),
    pr_number: z.int().min(1).max(2_147_483_647).optional(),
    is_fork: z.boolean().default(false),
    pr_labels: z.array(storedTextSchema(1, 100)).max(50).default([]),
    changed_files: z.array(storedTextSchema(1, 500)).max(2_000).default([]),
    diff_hash: sha64Schema.optional(),
    has_risk_signal: z.boolean().default(false),
    force_mode: z.enum(['policy', 'request']).default('policy'),
    deterministic_summary: z.array(deterministicSummaryItemSchema).max(40).default([]),
  }),
  output: auditRequestOutputSchema,
  async handler(ctx, input) {
    const now = ctx.now();
    const dedupeKey =
      input.pr_number === undefined
        ? `${AUDIT_DIFF_REVIEW}:${input.repo}:${input.branch}`
        : `${AUDIT_DIFF_REVIEW}:${input.repo}:pr-${String(input.pr_number)}`;

    // Serialize per-repo budget and dedupe checks atomically inside this transaction.
    await lockCiAuditBudget(ctx.db, input.repo);
    await ctx.db`select pg_advisory_xact_lock(hashtextextended(${'deep_audit:' + dedupeKey}::text, 0))`;

    // 1. Resolve policy for repo (or '*' default) and current repo monthly usage.
    const [{ row: policy }, repoUsage] = await Promise.all([
      resolvePolicyForRepo(ctx.db, input.repo, now),
      readRepoMonthlyUsage(
        ctx.db,
        input.repo,
        now,
        input.head_sha === undefined ? undefined : { branch: input.branch, headSha: input.head_sha }
      ),
    ]);

    const skipped = (reason: string, matchedPaths: string[]) => ({
      action: 'skipped' as const,
      reason,
      matched_paths: matchedPaths,
      run_id: null,
      verdict: 'not_run' as const,
      spent_micros: 0,
      budget_micros: 0,
      monthly_spent_micros: repoUsage.spentMicros,
      monthly_budget_micros: policy.llm_audit_monthly_budget_micros,
      confirmed_count: 0,
      findings: [],
    });

    // 2. Evaluate trigger policy. Policy disabled, mode 'off', and fork guard are ALWAYS enforced.
    const trigger = evaluateLlmAuditTrigger({
      policy,
      is_fork: input.is_fork,
      pr_labels: input.pr_labels,
      target_branch: input.base_branch,
      changed_files: input.changed_files,
      has_risk_signal: input.has_risk_signal,
    });

    let triggerReason = trigger.reason;
    if (!trigger.should_run) {
      const hardRefusal =
        !policy.enabled ||
        policy.llm_audit_mode === 'off' ||
        (input.is_fork && !policy.llm_audit_allow_forks);
      if (hardRefusal || input.force_mode !== 'request') {
        return skipped(trigger.reason, trigger.matched_paths);
      }
      triggerReason = 'explicit_request';
    }

    // 3. Check diff-hash cache for an already-completed audit at $0. The caller computes diff_hash,
    // so a hit also needs the commit the scanner recorded and the base branch it compared with.
    if (input.diff_hash !== undefined) {
      const [cachedRun] = await ctx.db<{ id: string; budget_micros: number }[]>`
        select id, budget_micros
        from deep_audit_runs
        where repo = ${input.repo}
          and diff_hash = ${input.diff_hash}
          and skill_version = ${DEEP_AUDIT_SKILL_VERSION}
          and state = 'done'
          and commit = coalesce(${input.head_sha ?? null}::text, ci_context ->> 'head_sha')
          and ci_context ->> 'base_branch' = ${input.base_branch}
        order by created_at desc, id desc
        limit 1`;
      if (cachedRun) {
        const findings = await loadAuditFindings(ctx.db, cachedRun.id);
        const verdict = evaluateCiAuditGateVerdict({
          block_on: policy.llm_audit_block_on,
          state: 'done',
          findings,
        });
        const confirmedCount = findings.filter((f) => f.verdict === 'confirmed').length;
        return {
          action: 'cached' as const,
          reason: 'diff_hash_cache_hit',
          matched_paths: trigger.matched_paths,
          run_id: cachedRun.id,
          verdict,
          spent_micros: 0,
          budget_micros: cachedRun.budget_micros,
          monthly_spent_micros: repoUsage.spentMicros,
          monthly_budget_micros: policy.llm_audit_monthly_budget_micros,
          confirmed_count: confirmedCount,
          findings,
        };
      }
    }

    // 4. Check model_settings.enabled (and active provider ZDR enforcement).
    const modelSummary = await readDeskModelSummary(ctx.db, ctx.env);
    if (!modelSummary.enabled || !modelSummary.zdr_enforced) {
      return skipped('model_disabled', trigger.matched_paths);
    }

    // 5. Deduplicate in-flight runs. A request that names its head commit shares only a run for that
    // commit and base branch. One that does not falls back to the diff_hash, the branch and the job.
    const inFlightRows = await ctx.db<
      {
        id: string;
        spent_micros: number;
        budget_micros: number;
      }[]
    >`
      select id, spent_micros, budget_micros
      from deep_audit_runs
      where repo = ${input.repo}
        and state in ('queued', 'running')
        and skill_version = ${DEEP_AUDIT_SKILL_VERSION}
        and case
          when ${input.head_sha ?? null}::text is null
            then branch = ${input.branch} or coalesce(diff_hash = ${input.diff_hash ?? null}, false)
          else branch = ${input.branch}
            and ci_context ->> 'head_sha' = ${input.head_sha ?? null}
            and ci_context ->> 'base_branch' = ${input.base_branch}
        end
      order by created_at desc, id desc
      limit 1`;
    if (inFlightRows[0]) {
      return {
        action: 'in_progress' as const,
        reason: 'already_in_progress',
        matched_paths: trigger.matched_paths,
        run_id: inFlightRows[0].id,
        verdict: 'pending' as const,
        spent_micros: inFlightRows[0].spent_micros,
        budget_micros: inFlightRows[0].budget_micros,
        monthly_spent_micros: repoUsage.spentMicros,
        monthly_budget_micros: policy.llm_audit_monthly_budget_micros,
        confirmed_count: 0,
        findings: [],
      };
    }

    const [liveJob] =
      input.head_sha === undefined
        ? await ctx.db<{ payload: Record<string, unknown> }[]>`
            select payload
            from scan_jobs
            where dedupe_key = ${dedupeKey}
              and state in ('queued', 'claimed')
            limit 1`
        : [];
    if (liveJob) {
      const liveRunId = typeof liveJob.payload.run_id === 'string' ? liveJob.payload.run_id : null;
      if (liveRunId !== null && z.guid().safeParse(liveRunId).success) {
        const [liveRun] = await ctx.db<
          { id: string; spent_micros: number; budget_micros: number }[]
        >`
          select id, spent_micros, budget_micros
          from deep_audit_runs
          where id = ${liveRunId}::uuid`;
        if (liveRun) {
          return {
            action: 'in_progress' as const,
            reason: 'already_in_progress',
            matched_paths: trigger.matched_paths,
            run_id: liveRun.id,
            verdict: 'pending' as const,
            spent_micros: liveRun.spent_micros,
            budget_micros: liveRun.budget_micros,
            monthly_spent_micros: repoUsage.spentMicros,
            monthly_budget_micros: policy.llm_audit_monthly_budget_micros,
            confirmed_count: 0,
            findings: [],
          };
        }
      }
    }

    // 6. Compute 3-tier budget cap: min(per-PR cap, repo monthly remaining, desk monthly remaining).
    const monthStart = utcMonthStart(now);
    const [deskSpendRow] = await ctx.db<{ month_spent: string }[]>`
      select coalesce(sum(coalesce(cost_micros, reserved_micros)), 0)::bigint as month_spent
      from model_calls
      where state in ('reserved', 'settled')
        and reserved_at >= ${monthStart}::timestamptz`;
    const deskMonthlySpent = Number(deskSpendRow?.month_spent ?? 0);
    const deskMonthlyRemaining = Math.max(
      0,
      modelSummary.desk_monthly_cap_micros - deskMonthlySpent
    );
    const repoMonthlyRemaining = Math.max(
      0,
      policy.llm_audit_monthly_budget_micros - repoUsage.committedMicros
    );
    const isFreeLocal =
      modelSummary.active_provider === 'ollama' || modelSummary.active_provider === 'llamacpp';
    const allowFreeLocalZeroBudget = isFreeLocal && policy.llm_audit_per_pr_budget_micros === 0;
    const effectiveBudgetMicros = allowFreeLocalZeroBudget
      ? 0
      : Math.min(policy.llm_audit_per_pr_budget_micros, repoMonthlyRemaining, deskMonthlyRemaining);

    if (!allowFreeLocalZeroBudget && effectiveBudgetMicros <= 0) {
      const budgetReason =
        policy.llm_audit_per_pr_budget_micros <= 0
          ? 'per_pr_budget_zero'
          : repoMonthlyRemaining <= 0
            ? 'repo_monthly_budget_exhausted'
            : 'desk_monthly_budget_exhausted';
      return {
        action: 'budget_exhausted' as const,
        reason: budgetReason,
        matched_paths: trigger.matched_paths,
        run_id: null,
        verdict: 'budget_capped' as const,
        spent_micros: 0,
        budget_micros: 0,
        monthly_spent_micros: repoUsage.spentMicros,
        monthly_budget_micros: policy.llm_audit_monthly_budget_micros,
        confirmed_count: 0,
        findings: [],
      };
    }

    // Ensure the watched repository exists and is enabled before queuing scanner work.
    const [repoRow] = await ctx.db<{ name: string; enabled: boolean }[]>`
      select name, enabled
      from repos
      where name = ${input.repo}`;
    if (!repoRow) {
      return skipped('repo_not_watched', trigger.matched_paths);
    }
    if (!repoRow.enabled) {
      return skipped('repo_paused', trigger.matched_paths);
    }

    // 7. Insert deep_audit_runs row and enqueue audit.diff_review job atomically.
    const ciContext = {
      deterministic_summary: input.deterministic_summary,
      matched_paths: trigger.matched_paths,
      base_branch: input.base_branch,
      trigger_reason: triggerReason,
      ...(input.base_sha === undefined ? {} : { base_sha: input.base_sha }),
      ...(input.head_sha === undefined ? {} : { head_sha: input.head_sha }),
    };

    const [createdRun] = await ctx.db<{ id: string }[]>`
      insert into deep_audit_runs (
        repo,
        branch,
        commit,
        mode,
        pr_number,
        budget_micros,
        state,
        model_profile,
        skill_commit,
        skill_version,
        diff_hash,
        trigger_source,
        ci_context,
        created_at
      )
      values (
        ${repoRow.name},
        ${input.branch},
        ${input.head_sha ?? null},
        'diff',
        ${input.pr_number ?? null},
        ${effectiveBudgetMicros},
        'queued',
        'audit_review',
        ${DEEP_AUDIT_SKILL_COMMIT},
        ${DEEP_AUDIT_SKILL_VERSION},
        ${input.diff_hash ?? null},
        'ci_gate',
        ${ctx.db.json(ciContext)},
        ${now}::timestamptz
      )
      returning id`;
    if (!createdRun) {
      throw new PanoptesError('internal', 'Could not create CI gate deep audit run.');
    }

    const jobSpec = auditDiffReviewJob({
      run_id: createdRun.id,
      repo: repoRow.name,
      branch: input.branch,
      base_branch: input.base_branch,
      ...(input.head_sha === undefined ? {} : { head_sha: input.head_sha }),
      ...(input.pr_number === undefined ? {} : { pr_number: input.pr_number }),
      budget_micros: effectiveBudgetMicros,
      ...(input.diff_hash === undefined ? {} : { diff_hash: input.diff_hash }),
      ...(input.deterministic_summary.length === 0
        ? {}
        : {
            deterministic_summary: input.deterministic_summary.map((item) => ({
              engine: item.engine,
              rule_id: item.rule_id,
              severity: item.severity,
              path: item.path,
              ...(item.line === undefined ? {} : { line: item.line }),
            })),
          }),
    });

    await enqueueScanJob({ db: ctx.db, actor: ctx.actor, now }, jobSpec);

    return {
      action: 'queued' as const,
      reason: triggerReason,
      matched_paths: trigger.matched_paths,
      run_id: createdRun.id,
      verdict: 'pending' as const,
      spent_micros: 0,
      budget_micros: effectiveBudgetMicros,
      monthly_spent_micros: repoUsage.spentMicros,
      monthly_budget_micros: policy.llm_audit_monthly_budget_micros,
      confirmed_count: 0,
      findings: [],
    };
  },
});

export const ciGateAuditStatus = defineCapability({
  name: 'ci_gate.audit_status',
  title: 'Get CI PR security audit status',
  description:
    'Polls the status, recorded commit, spend, findings, and confirmed-only blocking verdict of a budgeted deep security audit run. Callable with a run-scoped CI token or signed-in session.',
  scope: 'run',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    run_id: z.guid(),
  }),
  output: auditStatusOutputSchema,
  async handler(ctx, input) {
    const now = ctx.now();
    const [run] = await ctx.db<
      {
        id: string;
        repo: string;
        branch: string;
        commit: string | null;
        pr_number: number | null;
        state: z.output<typeof auditStatusOutputSchema>['state'];
        trigger_source: z.output<typeof auditStatusOutputSchema>['trigger_source'];
        diff_hash: string | null;
        skill_version: string;
        skill_commit: string;
        budget_micros: number;
        spent_micros: number;
        created_at: Date;
        finished_at: Date | null;
      }[]
    >`
      select
        id,
        repo,
        branch,
        commit,
        pr_number,
        state,
        trigger_source,
        diff_hash,
        skill_version,
        skill_commit,
        budget_micros,
        spent_micros,
        created_at,
        finished_at
      from deep_audit_runs
      where id = ${input.run_id}::uuid`;
    if (!run) {
      throw new PanoptesError('not_found', 'No deep audit run has this id.');
    }

    const [{ row: policy }, repoUsage, findings] = await Promise.all([
      resolvePolicyForRepo(ctx.db, run.repo, now),
      readRepoMonthlyUsage(ctx.db, run.repo, now),
      loadAuditFindings(ctx.db, run.id),
    ]);

    const verdict = evaluateCiAuditGateVerdict({
      block_on: policy.llm_audit_block_on,
      state: run.state,
      findings,
    });

    let confirmedCount = 0;
    let primitiveCount = 0;
    let refutedCount = 0;
    let unclearCount = 0;
    for (const finding of findings) {
      if (finding.verdict === 'confirmed') confirmedCount += 1;
      else if (finding.verdict === 'primitive') primitiveCount += 1;
      else if (finding.verdict === 'refuted') refutedCount += 1;
      else if (finding.verdict === 'unclear') unclearCount += 1;
    }

    return {
      run_id: run.id,
      repo: run.repo,
      branch: run.branch,
      commit: run.commit,
      pr_number: run.pr_number,
      state: run.state,
      trigger_source: run.trigger_source,
      diff_hash: run.diff_hash,
      skill_version: run.skill_version,
      skill_commit: run.skill_commit,
      budget_micros: run.budget_micros,
      spent_micros: run.spent_micros,
      monthly_spent_micros: repoUsage.spentMicros,
      monthly_budget_micros: policy.llm_audit_monthly_budget_micros,
      block_on: policy.llm_audit_block_on,
      verdict,
      confirmed_count: confirmedCount,
      primitive_count: primitiveCount,
      refuted_count: refutedCount,
      unclear_count: unclearCount,
      findings,
      created_at: run.created_at,
      finished_at: run.finished_at,
    };
  },
});

export const ciGateCapabilities = [
  ciGatePolicyList,
  ciGatePolicyGet,
  ciGatePolicySet,
  ciGateAuditRequest,
  ciGateAuditStatus,
] as const;
