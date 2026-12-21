// Live AI model accuracy and cost-per-accepted-draft scorecard (`models.scorecard`).
//
// Aggregates real historical performance directly from `model_calls`, `investigator_runs`,
// and `deep_audit_findings` grouped by `(provider, model)` over a configurable rolling window
// (default 30 days) with zero database migrations and zero LLM calls.

import { MODEL_PROVIDERS, type ModelProviderName } from '@panoptes/core';
import { z } from 'zod';
import { defineCapability } from './define.js';

const INVALID_FAILURE_CATEGORIES = [
  'wire_not_json',
  'wire_schema',
  'wire_empty',
  'wire_truncated',
  'wire_filtered',
  'citation_out_of_range',
  'verdict_unsupported',
  'prose_redacted_empty',
  'prose_format_invalid',
  'prose_too_long',
  'schema_invalid',
] as const;

export const SCORECARD_MIN_REVIEWED_FOR_ACCEPTANCE_WARN = 5;
export const SCORECARD_LOW_ACCEPTANCE_PCT = 50;
export const SCORECARD_MIN_RUNS_FOR_INVALID_WARN = 5;
export const SCORECARD_HIGH_INVALID_PCT = 30;

export const modelsScorecardInputSchema = z.strictObject({
  days: z.int().min(1).max(365).default(30),
});

export const modelScorecardEntrySchema = z.object({
  provider: z.enum(MODEL_PROVIDERS),
  model: z.string().min(1).max(200),
  total_calls: z.int().nonnegative(),
  total_spent_micros: z.int().nonnegative(),
  avg_latency_ms: z.int().nonnegative().nullable(),
  investigator_runs: z.int().nonnegative(),
  drafts_accepted: z.int().nonnegative(),
  drafts_dismissed: z.int().nonnegative(),
  drafts_invalid: z.int().nonnegative(),
  drafts_stale: z.int().nonnegative(),
  acceptance_rate_pct: z.number().min(0).max(100).nullable(),
  invalid_rate_pct: z.number().min(0).max(100).nullable(),
  deep_audit_confirmed: z.int().nonnegative(),
  deep_audit_refuted: z.int().nonnegative(),
  deep_audit_primitive: z.int().nonnegative(),
  confirmation_rate_pct: z.number().min(0).max(100).nullable(),
  cost_per_accepted_draft_micros: z.int().nonnegative().nullable(),
  noisy_warning: z.boolean(),
  warning_reason: z.string().nullable(),
});
export type ModelScorecardEntry = z.output<typeof modelScorecardEntrySchema>;

export const modelsScorecardOutputSchema = z.object({
  as_of: z.date(),
  window_days: z.int().min(1).max(365),
  total_spent_micros: z.int().nonnegative(),
  models: z.array(modelScorecardEntrySchema),
  headline: z.string(),
});
export type ModelsScorecardOutput = z.output<typeof modelsScorecardOutputSchema>;

function roundPct(value: number): number {
  return Math.round(value * 10) / 10;
}

function formatHeadlineDollars(micros: number): string {
  const dollars = micros / 1_000_000;
  if (dollars > 0 && dollars < 0.01) return '$' + dollars.toFixed(4);
  return '$' + dollars.toFixed(2);
}

export interface RawScorecardCounts {
  readonly provider: ModelProviderName;
  readonly model: string;
  readonly total_calls: number;
  readonly total_spent_micros: number;
  readonly avg_latency_ms: number | null;
  readonly investigator_runs: number;
  readonly drafts_accepted: number;
  readonly drafts_dismissed: number;
  readonly drafts_invalid: number;
  readonly drafts_stale: number;
  readonly deep_audit_confirmed: number;
  readonly deep_audit_refuted: number;
  readonly deep_audit_primitive: number;
}

/** Pure deterministic rate, cost-per-accepted-draft, and noisy-model warning computation. */
export function computeModelScorecardEntry(raw: RawScorecardCounts): ModelScorecardEntry {
  const reviewedDrafts = raw.drafts_accepted + raw.drafts_dismissed;
  const acceptanceRatePct =
    reviewedDrafts >= 1 ? roundPct((raw.drafts_accepted / reviewedDrafts) * 100) : null;
  const invalidRatePct =
    raw.investigator_runs >= 1
      ? roundPct((raw.drafts_invalid / raw.investigator_runs) * 100)
      : null;

  const decidedAudit = raw.deep_audit_confirmed + raw.deep_audit_primitive + raw.deep_audit_refuted;
  const confirmationRatePct =
    decidedAudit >= 1
      ? roundPct(((raw.deep_audit_confirmed + raw.deep_audit_primitive) / decidedAudit) * 100)
      : null;

  // Shows `0` cleanly for `$0` local llama.cpp / Ollama models with accepted drafts.
  const costPerAcceptedDraftMicros =
    raw.drafts_accepted >= 1 ? Math.round(raw.total_spent_micros / raw.drafts_accepted) : null;

  const lowAcceptance =
    reviewedDrafts >= SCORECARD_MIN_REVIEWED_FOR_ACCEPTANCE_WARN &&
    acceptanceRatePct !== null &&
    acceptanceRatePct < SCORECARD_LOW_ACCEPTANCE_PCT;
  const highInvalid =
    raw.investigator_runs >= SCORECARD_MIN_RUNS_FOR_INVALID_WARN &&
    invalidRatePct !== null &&
    invalidRatePct >= SCORECARD_HIGH_INVALID_PCT;
  const noisyWarning = lowAcceptance || highInvalid;

  const reasons: string[] = [];
  if (lowAcceptance) {
    reasons.push(
      `Low reviewer acceptance (${String(acceptanceRatePct)}% across ${String(reviewedDrafts)} reviewed drafts)`
    );
  }
  if (highInvalid) {
    reasons.push(
      `High invalid draft rate (${String(invalidRatePct)}% across ${String(raw.investigator_runs)} runs)`
    );
  }
  const warningReason = reasons.length > 0 ? `${reasons.join('; ')}.` : null;

  return {
    provider: raw.provider,
    model: raw.model.slice(0, 200) || 'unknown',
    total_calls: raw.total_calls,
    total_spent_micros: raw.total_spent_micros,
    avg_latency_ms: raw.avg_latency_ms,
    investigator_runs: raw.investigator_runs,
    drafts_accepted: raw.drafts_accepted,
    drafts_dismissed: raw.drafts_dismissed,
    drafts_invalid: raw.drafts_invalid,
    drafts_stale: raw.drafts_stale,
    acceptance_rate_pct: acceptanceRatePct,
    invalid_rate_pct: invalidRatePct,
    deep_audit_confirmed: raw.deep_audit_confirmed,
    deep_audit_refuted: raw.deep_audit_refuted,
    deep_audit_primitive: raw.deep_audit_primitive,
    confirmation_rate_pct: confirmationRatePct,
    cost_per_accepted_draft_micros: costPerAcceptedDraftMicros,
    noisy_warning: noisyWarning,
    warning_reason: warningReason,
  };
}

export function buildScorecardHeadline(
  windowDays: number,
  totalSpentMicros: number,
  models: readonly ModelScorecardEntry[]
): string {
  const windowText = `${String(windowDays)} day${windowDays === 1 ? '' : 's'}`;
  if (models.length === 0) {
    return `No model calls recorded in the last ${windowText}.`;
  }
  const totalCalls = models.reduce((sum, entry) => sum + entry.total_calls, 0);
  const noisyCount = models.filter((entry) => entry.noisy_warning).length;
  const noisyClause =
    noisyCount > 0
      ? `${String(noisyCount)} noisy model${noisyCount === 1 ? '' : 's'} flagged`
      : 'no noisy models flagged';
  return (
    `${String(models.length)} model${models.length === 1 ? '' : 's'} tracked over ${windowText} ` +
    `(${String(totalCalls)} call${totalCalls === 1 ? '' : 's'}, ` +
    `${formatHeadlineDollars(totalSpentMicros)} spent; ${noisyClause}).`
  );
}

interface ScorecardQueryRow {
  provider: ModelProviderName;
  model: string;
  total_calls: number;
  total_spent_micros: string;
  avg_latency_ms: string | null;
  investigator_runs: number;
  drafts_accepted: number;
  drafts_dismissed: number;
  drafts_invalid: number;
  drafts_stale: number;
  deep_audit_confirmed: number;
  deep_audit_refuted: number;
  deep_audit_primitive: number;
}

export const modelsScorecard = defineCapability({
  name: 'models.scorecard',
  title: 'Model accuracy and cost scorecard',
  description:
    'Aggregates historical AI model performance over the last N days grouped by provider and ' +
    'model from model_calls, investigator_runs, and deep_audit_findings. Reports call volume, ' +
    'micro-dollar spend, average latency, reviewer draft acceptance and invalid rates, deep-audit ' +
    'confirmation rates (confirmed plus primitive over confirmed plus primitive plus refuted), ' +
    'cost per accepted draft (0 for free local Ollama and llama.cpp models), and noisy-model ' +
    'warnings when acceptance falls below 50 percent across at least 5 reviewed drafts or ' +
    'invalid drafts reach at least 30 percent across at least 5 runs.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: modelsScorecardInputSchema,
  output: modelsScorecardOutputSchema,
  async handler(ctx, input) {
    const now = ctx.now();
    const since = new Date(now.getTime() - input.days * 86_400_000);
    const invalidCategories = [...INVALID_FAILURE_CATEGORIES];

    const rows = await ctx.db<ScorecardQueryRow[]>`
      with calls as (
        select
          mc.provider,
          coalesce(mc.model_used, mc.requested_models[1], 'unknown') as model,
          count(*)::int as total_calls,
          coalesce(
            sum(coalesce(mc.cost_micros, mc.reserved_micros))
              filter (where mc.state in ('reserved', 'settled')),
            0
          )::bigint as total_spent_micros,
          round(
            avg(greatest(0, extract(epoch from (mc.finished_at - mc.reserved_at)) * 1000))
              filter (where mc.finished_at is not null and mc.state in ('settled', 'failed'))
          )::bigint as avg_latency_ms
        from model_calls mc
        where mc.reserved_at >= ${since}
        group by 1, 2
      ),
      inv as (
        select
          mc.provider,
          coalesce(mc.model_used, mc.requested_models[1], 'unknown') as model,
          count(*) filter (where ir.outcome <> 'running')::int as investigator_runs,
          count(*) filter (where ir.outcome = 'accepted')::int as drafts_accepted,
          count(*) filter (where ir.outcome = 'dismissed')::int as drafts_dismissed,
          count(*) filter (where ir.outcome = 'stale')::int as drafts_stale,
          count(*) filter (
            where ir.outcome = 'failed'
              and (
                ir.failure = 'invalid'
                or ir.failure_category = any(${invalidCategories}::text[])
              )
          )::int as drafts_invalid
        from investigator_runs ir
        join model_calls mc on mc.id = ir.model_call_id
        where mc.reserved_at >= ${since}
        group by 1, 2
      ),
      audit as (
        select
          mc.provider,
          coalesce(mc.model_used, mc.requested_models[1], 'unknown') as model,
          count(*) filter (where daf.verdict = 'confirmed')::int as deep_audit_confirmed,
          count(*) filter (where daf.verdict = 'refuted')::int as deep_audit_refuted,
          count(*) filter (where daf.verdict = 'primitive')::int as deep_audit_primitive
        from deep_audit_findings daf
        join model_calls mc on mc.id = daf.model_call_id
        where mc.reserved_at >= ${since}
        group by 1, 2
      )
      select
        c.provider,
        c.model,
        c.total_calls,
        c.total_spent_micros,
        c.avg_latency_ms,
        coalesce(i.investigator_runs, 0)::int as investigator_runs,
        coalesce(i.drafts_accepted, 0)::int as drafts_accepted,
        coalesce(i.drafts_dismissed, 0)::int as drafts_dismissed,
        coalesce(i.drafts_invalid, 0)::int as drafts_invalid,
        coalesce(i.drafts_stale, 0)::int as drafts_stale,
        coalesce(a.deep_audit_confirmed, 0)::int as deep_audit_confirmed,
        coalesce(a.deep_audit_refuted, 0)::int as deep_audit_refuted,
        coalesce(a.deep_audit_primitive, 0)::int as deep_audit_primitive
      from calls c
      left join inv i on i.provider = c.provider and i.model = c.model
      left join audit a on a.provider = c.provider and a.model = c.model
      order by c.total_calls desc, c.total_spent_micros desc, c.provider asc, c.model asc`;

    const models = rows.map((row) =>
      computeModelScorecardEntry({
        provider: row.provider,
        model: row.model,
        total_calls: row.total_calls,
        total_spent_micros: Math.max(0, Number(row.total_spent_micros)),
        avg_latency_ms:
          row.avg_latency_ms === null ? null : Math.max(0, Math.round(Number(row.avg_latency_ms))),
        investigator_runs: row.investigator_runs,
        drafts_accepted: row.drafts_accepted,
        drafts_dismissed: row.drafts_dismissed,
        drafts_invalid: row.drafts_invalid,
        drafts_stale: row.drafts_stale,
        deep_audit_confirmed: row.deep_audit_confirmed,
        deep_audit_refuted: row.deep_audit_refuted,
        deep_audit_primitive: row.deep_audit_primitive,
      })
    );

    const totalSpentMicros = models.reduce((sum, entry) => sum + entry.total_spent_micros, 0);
    return {
      as_of: now,
      window_days: input.days,
      total_spent_micros: totalSpentMicros,
      models,
      headline: buildScorecardHeadline(input.days, totalSpentMicros, models),
    };
  },
});

export const modelScorecardCapabilities = [modelsScorecard] as const;
