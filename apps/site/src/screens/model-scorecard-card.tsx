// Live AI Model Accuracy & Cost-per-Accepted-Draft Scorecard card (`models.scorecard`)
// embedded on `/models` comparing every active/used LLM provider side-by-side.

import { MODEL_PROVIDERS, type ModelProviderName } from '@panoptes/core';
import { type ReactNode, useId, useState } from 'react';
import { z } from 'zod';
import { useLoad } from '../load.js';
import {
  DataCell,
  ErrorNotice,
  Field,
  INPUT,
  TD,
  TH,
  TableFrame,
  TableState,
  useApp,
} from '../ui.js';
import { StatusPill, type Tone, formatMicros } from './parity-ui.js';
import { LLM_PROVIDER_META, isCapabilityNotWired } from './parity-v2-api.js';

export const SCORECARD_WINDOW_OPTIONS = [7, 30, 90, 365] as const;

export const modelScorecardItemSchema = z.object({
  provider: z.enum(MODEL_PROVIDERS),
  model: z.string(),
  total_calls: z.int().nonnegative(),
  total_spent_micros: z.int().nonnegative(),
  avg_latency_ms: z.int().nonnegative().nullable(),
  investigator_runs: z.int().nonnegative().optional().default(0),
  drafts_accepted: z.int().nonnegative(),
  drafts_dismissed: z.int().nonnegative(),
  drafts_invalid: z.int().nonnegative(),
  drafts_stale: z.int().nonnegative(),
  acceptance_rate_pct: z.number().min(0).max(100).nullable(),
  invalid_rate_pct: z.number().min(0).max(100).nullable().optional().default(null),
  deep_audit_confirmed: z.int().nonnegative(),
  deep_audit_refuted: z.int().nonnegative(),
  deep_audit_primitive: z.int().nonnegative(),
  confirmation_rate_pct: z.number().min(0).max(100).nullable(),
  cost_per_accepted_draft_micros: z.int().nonnegative().nullable(),
  noisy_warning: z.boolean(),
  warning_reason: z.string().nullable(),
});
export type ModelScorecardItem = z.output<typeof modelScorecardItemSchema>;

export const modelScorecardSchema = z.object({
  as_of: z.string().optional(),
  window_days: z.int().min(1).max(365),
  total_spent_micros: z.int().nonnegative(),
  models: z.array(modelScorecardItemSchema),
  headline: z.string(),
});
export type ModelScorecardData = z.output<typeof modelScorecardSchema>;

/** Formats a percentage value (`0..100`) cleanly, or `-` when unavailable. */
export function formatScorecardPercent(pct: number | null | undefined): string {
  if (pct === null || pct === undefined || !Number.isFinite(pct)) return '-';
  return `${pct.toFixed(1).replace(/\.0$/, '')}%`;
}

/** Formats average latency in ms/s cleanly, or `-` when no timed calls exist. */
export function formatScorecardLatency(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms)) return '-';
  if (ms >= 1_000) return `${(ms / 1_000).toFixed(1)}s`;
  return `${String(Math.round(ms))}ms`;
}

/** Formats cost per accepted draft, highlighting `$0.00 local` for local Ollama and llama.cpp runs. */
export function formatCostPerAcceptedDraft(
  provider: ModelProviderName,
  costMicros: number | null | undefined,
  draftsAccepted: number
): string {
  if (draftsAccepted < 1 || costMicros === null || costMicros === undefined) return '-';
  if (costMicros === 0 && (provider === 'llamacpp' || provider === 'ollama')) {
    return '$0.00 local';
  }
  return formatMicros(costMicros);
}

/** Maps reviewer acceptance rate and reviewed sample size to a calm brand tone. */
export function scorecardAcceptanceTone(
  pct: number | null | undefined,
  reviewedDrafts: number
): Tone {
  if (pct === null || pct === undefined || reviewedDrafts < 1) return 'neutral';
  if (reviewedDrafts >= 5 && pct < 50) return 'stop';
  if (pct >= 75) return 'go';
  return 'warn';
}

/** Maps invalid-draft rate and run volume to a calm brand tone. */
export function scorecardInvalidTone(pct: number | null | undefined, runs: number): Tone {
  if (pct === null || pct === undefined || runs < 1) return 'neutral';
  if (runs >= 5 && pct >= 30) return 'stop';
  if (pct === 0) return 'go';
  return 'warn';
}

/** Maps deep-audit confirmation rate and decided verdict volume to a calm brand tone. */
export function scorecardConfirmationTone(
  pct: number | null | undefined,
  decidedAudit: number
): Tone {
  if (pct === null || pct === undefined || decidedAudit < 1) return 'neutral';
  if (pct >= 60) return 'go';
  if (pct >= 30) return 'warn';
  return 'stop';
}

/** Pure presentational table body/section usable both live on `/models` and in SSR tests. */
export function ModelScorecardView({
  data,
  loading,
  error,
  days,
  onDaysChange,
  errorNotice,
}: {
  data: ModelScorecardData | null;
  loading: boolean;
  error: string | null;
  days: number;
  onDaysChange?: (nextDays: number) => void;
  errorNotice?: ReactNode;
}): ReactNode {
  const headingId = useId();
  const windowId = useId();
  const models = data?.models ?? [];
  const noisyCount = models.filter((entry) => entry.noisy_warning).length;
  const notWired = isCapabilityNotWired(error);

  return (
    <section className="parity-panel ph-no-capture" aria-labelledby={headingId}>
      <div className="parity-panel-head">
        <div className="flex flex-wrap items-center gap-2">
          <h2 id={headingId}>Model Accuracy &amp; Cost Scorecard</h2>
          {noisyCount > 0 ? (
            <StatusPill tone="stop" dot>
              {noisyCount} noisy model{noisyCount === 1 ? '' : 's'}
            </StatusPill>
          ) : models.length > 0 ? (
            <StatusPill tone="go" dot>
              {models.length} model{models.length === 1 ? '' : 's'} compared
            </StatusPill>
          ) : null}
        </div>
        <div className="parity-filters">
          <div className="parity-field" style={{ maxWidth: 150 }}>
            <Field label="Window" htmlFor={windowId}>
              <select
                id={windowId}
                className={INPUT}
                value={String(days)}
                onChange={(e) => onDaysChange?.(Number(e.target.value))}
              >
                {SCORECARD_WINDOW_OPTIONS.map((option) => (
                  <option key={option} value={String(option)}>
                    Last {option} days
                  </option>
                ))}
              </select>
            </Field>
          </div>
        </div>
      </div>

      {data ? (
        <p className="text-sm text-muted">{data.headline}</p>
      ) : (
        <p className="text-sm text-muted">
          Compares historical investigator draft acceptance, deep-audit confirmation, invalid draft
          rate, latency, and spend per accepted draft across active providers.
        </p>
      )}

      <TableFrame label="Model accuracy and cost scorecard">
        <thead>
          <tr>
            <th scope="col" className={TH}>
              Provider &amp; model
            </th>
            <th scope="col" className={TH}>
              Acceptance %
            </th>
            <th scope="col" className={TH}>
              Deep-Audit Confirmation %
            </th>
            <th scope="col" className={TH}>
              Invalid %
            </th>
            <th scope="col" className={TH}>
              Avg Latency
            </th>
            <th scope="col" className={TH}>
              Cost / Accepted Draft
            </th>
          </tr>
        </thead>
        <tbody>
          <TableState
            columns={6}
            loading={loading && data === null}
            error={!notWired && error ? errorNotice : null}
            empty={!loading && !error && models.length === 0}
            emptyText="No model calls have been recorded in this window."
          />
          {models.map((entry) => {
            const reviewedDrafts = entry.drafts_accepted + entry.drafts_dismissed;
            const decidedAudit =
              entry.deep_audit_confirmed + entry.deep_audit_primitive + entry.deep_audit_refuted;
            const invalidRuns =
              entry.investigator_runs > 0
                ? entry.investigator_runs
                : entry.drafts_accepted +
                  entry.drafts_dismissed +
                  entry.drafts_invalid +
                  entry.drafts_stale;
            const effectiveInvalidPct =
              entry.invalid_rate_pct !== null
                ? entry.invalid_rate_pct
                : invalidRuns > 0
                  ? Math.round((entry.drafts_invalid / invalidRuns) * 1000) / 10
                  : null;
            const isLocal = entry.provider === 'llamacpp' || entry.provider === 'ollama';

            return (
              <tr key={`${entry.provider}:${entry.model}`}>
                <DataCell label="Provider & model" className={TD}>
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-medium text-ink [overflow-wrap:anywhere]">
                      {entry.model}
                    </span>
                    {entry.noisy_warning ? (
                      <StatusPill tone="stop" dot>
                        Noisy model
                      </StatusPill>
                    ) : null}
                  </div>
                  <div className="mt-0.5 font-mono text-xs text-muted">
                    {LLM_PROVIDER_META[entry.provider].name} &middot; {entry.total_calls} call
                    {entry.total_calls === 1 ? '' : 's'}
                  </div>
                  {entry.noisy_warning && entry.warning_reason ? (
                    <div className="mt-1 text-xs text-danger">{entry.warning_reason}</div>
                  ) : null}
                </DataCell>

                <DataCell label="Acceptance %" className={TD}>
                  <StatusPill
                    tone={scorecardAcceptanceTone(entry.acceptance_rate_pct, reviewedDrafts)}
                  >
                    {formatScorecardPercent(entry.acceptance_rate_pct)}
                  </StatusPill>
                  <div className="mt-0.5 font-mono text-xs text-muted">
                    {entry.drafts_accepted} acc / {entry.drafts_dismissed} dis
                    {entry.drafts_stale > 0 ? ` / ${String(entry.drafts_stale)} stale` : ''}
                  </div>
                </DataCell>

                <DataCell label="Deep-Audit Confirmation %" className={TD}>
                  <StatusPill
                    tone={scorecardConfirmationTone(entry.confirmation_rate_pct, decidedAudit)}
                  >
                    {formatScorecardPercent(entry.confirmation_rate_pct)}
                  </StatusPill>
                  {decidedAudit > 0 ? (
                    <div className="mt-0.5 font-mono text-xs text-muted">
                      {entry.deep_audit_confirmed} conf / {entry.deep_audit_primitive} prim /{' '}
                      {entry.deep_audit_refuted} ref
                    </div>
                  ) : null}
                </DataCell>

                <DataCell label="Invalid %" className={TD}>
                  <StatusPill tone={scorecardInvalidTone(effectiveInvalidPct, invalidRuns)}>
                    {formatScorecardPercent(effectiveInvalidPct)}
                  </StatusPill>
                  {entry.drafts_invalid > 0 ? (
                    <div className="mt-0.5 font-mono text-xs text-muted">
                      {entry.drafts_invalid} invalid
                    </div>
                  ) : null}
                </DataCell>

                <DataCell label="Avg Latency" className={TD + ' font-mono text-xs tabular-nums'}>
                  {formatScorecardLatency(entry.avg_latency_ms)}
                </DataCell>

                <DataCell
                  label="Cost / Accepted Draft"
                  className={TD + ' font-mono text-xs tabular-nums'}
                >
                  <div>
                    {formatCostPerAcceptedDraft(
                      entry.provider,
                      entry.cost_per_accepted_draft_micros,
                      entry.drafts_accepted
                    )}
                  </div>
                  <div className="mt-0.5 text-muted">
                    {isLocal && entry.total_spent_micros === 0
                      ? '$0.00 local total'
                      : `${formatMicros(entry.total_spent_micros)} total`}
                  </div>
                </DataCell>
              </tr>
            );
          })}
        </tbody>
      </TableFrame>
    </section>
  );
}

/** Live scorecard panel loaded via `models.scorecard` on `/models`. */
export function ModelScorecardCard({ reloadKey = 0 }: { reloadKey?: number }): ReactNode {
  const { api, account, analytics } = useApp();
  const [days, setDays] = useState<number>(30);

  const scorecard = useLoad(
    () => api.call('models.scorecard', { days }, modelScorecardSchema),
    `${account.id}:${String(days)}:${String(reloadKey)}`
  );

  return (
    <ModelScorecardView
      data={scorecard.data}
      loading={scorecard.loading}
      error={scorecard.error}
      days={days}
      onDaysChange={setDays}
      errorNotice={
        scorecard.error ? (
          <ErrorNotice
            code={scorecard.error}
            surface="page"
            capability="models.scorecard"
            analytics={analytics}
          />
        ) : null
      }
    />
  );
}
