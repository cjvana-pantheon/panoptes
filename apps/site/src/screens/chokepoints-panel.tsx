// Highest-Impact Fixes (Chokepoints) panel (`posture.fix_impact`).
// Renders the deterministic weighted set-cover ranking of minimum fixes to eliminate maximum
// weighted risk and break active attack paths, with deep links to filtered /findings views.

import { ArrowClockwise, ArrowSquareOut, Target } from '@phosphor-icons/react';
import {
  FIX_ACTION_KINDS,
  FIX_EFFORT_TIERS,
  type FixActionKind,
  type FixEffortTier,
} from '@panoptes/core/chokepoints';
import { type ReactNode, useId } from 'react';
import { z } from 'zod';
import { SEVERITIES } from '../enums.js';
import { useLoad } from '../load.js';
import { Button, ErrorNotice, Link, Mark, Text, useApp } from '../ui.js';
import { StatusPill, type Tone } from './parity-ui.js';
import { outside } from './workflow-ui.js';

export const fixImpactActionClientSchema = z.object({
  rank: z.int().min(1),
  action_id: z.string(),
  kind: z.enum(FIX_ACTION_KINDS),
  title: outside,
  effort_tier: z.enum(FIX_EFFORT_TIERS),
  findings_resolved: z.int().min(1),
  attack_paths_broken: z.int().min(0),
  kev_findings: z.int().min(0),
  max_severity: z.enum(SEVERITIES),
  repos_affected: z.array(outside),
  finding_ids: z.array(z.guid()),
  attack_path_ids: z.array(z.guid()),
  rule_ids: z.array(z.string()),
  filter_query: outside.nullable(),
  marginal_weighted_risk: z.number().min(0),
  marginal_risk_reduction_pct: z.number().min(0).max(100),
  cumulative_risk_reduction_pct: z.number().min(0).max(100),
  recipe_id: z.string().nullable(),
  fix_hint: outside,
});
export type FixImpactActionClient = z.output<typeof fixImpactActionClientSchema>;

export const postureFixImpactClientSchema = z.object({
  total_active_findings: z.int().min(0),
  total_attack_paths: z.int().min(0),
  total_weighted_risk: z.number().min(0),
  headline: z.string(),
  top_actions: z.array(fixImpactActionClientSchema),
  coverage_note: z.string(),
});
export type PostureFixImpactClient = z.output<typeof postureFixImpactClientSchema>;

const KIND_LABELS: Readonly<Record<FixActionKind, string>> = {
  dependency_upgrade: 'Dependency upgrade',
  route_auth_guard: 'Route auth guard',
  secret_rotation: 'Secret rotation',
  cloud_posture_hardening: 'Cloud posture',
  code_rule_remediation: 'Code remediation',
};

const EFFORT_LABELS: Readonly<Record<FixEffortTier, string>> = {
  quick: 'Quick',
  moderate: 'Moderate',
  involved: 'Involved',
};

export function fixActionKindLabel(kind: FixActionKind): string {
  return KIND_LABELS[kind];
}

export function effortTierLabel(tier: FixEffortTier): string {
  return EFFORT_LABELS[tier];
}

export function effortTierTone(tier: FixEffortTier): Tone {
  switch (tier) {
    case 'quick':
      return 'go';
    case 'moderate':
      return 'warn';
    case 'involved':
      return 'stop';
  }
}

export function formatReductionPct(value: number): string {
  const clamped = Number.isFinite(value) ? Math.max(0, Math.min(100, value)) : 0;
  const rounded = Math.round(clamped * 10) / 10;
  return Number.isInteger(rounded) ? `${rounded.toFixed(0)}%` : `${rounded.toFixed(1)}%`;
}

export interface TopFixesMeterSummary {
  readonly fixCount: number;
  readonly cumulativePct: number;
  readonly attackPathsBroken: number;
  readonly totalAttackPaths: number;
  readonly label: string;
  readonly tone: 'go' | 'warn' | 'neutral';
}

export function summarizeTopFixesMeter(
  data: Pick<PostureFixImpactClient, 'top_actions' | 'total_attack_paths'>,
  topK = 3
): TopFixesMeterSummary {
  const count = Math.min(Math.max(1, topK), data.top_actions.length);
  if (count === 0) {
    return {
      fixCount: 0,
      cumulativePct: 0,
      attackPathsBroken: 0,
      totalAttackPaths: data.total_attack_paths,
      label: 'No active fixes ranked',
      tone: 'neutral',
    };
  }
  const slice = data.top_actions.slice(0, count);
  const last = slice.at(-1);
  const cumulativePct = last ? Math.max(0, Math.min(100, last.cumulative_risk_reduction_pct)) : 0;
  const attackPathsBroken = slice.reduce((sum, item) => sum + item.attack_paths_broken, 0);
  const pctText = formatReductionPct(cumulativePct);
  const label =
    count === 1
      ? `Top 1 fix cuts ${pctText} of weighted risk`
      : `Top ${count} fixes cut ${pctText} of weighted risk`;
  const tone: 'go' | 'warn' | 'neutral' =
    cumulativePct >= 50 ? 'go' : cumulativePct >= 25 ? 'warn' : 'neutral';
  return {
    fixCount: count,
    cumulativePct,
    attackPathsBroken,
    totalAttackPaths: data.total_attack_paths,
    label,
    tone,
  };
}

/**
 * Builds history state for `/findings` deep links matching Panoptes's query-free router contract.
 */
export function buildFindingsFilterState(
  action: Pick<FixImpactActionClient, 'repos_affected' | 'filter_query' | 'rule_ids'>,
  repoOverride?: string
): Record<string, string> {
  const state: Record<string, string> = { mode: 'all' };
  const rawRepo =
    repoOverride !== undefined
      ? repoOverride.trim()
      : action.repos_affected.length === 1
        ? (action.repos_affected[0]?.text.trim() ?? '')
        : '';
  if (rawRepo !== '') {
    state.repo = rawRepo.slice(0, 295);
  }
  const rawQuery = (action.filter_query?.text ?? action.rule_ids[0] ?? '').trim();
  if (rawQuery !== '') {
    state.q = rawQuery.slice(0, 200);
  }
  return state;
}

const MAX_REPO_CHIPS = 6;

export function ChokepointsPanel({
  repo,
  limit = 10,
}: {
  repo?: string;
  limit?: number;
} = {}): ReactNode {
  const { api, analytics } = useApp();
  const headingId = useId();
  const query = { ...(repo ? { repo } : {}), limit };
  const loaded = useLoad(
    () => api.call('posture.fix_impact', query, postureFixImpactClientSchema),
    JSON.stringify(query)
  );

  const data = loaded.data;
  const actions = data?.top_actions ?? [];
  const meter = data ? summarizeTopFixesMeter(data, 3) : null;

  return (
    <section className="parity-panel ph-no-capture" aria-labelledby={headingId}>
      <div className="parity-panel-head">
        <div className="flex flex-wrap items-center gap-2">
          <h2
            id={headingId}
            className="inline-flex items-center gap-2 text-base font-semibold text-ink"
          >
            <Target size={18} aria-hidden="true" />
            Highest-Impact Fixes (Chokepoints)
          </h2>
          <StatusPill tone="signal">Deterministic</StatusPill>
        </div>
        <Button
          variant="quiet"
          onClick={() => loaded.reload()}
          busy={loaded.loading}
          busyLabel="Refreshing..."
        >
          <ArrowClockwise size={15} aria-hidden="true" />
          Refresh
        </Button>
      </div>

      {loaded.error ? (
        <div className="flex flex-col gap-2">
          <ErrorNotice
            code={loaded.error}
            surface="page"
            capability="posture.fix_impact"
            analytics={analytics}
          />
          <div>
            <Button onClick={() => loaded.reload()}>Retry</Button>
          </div>
        </div>
      ) : !data && loaded.loading ? (
        <p className="text-sm text-muted" role="status">
          Computing highest-impact fixes...
        </p>
      ) : !data || actions.length === 0 ? (
        <div className="flex flex-col gap-2">
          <div className="v2-callout" data-tone="neutral" role="status">
            <span>{data?.headline ?? 'No active findings require remediation right now.'}</span>
          </div>
          <p className="text-xs text-muted">
            {data?.coverage_note ??
              'Run a repository, dependency, or cloud posture scan to populate active findings and attack paths.'}
          </p>
        </div>
      ) : (
        <div className="flex flex-col gap-4">
          <div className="v2-callout" data-tone="signal">
            <div className="flex flex-col gap-1">
              <p className="text-sm font-semibold text-ink">{data.headline}</p>
              <p className="font-mono text-xs tabular-nums text-muted">
                {data.total_active_findings} active{' '}
                {data.total_active_findings === 1 ? 'finding' : 'findings'} &middot;{' '}
                {data.total_attack_paths} open attack{' '}
                {data.total_attack_paths === 1 ? 'path' : 'paths'} &middot; Weighted risk{' '}
                {data.total_weighted_risk.toFixed(0)}
              </p>
            </div>
          </div>

          {meter && meter.fixCount > 0 ? (
            <div className="flex flex-col gap-1.5">
              <div className="flex flex-wrap items-baseline justify-between gap-2 text-xs">
                <span className="font-medium text-ink">{meter.label}</span>
                <span className="font-mono tabular-nums text-muted">
                  {formatReductionPct(meter.cumulativePct)} cumulative
                  {meter.totalAttackPaths > 0
                    ? ` (${meter.attackPathsBroken} of ${meter.totalAttackPaths} paths broken)`
                    : ''}
                </span>
              </div>
              <div
                className="sla-bar"
                role="progressbar"
                aria-label={meter.label}
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={Math.round(meter.cumulativePct)}
              >
                <div
                  className="sla-fill"
                  data-tone={meter.tone}
                  style={{ width: `${meter.cumulativePct}%` }}
                />
              </div>
            </div>
          ) : null}

          <ol className="flex flex-col gap-3" aria-label="Ranked highest-impact fixes">
            {actions.map((action) => {
              const shownRepos = action.repos_affected.slice(0, MAX_REPO_CHIPS);
              const hiddenRepoCount = Math.max(0, action.repos_affected.length - shownRepos.length);
              const singleFindingId =
                action.findings_resolved === 1 ? action.finding_ids[0] : undefined;
              return (
                <li key={action.action_id} className="v2-card">
                  <div className="v2-card-head">
                    <div className="flex flex-wrap items-center gap-1.5">
                      <StatusPill tone={action.rank <= 3 ? 'signal' : 'neutral'}>
                        #{action.rank}
                      </StatusPill>
                      <StatusPill>{fixActionKindLabel(action.kind)}</StatusPill>
                      <Mark value={action.max_severity} />
                      <StatusPill tone={effortTierTone(action.effort_tier)}>
                        Effort: {effortTierLabel(action.effort_tier)}
                      </StatusPill>
                      {action.kev_findings > 0 ? (
                        <StatusPill tone="stop" dot>
                          {action.kev_findings} KEV
                        </StatusPill>
                      ) : null}
                    </div>
                    <span className="v2-card-meta">
                      -{formatReductionPct(action.marginal_risk_reduction_pct)} risk &middot;{' '}
                      {formatReductionPct(action.cumulative_risk_reduction_pct)} cumulative
                    </span>
                  </div>

                  <h3 className="v2-card-title">
                    <Text value={action.title} />
                  </h3>

                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs tabular-nums text-muted">
                    <span>
                      Findings resolved:{' '}
                      <strong className="text-ink">{action.findings_resolved}</strong>
                    </span>
                    <span>
                      Attack paths broken:{' '}
                      <strong
                        className={action.attack_paths_broken > 0 ? 'text-ink' : 'text-muted'}
                      >
                        {action.attack_paths_broken}
                      </strong>
                    </span>
                    <span>
                      Weighted risk cut:{' '}
                      <strong className="text-ink">
                        {action.marginal_weighted_risk.toFixed(0)}
                      </strong>
                    </span>
                  </div>

                  <div className="sla-bar" aria-hidden="true">
                    <div
                      className="sla-fill"
                      data-tone={action.cumulative_risk_reduction_pct >= 50 ? 'go' : 'warn'}
                      style={{ width: `${action.cumulative_risk_reduction_pct}%` }}
                    />
                  </div>

                  {shownRepos.length > 0 ? (
                    <div className="flex flex-wrap items-center gap-1.5 text-xs">
                      <span className="text-muted">Affected repos:</span>
                      {shownRepos.map((repoEntry, idx) => (
                        <Link
                          key={`${action.action_id}-repo-${idx}`}
                          to="/findings"
                          state={buildFindingsFilterState(action, repoEntry.text)}
                          className="path-chip hover:underline"
                        >
                          <span className="path-chip-text">
                            <Text value={repoEntry} />
                          </span>
                        </Link>
                      ))}
                      {hiddenRepoCount > 0 ? (
                        <span className="font-mono text-xs text-muted">
                          +{hiddenRepoCount} more
                        </span>
                      ) : null}
                    </div>
                  ) : null}

                  <p className="v2-card-body">
                    <span className="font-mono text-xs uppercase tracking-wider text-muted">
                      Fix hint:{' '}
                    </span>
                    <Text value={action.fix_hint} />
                    {action.recipe_id ? (
                      <span className="ml-2 font-mono text-xs text-muted">
                        ({action.recipe_id})
                      </span>
                    ) : null}
                  </p>

                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <Link
                      to="/findings"
                      state={buildFindingsFilterState(action)}
                      className="press inline-flex items-center gap-1.5 text-xs"
                      data-variant="secondary"
                    >
                      Filter {action.findings_resolved}{' '}
                      {action.findings_resolved === 1 ? 'finding' : 'findings'} in Findings
                      <ArrowSquareOut size={13} aria-hidden="true" />
                    </Link>
                    {singleFindingId ? (
                      <Link
                        to={`/findings/${singleFindingId}`}
                        className="press inline-flex items-center gap-1.5 text-xs"
                        data-variant="quiet"
                      >
                        Open finding detail
                        <ArrowSquareOut size={13} aria-hidden="true" />
                      </Link>
                    ) : null}
                  </div>
                </li>
              );
            })}
          </ol>

          <p className="text-xs text-muted">{data.coverage_note}</p>
        </div>
      )}
    </section>
  );
}
