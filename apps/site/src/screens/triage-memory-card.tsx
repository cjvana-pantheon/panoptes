// Self-contained institutional triage memory card (`FindingPrecedentsCard`) and
// compensating-control drift indicator (`ExceptionDriftBadge`) for Finding Detail.
// Strictly advisory: never auto-closes or auto-suppresses findings.

import { ClockCounterClockwise, ShieldWarning } from '@phosphor-icons/react';
import {
  DRIFT_SEVERITIES,
  PRECEDENT_MATCH_SIGNALS,
  PRECEDENT_STATUSES,
  PRECEDENT_SUGGESTION_KINDS,
  type DriftSeverity,
  type PrecedentMatchSignal,
  type PrecedentStatus,
  type PrecedentSuggestionKind,
} from '@panoptes/core/triage-memory';
import { type ReactNode, useId } from 'react';
import { z } from 'zod';
import { SEVERITIES } from '../enums.js';
import { formatTime, shortId } from '../format.js';
import { useLoad } from '../load.js';
import { Link, Mark, Text, useApp } from '../ui.js';
import { StatusPill, type Tone } from './parity-ui.js';
import { ErrorLine, actionLink, bar, card, outside } from './workflow-ui.js';

export const findingPrecedentClientSchema = z.object({
  finding_id: z.guid(),
  title: outside,
  status: z.enum(PRECEDENT_STATUSES),
  severity: z.enum(SEVERITIES),
  repo: outside.nullable(),
  path: outside.nullable(),
  similarity_score: z.int().min(0).max(100),
  matched_signals: z.array(z.enum(PRECEDENT_MATCH_SIGNALS)),
  rationale: outside.nullable(),
  decided_at: z.string().nullable(),
});
export type FindingPrecedentClient = z.output<typeof findingPrecedentClientSchema>;

export const findingsPrecedentsClientSchema = z.object({
  finding_id: z.guid(),
  precedents: z.array(findingPrecedentClientSchema),
  suggestion: z
    .object({
      kind: z.enum(PRECEDENT_SUGGESTION_KINDS),
      message: z.string(),
    })
    .nullable(),
  advisory_note: z.string(),
});
export type FindingsPrecedentsClient = z.output<typeof findingsPrecedentsClientSchema>;

export const exceptionDriftItemClientSchema = z.object({
  exception_id: z.guid(),
  finding_id: z.guid(),
  title: outside,
  repo: outside.nullable(),
  expires_at: z.string().nullable(),
  compensating_controls: outside.nullable(),
  drifted: z.boolean(),
  drift_severity: z.enum(DRIFT_SEVERITIES),
  drift_signals: z.array(outside),
  recommendation: z.string(),
});
export type ExceptionDriftItemClient = z.output<typeof exceptionDriftItemClientSchema>;

export const workflowExceptionsDriftClientSchema = z.object({
  checked_count: z.int().min(0),
  drifted_count: z.int().min(0),
  items: z.array(exceptionDriftItemClientSchema),
});
export type WorkflowExceptionsDriftClient = z.output<typeof workflowExceptionsDriftClientSchema>;

const PRECEDENT_STATUS_LABELS: Record<PrecedentStatus, string> = {
  false_positive: 'False positive',
  accepted_risk: 'Accepted risk',
  fixed: 'Fixed',
};

const PRECEDENT_SIGNAL_LABELS: Record<PrecedentMatchSignal, string> = {
  exact_rule_id: 'Exact rule',
  same_rule_family: 'Rule family',
  same_repo: 'Same repo',
  same_asset: 'Same asset',
  same_path: 'Same path',
  same_directory: 'Same directory',
  same_path_pattern: 'Path pattern',
  same_top_level_module: 'Same module',
  token_overlap: 'Token overlap',
};

export interface BadgeDisplay {
  readonly label: string;
  readonly tone: Tone;
  readonly dot: boolean;
}

export function precedentStatusLabel(status: PrecedentStatus): string {
  return PRECEDENT_STATUS_LABELS[status];
}

export function precedentStatusTone(status: PrecedentStatus): Tone {
  switch (status) {
    case 'fixed':
      return 'go';
    case 'accepted_risk':
      return 'warn';
    case 'false_positive':
      return 'neutral';
  }
}

export function precedentMatchSummary(score: number, status: PrecedentStatus): string {
  return `${String(score)}% match - ${precedentStatusLabel(status)}`;
}

export function precedentSignalLabel(signal: PrecedentMatchSignal): string {
  return PRECEDENT_SIGNAL_LABELS[signal];
}

export function precedentSuggestionDisplay(kind: PrecedentSuggestionKind): BadgeDisplay {
  switch (kind) {
    case 'promote_suppression_rule':
      return { label: 'Suppression rule candidate', tone: 'signal', dot: false };
    case 'likely_real_regression':
      return { label: 'Likely regression', tone: 'stop', dot: true };
    case 'prior_risk_acceptance':
      return { label: 'Prior risk exception', tone: 'warn', dot: false };
  }
}

export function driftSeverityDisplay(severity: DriftSeverity): BadgeDisplay | null {
  switch (severity) {
    case 'high':
      return { label: 'Control drift: High', tone: 'stop', dot: true };
    case 'medium':
      return { label: 'Control drift: Medium', tone: 'warn', dot: false };
    case 'none':
      return null;
  }
}

/**
 * Self-contained advisory precedent memory card rendered on Finding Detail.
 * Displays ranked historical human-decided findings and advisory recommendations.
 */
export function FindingPrecedentsCard({ findingId }: { findingId: string }): ReactNode {
  const { api } = useApp();
  const headingId = useId();
  const loaded = useLoad(
    () =>
      api.call(
        'findings.precedents',
        { finding_id: findingId, limit: 5 },
        findingsPrecedentsClientSchema
      ),
    `precedents-${findingId}`
  );

  if (loaded.error) {
    return (
      <section aria-labelledby={headingId} className={card + ' text-sm'}>
        <h2 id={headingId} className="font-semibold">
          Institutional triage memory
        </h2>
        <ErrorLine error={loaded.error} retry={loaded.reload} />
      </section>
    );
  }

  if (!loaded.data || loaded.data.precedents.length === 0) {
    return null;
  }

  const { precedents, suggestion, advisory_note: advisoryNote } = loaded.data;
  const suggestionBadge = suggestion ? precedentSuggestionDisplay(suggestion.kind) : null;

  return (
    <section
      aria-labelledby={headingId}
      className={card + ' finding-precedents ph-no-capture text-sm'}
    >
      <div className={bar + ' justify-between'}>
        <div className={bar}>
          <ClockCounterClockwise size={18} aria-hidden="true" />
          <h2 id={headingId} className="font-semibold">
            Institutional triage memory ({precedents.length})
          </h2>
        </div>
        <StatusPill tone="signal">Advisory only</StatusPill>
      </div>

      <p className="text-xs text-muted">{advisoryNote}</p>

      {suggestion && suggestionBadge ? (
        <div
          role="status"
          className="flex flex-wrap items-start gap-2 rounded-[var(--radius-control)] border border-line bg-page px-3 py-2 text-xs"
        >
          <StatusPill tone={suggestionBadge.tone} dot={suggestionBadge.dot}>
            {suggestionBadge.label}
          </StatusPill>
          <p className="min-w-0 flex-1 text-ink">{suggestion.message}</p>
        </div>
      ) : null}

      <ul className="space-y-2 border-t border-line pt-3">
        {precedents.map((item) => (
          <li
            key={item.finding_id}
            className="space-y-2 rounded-[var(--radius-control)] border border-line bg-sunken p-3 text-xs"
          >
            <div className={bar + ' justify-between'}>
              <Link
                to={`/findings/${item.finding_id}`}
                className={actionLink + ' [overflow-wrap:anywhere]'}
              >
                <Text value={item.title} />
              </Link>
              <code className="text-muted" title={item.finding_id}>
                ID {shortId(item.finding_id)}
              </code>
            </div>

            <div className={bar}>
              <StatusPill tone={precedentStatusTone(item.status)}>
                {precedentMatchSummary(item.similarity_score, item.status)}
              </StatusPill>
              <Mark value={item.severity} />
              {item.decided_at ? (
                <time className="text-muted" dateTime={item.decided_at}>
                  Decided {formatTime(item.decided_at)}
                </time>
              ) : null}
            </div>

            {item.repo || item.path ? (
              <dl className="grid gap-1 sm:grid-cols-[96px_minmax(0,1fr)]">
                {item.repo ? (
                  <>
                    <dt className="text-muted">Repository</dt>
                    <dd className="font-mono [overflow-wrap:anywhere]">
                      <Text value={item.repo} />
                    </dd>
                  </>
                ) : null}
                {item.path ? (
                  <>
                    <dt className="text-muted">Path</dt>
                    <dd className="font-mono [overflow-wrap:anywhere]">
                      <Text value={item.path} />
                    </dd>
                  </>
                ) : null}
              </dl>
            ) : null}

            {item.rationale ? (
              <div className="space-y-0.5 rounded-[var(--radius-control)] border border-line bg-page px-2.5 py-2">
                <p className="font-medium text-muted">Human rationale</p>
                <p className="whitespace-pre-wrap text-ink [overflow-wrap:anywhere]">
                  <Text value={item.rationale} />
                </p>
              </div>
            ) : null}

            {item.matched_signals.length > 0 ? (
              <div className={bar}>
                {item.matched_signals.map((sig) => (
                  <span
                    key={sig}
                    className="rounded border border-line bg-page px-1.5 py-0.5 text-xs text-muted"
                  >
                    {precedentSignalLabel(sig)}
                  </span>
                ))}
              </div>
            ) : null}
          </li>
        ))}
      </ul>
    </section>
  );
}

/**
 * Self-contained compensating-control drift badge and signal summary rendered on
 * accepted_risk findings whenever post-approval activity overlaps documented controls.
 */
export function ExceptionDriftBadge({ findingId }: { findingId: string }): ReactNode {
  const { api } = useApp();
  const loaded = useLoad(
    () =>
      api.call(
        'workflow.exceptions_drift',
        { finding_id: findingId, limit: 5 },
        workflowExceptionsDriftClientSchema
      ),
    `exception-drift-${findingId}`
  );

  const driftedItem = loaded.data?.items.find((entry) => entry.drifted);
  if (!driftedItem) {
    return null;
  }

  const pill = driftSeverityDisplay(driftedItem.drift_severity);
  if (!pill) {
    return null;
  }

  return (
    <div
      role="status"
      aria-label="Compensating-control drift alert"
      className="ph-no-capture space-y-2 rounded-[var(--radius-control)] border border-line bg-page p-2.5 text-xs"
    >
      <div className={bar}>
        <ShieldWarning size={16} aria-hidden="true" />
        <StatusPill tone={pill.tone} dot={pill.dot}>
          {pill.label}
        </StatusPill>
        <span className="font-medium text-ink">Compensating-control drift detected</span>
      </div>

      {driftedItem.drift_signals.length > 0 ? (
        <ul className="list-disc space-y-1 pl-4 text-ink">
          {driftedItem.drift_signals.map((signal) => (
            <li key={signal.text} className="[overflow-wrap:anywhere]">
              <Text value={signal} />
            </li>
          ))}
        </ul>
      ) : null}

      <p className="text-muted">{driftedItem.recommendation}</p>
    </div>
  );
}
