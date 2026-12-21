import './investigations.css';
import { ArrowClockwise, ArrowLeft, ArrowRight, Check, NotePencil } from '@phosphor-icons/react';
import { useEffect, useRef, useState, type ReactNode } from 'react';
import { z } from 'zod';
import {
  RUN_FAILURES,
  RUN_OUTCOMES,
  briefSchema,
  evidenceSchema,
  failureStageForCategory,
} from '@panoptes/core/investigator';
import { Button, Text, Link, ErrorNotice, ScreenHeader, Mark, useApp } from '../ui.js';
import { useLoad } from '../load.js';
import { errorCodeOf } from '../api.js';
import { SEVERITIES, label } from '../enums.js';
import { navigate } from '../navigation.js';
import { InvestigationEvidence, RunTime, count } from './investigation-evidence.js';
import { PersonalUsage } from './personal-usage.js';
import { KpiStrip, StatusPill, formatMicros } from './parity-ui.js';
import { shortId } from '../format.js';
import {
  blockerDisplay,
  blockerSchema,
  failureBreakdownItemSchema,
  failureCategoryLabel,
  failureCategorySchema,
  failureStageLabel,
  failureStageTone,
  formatLatencyMs,
  modelCallOutcomeLabel,
  modelCallOutcomeSchema,
  type FailureBreakdownItem,
} from './investigation-diagnostics.js';

const text = z.object({ untrusted: z.literal(true), text: z.string() });
const runSchema = z.object({
  id: z.guid(),
  case_id: z.guid(),
  runner_kind: z.enum(['codex', 'model_provider']).default('codex'),
  model_call_id: z.guid().nullable().default(null),
  model_call_outcome: modelCallOutcomeSchema.default(null),
  model_latency_ms: z.int().nonnegative().nullable().default(null),
  model_cost_micros: z.int().nonnegative().nullable().default(null),
  severity: z.enum(SEVERITIES),
  title: text,
  started_at: z.iso.datetime(),
  outcome: z.enum(RUN_OUTCOMES),
  failure: z.enum(RUN_FAILURES).nullable(),
  failure_category: failureCategorySchema.default(null),
  lease_expired: z.boolean(),
  manual_retry_required: z.boolean(),
  brief: briefSchema.extend({ summary: text, rationale: text }).nullable(),
  evidence: evidenceSchema.nullable(),
});
const list = z.object({
  blocker: blockerSchema.default(null),
  more: z.boolean(),
  queued: z.int(),
  ready_queued: z.int().nonnegative().optional(),
  delayed_retries: z.int().nonnegative().default(0),
  manual_retry_required: z.int(),
  active_server_runs: z.int().nonnegative().default(0),
  drafts_awaiting_review: z.int().nonnegative().default(0),
  failure_breakdown: z.array(failureBreakdownItemSchema).default([]),
  items: z.array(runSchema),
});
const result = z.object({ outcome: z.enum(['stale', 'accepted', 'dismissed']) });
const verdictLabels = {
  needs_more_data: 'Undetermined',
  true_positive: 'Confirmed',
  benign: 'Benign',
};
const nextSteps = {
  review_activity: 'Review related activity',
  ask_owner: 'Ask the owner to verify this activity',
  check_deployment: 'Check the deployment history',
  collect_context: 'Collect more context',
};
const messages = {
  stale: 'Case evidence changed. The draft was set aside. Request a fresh review from the case.',
  accepted: 'Verdict and note recorded. The case remains open.',
  dismissed: 'Draft dismissed. The case is unchanged.',
};
const historySchema = z.object({
  account: z.string(),
  waiting: z.boolean(),
  cursors: z.array(z.object({ at: z.iso.datetime(), id: z.guid() })),
});
type View = z.infer<typeof historySchema>;
type Run = z.infer<typeof runSchema>;
type Decision = { id: string; decision: 'accepted' | 'dismissed' };

// Return to the same page and filter after a case visit. Keep the evidence itself
// out of history, and ignore another account's navigation state.
function savedView(account: string): View {
  const entry = z.object({ investigations: z.string() }).safeParse(window.history.state).data;
  if (entry) {
    try {
      const saved = historySchema.safeParse(JSON.parse(entry.investigations)).data;
      if (saved?.account === account) return saved;
    } catch {
      /* Discard partial history from an earlier version. */
    }
  }
  return { account, waiting: false, cursors: [] };
}

function RunHeader({ run: r }: { run: Run }) {
  const latency = formatLatencyMs(r.model_latency_ms);
  const callParts = [
    r.model_call_id ? 'call ' + shortId(r.model_call_id) : null,
    r.model_call_outcome ? modelCallOutcomeLabel(r.model_call_outcome) : null,
    latency,
    r.model_cost_micros !== null ? formatMicros(r.model_cost_micros) : null,
  ].filter(Boolean);
  const showCategoryPill =
    r.failure_category !== null &&
    (r.outcome === 'failed' || (r.lease_expired && r.failure_category === 'lease_expired'));
  return (
    <header className="investigation-heading">
      <h3 id={'investigation-' + r.id}>
        <Link to={'/cases/' + r.case_id}>
          <bdi>{r.title.text.trim() ? <Text value={r.title} /> : 'Open case'}</bdi>
          <ArrowRight aria-hidden="true" size={16} />
        </Link>
      </h3>
      <div className="investigation-run-state">
        <StatusPill tone={r.runner_kind === 'model_provider' ? 'go' : 'neutral'}>
          {r.runner_kind === 'model_provider' ? 'Server AI' : 'Local runner'}
        </StatusPill>
        {showCategoryPill && r.failure_category ? (
          <StatusPill tone={r.outcome === 'failed' ? 'stop' : 'warn'}>
            {failureCategoryLabel(r.failure_category)}
          </StatusPill>
        ) : null}
        {callParts.length > 0 ? (
          <span className="investigation-call-meta">{callParts.join(' \u00b7 ')}</span>
        ) : null}
        <span>
          {r.evidence && r.evidence.severity !== r.severity ? 'Now ' : null}
          <Mark value={r.severity} />
        </span>
        <span data-outcome={r.outcome}>{r.lease_expired ? 'Expired' : label(r.outcome)}</span>
        <span>
          <span className="sr-only">Started </span>
          <RunTime at={r.started_at} />
        </span>
      </div>
    </header>
  );
}

function RunSummary({ run: r }: { run: Run }) {
  const { brief, evidence } = r;
  if (!brief || !evidence) {
    const localValidationMismatch =
      r.outcome === 'failed' &&
      r.failure_category !== null &&
      failureStageForCategory(r.failure_category) === 'local_validation' &&
      r.model_call_outcome === 'succeeded';
    return (
      <p className="investigation-description">
        {r.lease_expired
          ? 'The reservation expired before a draft was saved.'
          : r.outcome === 'running'
            ? 'A draft is in progress. Refresh to check its status.'
            : r.outcome === 'stale'
              ? 'This run is no longer current. Check the case for changes or a newer request.'
              : r.outcome === 'failed'
                ? (r.failure ? label(r.failure) + '. ' : '') + 'No draft was saved.'
                : 'The draft or its evidence is unavailable. Open the case to review it.'}
        {localValidationMismatch ? (
          <> Model call succeeded on the wire; output failed local validation.</>
        ) : null}
        {r.manual_retry_required ? (
          <>
            {' '}
            <strong>Manual retry required.</strong> Open the case, check the connection and choose
            Request investigation.
          </>
        ) : null}
      </p>
    );
  }
  return (
    <>
      <div className="investigation-brief">
        <div>
          <p>
            <bdi>
              <Text value={brief.summary} />
            </bdi>
          </p>
          <p className="investigation-rationale">
            <bdi>
              <Text value={brief.rationale} />
            </bdi>
          </p>
        </div>
        <dl>
          <div>
            <dt>Suggested verdict</dt>
            <dd>{verdictLabels[brief.verdict]}</dd>
          </div>
          <div>
            <dt>Prior verdict</dt>
            <dd>{evidence.context ? label(evidence.context.verdict) : 'Unavailable'}</dd>
          </div>
          <div>
            <dt>Suggested follow-up</dt>
            <dd>{nextSteps[brief.next_step]}</dd>
          </div>
        </dl>
      </div>
      <InvestigationEvidence evidence={evidence} citations={brief.evidence} />
    </>
  );
}

function DiagnosticsPanel({
  blocker,
  readyQueued,
  delayedRetries,
  manualRetryRequired,
  activeServerRuns,
  draftsAwaitingReview,
  failureBreakdown,
}: {
  blocker: z.infer<typeof blockerSchema>;
  readyQueued: number;
  delayedRetries: number;
  manualRetryRequired: number;
  activeServerRuns: number;
  draftsAwaitingReview: number;
  failureBreakdown: readonly FailureBreakdownItem[];
}) {
  const state = blockerDisplay(blocker);
  return (
    <section
      className="investigation-diagnostics"
      aria-label="Server investigator queue and failure diagnostics"
    >
      <div className="investigation-diagnostics-head">
        <div className="investigation-diagnostics-status">
          <StatusPill tone={state.tone} dot>
            {state.label}
          </StatusPill>
          <span className="investigation-description">{state.detail}</span>
        </div>
        <Link to="/models">
          Models &amp; budget <ArrowRight size={16} aria-hidden="true" />
        </Link>
      </div>
      <KpiStrip
        label="Investigation queue breakdown"
        items={[
          {
            term: 'Ready queued',
            value: readyQueued,
            tone: readyQueued > 0 && blocker !== null ? 'warn' : 'neutral',
          },
          {
            term: 'Delayed retries',
            value: delayedRetries,
            tone: delayedRetries > 0 ? 'warn' : 'neutral',
          },
          {
            term: 'Manual retry',
            value: manualRetryRequired,
            tone: manualRetryRequired > 0 ? 'stop' : 'neutral',
          },
          {
            term: 'Active server runs',
            value: activeServerRuns,
            tone: activeServerRuns > 0 ? 'go' : 'neutral',
          },
          {
            term: 'Drafts awaiting review',
            value: draftsAwaitingReview,
            tone: draftsAwaitingReview > 0 ? 'signal' : 'neutral',
          },
        ]}
      />
      {failureBreakdown.length > 0 ? (
        <div className="investigation-breakdown">
          <h3>Recent failure breakdown</h3>
          <ul className="investigation-breakdown-list">
            {failureBreakdown.map((item) => (
              <li
                key={`${item.category}:${item.model_call_outcome ?? 'none'}`}
                className="investigation-breakdown-item"
              >
                <StatusPill tone={failureStageTone(item.stage)}>
                  {failureStageLabel(item.stage)}
                </StatusPill>
                <span className="investigation-breakdown-label">
                  {failureCategoryLabel(item.category)}
                </span>
                {item.model_call_outcome ? (
                  <span className="investigation-call-meta">
                    {modelCallOutcomeLabel(item.model_call_outcome)}
                  </span>
                ) : null}
                <span className="investigation-breakdown-count">{item.count}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </section>
  );
}

export function InvestigationsScreen(): ReactNode {
  const { api, analytics, account } = useApp();
  const [view, setView] = useState(() => savedView(account.id));
  const { waiting, cursors } = view;
  const [busy, setBusy] = useState<Decision | null>(null);
  const [error, setError] = useState<{ id: string; code: string } | null>(null);
  const [message, setMessage] = useState('');
  const status = useRef<HTMLParagraphElement>(null);
  const heading = useRef<HTMLHeadingElement>(null);
  const retry = useRef<HTMLDivElement>(null);
  const before = cursors.at(-1);
  const key = JSON.stringify([waiting, before]);
  const runs = useLoad(async () => {
    const value = await api.call('investigator.list', { waiting, before }, list);
    return { ...value, key, checked: new Date().toISOString() };
  }, key);
  const data = runs.data?.key === key ? runs.data : null;
  const last = data?.items.at(-1);
  const drafts = data?.items.filter((x) => x.outcome === 'draft').length ?? 0;
  const locked = busy !== null || runs.loading;
  useEffect(() => {
    if (message) status.current?.focus();
  }, [message]);
  useEffect(() => {
    if (error) retry.current?.focus();
  }, [error]);
  function choose(next: View) {
    setMessage('');
    setError(null);
    setView(next);
    navigate('/investigations', { replace: true, state: { investigations: JSON.stringify(next) } });
  }
  function page(cursors: View['cursors']) {
    choose({ ...view, cursors });
    heading.current?.focus();
  }
  function refresh() {
    if (error || runs.error) heading.current?.focus();
    setError(null);
    setMessage('');
    runs.reload();
  }
  const decide = async ({ id, decision }: Decision) => {
    if (locked || error) return;
    setBusy({ id, decision });
    setMessage('');
    try {
      const saved = await api.call('investigator.review', { id, decision }, result);
      setMessage(messages[saved.outcome]);
      setError(null);
      runs.reload();
    } catch (e) {
      setError({ id, code: errorCodeOf(e) });
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="investigation-page">
      <ScreenHeader title="Investigations">
        <Button busy={runs.loading} disabled={busy !== null} onClick={refresh}>
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
      </ScreenHeader>
      <p className="investigation-description">
        Any signed-in team member can review a draft. Drafts cannot close cases, start responses or
        apply fixes.
      </p>
      <PersonalUsage />
      {data && !runs.error ? (
        <DiagnosticsPanel
          blocker={data.blocker}
          readyQueued={data.ready_queued ?? Math.max(0, data.queued - data.delayed_retries)}
          delayedRetries={data.delayed_retries}
          manualRetryRequired={data.manual_retry_required}
          activeServerRuns={data.active_server_runs}
          draftsAwaitingReview={data.drafts_awaiting_review}
          failureBreakdown={data.failure_breakdown}
        />
      ) : null}
      <section className="investigation-queue" aria-labelledby="investigation-list">
        <div className="investigation-toolbar">
          <div>
            <h2 tabIndex={-1} id="investigation-list" ref={heading}>
              Recent cases
            </h2>
            {data ? (
              <p>
                {count(data.queued, 'queued case')}
                {data.delayed_retries > 0 ? (
                  <>
                    {' '}
                    ({data.ready_queued ??
                      Math.max(0, data.queued - data.delayed_retries)} ready, {data.delayed_retries}{' '}
                    delayed)
                  </>
                ) : null}
                {data.manual_retry_required > 0 ? (
                  <>
                    {' '}
                    &middot; {count(data.manual_retry_required, 'case')}{' '}
                    {data.manual_retry_required === 1 ? 'needs' : 'need'} manual retry
                  </>
                ) : null}{' '}
                &middot; {count(drafts, 'draft')} on this page
              </p>
            ) : null}
          </div>
          <label>
            <input
              type="checkbox"
              disabled={busy !== null}
              checked={waiting}
              onChange={(e) => choose({ ...view, waiting: e.target.checked, cursors: [] })}
            />
            Awaiting decision only
          </label>
        </div>
        <p className="investigation-notice" tabIndex={-1} role="status" ref={status}>
          {message}
        </p>
        {runs.loading ? (
          <p role="status" className="investigation-description">
            {data ? (
              <>
                Refreshing investigations. Last checked <RunTime at={data.checked} />.
              </>
            ) : (
              'Loading investigations...'
            )}
          </p>
        ) : null}
        {runs.error ? (
          <div className="investigation-empty">
            <h3>Could not load investigations</h3>
            <ErrorNotice
              surface="page"
              code={runs.error}
              capability="investigator.list"
              analytics={analytics}
            />
            <Button onClick={refresh}>Retry</Button>
          </div>
        ) : null}
        {data?.items.length === 0 ? (
          <div className="investigation-empty">
            {cursors.length ? (
              <p>No more runs on this page. Choose Newer runs to go back.</p>
            ) : waiting ? (
              <>
                <p>No drafts need a decision.</p>
                <Button
                  onClick={() => {
                    choose({ ...view, waiting: false });
                    heading.current?.focus();
                  }}
                >
                  Show all runs
                </Button>
              </>
            ) : (
              <>
                <NotePencil size={22} aria-hidden="true" />
                <h3>No investigations yet</h3>
                <p>
                  {data.queued
                    ? 'Queued cases need an enabled server model provider or paired local runner.'
                    : 'New cases enter the queue automatically. You can also request a review from an open case.'}
                </p>
                <Link to="/cases">
                  Open cases <ArrowRight size={16} aria-hidden="true" />
                </Link>
              </>
            )}
          </div>
        ) : null}
        <div className="investigation-results" aria-busy={runs.loading}>
          {data?.items.map((r) => {
            const decision = busy?.id === r.id ? busy.decision : null;
            return (
              <article
                className="investigation-run ph-no-capture"
                key={r.id}
                aria-labelledby={'investigation-' + r.id}
              >
                <RunHeader run={r} />
                <RunSummary run={r} />
                {r.outcome === 'draft' && r.brief && r.evidence ? (
                  <footer className="investigation-actions">
                    {error?.id === r.id ? (
                      <div className="investigation-recovery" tabIndex={-1} ref={retry}>
                        <p>The decision is unconfirmed. Refresh before trying again.</p>
                        <ErrorNotice
                          surface="form"
                          code={error.code}
                          capability="investigator.review"
                          analytics={analytics}
                        />
                        <Button onClick={refresh} disabled={locked}>
                          Refresh runs
                        </Button>
                      </div>
                    ) : (
                      <>
                        <p>
                          Recording adds a note and keeps the case open. Dismissing leaves the case
                          unchanged.
                        </p>
                        <div>
                          <Button
                            busy={decision === 'accepted'}
                            disabled={locked || !!error}
                            onClick={() => void decide({ id: r.id, decision: 'accepted' })}
                          >
                            <Check aria-hidden="true" size={16} />
                            Record verdict
                          </Button>
                          <Button
                            variant="quiet"
                            busy={decision === 'dismissed'}
                            disabled={locked || !!error}
                            onClick={() => void decide({ id: r.id, decision: 'dismissed' })}
                          >
                            Dismiss draft
                          </Button>
                        </div>
                      </>
                    )}
                  </footer>
                ) : null}
              </article>
            );
          })}
        </div>
        {cursors.length > 0 || data?.more ? (
          <div className="investigation-pager">
            <Button disabled={locked || !cursors.length} onClick={() => page(cursors.slice(0, -1))}>
              <ArrowLeft size={16} aria-hidden="true" />
              Newer runs
            </Button>
            <span>Page {cursors.length + 1}</span>
            <Button
              disabled={locked || !data?.more || !last}
              onClick={() => {
                if (last) page([...cursors, { at: last.started_at, id: last.id }]);
              }}
            >
              Older runs
              <ArrowRight size={16} aria-hidden="true" />
            </Button>
          </div>
        ) : null}
      </section>
    </div>
  );
}

export function RequestReview({
  caseId,
  onRequested,
}: {
  caseId: string;
  onRequested: () => void;
}) {
  const { api, analytics } = useApp();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState('');
  const [error, setError] = useState<string | null>(null);
  const request = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    setMessage('');
    try {
      const value = await api.call(
        'investigator.request',
        { case_id: caseId },
        z.object({ queued: z.boolean() })
      );
      setMessage(
        value.queued ? 'Investigation queued.' : 'An investigation is already queued or running.'
      );
      onRequested();
    } catch (e) {
      setError(errorCodeOf(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="investigation-request">
      <p>
        A new request sets aside drafts awaiting review for this case. An enabled server model
        provider or paired local AI runner can send selected case details, linked activity,
        services, actors, timeline entries, human notes and signed conclusions to the configured AI
        provider. Check for private details first. Redaction can miss them.
      </p>
      <div>
        <Button busy={busy} onClick={() => void request()}>
          Request investigation
        </Button>
        <Link to="/investigations">
          Review drafts <ArrowRight size={16} aria-hidden="true" />
        </Link>
      </div>
      <p role="status">{message}</p>
      {error ? (
        <ErrorNotice
          code={error}
          surface="form"
          capability="investigator.request"
          analytics={analytics}
        />
      ) : null}
    </div>
  );
}
