// Cases: the filtered list (status, severity, who it is about, how many alerts, assignee, age) and
// a case's page: its alerts with their evidence, the context of the identities it is about, a
// timeline of the related events, open findings on assets those events touch, notes, the status,
// severity and assignee controls, and the analysis queue's state. Every value that came from an
// event or a caller is outside text inside `ph-no-capture`.

import type { CaseFilterKey } from '@panoptes/analytics';
import {
  ArrowLeft,
  ArrowUpRight,
  BellRinging,
  CaretRight,
  UsersThree,
  UserCircle,
} from '@phosphor-icons/react';
import type { Severity } from '@panoptes/core';
import {
  Activity,
  type FormEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useId,
  useState,
} from 'react';
import {
  type CaseDetail,
  caseDetailSchema,
  caseListItemSchema,
  caseNoteSchema,
  caseUpdatedSchema,
  errorCodeOf,
  pageOf,
} from '../api.js';
import { IdentityButton } from '../behaviour.js';
import { SEVERITIES, label } from '../enums.js';
import { formatTime, formatWindow, prettyJson, shortId } from '../format.js';
import { z } from 'zod';
import { StatusPill, formatMicros } from './parity-ui.js';
import {
  blockerDisplay,
  blockerSchema,
  failureCategoryLabel,
  failureCategorySchema,
  formatLatencyMs,
  modelCallOutcomeLabel,
  modelCallOutcomeSchema,
} from './investigation-diagnostics.js';
import { outside } from './workflow-ui.js';
import { accountName, ageOf, identitiesOfKeys, identityOfActor } from '../identity.js';
import {
  IncidentFilters,
  IncidentState,
  QueueInfo,
  RefreshQueue,
  useIncidentFilters,
  returnToQueue,
} from './incident-controls.js';
import {
  expectedOwner,
  inactiveOwnerLabel,
  OwnerConflict,
  useTicketDetail,
} from './ticket-owner.js';
import { useLoad } from '../load.js';
import {
  Button,
  DataCell,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Mark,
  Pager,
  ScreenHeader,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';

import { RequestReview } from './investigations.js';
import { PlaybookPanel } from './playbooks.js';
import { CaseNavigation } from './case-navigation.js';
import { CaseTimeline } from './timeline.js';
import { CaseBehavioralSection } from './behavioral-intelligence-panel.js';

const NOTE_MAX = 20_000;

export function CasesScreen({ caseId }: { caseId: string | null }): ReactNode {
  return caseId === null ? <CaseList /> : <CasePage key={caseId} caseId={caseId} />;
}

function pick<T extends string>(options: readonly T[], value: string): T | '' {
  return options.find((option) => option === value) ?? '';
}

function owner(
  item: Pick<CaseDetail, 'assignee_account_id' | 'assignee_name' | 'owner_inactive'>,
  me: string
) {
  if (item.owner_inactive) return inactiveOwnerLabel;
  if (item.assignee_account_id === null) return 'Unassigned';
  if (item.assignee_account_id === me) return 'You';
  return item.assignee_name ? (
    <bdi>
      <Text value={item.assignee_name} />
    </bdi>
  ) : (
    accountName(item.assignee_account_id, me)
  );
}
function CaseList(): ReactNode {
  const { api, analytics, account } = useApp();
  const filters = useIncidentFilters('cases');
  const {
    value: { status, severity, mine, cursors, q },
    input,
    filtered,
  } = filters;
  const page = useLoad(
    () => api.call('cases.search', input, pageOf(caseListItemSchema)),
    JSON.stringify(input)
  );
  const items = page.loading ? [] : (page.data?.items ?? []);
  const nextCursor = page.data?.next_cursor ?? null;

  useEffect(() => {
    if (!filtered.current || page.loading || page.data === null) return;
    filtered.current = false;
    const keys: CaseFilterKey[] = [];
    if (status !== '') keys.push('status');
    if (severity !== '') keys.push('severity');
    if (mine) keys.push('assignee');
    analytics.track('cases_filtered', {
      filter_keys: keys,
      status: status === '' ? null : status,
      severity: severity === '' ? null : severity,
      result_count: page.data.items.length,
    });
  }, [analytics, filtered, page.data, page.loading, status, severity, mine]);

  return (
    <div className="incident-page">
      <ScreenHeader title="Cases">
        <RefreshQueue busy={page.loading} reload={page.reload} />
      </ScreenHeader>
      <div className="incident-panel">
        <IncidentFilters filters={filters} reload={page.reload} />
        {!page.loading && !page.error && items.length > 0 ? (
          <QueueInfo count={items.length} page={cursors.length + 1} kind="cases" />
        ) : null}
        <TableFrame layout="cases" label="Cases">
          <thead role="rowgroup">
            <tr role="row">
              <th scope="col" className={TH}>
                Case
              </th>
              <th scope="col" className={TH}>
                Severity
              </th>
              <th scope="col" className={TH}>
                Status
              </th>
              <th scope="col" className={TH}>
                Assignee
              </th>
              <th scope="col" className={TH}>
                Latest alert
              </th>
            </tr>
          </thead>
          <tbody role="rowgroup">
            <TableState
              columns={5}
              loading={page.loading}
              error={
                page.error === null ? null : (
                  <ErrorNotice
                    code={page.error}
                    surface="page"
                    capability="cases.search"
                    analytics={analytics}
                  />
                )
              }
              empty={items.length === 0}
              emptyText={
                status === 'open' && severity === '' && !mine && !q && !cursors.length
                  ? 'No open cases. Choose Any status to include closed cases.'
                  : 'No case matches these filters.'
              }
            />
            {page.error === null
              ? items.map((item) => (
                  <tr key={item.id} role="row" data-testid="case-row">
                    <DataCell className="incident-main ph-no-capture">
                      <Link
                        to={'/cases/' + item.id}
                        state={filters.link}
                        className="incident-title"
                      >
                        <Text value={item.title} />
                        <ArrowUpRight size={16} aria-hidden />
                      </Link>
                      <div className="incident-meta">
                        <span>
                          {item.alerts} {item.alerts === 1 ? 'alert' : 'alerts'}
                        </span>
                        {identitiesOfKeys(item.identity_keys).map((identity) => (
                          <IdentityButton
                            key={identity.kind + ':' + identity.id}
                            identity={identity}
                          />
                        ))}
                        {item.network_keys.map((n) => (
                          <bdi key={n} className="font-mono">
                            {n}
                          </bdi>
                        ))}
                      </div>
                    </DataCell>
                    <DataCell label="Severity">
                      <Mark value={item.severity} />
                    </DataCell>
                    <DataCell label="Status">
                      <IncidentState value={item.status} />
                    </DataCell>
                    <DataCell label="Assignee" className="incident-owner ph-no-capture">
                      <span
                        className={
                          item.assignee_account_id && !item.owner_inactive
                            ? 'incident-assigned'
                            : 'incident-vacant'
                        }
                      >
                        <UserCircle
                          size={16}
                          aria-hidden
                          weight={
                            item.assignee_account_id && !item.owner_inactive ? 'fill' : 'regular'
                          }
                        />
                        {owner(item, account.id)}
                      </span>
                    </DataCell>
                    <DataCell label="Latest alert" className="incident-date">
                      <time dateTime={item.last_alert_at}>{formatTime(item.last_alert_at)}</time>
                      <small>Case age &middot; {ageOf(item.opened_at)}</small>
                    </DataCell>
                  </tr>
                ))
              : null}
          </tbody>
        </TableFrame>
        <Pager
          canPrevious={cursors.length > 0}
          canNext={nextCursor !== null}
          busy={page.loading}
          onPrevious={filters.previous}
          onNext={() => {
            if (nextCursor !== null) filters.next(nextCursor);
          }}
        />
      </div>
    </div>
  );
}

function CasePage({ caseId }: { caseId: string }): ReactNode {
  const { api, analytics, account } = useApp();
  const [metaVersion, setMetaVersion] = useState(0);
  const detail = useTicketDetail(caseId, () =>
    api.call('cases.get', { id: caseId }, caseDetailSchema)
  );
  const detailReload = detail.reload;
  const reload = useCallback(() => {
    setMetaVersion((v) => v + 1);
    detailReload();
  }, [detailReload]);
  const back = (
    <Link to="/cases" state={returnToQueue('cases', account.id)} className="case-back">
      <ArrowLeft size={16} aria-hidden />
      Back to cases
    </Link>
  );
  return (
    <div className="case-detail">
      {detail.data ? <CaseNavigation>{back}</CaseNavigation> : back}
      {detail.error !== null ? (
        <div className="case-load-error">
          <ErrorNotice
            code={detail.error}
            surface="page"
            capability="cases.get"
            analytics={analytics}
          />
          <Button onClick={reload}>Retry</Button>
        </div>
      ) : detail.data === null ? (
        <p className="text-sm text-muted" role="status">
          Loading...
        </p>
      ) : null}
      {detail.editor ? (
        <Activity mode={detail.data ? 'visible' : 'hidden'}>
          <CaseBody
            data={detail.editor}
            reload={reload}
            refreshing={detail.loading}
            metaVersion={metaVersion}
          />
        </Activity>
      ) : null}
    </div>
  );
}

function Section({ id, title, children }: { id: string; title: string; children: ReactNode }) {
  return (
    <section aria-labelledby={id} className="case-section">
      <h2 id={id} tabIndex={-1}>
        {id === 'case-alerts' ? <BellRinging size={17} aria-hidden /> : null}
        {id === 'case-about' ? <UsersThree size={17} aria-hidden /> : null}
        {title}
      </h2>
      {children}
    </section>
  );
}

function Fact({ name, children }: { name: string; children: ReactNode }): ReactNode {
  return (
    <div>
      <dt>{name}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function CaseBody({
  data,
  reload,
  refreshing,
  metaVersion,
}: {
  data: CaseDetail;
  reload: () => void;
  refreshing: boolean;
  metaVersion: number;
}): ReactNode {
  const { account } = useApp();
  const identities = identitiesOfKeys(data.identity_keys);
  return (
    <>
      <header className="case-heading">
        <h1 id="case-title" tabIndex={-1} className="ph-no-capture">
          <Text value={data.title} />
        </h1>
        <p>
          Case <code className="ph-no-capture">{data.id}</code>
        </p>
      </header>
      <div className="case-overview">
        <dl className="case-facts">
          <Fact name="Assignee">
            <span className="ph-no-capture" data-testid="case-assignee">
              {owner(data, account.id)}
            </span>
          </Fact>
          <Fact name="Status">
            <span data-testid="case-status">
              <IncidentState value={data.status} />
            </span>
          </Fact>
          <Fact name="Severity">
            <Mark value={data.severity} />
          </Fact>
          <Fact name="Verdict">{label(data.verdict)}</Fact>
          <Fact name="Opened">
            <time dateTime={data.opened_at}>{formatTime(data.opened_at)}</time>
          </Fact>
          <Fact name="Last alert">
            <time dateTime={data.last_alert_at}>{formatTime(data.last_alert_at)}</time>
          </Fact>
        </dl>
        <CaseControls data={data} reload={reload} />
      </div>
      <div className="case-context">
        <Section id="case-alerts" title={`Alerts (${data.alerts.length})`}>
          {data.alerts.length === 0 ? (
            <p className="text-sm text-muted">
              No alerts are linked. Check the timeline for recorded activity.
            </p>
          ) : (
            <ul className="case-alerts ph-no-capture">
              {data.alerts.map((alert) => (
                <li key={alert.id} data-severity={alert.severity}>
                  <div className="case-alert-title">
                    <strong>
                      <Text value={alert.detection_title} />
                    </strong>
                    <Mark value={alert.severity} />
                    <IncidentState value={alert.state} />
                  </div>
                  <code className="incident-key">{alert.detection}</code>
                  {alert.subject_key ? (
                    <p className="ph-no-capture font-mono text-xs text-muted">
                      Subject:{' '}
                      <bdi className="text-ink">
                        <Text value={alert.subject_key} />
                      </bdi>
                    </p>
                  ) : null}
                  {alert.summary === null ? null : (
                    <p className="incident-summary">
                      <Text value={alert.summary} />
                    </p>
                  )}
                  <p className="case-window">
                    {alert.event_count} {alert.event_count === 1 ? 'event' : 'events'} &middot;{' '}
                    {formatWindow(alert.first_event_at, alert.last_event_at)}
                  </p>
                  <details>
                    <summary>
                      <CaretRight aria-hidden size={14} /> Evidence
                    </summary>
                    <pre tabIndex={0} className="ph-no-capture">
                      {prettyJson(alert.evidence.text)}
                    </pre>
                  </details>
                </li>
              ))}
            </ul>
          )}
        </Section>
        <Section id="case-about" title="Who and where">
          <div className="case-subjects ph-no-capture">
            {identities.length === 0 && data.network_keys.length === 0 ? (
              <p className="text-muted">No identity or network is linked to this case.</p>
            ) : null}
            {identities.map((identity) => {
              const context = data.identities.find(
                (item) => item.kind === identity.kind && item.external_id.text === identity.id
              );
              return (
                <div key={`${identity.kind}:${identity.id}`} className="case-subject">
                  <IdentityButton identity={identity} />
                  {context === undefined ? (
                    <p className="text-muted">No profile details are available.</p>
                  ) : (
                    <p className="ph-no-capture text-muted">
                      {[
                        context.display_name?.text,
                        context.role === null ? undefined : `role ${context.role.text}`,
                        context.plan === null ? undefined : `plan ${context.plan.text}`,
                        context.team_admin === true ? 'team admin' : undefined,
                        context.account_created_at === null
                          ? undefined
                          : `joined ${formatTime(context.account_created_at)}`,
                      ]
                        .filter((part) => part !== undefined)
                        .join(' \u00b7 ')}
                    </p>
                  )}
                </div>
              );
            })}
            {data.network_keys.length === 0 ? null : (
              <p>
                Networks <code>{data.network_keys.join(', ')}</code>
              </p>
            )}
          </div>
        </Section>
      </div>
      <PlaybookPanel key={data.id} caseId={data.id} status={data.status} onChange={reload} />
      <Section id="case-findings" title="Open findings on what the events touched">
        {data.findings.length === 0 ? (
          <p className="text-sm text-muted">No open findings on the linked assets.</p>
        ) : (
          <ul className="case-findings ph-no-capture">
            {data.findings.map((finding) => (
              <li key={finding.id}>
                <Mark value={finding.severity} />
                <Link to={`/findings/${finding.id}`} className="ph-no-capture text-accent">
                  <Text value={finding.title} />
                </Link>
                <code>{finding.asset_key}</code>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section id="case-behavior" title="Behavioral intelligence">
        <CaseBehavioralSection
          key={data.id}
          caseId={data.id}
          identityKeys={data.identity_keys}
          networkKeys={data.network_keys}
        />
      </Section>

      <Section id="case-analysis" title="Analysis">
        {data.status === 'open' ? (
          <RequestReview key={data.id} caseId={data.id} onRequested={reload} />
        ) : null}
        <CaseInvestigatorMeta key={data.id} caseId={data.id} revision={metaVersion} />
        <Analysis data={data} />
      </Section>

      <Section id="case-notes" title="Notes">
        <Notes data={data} reload={reload} />
      </Section>

      <CaseTimeline key={data.id} caseId={data.id} source={data} refreshing={refreshing} />

      <Section
        id="case-timeline"
        title={`Timeline (${data.timeline.length} of ${data.timeline_total} events)`}
      >
        <Timeline events={data.timeline} />
      </Section>
    </>
  );
}

/** How many timeline rows the case page shows before it is asked for the rest. */
const TIMELINE_SHOWN = 50;

function Timeline({ events }: { events: CaseDetail['timeline'] }): ReactNode {
  const [all, setAll] = useState(false);
  const shown = all ? events : events.slice(0, TIMELINE_SHOWN);
  return (
    <div className="flex flex-col gap-2">
      <EventTable events={shown} label="Timeline" />
      {events.length > shown.length ? (
        <div>
          <Button onClick={() => setAll(true)}>Show all {events.length} events</Button>
        </div>
      ) : null}
    </div>
  );
}

const invStatusSchema = z.object({
  enabled: z.boolean(),
  key_present: z.boolean(),
  profile_held: z.boolean(),
  provider_over_cap: z.boolean(),
  ready: z.boolean(),
  blocker: blockerSchema.default(null),
  unavailable_reason: blockerSchema.default(null),
  router: z.enum(['auto', 'pinned']),
  queued: z.int(),
  ready_queued: z.int().nonnegative().optional(),
  delayed_retries: z.int().nonnegative().default(0),
  manual_retry_required: z.int().nonnegative().default(0),
  running_server_runs: z.int(),
  active_server_runs: z.int().nonnegative().optional(),
  drafts_awaiting_review: z.int(),
});

const caseDraftListSchema = z.object({
  items: z.array(
    z.object({
      id: z.guid(),
      case_id: z.guid(),
      runner_kind: z.enum(['codex', 'model_provider']).default('codex'),
      model_call_id: z.guid().nullable().default(null),
      model_call_outcome: modelCallOutcomeSchema.default(null),
      model_latency_ms: z.int().nonnegative().nullable().default(null),
      model_cost_micros: z.int().nonnegative().nullable().default(null),
      started_at: z.string(),
      outcome: z.string(),
      failure_category: failureCategorySchema.default(null),
      lease_expired: z.boolean().default(false),
      brief: z.object({ summary: outside, verdict: z.string() }).nullable(),
    })
  ),
});

function CaseInvestigatorMeta({
  caseId,
  revision,
}: {
  caseId: string;
  revision: number;
}): ReactNode {
  const { api } = useApp();
  const state = useLoad(
    async () => {
      const [status, list] = await Promise.all([
        api.call('investigator.status', {}, invStatusSchema).catch(() => null),
        api
          .call('investigator.list', { case_id: caseId, waiting: false }, caseDraftListSchema)
          .catch(() => null),
      ]);
      return {
        status,
        runs: list ? list.items.filter((item) => item.case_id === caseId) : [],
      };
    },
    `${caseId}:${revision}`,
    { keepPreviousData: true }
  );

  if (!state.data || (!state.data.status && state.data.runs.length === 0)) return null;
  const { status, runs } = state.data;
  const activeBlocker = status ? (status.blocker ?? status.unavailable_reason) : null;
  const statusDisplay = status ? blockerDisplay(activeBlocker) : null;
  const readyCount = status
    ? (status.ready_queued ?? Math.max(0, status.queued - status.delayed_retries))
    : 0;
  const activeCount = status ? (status.active_server_runs ?? status.running_server_runs) : 0;

  return (
    <div className="flex flex-col gap-2 rounded-[var(--radius-control)] border border-line bg-surface p-3 text-xs">
      {status && statusDisplay ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2">
            <StatusPill tone={statusDisplay.tone} dot>
              Server investigator: {statusDisplay.shortLabel}
            </StatusPill>
            <span className="font-mono text-muted">
              router {status.router} &middot; {readyCount} ready
              {status.delayed_retries > 0 ? <> &middot; {status.delayed_retries} delayed</> : null}
              {status.manual_retry_required > 0 ? (
                <> &middot; {status.manual_retry_required} need retry</>
              ) : null}{' '}
              &middot; {activeCount} running
            </span>
          </div>
          <Link to="/models" className="text-accent hover:underline">
            Models &amp; budget
          </Link>
        </div>
      ) : null}
      {runs.length > 0 ? (
        <ul className="ph-no-capture divide-y divide-line">
          {runs.map((run) => {
            const latency = formatLatencyMs(run.model_latency_ms);
            const callMeta = [
              run.model_call_id ? 'call ' + shortId(run.model_call_id) : null,
              run.model_call_outcome ? modelCallOutcomeLabel(run.model_call_outcome) : null,
              latency,
              run.model_cost_micros !== null ? formatMicros(run.model_cost_micros) : null,
            ].filter(Boolean);
            const showCategory =
              run.failure_category !== null &&
              (run.outcome === 'failed' ||
                (run.lease_expired && run.failure_category === 'lease_expired'));
            return (
              <li key={run.id} className="flex flex-col gap-1 py-2 first:pt-1 last:pb-0">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusPill tone={run.runner_kind === 'model_provider' ? 'go' : 'neutral'}>
                    {run.runner_kind === 'model_provider' ? 'Server AI' : 'Local runner'}
                  </StatusPill>
                  <span className="text-muted">{label(run.outcome)}</span>
                  {showCategory && run.failure_category ? (
                    <StatusPill tone={run.outcome === 'failed' ? 'stop' : 'warn'}>
                      {failureCategoryLabel(run.failure_category)}
                    </StatusPill>
                  ) : null}
                  {callMeta.length > 0 ? (
                    <span className="font-mono text-muted">{callMeta.join(' \u00b7 ')}</span>
                  ) : null}
                  <span className="text-muted">{formatTime(run.started_at)}</span>
                </div>
                {run.brief ? (
                  <p className="text-ink">
                    <Text value={run.brief.summary} />
                  </p>
                ) : null}
              </li>
            );
          })}
        </ul>
      ) : null}
    </div>
  );
}

function Analysis({ data }: { data: CaseDetail }): ReactNode {
  if (data.analysis.length === 0) {
    return <p className="text-sm text-muted">No analysis has been requested for this case.</p>;
  }
  return (
    <ul className="flex flex-col gap-2 text-sm">
      {data.analysis.map((item) => {
        let state: ReactNode;
        if (item.state === 'done') {
          state = (
            <>
              <span>
                Completed {formatTime(item.completed_at)}, verdict{' '}
                {item.verdict === null ? 'none' : label(item.verdict)}.
              </span>
              {item.conclusion === null ? null : (
                <p className="ph-no-capture whitespace-pre-wrap [overflow-wrap:anywhere]">
                  <Text value={item.conclusion} />
                </p>
              )}
            </>
          );
        } else if (data.status !== 'open') {
          state = <span>This case is closed. No new investigation will start.</span>;
        } else if (item.state === 'claimed' && item.queue_status === null) {
          state = (
            <span>
              Claimed by <span className="ph-no-capture font-mono text-xs">{item.claimed_by}</span>{' '}
              until {formatTime(item.lease_expires_at)}.
            </span>
          );
        } else {
          state = (
            <>
              {item.state === 'claimed' ? (
                <span>The last reservation expired.</span>
              ) : item.last_failure ? (
                <span>Last attempt failed ({item.last_failure}).</span>
              ) : null}
              {item.queue_status === 'manual_retry_required' ? (
                <span>
                  <strong>Manual retry required.</strong> Three attempts ended without a draft.
                  Check the connection, then choose Request investigation.
                </span>
              ) : item.queue_status === 'delayed' ? (
                <span>Queued for another attempt after a five-minute delay.</span>
              ) : (
                <span>Waiting for an analysis session.</span>
              )}
            </>
          );
        }
        return (
          <li
            key={item.id}
            data-testid="analysis-state"
            className="flex flex-col gap-1 rounded-[var(--radius-control)] border border-line bg-surface p-3"
          >
            {state}
          </li>
        );
      })}
    </ul>
  );
}

function CaseControls({ data, reload }: { data: CaseDetail; reload: () => void }): ReactNode {
  const { api, analytics, account } = useApp();
  const id = useId();
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  // A refresh may bring another reviewer's change. Only an unsaved choice takes precedence.
  const [selection, setSelection] = useState<Severity | null>(null);
  const severity = selection ?? data.severity;
  useEffect(() => {
    if (selection === data.severity) setSelection(null);
  }, [selection, data.severity]);
  const update = async (what: string, change: object, said: string): Promise<void> => {
    if (busy !== null) return;
    setBusy(what);
    setError(null);
    setDone(null);
    try {
      const guard =
        what === 'assignee'
          ? { expected_owner: expectedOwner(data.assignee_account_id, data.owner_inactive) }
          : {};
      await api.call('cases.update', { id: data.id, ...change, ...guard }, caseUpdatedSchema);
      setDone(said);
      reload();
    } catch (caught) {
      setError(errorCodeOf(caught));
    } finally {
      setBusy(null);
    }
  };
  return (
    <section aria-label="Change the case" className="case-changes">
      <div className="case-actions">
        {data.assignee_account_id === account.id && !data.owner_inactive ? (
          <Button
            disabled={busy !== null || error === 'conflict'}
            busy={busy === 'assignee'}
            busyLabel="Saving..."
            onClick={() =>
              void update('assignee', { assignee_account_id: null }, 'Case unassigned.')
            }
          >
            Unassign me
          </Button>
        ) : (
          <Button
            disabled={busy !== null || error === 'conflict'}
            busy={busy === 'assignee'}
            busyLabel="Saving..."
            onClick={() =>
              void update('assignee', { assignee_account_id: account.id }, 'Assigned to you.')
            }
          >
            Assign to me
          </Button>
        )}

        <div className="case-severity">
          <Field label="Severity" htmlFor={`${id}-severity`}>
            <select
              id={`${id}-severity`}
              className={INPUT}
              disabled={busy !== null}
              value={severity}
              onChange={(event) => {
                const next = pick(SEVERITIES, event.target.value);
                if (next !== '') {
                  setSelection(next);
                  setDone(null);
                }
              }}
            >
              {SEVERITIES.map((value) => (
                <option key={value} value={value}>
                  {label(value)}
                </option>
              ))}
            </select>
          </Field>
          <Button
            disabled={busy !== null || severity === data.severity}
            busy={busy === 'severity'}
            busyLabel="Saving..."
            onClick={() => void update('severity', { severity }, 'Severity saved.')}
          >
            Save severity
          </Button>
        </div>
        <div className="case-status">
          <p id={id + '-effect'}>
            {data.status === 'open'
              ? 'Closing this case also closes its alerts.'
              : 'Reopening this case leaves its earlier alerts closed.'}
          </p>
          {data.status === 'open' ? (
            <Button
              disabled={busy !== null}
              aria-describedby={id + '-effect'}
              busy={busy === 'status'}
              busyLabel="Closing..."
              onClick={() => void update('status', { status: 'closed' }, 'Case closed.')}
            >
              Close case
            </Button>
          ) : (
            <Button
              disabled={busy !== null}
              aria-describedby={id + '-effect'}
              busy={busy === 'status'}
              busyLabel="Reopening..."
              onClick={() => void update('status', { status: 'open' }, 'Case reopened.')}
            >
              Reopen case
            </Button>
          )}
        </div>
      </div>
      {error === 'conflict' ? (
        <OwnerConflict
          refresh={() => {
            setError(null);
            reload();
          }}
        />
      ) : error === null ? null : (
        <ErrorNotice code={error} surface="form" capability="cases.update" analytics={analytics} />
      )}
      {done === null ? null : (
        <p role="status" className="text-sm text-muted">
          {done}
        </p>
      )}
    </section>
  );
}

function Notes({ data, reload }: { data: CaseDetail; reload: () => void }): ReactNode {
  const { api, analytics } = useApp();
  const id = useId();
  const [body, setBody] = useState('');
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const valid = body.trim() !== '' && body.length <= NOTE_MAX;
  const submit = async (event: FormEvent): Promise<void> => {
    event.preventDefault();
    if (!valid || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.call('cases.add_note', { id: data.id, body }, caseNoteSchema);
      setBody('');
      setSaved(true);
      reload();
    } catch (caught) {
      setError(errorCodeOf(caught));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="flex flex-col gap-3">
      {data.notes.length === 0 ? (
        <p className="text-sm text-muted">No notes yet.</p>
      ) : (
        <ul aria-label="Notes" className="case-notes">
          {data.notes.map((note) => (
            <li key={note.id}>
              <p className="text-xs text-muted">
                {label(note.author_kind)}, {formatTime(note.created_at)}
              </p>
              <p className="ph-no-capture whitespace-pre-wrap text-sm [overflow-wrap:anywhere]">
                <Text value={note.body} />
              </p>
            </li>
          ))}
        </ul>
      )}
      <form onSubmit={(event) => void submit(event)} className="flex flex-col gap-2">
        <Field label="New note" htmlFor={`${id}-note`}>
          <textarea
            id={`${id}-note`}
            className={`${INPUT} ph-no-capture min-h-20 py-2`}
            aria-describedby={`${id}-limit`}
            readOnly={busy}
            value={body}
            maxLength={NOTE_MAX}
            onChange={(event) => {
              setBody(event.target.value);
              setSaved(false);
              setError(null);
            }}
          />
        </Field>
        <div className="case-note-actions">
          <p id={`${id}-limit`}>
            {body.length > 0 && !body.trim()
              ? 'Enter text to add a note.'
              : `${body.length.toLocaleString()} / ${NOTE_MAX.toLocaleString()} characters`}
          </p>
          {saved ? <p role="status">Note added.</p> : null}
          <Button type="submit" disabled={!valid} busy={busy} busyLabel="Adding...">
            Add note
          </Button>
        </div>
        {error === null ? null : (
          <ErrorNotice
            code={error}
            surface="form"
            capability="cases.add_note"
            analytics={analytics}
          />
        )}
      </form>
    </div>
  );
}

/** Events as a table: time, action, outcome, actor, target and where from. */
export function EventTable({
  events,
  label: name,
  loading = false,
  error = null,
  emptyText = 'No event.',
}: {
  events: CaseDetail['timeline'];
  label: string;
  loading?: boolean;
  error?: ReactNode;
  emptyText?: string;
}): ReactNode {
  return (
    <TableFrame layout="activity" label={name}>
      <thead role="rowgroup">
        <tr role="row">
          <th scope="col" className={TH}>
            Time
          </th>
          <th scope="col" className={TH}>
            Action
          </th>
          <th scope="col" className={TH}>
            Outcome
          </th>
          <th scope="col" className={TH}>
            Actor
          </th>
          <th scope="col" className={TH}>
            Target
          </th>
          <th scope="col" className={TH}>
            From
          </th>
          <th scope="col" className={TH}>
            Source
          </th>
        </tr>
      </thead>
      <tbody role="rowgroup">
        <TableState
          columns={7}
          loading={loading}
          error={error}
          empty={events.length === 0}
          emptyText={emptyText}
        />
        {error === null
          ? events.map((event) => {
              const identity = identityOfActor(event.actor_kind, event.actor_id);
              return (
                <tr role="row" key={event.id}>
                  <DataCell label="Time" className={`${TD} whitespace-nowrap`}>
                    {formatTime(event.at)}
                  </DataCell>
                  <DataCell label="Action" className={`${TD} whitespace-nowrap font-mono text-xs`}>
                    {event.action}
                  </DataCell>
                  <DataCell label="Outcome" className={`${TD} whitespace-nowrap`}>
                    <span className="event-outcome" data-outcome={event.outcome}>
                      {label(event.outcome)}
                    </span>
                  </DataCell>
                  <DataCell label="Actor" className={`${TD} min-w-72 text-xs`}>
                    {identity === null ? (
                      <span className="text-muted">{label(event.actor_kind)}</span>
                    ) : (
                      <IdentityButton identity={identity} />
                    )}
                  </DataCell>
                  <DataCell
                    label="Target"
                    className={`${TD} ph-no-capture min-w-48 max-w-80 text-xs [overflow-wrap:anywhere]`}
                  >
                    {event.target_kind ?? (event.target_id === null ? 'None' : '')}
                    {event.target_id === null ? null : (
                      <>
                        {' '}
                        <Text value={event.target_id} />
                      </>
                    )}
                  </DataCell>
                  <DataCell
                    label="From"
                    className={`${TD} ph-no-capture whitespace-nowrap font-mono text-xs`}
                  >
                    {event.ip ?? (event.country === null && event.asn === null ? 'None' : '')}
                    {event.country === null ? '' : ` ${event.country}`}
                    {event.asn === null ? '' : ` AS${event.asn}`}
                  </DataCell>
                  <DataCell label="Source" className={`${TD} whitespace-nowrap font-mono text-xs`}>
                    {event.source}
                  </DataCell>
                </tr>
              );
            })
          : null}
      </tbody>
    </TableFrame>
  );
}
