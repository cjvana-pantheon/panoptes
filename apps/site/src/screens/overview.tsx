import { type ReactNode } from 'react';
import {
  ArrowClockwise,
  ArrowRight,
  ArrowUpRight,
  Warning,
  CheckCircle,
  FileArrowUp,
  type Icon,
  Printer,
  ShieldCheck,
  Timer,
  Tray,
  WarningCircle,
} from '@phosphor-icons/react';
import { untrustedTextSchema } from '@panoptes/core/untrusted';
import { z } from 'zod';
import { Trend, SeverityBreakdown, type RangeDays } from './pulse.js';
import { errorSentence } from '../errors.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { navigate, useHistoryState } from '../navigation.js';
import {
  Button,
  Link,
  Mark,
  PrintBriefingHeader,
  ScreenHeader,
  Text,
  printCurrentBriefing,
  useApp,
} from '../ui.js';

const word = untrustedTextSchema;
const day = z.object({ day: z.string(), opened: z.int(), closed: z.int() });
const summary = z.object({
  at: z.iso.datetime(),
  metrics: z.object({
    open: z.int(),
    urgent: z.int(),
    critical: z.int(),
    high: z.int(),
    medium: z.int(),
    low: z.int(),
    info: z.int(),
    late: z.int(),
    mine: z.int(),
    unassigned: z.int(),
    cases: z.int(),
    reports: z.int(),
    workspaces: z.int(),
    repos: z.int(),
    drafts: z.int(),
    approvals: z.int(),
    feeds: z.int(),
    fresh: z.int(),
    events: z.int(),
    alerts: z.int(),
    detectors: z.int(),
    jobs_failed: z.int(),
    latest_at: z.iso.datetime().nullable(),
  }),
  trend: z.array(day),
  tickets: z.array(
    z.object({
      id: z.guid(),
      kind: z.enum(['finding', 'case']),
      title: word,
      repository: word.nullable(),
      workspace: word.nullable(),
      severity: z.string(),
      due_at: z.iso.datetime().nullable(),
      mine: z.boolean(),
      unassigned: z.boolean(),
    })
  ),
  streams: z.array(
    z.object({
      repository: word,
      workspace: word,
      received_at: z.iso.datetime(),
      count: z.int(),
      open: z.int(),
    })
  ),
});
const num = (n: number) => n.toLocaleString();
const panel = 'desk-panel';
const title = 'text-base font-bold tracking-tight';
const link = 'section-link';
function Metric({
  icon: Glyph,
  label,
  value,
  hint,
  action,
  urgent = false,
  urgentCount,
}: {
  icon: Icon;
  label: string;
  value: number;
  hint: string;
  action: () => void;
  urgent?: boolean;
  urgentCount?: number;
}) {
  const signature = urgentCount !== undefined;
  return (
    <button
      type="button"
      className="metric"
      data-urgent={urgent}
      data-signature={signature}
      data-digits={num(value).length > 6 ? 'long' : num(value).length > 4 ? 'medium' : 'short'}
      onClick={action}
    >
      <span className="metric-key">
        <Glyph size={16} aria-hidden="true" />
        {label}
        <ArrowUpRight size={14} className="metric-more" aria-hidden="true" />
      </span>
      <span className="metric-value">{num(value)}</span>
      <span className={signature && urgent ? 'metric-hint' : 'metric-hint sr-only'}>
        {signature && urgent ? <Warning size={15} weight="bold" aria-hidden="true" /> : null}
        <span className="metric-description">{hint}</span>
        {signature && urgent ? (
          <span className="metric-brief" aria-hidden="true">
            {num(urgentCount)} urgent
          </span>
        ) : null}
      </span>
    </button>
  );
}
function Row({ to, count, children }: { to: string; count: string; children: ReactNode }) {
  return (
    <Link
      to={to}
      className="review-item group flex min-h-11 items-center gap-3 border-b border-line py-2 text-sm last:border-0"
    >
      <span className="flex-1 text-muted group-hover:text-ink">{children}</span>
      <span className="text-right font-bold tabular-nums">{count}</span>
      <ArrowRight size={15} className="text-muted group-hover:text-accent" aria-hidden="true" />
    </Link>
  );
}
function Dashboard({
  data,
  range,
  setRange,
  loading,
}: {
  data: z.infer<typeof summary>;
  range: RangeDays;
  setRange: (v: RangeDays) => void;
  loading: boolean;
}) {
  const { metrics: m, tickets, streams, trend, at } = data;
  const queue = (state: Record<string, string>) =>
    navigate('/work', { state: { view: 'queue', ...state } });
  return (
    <>
      {m.reports === 0 ? (
        <section className="desk-panel first-workspace">
          <div className="relative flex max-w-2xl items-start gap-3">
            <span className="grid size-10 shrink-0 place-items-center rounded-xl bg-accent-soft text-accent">
              <FileArrowUp weight="duotone" size={22} />
            </span>
            <div>
              <h2 className={title}>Connect your first workspace</h2>
              <p className="mt-1 text-sm leading-5 text-muted">
                Preview OpenGrep JSON, SARIF, a CycloneDX inventory or an issues file. Choose the
                repository, app or package it belongs to before importing.
              </p>
            </div>
          </div>
          <Link to="/intake" className="primary-action">
            Import a report
            <ArrowRight size={16} />
          </Link>
        </section>
      ) : null}
      <section aria-label="Work summary" className="desk-panel metric-row">
        <Metric
          icon={Tray}
          urgentCount={m.urgent}
          urgent={m.urgent > 0}
          label="Open work"
          value={m.open}
          hint={num(m.urgent) + ' high or critical'}
          action={() => queue({ queue: 'all' })}
        />
        <Metric
          icon={Timer}
          label="Overdue"
          value={m.late}
          urgent={m.late > 0}
          hint="Check deadlines"
          action={() => queue({ queue: 'all', due: 'overdue' })}
        />
        <Metric
          icon={CheckCircle}
          label="Assigned to me"
          value={m.mine}
          hint="Open my queue"
          action={() => queue({ queue: 'mine' })}
        />
        <Metric
          icon={WarningCircle}
          label="Unassigned"
          value={m.unassigned}
          hint="Find an owner"
          action={() => queue({ queue: 'unassigned' })}
        />
      </section>
      <div className="panorama">
        <Trend days={trend} range={range} setRange={setRange} loading={loading} />
        <SeverityBreakdown metrics={m} />
      </div>
      <div className="activity-columns">
        <div className="min-w-0">
          <section className={panel + ' priority-list'}>
            <div className="priority-head">
              <h2>Needs attention</h2>
              <Link to="/work" className={link}>
                My work <ArrowRight size={15} />
              </Link>
            </div>
            {tickets.length ? (
              <>
                <div className="queue-head" aria-hidden="true">
                  <span>Severity</span>
                  <span>Finding or case</span>
                  <span>Deadline</span>
                </div>
                <ul className="divide-y divide-line border-t border-line">
                  {tickets.map((t) => (
                    <li key={t.kind + t.id}>
                      <Link
                        className="priority-item group"
                        to={(t.kind === 'case' ? '/cases/' : '/findings/') + t.id}
                      >
                        <div className="priority-subject ph-no-capture">
                          <p className="line-clamp-2 text-[13px] font-semibold [overflow-wrap:anywhere]">
                            <Text value={t.title} />
                          </p>
                          <p className="priority-meta">
                            <span className="priority-origin">
                              {t.repository && t.workspace ? (
                                <>
                                  <bdi>
                                    <Text value={t.repository} />
                                  </bdi>
                                  <span aria-hidden="true">/</span>
                                  <bdi>
                                    <Text value={t.workspace} />
                                  </bdi>
                                </>
                              ) : t.kind === 'case' ? (
                                'Case'
                              ) : (
                                'Finding'
                              )}
                            </span>
                            <span className="priority-owner">
                              {t.mine ? 'Mine' : t.unassigned ? 'Unassigned' : 'Assigned'}
                            </span>
                          </p>
                        </div>
                        <Mark value={t.severity} />
                        <span
                          className={
                            'priority-date text-right text-xs leading-5 ' +
                            (t.due_at && t.due_at < at ? 'font-semibold text-danger' : 'text-muted')
                          }
                        >
                          {t.due_at ? (
                            <time dateTime={t.due_at} className="block">
                              <span className="block">{t.due_at < at ? 'Overdue' : 'Due'}</span>{' '}
                              <span title={formatTime(t.due_at)}>
                                {new Date(t.due_at).toLocaleString(undefined, {
                                  month: 'short',
                                  day: 'numeric',
                                  hour: 'numeric',
                                  minute: '2-digit',
                                  ...(t.due_at.slice(0, 4) !== at.slice(0, 4)
                                    ? { year: 'numeric' }
                                    : {}),
                                })}
                              </span>
                            </time>
                          ) : (
                            'No deadline'
                          )}
                        </span>
                        <ArrowRight
                          size={15}
                          className="hidden shrink-0 text-muted group-hover:text-accent sm:block"
                          aria-hidden="true"
                        />
                      </Link>
                    </li>
                  ))}
                </ul>
              </>
            ) : (
              <div className="flex flex-col items-center justify-center gap-2 px-5 py-10 text-center">
                <ShieldCheck weight="duotone" className="text-muted" size={32} />
                <p className="text-sm font-semibold">No open findings or cases</p>
                <p className="text-xs text-muted">
                  This reflects the data received by this workspace.
                </p>
              </div>
            )}
          </section>
        </div>
        <div className="overview-secondary min-w-0">
          <section className={panel}>
            <h2 className={title + ' mb-2 flex items-center gap-2.5'}>Incident review</h2>
            <Row to="/alerts" count={num(m.alerts)}>
              New alerts
            </Row>
            <Row to="/cases" count={num(m.cases)}>
              Open cases
            </Row>
            <Row to="/investigations" count={num(m.drafts)}>
              Drafts to review
            </Row>
            <Row to="/response" count={num(m.approvals)}>
              Awaiting approval
            </Row>
          </section>
          <section className={panel}>
            <h2 className={title + ' mb-2 flex items-center gap-2.5'}>Data coverage</h2>
            <Row to="/workspaces" count={num(m.workspaces)}>
              Workspaces in {num(m.repos)} {m.repos === 1 ? 'repository' : 'repositories'}
            </Row>
            <Row to="/providers" count={m.feeds ? m.fresh + ' of ' + m.feeds : 'None set up'}>
              Feeds updated in 15 min
            </Row>
            <Row to="/events" count={num(m.events)}>
              Events in 24 hours
            </Row>
            <Row to="/detections" count={num(m.detectors)}>
              Active rules
            </Row>
            <Row to="/jobs" count={num(m.jobs_failed)}>
              Failed jobs in 24 hours
            </Row>
          </section>
        </div>
      </div>
      {streams.length ? (
        <section className={panel + ' workspace-reports'}>
          <div className="mb-3 report-head">
            <h2 className={title + ' flex items-center gap-2.5'}>Recent workspace reports</h2>
            <Link className={link} to="/intake">
              CI reports <ArrowRight size={15} />
            </Link>
          </div>
          <ul className="divide-y divide-line">
            {streams.map((s) => (
              <li key={JSON.stringify([s.repository.text, s.workspace.text])}>
                <button
                  className="flex w-full flex-wrap items-center gap-2 rounded-lg py-3 text-left text-sm hover:bg-sunken"
                  onClick={() =>
                    navigate('/intake', {
                      state: { repo: s.repository.text, workspace: s.workspace.text },
                    })
                  }
                >
                  <span className="ph-no-capture min-w-0 flex-1 font-semibold [overflow-wrap:anywhere]">
                    <bdi>
                      <Text value={s.repository} />
                    </bdi>{' '}
                    <span className="font-mono text-xs font-normal text-muted">
                      /{' '}
                      <bdi>
                        <Text value={s.workspace} />
                      </bdi>
                    </span>
                  </span>
                  <span className="workspace-figures text-xs text-muted">
                    <span>
                      {num(s.count)} {s.count === 1 ? 'entry' : 'entries'}
                    </span>
                    <span>
                      {num(s.open)} open {s.open === 1 ? 'finding' : 'findings'}
                    </span>
                    <time dateTime={s.received_at} title={formatTime(s.received_at)}>
                      {formatTime(s.received_at)}
                    </time>
                  </span>
                  <ArrowRight size={16} />
                </button>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
    </>
  );
}
export function OverviewScreen() {
  const { api } = useApp();
  const state = useHistoryState();
  const period = z.object({ period: z.enum(['7', '14', '30']) }).safeParse(JSON.parse(state))
    .data?.period;
  const range: RangeDays = period === '30' ? 30 : period === '7' ? 7 : 14;
  function setRange(period: RangeDays) {
    if (period !== range)
      navigate('/overview', { replace: true, state: { period: String(period) } });
  }
  const { data, loading, error, reload } = useLoad(
    () => api.call('overview.get', { days: range }, summary),
    'overview-' + range,
    { keepPreviousData: true }
  );
  return (
    <div className="overview-flow">
      <PrintBriefingHeader
        title="Security trends & overview"
        subtitle={`Workspace posture and activity trends (last ${range} days)`}
        generatedAt={data?.at ?? null}
      />
      <ScreenHeader title="Trends">
        {data ? <span className="last-refresh">Updated {formatTime(data.at)}</span> : null}
        <Button busy={loading} busyLabel="Refreshing..." onClick={reload}>
          <ArrowClockwise size={16} aria-hidden="true" />
          <span className="max-sm:sr-only">Refresh</span>
        </Button>
        <Button
          onClick={() => printCurrentBriefing()}
          title="Print or save executive briefing as PDF"
        >
          <Printer size={16} aria-hidden="true" />
          <span className="max-sm:sr-only">Print briefing</span>
        </Button>
        {data?.metrics.reports ? (
          <Link to="/intake" className="primary-action">
            <FileArrowUp aria-hidden="true" size={16} />
            Import report
          </Link>
        ) : null}
      </ScreenHeader>
      {loading && !data ? (
        <p role="status" className="text-sm text-muted">
          Loading workspace summary...
        </p>
      ) : null}
      {error ? (
        <div role="alert" className="flex flex-wrap items-center gap-3 text-sm text-danger">
          {errorSentence(error)}
          <Button onClick={reload}>Retry</Button>
        </div>
      ) : null}
      {data ? (
        <>
          <Dashboard data={data} range={range} setRange={setRange} loading={loading} />
          <p className="last-updated-inline text-xs text-muted">Updated {formatTime(data.at)}</p>
        </>
      ) : null}
    </div>
  );
}
