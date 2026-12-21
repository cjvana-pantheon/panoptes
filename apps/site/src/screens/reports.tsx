// One read powers the page, the print version and the downloads. Changing the period replaces
// the current history entry so Back from a finding restores the same comparison.
import {
  REPORT_CLOSURE_NOTE,
  REPORT_DISCLAIMER,
  REPORT_HISTORY_NOTE,
  reportCases,
  reportDecisions,
  reportPercentage,
} from '@panoptes/core/reports';
import { type ReactNode, useState } from 'react';
import { z } from 'zod';
import { label } from '../enums.js';
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { navigate, useHistoryState } from '../navigation.js';
import {
  Button,
  ErrorNotice,
  INPUT,
  Link,
  Mark,
  ScreenHeader,
  TD,
  TH,
  TableFrame,
  Text,
  useApp,
} from '../ui.js';
import { KpiStrip, StatusPill, type Tone } from './parity-ui.js';
import {
  type ExecutivePostureReport,
  buildPostureJsonExport,
  executivePostureClientSchema,
  frameworkLabel,
} from './remediation-brief-api.js';
import './reports.css';

const schema = executivePostureClientSchema;
type Report = ExecutivePostureReport;
const periods = ['7', '30', '90', '180', '365'] as const;
const period = z.object({ days: z.enum(periods) });

function download(report: Report): void {
  const file = new Blob([report.markdown.text], { type: 'text/markdown;charset=utf-8' });
  const url = URL.createObjectURL(file);
  try {
    const link = document.createElement('a');
    link.href = url;
    link.download = `operations-${report.until.slice(0, 10)}-${report.days}d.md`;
    link.click();
  } finally {
    // Give the browser time to begin the download before releasing its backing object.
    window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }
}

function downloadJson(report: Report): void {
  const { filename, content } = buildPostureJsonExport(report);
  const file = new Blob([content], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(file);
  try {
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    link.click();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 60_000);
  }
}

function driftTone(status: 'ok' | 'drifted' | 'not_run' | 'error'): Tone {
  if (status === 'ok') return 'go';
  if (status === 'drifted' || status === 'error') return 'stop';
  return 'neutral';
}

function liveStateTone(state: 'confirmed' | 'absent' | 'contradicted' | 'not_checked'): Tone {
  if (state === 'confirmed') return 'stop';
  if (state === 'contradicted' || state === 'absent') return 'go';
  return 'neutral';
}

function Section({
  title,
  note,
  children,
}: {
  title: string;
  note?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section aria-label={title} className="min-w-0 space-y-2">
      <h2 className="text-base font-semibold">{title}</h2>
      {note ? <p className="text-sm text-muted">{note}</p> : null}
      {children}
    </section>
  );
}

function Table({
  name,
  columns,
  rows,
  empty,
}: {
  name: string;
  columns: string[];
  rows: ReactNode[][];
  empty: string;
}) {
  if (!rows.length) return <p className="border-t border-line py-2 text-sm text-muted">{empty}</p>;
  return (
    <TableFrame label={name}>
      <thead>
        <tr>
          {columns.map((col) => (
            <th className={TH} scope="col" key={col}>
              {col}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((row, i) => (
          <tr key={i}>
            {row.map((cell, j) => (
              <td key={j} className={TD}>
                {cell}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </TableFrame>
  );
}

function Totals({ r }: { r: Report }) {
  const measured = r.resolution.reduce((n, row) => n + row.targeted, 0);
  const onTime = r.resolution.reduce((n, row) => n + row.on_time, 0);
  const items = [
    { label: 'Open findings', value: r.open, detail: `${r.overdue} overdue`, late: r.overdue > 0 },
    {
      label: 'Open cases',
      value: r.cases.active,
      detail: `${r.cases.overdue} overdue`,
      late: r.cases.overdue > 0,
    },
    {
      label: 'Fixed',
      value: r.total.fixed,
      detail: `${r.previous.fixed} in prior ${r.days} days`,
      late: false,
    },
    {
      label: 'Fixed on time',
      value: measured === 0 ? 'N/A' : `${Math.round((onTime * 100) / measured)}%`,
      detail: `${onTime} of ${measured} with a target`,
      late: false,
    },
  ];
  return (
    <dl className="grid grid-cols-2 rounded-[var(--radius-control)] border border-line bg-surface md:grid-cols-4">
      {items.map((item) => (
        <div
          key={item.label}
          className="border-line px-4 py-3 even:border-l md:border-l md:first:border-l-0"
        >
          <dt className="text-xs font-semibold text-muted">{item.label}</dt>
          <dd className="mt-1 text-2xl font-semibold">{item.value}</dd>
          <dd className={item.late ? 'text-xs font-semibold text-danger' : 'text-xs text-muted'}>
            {item.detail}
          </dd>
        </div>
      ))}
    </dl>
  );
}

const metrics = ['Opened', 'Reopened', 'Fixed', 'Accepted', 'False positives', 'Retired'];
function counts(row: Report['total']) {
  return [row.opened, row.reopened, row.fixed, row.accepted_risk, row.false_positive, row.retired];
}

// A labelled comparison stays legible without color or backgrounds when printed.
function Comparison({ r }: { r: Report }) {
  const current = counts(r.total);
  const previous = counts(r.previous);
  const max = Math.max(1, ...current, ...previous);
  return (
    <Section
      title="Finding changes"
      note={`Last ${r.days} days compared with the preceding ${r.days} days.`}
    >
      <TableFrame label="Finding changes">
        <thead>
          <tr>
            {['Change', 'Selected', 'Previous', 'Difference'].map((col) => (
              <th scope="col" className={TH} key={col}>
                {col}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {metrics.map((metric, i) => {
            const now = current[i] ?? 0;
            const before = previous[i] ?? 0;
            const delta = now - before;
            return (
              <tr key={metric}>
                <th scope="row" className={TD + ' font-medium'}>
                  {metric}
                </th>
                {[now, before].map((n, j) => (
                  <td className={TD} key={j}>
                    <div className="flex items-center gap-2">
                      <span className="min-w-5">{n}</span>
                      <svg
                        className="hidden h-2 w-16 sm:block"
                        aria-hidden="true"
                        viewBox="0 0 100 10"
                        preserveAspectRatio="none"
                      >
                        <rect
                          width={(n * 100) / max}
                          height="10"
                          rx="2"
                          className={j === 0 ? 'fill-accent' : 'fill-muted'}
                        />
                      </svg>
                    </div>
                  </td>
                ))}
                <td className={TD}>{delta > 0 ? '+' + String(delta) : delta}</td>
              </tr>
            );
          })}
        </tbody>
      </TableFrame>
      {r.reconstructed ? <p className="text-xs text-muted">{REPORT_HISTORY_NOTE}</p> : null}
    </Section>
  );
}

type Finding = Report['risks'][number];
function finding(row: Finding) {
  return (
    <Link
      to={`/findings/${row.id}`}
      className="ph-no-capture block min-w-32 font-medium text-accent underline-offset-2 [overflow-wrap:anywhere] hover:underline"
    >
      <bdi>
        <Text value={row.title} />
      </bdi>
    </Link>
  );
}

function Worklist({
  title,
  items,
  n,
  empty,
}: {
  title: string;
  items: Finding[];
  n: number;
  empty: string;
}) {
  return (
    <Section
      title={title}
      note={items.length ? `Showing ${items.length} of ${n}. Open a finding for details.` : null}
    >
      <Table
        name={title}
        columns={['Finding', 'Severity', 'Due']}
        empty={empty}
        rows={items.map((row) => [
          <>
            {finding(row)}
            <span className="text-xs text-muted">{label(row.source)}</span>
          </>,
          <Mark value={row.severity} />,
          formatTime(row.due_at) || 'No target',
        ])}
      />
    </Section>
  );
}

function ExecutiveDigest({ r }: { r: Report }) {
  const kev = r.kev_exposure;
  const ap = r.attack_paths_summary;
  const cd = r.ciem_dspm_summary;
  const drift = r.hosted_and_desktop_drift;
  const tel = r.live_telemetry_health;

  return (
    <>
      <Section
        title="KEV & SLA"
        note="Active open findings flagged in CISA KEV and current backlog age buckets across all active findings and Critical/High exposure."
      >
        <KpiStrip
          label="KEV and Critical/High summary"
          items={[
            {
              term: 'Open KEV',
              value: kev.open_kev_findings,
              tone: kev.open_kev_findings > 0 ? 'stop' : 'go',
            },
            {
              term: 'Open Critical',
              value: kev.open_critical,
              tone: kev.open_critical > 0 ? 'stop' : 'go',
            },
            {
              term: 'Open High',
              value: kev.open_high,
              tone: kev.open_high > 0 ? 'warn' : 'go',
            },
            {
              term: 'Critical/High overdue',
              value: kev.open_critical_high_overdue,
              tone: kev.open_critical_high_overdue > 0 ? 'stop' : 'go',
            },
          ]}
        />
        <Table
          name="SLA age buckets"
          columns={['Age bucket', 'All open findings', 'Critical & High open']}
          empty="No active findings."
          rows={[
            ['<= 7d', kev.sla_age_buckets.le_7d, kev.critical_high_age_buckets.le_7d],
            ['8-30d', kev.sla_age_buckets.d8_to_30d, kev.critical_high_age_buckets.d8_to_30d],
            ['> 30d', kev.sla_age_buckets.gt_30d, kev.critical_high_age_buckets.gt_30d],
          ]}
        />
      </Section>

      <Section
        title="Attack paths"
        note={`Open chains: ${ap.open_total} (critical ${ap.open_by_severity.critical}, high ${ap.open_by_severity.high}, medium ${ap.open_by_severity.medium}, low ${ap.open_by_severity.low}, info ${ap.open_by_severity.info}). Live confirmed: ${ap.live_confirmed_total}. Showing up to 5 highest-priority open chains.`}
      >
        <KpiStrip
          label="Attack paths summary"
          items={[
            {
              term: 'Open chains',
              value: ap.open_total,
              tone: ap.open_total > 0 ? 'warn' : 'go',
            },
            {
              term: 'Live confirmed',
              value: ap.live_confirmed_total,
              tone: ap.live_confirmed_total > 0 ? 'stop' : 'go',
            },
            {
              term: 'Critical open',
              value: ap.open_by_severity.critical,
              tone: ap.open_by_severity.critical > 0 ? 'stop' : 'neutral',
            },
            {
              term: 'High open',
              value: ap.open_by_severity.high,
              tone: ap.open_by_severity.high > 0 ? 'warn' : 'neutral',
            },
          ]}
        />
        <Table
          name="Top open attack paths"
          columns={['Chain', 'Severity', 'Live state', 'Score', 'Scope', 'Entry -> Target']}
          empty="No open attack paths."
          rows={ap.top_chains.map((chain) => [
            <bdi className="ph-no-capture block min-w-36 [overflow-wrap:anywhere]">
              <Text value={chain.title} />
            </bdi>,
            <Mark value={chain.severity} />,
            <StatusPill tone={liveStateTone(chain.live_state)}>
              {chain.live_state.replaceAll('_', ' ')}
            </StatusPill>,
            chain.score.toFixed(1),
            <span className="ph-no-capture font-mono text-xs">
              {chain.repo ? `${chain.repo}@${chain.branch}` : 'Unscoped'}
            </span>,
            <span className="ph-no-capture block min-w-44 text-xs [overflow-wrap:anywhere]">
              <bdi>
                <Text value={chain.entry_label} />
              </bdi>{' '}
              -&gt;{' '}
              <bdi>
                <Text value={chain.target_label} />
              </bdi>
            </span>,
          ])}
        />
      </Section>

      <Section
        title="CIEM & DSPM"
        note={`Overly permissive identity/access paths and sensitive data exposure. Latest CIEM snapshot: ${formatTime(cd.ciem_latest_snapshot_at) || 'None'}.`}
      >
        <KpiStrip
          label="CIEM and DSPM summary"
          items={[
            {
              term: 'CIEM overly permissive',
              value: `${cd.ciem_overly_permissive} / ${cd.ciem_total_entries}`,
              tone: cd.ciem_overly_permissive > 0 ? 'warn' : 'go',
            },
            {
              term: 'CIEM high-risk',
              value: cd.ciem_high_risk_overly_permissive,
              tone: cd.ciem_high_risk_overly_permissive > 0 ? 'stop' : 'go',
            },
            {
              term: 'DSPM public exposed',
              value: cd.dspm_public_exposed,
              tone: cd.dspm_public_exposed > 0 ? 'warn' : 'go',
            },
            {
              term: 'DSPM unencrypted',
              value: cd.dspm_unencrypted,
              tone: cd.dspm_unencrypted > 0 ? 'stop' : 'go',
            },
            {
              term: 'DSPM sensitive at risk',
              value: `${cd.dspm_sensitive_exposed_or_unencrypted} / ${cd.dspm_total_classifications}`,
              tone: cd.dspm_sensitive_exposed_or_unencrypted > 0 ? 'stop' : 'go',
            },
          ]}
        />
      </Section>

      <Section
        title="Hosted & desktop drift"
        note={`Hosted baselines (${drift.hosted.total_enabled} enabled, last checked ${formatTime(drift.hosted.last_checked_at) || 'None'}) and desktop release feed integrity (${drift.desktop.total_enabled} enabled).`}
      >
        <KpiStrip
          label="Hosted and desktop drift summary"
          items={[
            {
              term: 'Hosted OK',
              value: drift.hosted.ok,
              tone: drift.hosted.ok > 0 ? 'go' : 'neutral',
            },
            {
              term: 'Hosted drifted',
              value: drift.hosted.drifted,
              tone: drift.hosted.drifted > 0 ? 'stop' : 'go',
            },
            {
              term: 'Hosted not run',
              value: drift.hosted.not_run + drift.hosted.error,
              tone: drift.hosted.error > 0 ? 'stop' : drift.hosted.not_run > 0 ? 'warn' : 'neutral',
            },
            {
              term: 'Desktop OK',
              value: drift.desktop.ok,
              tone: drift.desktop.ok > 0 ? 'go' : 'neutral',
            },
            {
              term: 'Desktop drifted',
              value: drift.desktop.drifted,
              tone: drift.desktop.drifted > 0 ? 'stop' : 'go',
            },
          ]}
        />
        <Table
          name="Desktop release feeds"
          columns={[
            'Desktop app',
            'Repository',
            'Enabled',
            'Live version',
            'Status',
            'Last checked',
          ]}
          empty="No desktop release feeds configured."
          rows={drift.desktop.feeds.map((feed) => [
            <span className="font-mono text-xs">{feed.app_key}</span>,
            <span className="ph-no-capture font-mono text-xs">{feed.repo_name}</span>,
            feed.enabled ? 'Yes' : 'No',
            feed.last_version === null ? (
              'None'
            ) : (
              <span className="ph-no-capture font-mono text-xs">
                <Text value={feed.last_version} />
              </span>
            ),
            <StatusPill tone={driftTone(feed.last_status)}>
              {feed.last_status.replaceAll('_', ' ')}
            </StatusPill>,
            formatTime(feed.last_checked_at) || 'None',
          ])}
        />
      </Section>

      <Section
        title="Framework readiness"
        note={
          <>
            {r.framework_readiness.note}{' '}
            <Link
              to="/controls"
              className="report-actions font-semibold text-accent underline-offset-2 hover:underline"
            >
              View framework mappings
            </Link>
          </>
        }
      >
        <Table
          name="Framework readiness"
          columns={[
            'Framework',
            'Controls',
            'Passing',
            'Failing',
            'Unverified',
            'Verified %',
            'Open findings',
          ]}
          empty="No compliance frameworks configured."
          rows={r.framework_readiness.frameworks.map((fw) => [
            frameworkLabel(fw.framework),
            fw.total_controls,
            `${fw.passing_controls} (${fw.passing_pct}%)`,
            <span className={fw.failing_controls > 0 ? 'font-semibold text-danger' : undefined}>
              {fw.failing_controls}
            </span>,
            fw.unverified_controls,
            `${fw.verified_pct}%`,
            fw.open_findings,
          ])}
        />
      </Section>

      <Section
        title="Live telemetry"
        note={`Panoptes_monitor collector health across ${tel.expected_views} views and currently active workspace suppression rules.`}
      >
        <KpiStrip
          label="Live telemetry summary"
          items={[
            {
              term: 'Active views',
              value: `${tel.active_views} / ${tel.expected_views}`,
              tone:
                tel.active_views === tel.expected_views
                  ? 'go'
                  : tel.active_views > 0
                    ? 'warn'
                    : 'neutral',
            },
            {
              term: 'Missing views',
              value: tel.missing_views,
              tone: tel.missing_views > 0 ? 'warn' : 'go',
            },
            {
              term: 'Errored views',
              value: tel.errored_views,
              tone: tel.errored_views > 0 ? 'stop' : 'go',
            },
            {
              term: 'Fresh sources',
              value: `${tel.fresh_sources} / ${tel.configured_sources}`,
              tone:
                tel.configured_sources > 0 && tel.fresh_sources === tel.configured_sources
                  ? 'go'
                  : 'warn',
            },
            {
              term: 'Active suppressions',
              value: tel.active_suppression_rules,
              tone: 'neutral',
            },
          ]}
        />
        <Table
          name="Live monitor activity sources"
          columns={[
            'Source',
            'Environment',
            'Freshness',
            'Outcome',
            'Views active',
            'Missing',
            'Errored',
            'Last run',
          ]}
          empty="No live monitor activity sources configured."
          rows={tel.sources.map((src) => [
            <span className="ph-no-capture font-mono text-xs">
              <Text value={src.source} />
            </span>,
            src.label ?? 'Unspecified',
            <StatusPill tone={src.fresh ? 'go' : 'warn'}>
              {src.fresh ? 'Fresh' : 'Stale'}
            </StatusPill>,
            src.last_outcome ?? 'None',
            `${src.active_views} / ${tel.expected_views}`,
            src.missing_views,
            src.errored_views,
            formatTime(src.last_run_at) || 'None',
          ])}
        />
      </Section>
    </>
  );
}

function ReportContent({ r }: { r: Report }) {
  const run = r.retention.last_run;
  return (
    <div className="report-data flex min-w-0 flex-col gap-7 tabular-nums">
      <div className="min-w-0 space-y-3">
        <p className="text-sm text-muted">
          Last {r.days} days from {formatTime(r.since)} through {formatTime(r.until)}. Times are
          local.
        </p>
        <Totals r={r} />
      </div>
      <ExecutiveDigest r={r} />
      <div className="report-pair grid min-w-0 gap-6 xl:grid-cols-2">
        <Comparison r={r} />
        <Section title="Time to fix" note={REPORT_CLOSURE_NOTE}>
          <Table
            name="Time to fix"
            columns={['Severity', 'Fixed', 'Median days', 'On time']}
            empty="No fixes recorded in this period."
            rows={r.resolution.map((row) => [
              <Mark value={row.severity} />,
              row.fixed,
              row.median_days?.toFixed(1) ?? 'Unknown',
              reportPercentage(row.on_time, row.targeted),
            ])}
          />
        </Section>
      </div>
      <div className="report-pair grid min-w-0 gap-6 xl:grid-cols-2">
        <Worklist title="Highest open risks" items={r.risks} n={r.open} empty="No open findings." />
        <Worklist
          title="Most overdue findings"
          items={r.late}
          n={r.overdue}
          empty="No overdue findings."
        />
      </div>
      <Section
        title="Accepted risks"
        note={r.accepted.length ? reportDecisions(r.accepted.length, r.total.accepted_risk) : null}
      >
        <Table
          name="Accepted risks"
          columns={['Finding', 'Severity', 'Accepted', 'Reason']}
          empty="No risks accepted in this period."
          rows={r.accepted.map((row) => [
            finding(row),
            <Mark value={row.severity} />,
            formatTime(row.at),
            row.reason === null ? (
              'No reason recorded'
            ) : (
              <bdi className="ph-no-capture block min-w-44 [overflow-wrap:anywhere]">
                <Text value={row.reason} />
              </bdi>
            ),
          ])}
        />
      </Section>
      <Section
        title="Cases and operator handoffs"
        note={`${reportCases(r.cases)} The table shows handoff outcomes recorded by operators during this period.`}
      >
        <Table
          name="Operator handoffs"
          columns={['Action', 'State', 'Count']}
          empty="No handoff outcomes recorded in this period."
          rows={r.responses.map((row) => [
            <span className="ph-no-capture">
              <Text value={row.action} />
            </span>,
            <span className="ph-no-capture">
              <Text value={row.state} />
            </span>,
            row.total,
          ])}
        />
      </Section>
      <Section
        title="Coverage and gaps"
        note="Inventory and the latest 20 CI imports cover reported workspaces only. Activity includes application events from the past 24 hours. Current inputs have a record within 15 minutes. Provider times show the oldest collection in each group."
      >
        <Table
          name="Coverage and gaps"
          columns={['Family', 'Subject', 'Status', 'Evidence', 'Recorded']}
          empty="No sources recorded."
          rows={r.coverage.map((row) => [
            row.family,
            <bdi className="ph-no-capture block min-w-32 [overflow-wrap:anywhere]">
              <Text value={row.subject} />
            </bdi>,
            <span
              className={
                row.status === 'Failed'
                  ? 'font-semibold text-danger'
                  : row.status === 'Current'
                    ? 'font-medium text-success'
                    : 'font-medium'
              }
            >
              {row.status}
            </span>,
            <span className="block min-w-44">{row.detail}</span>,
            formatTime(row.at) || 'None',
          ])}
        />
      </Section>
      <Section
        title="Detections"
        note="Alerts are counted in the selected period. A rule with missing input may show zero alerts. Rule settings and inputs reflect the latest records."
      >
        <Table
          name="Detections"
          columns={['Rule', 'State', 'Current input', 'Last replay', 'Last run', 'Alerts']}
          empty="No detections recorded."
          rows={r.detections.map((row) => [
            <span className="ph-no-capture block min-w-36 font-mono text-xs [overflow-wrap:anywhere]">
              <Text value={row.key} />
            </span>,
            !row.usable ? 'Unavailable' : row.enabled ? 'Enabled' : 'Disabled',
            row.fed ? 'Yes' : 'Missing',
            row.replay_passed === null ? 'None' : row.replay_passed ? 'Passed' : 'Failed',
            formatTime(row.last_run_at) || 'None',
            row.alerts,
          ])}
        />
      </Section>
      <Section
        title="Control evidence"
        note={
          <>
            Selected controls can share findings. N/A means the evidence does not produce a finding
            count.{' '}
            <Link
              to="/controls"
              className="report-actions font-semibold text-accent underline-offset-2 hover:underline"
            >
              Open control register
            </Link>
          </>
        }
      >
        <Table
          name="Control evidence"
          columns={['Control', 'Focus', 'Checks', 'Open findings', 'Evidence']}
          empty="No framework mappings recorded."
          rows={r.controls.map((row) => [
            <span className="block min-w-28">
              <span className="block text-xs text-muted">{row.framework}</span>
              {row.id}
            </span>,
            <span className="ph-no-capture block min-w-36">{row.title}</span>,
            <span className="ph-no-capture block min-w-36 [overflow-wrap:anywhere]">
              {row.checks.join(', ') || 'None'}
            </span>,
            row.open ?? 'N/A',
            <span className="ph-no-capture block min-w-44">{row.evidence}</span>,
          ])}
        />
      </Section>
      <Section title="Activity retention" note={r.retention.policy}>
        <p className="text-sm">
          Current cutoff {formatTime(r.retention.cutoff)}.{' '}
          {run === null
            ? 'No cleanup recorded.'
            : `The latest cleanup removed ${run.removed} event${run.removed === 1 ? '' : 's'} before ${formatTime(run.cutoff)}. ${run.complete ? 'Completed' : 'Last updated'} ${formatTime(run.updated_at)}.${run.complete ? '' : ' More batches remain.'}`}
        </p>
      </Section>
      <Section
        title="Weekly changes"
        note="Weeks start on Monday in UTC. Only changes within the selected period appear."
      >
        <Table
          name="Weekly changes"
          columns={['Week', 'Severity', 'Source', ...metrics]}
          empty="No finding changes in this period."
          rows={r.weekly.map((row) => [
            <span className="whitespace-nowrap">{row.week}</span>,
            <Mark value={row.severity} />,
            label(row.source),
            ...counts(row),
          ])}
        />
      </Section>
    </div>
  );
}

export function ReportsScreen(): ReactNode {
  const { api, analytics } = useApp();
  const selection = period.safeParse(JSON.parse(useHistoryState()));
  const days = selection.success ? Number(selection.data.days) : 30;
  const { data, loading, error, reload } = useLoad(
    () => api.call('reports.posture', { days }, schema),
    String(days)
  );
  const [notice, setNotice] = useState<string | null>(null);
  const ready = !loading && data?.days === days ? data : null;
  function output(action: () => void) {
    try {
      setNotice(null);
      action();
    } catch {
      setNotice('The browser could not export this report. Check its permissions and try again.');
    }
  }
  return (
    <div className="posture-report flex min-w-0 flex-col gap-5">
      <div className="space-y-1.5">
        <ScreenHeader title="Reports">
          <div className="report-actions flex flex-wrap items-center gap-2">
            <label className="text-sm font-medium" htmlFor="report-period">
              Period
            </label>
            <select
              id="report-period"
              className={INPUT + ' max-w-40'}
              value={days}
              onChange={(e) => {
                setNotice(null);
                navigate('/reports', { replace: true, state: { days: e.currentTarget.value } });
              }}
            >
              {periods.map((n) => (
                <option key={n} value={n}>
                  Last {n} days
                </option>
              ))}
            </select>
            <Button
              onClick={() => {
                setNotice(null);
                reload();
              }}
              busy={loading}
              busyLabel="Loading"
            >
              {error === null ? 'Refresh' : 'Retry'}
            </Button>
            <Button onClick={() => output(() => window.print())} disabled={!ready}>
              Print
            </Button>
            <Button
              variant="primary"
              onClick={() => {
                if (ready) output(() => download(ready));
              }}
              disabled={!ready}
            >
              Download Markdown
            </Button>
            <Button
              onClick={() => {
                if (ready) output(() => downloadJson(ready));
              }}
              disabled={!ready}
            >
              Download JSON
            </Button>
          </div>
        </ScreenHeader>
        <p className="text-sm text-muted">
          {REPORT_DISCLAIMER} Exports may contain finding titles and review notes.
        </p>
      </div>
      {notice ? (
        <p role="alert" className="text-sm text-danger">
          {notice}
        </p>
      ) : null}
      {error ? (
        <ErrorNotice
          code={error}
          surface="page"
          capability="reports.posture"
          analytics={analytics}
        />
      ) : ready ? (
        <ReportContent r={ready} />
      ) : (
        <p role="status" className="text-sm text-muted">
          Loading report...
        </p>
      )}
    </div>
  );
}
