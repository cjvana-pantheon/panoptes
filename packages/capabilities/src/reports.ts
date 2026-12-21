// A read-only report from operational records. Count decisions at the time they happen. Active
// work and feed availability are a current snapshot, independent of the selected lookback.
import {
  type FindingSource,
  type PostureRecord,
  REPORT_TRANSITIONS,
  SEVERITIES,
  postureOutput,
  postureSchema,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { type HandlerCtx, defineCapability } from './define.js';
import {
  type InstallationIdentity,
  installationIdentitySchema,
  resolveInstallationIdentity,
} from './installation.js';
import {
  type ExecutiveDigestSections,
  attackPathsSummary,
  ciemDspmSummary,
  controlRows,
  coverageRows,
  detectionRows,
  executiveDigestSections,
  executiveDigestSectionsSchema,
  frameworkReadinessSummary,
  hostedAndDesktopDriftSummary,
  kevExposureSummary,
  liveTelemetryHealthSummary,
} from './reports-coverage.js';
import { reportMarkdown } from './reports-markdown.js';
import { retentionGet } from './reports-retention.js';

export { executiveDigestSectionsSchema, retentionGet };

export function executivePostureSchema<T>(time: z.ZodType<T>) {
  return postureSchema(time)
    .extend(executiveDigestSectionsSchema(time).shape)
    .extend({ installation: installationIdentitySchema.optional(), markdown: untrustedTextSchema });
}

export const executivePostureOutput = postureOutput
  .extend(executiveDigestSections.shape)
  .extend({ installation: installationIdentitySchema });
export type ExecutivePostureRecord = PostureRecord &
  ExecutiveDigestSections & { installation: InstallationIdentity };

const DAY = 86_400_000;
const SAMPLE = 8;

type Totals = PostureRecord['total'];
type Entry = PostureRecord['weekly'][number];
type Risk = Omit<PostureRecord['risks'][number], 'title'> & { title: string };

function empty(): Totals {
  return { opened: 0, reopened: 0, fixed: 0, accepted_risk: 0, false_positive: 0, retired: 0 };
}

async function changes(ctx: HandlerCtx, previousSince: Date, since: Date, until: Date) {
  const rows = await ctx.db<(Entry & { current: boolean; reconstructed: boolean })[]>`
    select to_char(date_trunc('week', at at time zone 'UTC'), 'YYYY-MM-DD') as week,
      severity, source, at >= ${since} as current, bool_or(reconstructed) as reconstructed,
      count(*) filter (where transition = 'opened')::int as opened,
      count(*) filter (where transition = 'reopened')::int as reopened,
      count(*) filter (where transition = 'fixed')::int as fixed,
      count(*) filter (where transition = 'accepted_risk')::int as accepted_risk,
      count(*) filter (where transition = 'false_positive')::int as false_positive,
      count(*) filter (where transition = 'retired')::int as retired
    from report_finding_history where at >= ${previousSince} and at <= ${until}
    group by 1, 2, 3, 4 order by 1 desc, 2, 3`;
  const total = empty();
  const previous = empty();
  const weekly: Entry[] = [];
  let reconstructed = false;
  for (const { current, reconstructed: inferred, ...row } of rows) {
    reconstructed ||= inferred;
    const group = current ? total : previous;
    for (const key of REPORT_TRANSITIONS) group[key] += row[key];
    if (current) weekly.push(row);
  }
  const resolution = await ctx.db<PostureRecord['resolution']>`
    select severity, count(*)::int as fixed, count(target_at)::int as targeted,
      count(*) filter (where at <= target_at)::int as on_time,
      percentile_cont(0.5) within group (order by extract(epoch from at-first_seen_at)::float8/86400)
        filter (where at >= first_seen_at) as median_days
    from report_finding_history
    where transition = 'fixed' and at >= ${since} and at <= ${until}
    group by severity order by array_position(${[...SEVERITIES]}::text[],severity) desc`;
  return {
    weekly,
    total,
    previous,
    resolution,
    reconstructed,
  };
}

async function work(ctx: HandlerCtx, since: Date, until: Date) {
  const counts = await ctx.db<{ source: FindingSource; active: number; overdue: number }[]>`
    select f.source, count(*)::int as active, count(*) filter (where t.due_at < ${until})::int as overdue
    from workflow_tickets t join findings f on t.id = f.id
    where t.kind = 'finding' and t.active group by f.source`;
  const [cases] = await ctx.db<PostureRecord['cases'][]>`
    select count(*) filter (where c.opened_at between ${since} and ${until})::int as opened,
      count(*) filter (where c.closed_at between ${since} and ${until})::int as closed,
      count(*) filter (where t.active)::int as active,
      count(*) filter (where t.due_at < ${until})::int as overdue
    from workflow_tickets t join cases c on c.id=t.id where t.kind='case'`;
  if (!cases) throw new Error('Missing case counts');
  const responses = (
    await ctx.db<{ action: string; state: string; total: number }[]>`
    select action, state, count(*)::int as total from response_actions
    where started_at between ${since} and ${until}
    group by action, state order by action, state`
  ).map(({ action, state, total }) => ({
    action: untrusted(action),
    state: untrusted(state),
    total,
  }));
  return {
    cases,
    responses,
    bySource: new Map(counts.map((row) => [row.source, row.active])),
    open: counts.reduce((n, r) => n + r.active, 0),
    overdue: counts.reduce((n, r) => n + r.overdue, 0),
  };
}

function excerpt(value: string, limit: number) {
  const chars = Array.from(value);
  return untrusted(chars.length > limit ? chars.slice(0, limit).join('') + '...' : value);
}

async function samples(ctx: HandlerCtx, since: Date, until: Date) {
  // Keep the summary bounded even when an imported title or reason is very long.
  const active = ctx.db`
    select t.id, left(t.title,181) as title, t.severity, f.source, t.due_at
    from workflow_tickets t join findings f on t.id=f.id
    where t.kind='finding' and t.active`;
  const risks = await ctx.db<Risk[]>`
    ${active}
    order by array_position(${[...SEVERITIES]}::text[], t.severity) desc,
      t.opened_at, t.id limit ${SAMPLE}`;
  const late = await ctx.db<Risk[]>`
    ${active} and t.due_at < ${until} order by t.due_at,t.id limit ${SAMPLE}`;
  const accepted = await ctx.db<(Risk & { reason: string | null; at: Date })[]>`
    select h.finding_id as id, left(f.title,181) as title, h.severity, h.source,
      null::timestamptz as due_at, h.at, left(h.reason,501) as reason
    from report_finding_history h join findings f on f.id=h.finding_id
    where h.transition='accepted_risk' and h.at between ${since} and ${until}
    order by h.at desc, h.id desc limit ${SAMPLE}`;
  const risk = (row: Risk) => ({ ...row, title: excerpt(row.title, 180) });
  return {
    risks: risks.map(risk),
    late: late.map(risk),
    accepted: accepted.map((row) => ({
      ...risk(row),
      at: row.at,
      reason: row.reason === null ? null : excerpt(row.reason, 500),
    })),
  };
}

export const reportsPosture = defineCapability({
  name: 'reports.posture',
  title: 'Read an operations report',
  description:
    'Returns an executive security posture digest in JSON and Markdown over the last 1 to 366 days, default 30. Includes finding changes, fix times, deadline performance, KEV and SLA backlog, active attack paths, CIEM and DSPM exposure, hosted and desktop release drift, compliance framework readiness, live PostgreSQL monitor telemetry health, responses, current workload, coverage gaps and selected control evidence. The report contains untrusted excerpts.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({ days: z.int().min(1).max(366).default(30) }),
  output: executivePostureOutput,
  async handler(ctx, { days }) {
    const until = ctx.now();
    const since = new Date(until.getTime() - days * DAY);
    const previousSince = new Date(since.getTime() - days * DAY);
    const fixedClock = { ...ctx, now: () => until };
    const trends = await changes(ctx, previousSince, since, until);
    const { bySource, ...current } = await work(ctx, since, until);
    const detections = await detectionRows(fixedClock, since, until);
    const coverage = await coverageRows(fixedClock);
    const retention = await retentionGet.handler(fixedClock, {});
    const controls = controlRows(bySource, current.cases.active, detections, coverage, retention);
    const kev_exposure = await kevExposureSummary(fixedClock, until);
    const attack_paths_summary = await attackPathsSummary(fixedClock);
    const ciem_dspm_summary = await ciemDspmSummary(fixedClock);
    const hosted_and_desktop_drift = await hostedAndDesktopDriftSummary(fixedClock);
    const framework_readiness = await frameworkReadinessSummary(fixedClock);
    const live_telemetry_health = await liveTelemetryHealthSummary(fixedClock, until);
    const installation = resolveInstallationIdentity(ctx.env);
    const body: ExecutivePostureRecord = {
      installation,
      days,
      since,
      until,
      ...trends,
      ...current,
      ...(await samples(ctx, since, until)),
      detections,
      coverage,
      retention,
      controls,
      kev_exposure,
      attack_paths_summary,
      ciem_dspm_summary,
      hosted_and_desktop_drift,
      framework_readiness,
      live_telemetry_health,
    };
    return { ...body, markdown: untrusted(reportMarkdown(body)) };
  },
});

export const reportsCapabilities = [reportsPosture, retentionGet] as const;
