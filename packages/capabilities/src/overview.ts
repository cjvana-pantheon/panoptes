import { ticketContext, ticketReceipt, receiptContext } from './ticket-receipt.js';
import { PROVIDER_FRESH_MS, SEVERITIES, untrusted, untrustedTextSchema } from '@panoptes/core';
import { z } from 'zod';
import { defineCapability } from './define.js';

const ticket = z.object({
  id: z.guid(),
  kind: z.enum(['finding', 'case']),
  title: z.string(),
  severity: z.enum(SEVERITIES),
  due_at: z.date().nullable(),
  mine: z.boolean(),
  unassigned: z.boolean(),
});
const metrics = z.object({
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
  latest_at: z.date().nullable(),
});
const day = z.object({ day: z.string(), opened: z.int(), closed: z.int() });
const workspace = z.object({
  repository: z.string(),
  workspace: z.string(),
  received_at: z.date(),
  count: z.int(),
  open: z.int(),
});
export const overviewGet = defineCapability({
  name: 'overview.get',
  title: 'Review security operations',
  description:
    'Shows work that needs attention, the daily history in UTC and recent report streams. Priorities use overdue status, severity and age.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({ days: z.union([z.literal(7), z.literal(14), z.literal(30)]).optional() }),
  output: z.object({
    at: z.date(),
    metrics,
    trend: z.array(day),
    tickets: z.array(ticket.extend({ title: untrustedTextSchema, ...ticketContext })),
    streams: z.array(
      workspace.extend({ repository: untrustedTextSchema, workspace: untrustedTextSchema })
    ),
  }),
  async handler({ db, now, actor }, input) {
    const span = (input.days ?? 14) - 1;
    const at = now();
    const freshSince = new Date(at.getTime() - PROVIDER_FRESH_MS);
    const me =
      actor.kind === 'account' ? actor.id : actor.kind === 'token' ? actor.ownerAccountId : null;
    const [row] =
      await db`select count(*)::int as open,count(*) filter (where severity in ('critical','high'))::int as urgent,
 count(*) filter(where severity='critical')::int as critical,
 count(*) filter(where severity='high')::int as high,
 count(*) filter(where severity='medium')::int as medium,
 count(*) filter(where severity='low')::int as low,
 count(*) filter(where severity='info')::int as info,
 count(*) filter(where due_at<${at})::int as late,count(*) filter(where holder.id=${me})::int as mine,
 count(*) filter(where holder.id is null)::int as unassigned,
 count(*) filter(where kind='case')::int as cases,(select count(*)::int from intake_reports) as reports,
 (select count(distinct (repository,workspace))::int from intake_reports) as workspaces,
 (select count(distinct repository)::int from intake_reports) as repos,
 (select count(*)::int from investigator_runs where outcome='draft') as drafts,
 (select count(*)::int from response_actions where state='proposed' and expires_at>${at}) as approvals,
 (select count(*)::int from provider_feeds where current_scope and configured) as feeds,
 (select count(*)::int from provider_feeds where current_scope and configured and last_error is null
    and last_ok_at>=${freshSince} and collected_through>=${freshSince}) as fresh,
 (select count(*)::int from events where at>=${at}::timestamptz-interval '24 hours' and at<=${at}) as events,
 (select count(*)::int from alerts where state='new') as alerts,
 (select count(*)::int from detections where enabled) as detectors,
 (select count(*)::int from jobs where state='failed' and finished_at>${at}::timestamptz-interval '24 hours') as jobs_failed,
 (select max(created_at) from intake_reports) as latest_at from workflow_tickets t
 left join accounts holder on holder.id=t.owner_account_id and holder.disabled_at is null where active`;
    const rows =
      await db`select t.id,kind,title,severity,due_at,receipt.repository,receipt.workspace,coalesce(holder.id=${me},false) as mine,holder.id is null as unassigned
 from workflow_tickets t left join accounts holder on holder.id=t.owner_account_id and holder.disabled_at is null
 ${ticketReceipt(db)} where active order by (due_at<${at}) desc nulls last,array_position(array['critical','high','medium','low','info'],severity),opened_at,t.id limit 6`;
    const reports =
      await db`with latest as (select distinct on(repository,workspace) id,repository,workspace,created_at, count from intake_reports order by repository,workspace,created_at desc,id desc)
 select l.repository,l.workspace,l.created_at as received_at,l.count,
 (select count(distinct e.finding_id)::int from intake_entries e join workflow_tickets t on t.id=e.finding_id and t.kind='finding' and t.active where e.report_id=l.id) as open
 from latest l order by l.created_at desc,l.id desc limit 6`;
    const trend =
      await db`with span as (select (${at}::timestamptz at time zone 'UTC')::date as today),
 dates as (select today-i as day from span,generate_series(0,${span}::int) as i),
 stats as (select (at at time zone 'UTC')::date as day,
 count(*) filter(where transition in ('opened','reopened'))::int as opened,
 count(*) filter(where transition in ('fixed','false_positive','accepted_risk','retired'))::int as closed from report_finding_history
 where at>=((select today-${span}::int from span)::timestamp at time zone 'UTC') and at<=${at} group by 1)
 select to_char(d.day,'YYYY-MM-DD') as day,coalesce(s.opened,0) as opened,coalesce(s.closed,0) as closed
 from dates d left join stats s using(day) order by d.day`;
    return {
      at,
      metrics: metrics.parse(row),
      trend: trend.map((r) => day.parse(r)),
      tickets: rows.map((r) => {
        const t = ticket.parse(r);
        return { ...t, ...receiptContext(r), title: untrusted(t.title) };
      }),
      streams: reports.map((r) => {
        const t = workspace.parse(r);
        return { ...t, workspace: untrusted(t.workspace), repository: untrusted(t.repository) };
      }),
    };
  },
});
