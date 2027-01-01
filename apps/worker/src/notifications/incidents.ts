// PagerDuty keeps an incident open until it is told otherwise. The delivery ledger says which
// incidents a sink has open, and the records say which of those still need someone.
import { type InboxNotice, SEVERITIES, inboxNoticeSchema } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { RETRY_AFTER, noticeStillOpen, unansweredWork } from './notices.js';

export const RESOLVE_LEDGER_PREFIX = 'panoptes:resolve:';
const REOPEN_LEDGER_PREFIX = 'panoptes:reopen:';
const LOOK_BACK = '90 days';

export interface IncidentUpdate {
  readonly sinkId: string;
  /** The notice that opened the incident, with the severity its record has now. */
  readonly notice: InboxNotice;
  readonly incidentKey: string;
  readonly ledgerKey: string;
  /** True for a new page about a reopened record, false to resolve the incident. */
  readonly reopened: boolean;
}

/**
 * Finds open incidents whose record has closed, and closed ones whose record is open again. Only a
 * closed record resolves an incident: a lower severity does not. Response outcomes and daily
 * summaries have nothing to close, so their incidents stay.
 *
 * Resolves come first, then new pages, each with the sinks taking turns. `limit` applies to each
 * sink and kind, so pages that wait for the hourly cap can't hold back a resolve.
 */
export async function incidentUpdates(
  db: Sql,
  sinkIds: readonly string[],
  now: Date,
  limit: number
): Promise<IncidentUpdate[]> {
  if (sinkIds.length === 0) return [];
  const rows = await db`
    with latest as (
      -- Each update names the row it follows, so a record can close and reopen many times.
      select *, case when resolved then ${REOPEN_LEDGER_PREFIX}::text
        else ${RESOLVE_LEDGER_PREFIX}::text end || delivery_id as ledger_key
      from (
        select distinct on (d.sink_id, d.external_ref) d.sink_id, d.notice_id,
          d.id as delivery_id, d.external_ref as incident_key,
          starts_with(d.dedup_key, ${RESOLVE_LEDGER_PREFIX}) as resolved
        from alert_sink_deliveries d
        where d.sink_id = any(${[...sinkIds]}::uuid[]) and d.status = 'sent'
          and d.notice_id is not null and d.external_ref is not null
          and d.delivered_at >= ${now}::timestamptz - ${LOOK_BACK}::interval
        order by d.sink_id, d.external_ref, d.delivered_at desc, resolved, d.id
      ) incident
    ), incidents as (
      select n.*, l.sink_id, l.delivery_id, l.incident_key, l.resolved, l.ledger_key,
        record.severity as current_severity,
        record.id is not null and n.kind <> 'overdue' as can_reopen,
        case
          when n.kind = 'unanswered' then exists(${unansweredWork(db, now)})
          -- A deadline can move and pass again, which is a new notice for the same incident.
          when n.kind = 'overdue' then exists(select 1 from workflow_tickets t
            where (t.kind, t.id) = (n.subject, n.subject_id) and t.due_at <= ${now})
          when n.kind in ('proposal', 'provider_stale', 'log_source_stopped', 'job_failed')
            then ${noticeStillOpen(db, now)}
          when n.subject in ('case', 'finding', 'alert', 'detection')
            then coalesce(record.is_open, false)
          else true
        end as is_open
      from latest l
      join inbox_notices n on n.id = l.notice_id
      left join lateral (
        select c.id, c.severity, c.status = 'open' as is_open
        from cases c where n.subject = 'case' and c.id = n.subject_id
        union all
        select f.id, f.severity, f.status in ('open', 'triaged', 'awaiting_promotion')
        from findings f where n.subject = 'finding' and f.id = n.subject_id
        union all
        select a.id, a.severity, a.state <> 'closed'
        from alerts a where n.subject = 'alert' and a.id = n.subject_id
        union all
        select d.id, d.severity, d.status in ('open', 'investigating')
        from edr_detections d where n.subject = 'detection' and d.id = n.subject_id
      ) record on true
    ), updates as (
      select i.* from incidents i where not i.resolved and not i.is_open
      union all
      -- One page is enough for a record that had several incidents.
      select * from (
        select distinct on (i.sink_id, i.subject, i.subject_id) i.*
        from incidents i
        join alert_sinks s on s.id = i.sink_id
        where i.resolved and i.is_open and i.can_reopen
          and (i.kind = any(s.topics)
            or (i.kind = 'case_raised' and 'case_opened' = any(s.topics)))
          and array_position(${[...SEVERITIES]}::text[], i.current_severity)
            >= array_position(${[...SEVERITIES]}::text[], s.min_severity)
          and (i.kind <> 'finding' or i.current_severity in ('high', 'critical'))
          and not exists (
            select 1 from incidents other
            where other.sink_id = i.sink_id and other.subject = i.subject
              and other.subject_id = i.subject_id and other.can_reopen and not other.resolved)
        order by i.sink_id, i.subject, i.subject_id, i.created_at desc, i.id
      ) reopened
    )
    select * from (
      select u.*, row_number() over (partition by u.sink_id, u.resolved
        order by array_position(${[...SEVERITIES]}::text[],
          coalesce(u.current_severity, u.severity)) desc nulls last,
          u.created_at, u.delivery_id) as turn
      from updates u
      left join alert_sink_secrets secret on secret.sink_id = u.sink_id
      cross join lateral (
        select count(*)::int as failures, max(d.delivered_at) as last_at
        from alert_sink_deliveries d
        where d.sink_id = u.sink_id and d.dedup_key = u.ledger_key
          and d.status in ('failed', 'rate_limited')
          and d.delivered_at >= coalesce(secret.updated_at, '-infinity')
      ) tried
      where tried.failures = 0
        or tried.last_at + (${RETRY_AFTER}::interval[])[tried.failures] <= ${now}
    ) ready
    where turn <= ${limit}
    order by resolved, turn, created_at, delivery_id`;
  return rows.map((row) => {
    const notice = inboxNoticeSchema.parse(row);
    const reopened = row.resolved === true;
    return {
      sinkId: String(row.sink_id),
      notice: reopened
        ? inboxNoticeSchema.parse({ ...notice, severity: row.current_severity as unknown })
        : notice,
      incidentKey: String(row.incident_key),
      ledgerKey: String(row.ledger_key),
      reopened,
    };
  });
}
