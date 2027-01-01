// SQL conditions shared by the legacy Discord relay and the alert sinks. Each expects
// inbox_notices to be in scope as `n`.
import { type InboxNotice, SEVERITIES, type Severity } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';

type Db = Sql | TransactionSql;

/** Wait after the first, second, ... cycle that failed to deliver to an alert sink. */
export const RETRY_AFTER = ['2 minutes', '10 minutes', '1 hour', '4 hours', '12 hours'];

// Someone has to act on these, though they have no severity of their own.
const OPERATIONAL: InboxNotice['kind'][] = [
  'proposal',
  'provider_stale',
  'log_source_stopped',
  'job_failed',
];
const FAILED_OUTCOMES: InboxNotice['outcome'][] = ['failed', 'refused', 'not_found'];

export function noticeSeverity(
  notice: Pick<InboxNotice, 'kind' | 'severity' | 'outcome'>
): Severity {
  const medium =
    notice.kind === 'overdue' ||
    OPERATIONAL.includes(notice.kind) ||
    (notice.kind === 'response' && FAILED_OUTCOMES.includes(notice.outcome));
  return notice.severity ?? (medium ? 'medium' : 'info');
}

/** Notices a minimum severity can't judge, so choosing their topic is enough to get them. */
export const noticeIsOperational = (db: Db) => db`
  (n.severity is null and (n.kind = any(${OPERATIONAL}::text[])
    or (n.kind = 'response' and coalesce(n.outcome = any(${FAILED_OUTCOMES}::text[]), false))))`;

/** `noticeSeverity` as a number that grows with severity. */
export const noticeRank = (db: Db) => db`
  array_position(${[...SEVERITIES]}::text[], coalesce(n.severity,
    case when n.kind = 'overdue' or ${noticeIsOperational(db)} then 'medium' else 'info' end))`;

/** High and critical work that has waited an hour without anyone taking it. */
export const unansweredWork = (db: Db, now: Date) => db`
  select c.severity, true as is_case, greatest(c.opened_at, c.last_alert_at) as active_at
  from cases c
  left join accounts a on a.id=c.assignee_account_id and a.disabled_at is null
  where c.status='open' and c.severity in ('high','critical') and a.id is null
    and c.opened_at<=${now}::timestamptz-interval '1 hour'
  union all
  select d.severity, false, d.last_seen_at
  from edr_detections d
  left join cases c on c.id=d.case_id and c.status='open'
  where d.status='open' and d.severity in ('high','critical') and c.id is null
    and d.created_at<=${now}::timestamptz-interval '1 hour'`;

/** Whether the record behind a notice still needs someone. */
export const noticeStillOpen = (db: Db, now: Date) => db`
  case
    when n.kind='overdue' then exists(select 1 from workflow_tickets t
      where (t.kind,t.id)=(n.subject,n.subject_id) and t.due_at<=${now}
        and md5(t.kind||t.id::text||extract(epoch from t.due_at)::text)::uuid=n.event_key)
    when n.kind='proposal' then exists(select 1 from response_actions a
      where a.id=n.subject_id and a.state='proposed' and a.expires_at>${now})
    when n.kind='response' then exists(select 1 from response_actions a
      where a.id=n.subject_id and a.state=n.outcome)
    when n.kind='provider_stale' then exists(select 1 from inbox_health h join provider_feeds p
      on md5(p.source)::uuid=h.fingerprint where h.id=n.event_key and p.configured and p.current_scope
        and coalesce(p.last_ok_at,p.created_at)<=h.since_at)
    when n.kind='log_source_stopped' then exists(
      select 1 from inbox_health h where h.kind='log_source' and h.notice_key=n.event_key)
    when n.kind='job_failed' then exists(select 1 from inbox_health h where h.id=n.event_key)
    when n.kind='unanswered' then exists(${unansweredWork(db, now)})
      and not exists(select 1 from inbox_notices later
        where later.kind='unanswered' and later.created_at>n.created_at)
    when n.subject='detection' then exists(select 1 from edr_detections d
      where d.id=n.subject_id and d.status in ('open','investigating'))
    when n.subject='alert' then exists(select 1 from alerts a where a.id=n.subject_id and a.state<>'closed')
    when n.subject='case' then exists(select 1 from cases c where c.id=n.subject_id and c.status='open'
      and (n.kind<>'case_raised' or n.severity=c.severity))
    when n.subject='finding' then exists(select 1 from findings f where f.id=n.subject_id
      and f.status in ('open','triaged','awaiting_promotion')
      and (n.kind<>'finding' or f.severity in ('critical','high')))
    else n.kind in ('test','digest') end`;
