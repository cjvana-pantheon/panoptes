// SQL conditions shared by the legacy Discord relay and the alert sinks. Each expects
// inbox_notices to be in scope as `n`.
import { type InboxNotice, SEVERITIES, type Severity } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';

type Db = Sql | TransactionSql;

const MEDIUM_WITHOUT_SEVERITY: InboxNotice['kind'][] = ['overdue', 'provider_stale', 'job_failed'];

export function noticeSeverity(notice: Pick<InboxNotice, 'kind' | 'severity'>): Severity {
  return notice.severity ?? (MEDIUM_WITHOUT_SEVERITY.includes(notice.kind) ? 'medium' : 'info');
}

/** `noticeSeverity` as a number that grows with severity. */
export const noticeRank = (db: Db) => db`
  array_position(${[...SEVERITIES]}::text[], coalesce(n.severity,
    case when n.kind = any(${MEDIUM_WITHOUT_SEVERITY}::text[]) then 'medium' else 'info' end))`;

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
    when n.kind='job_failed' then exists(select 1 from inbox_health h where h.id=n.event_key)
    when n.subject='alert' then exists(select 1 from alerts a where a.id=n.subject_id and a.state<>'closed')
    when n.subject='case' then exists(select 1 from cases c where c.id=n.subject_id and c.status='open'
      and (n.kind<>'case_raised' or n.severity=c.severity))
    when n.subject='finding' then exists(select 1 from findings f where f.id=n.subject_id
      and f.status in ('open','triaged','awaiting_promotion')
      and (n.kind<>'finding' or f.severity in ('critical','high')))
    else n.kind in ('test','digest') end`;
