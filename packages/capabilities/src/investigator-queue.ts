import type { Sql, TransactionSql } from '@panoptes/db';

// For a case's analysis item (alias i), null means done or still reserved.
// A stale brief costs personal usage, but does not spend a failure attempt.
export function investigationQueue(db: Sql | TransactionSql, now: Date) {
  return db`case
    when i.state='queued' or (i.state='claimed' and i.lease_expires_at<${now}) then
      case
        when (select count(*) from investigator_runs where item_id=i.id
          and outcome in ('running','failed'))>=3 then 'manual_retry_required'
        when exists(select 1 from investigator_runs where item_id=i.id
          and outcome='failed' and finished_at>${now}::timestamptz-interval '5 minutes') then 'delayed'
        else 'queued'
      end
    end`;
}

// Both the managed preflight and the actual reservation must skip delayed,
// exhausted and closed cases. Account limits and pause checks apply separately.
export function pendingInvestigations(db: Sql | TransactionSql, now: Date) {
  return db`from analysis_items i join cases c on c.id=i.subject_id
    where i.kind='case' and c.status='open' and i.state<>'done'
      and (${investigationQueue(db, now)})='queued'`;
}
