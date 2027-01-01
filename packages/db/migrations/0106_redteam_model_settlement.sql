-- Retain only bounded billing metadata while a shared-ledger settlement is retryable.
-- Draft output and provider credentials never belong in this record. The executor clears it
-- in the same transaction that settles the ledger and transitions the run to its final state.
alter table redteam_agent_runs add column pending_settlement jsonb
  check (pending_settlement is null or (
    jsonb_typeof(pending_settlement) = 'object'
    and pg_column_size(pending_settlement) <= 16384
  ));
create index redteam_agent_runs_settlement_idx on redteam_agent_runs (workflow_id, id)
  where pending_settlement is not null;
