-- Operator handoffs are local records. No delivery jobs or external destinations exist.
alter table response_actions
  drop constraint response_actions_state_check,
  add constraint response_actions_state_check check (state in (
    'proposed','approved','done','failed','rejected','expired','refused','no_change','not_found'
  )),
  add column source text not null check (source in ('manual-staging','manual-production')),
  add column alert_id uuid references alerts(id),
  add column reason text not null check (char_length(btrim(reason)) between 1 and 2000),
  add column digest text not null check (digest ~ '^[a-f0-9]{64}$'),
  add column approved_digest text check (approved_digest ~ '^[a-f0-9]{64}$'),
  add column approved_at timestamptz,
  add column rejected_by_account_id uuid references accounts(id),
  add column expires_at timestamptz not null,
  add column started_at timestamptz,
  add column finished_at timestamptz;

create unique index response_open_target on response_actions(source,action,target_kind,target_id)
  where state in ('proposed','approved');
create index response_latest on response_actions(created_at desc,id desc);
create index response_by_case on response_actions(case_id);
create index response_by_alert on response_actions(alert_id);
create index response_waiting on response_actions(expires_at) where state = 'proposed';
create index response_approved on response_actions(approved_at) where state = 'approved';
create index response_approval_audit on audit_log(lower(args->'input'->>'id'))
  where capability = 'response.approve' and actor_kind = 'account' and outcome = 'ok';

-- New decisions require a separate record, even if the first handoff expired or failed.
create function guard_handoff() returns trigger language plpgsql set search_path = '' as $$
begin
  if row(old.id,old.source,old.action,old.target_kind,old.target_id,old.reason,
         old.case_id,old.alert_id,old.proposed_by_kind,old.proposed_by_id,old.created_at,
         old.expires_at,old.digest)
     is distinct from
     row(new.id,new.source,new.action,new.target_kind,new.target_id,new.reason,
         new.case_id,new.alert_id,new.proposed_by_kind,new.proposed_by_id,new.created_at,
         new.expires_at,new.digest) then
    raise exception 'handoff scope is immutable';
  end if;
  if old.state = 'proposed' and new.state in ('approved','rejected','expired') then
    return new;
  end if;
  if old.state = 'approved' and new.state in ('done','no_change','not_found','failed','refused','expired')
     and old.approved_by_account_id is not distinct from new.approved_by_account_id
     and old.approved_at is not distinct from new.approved_at
     and old.approved_digest is not distinct from new.approved_digest then
    return new;
  end if;
  raise exception 'invalid handoff transition';
end;
$$;
create trigger guard_handoff before update on response_actions
  for each row execute function guard_handoff();
