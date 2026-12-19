-- The human signs the reviewed prefix of the history. A correction adds a new
-- conclusion. It cannot overwrite the signed text, a verdict or a proposal.
create table case_conclusions (
  id uuid primary key default gen_random_uuid(),
  case_id uuid not null references cases(id),
  author_id uuid not null references accounts(id),
  signed_at timestamptz not null,
  reviewed_count integer not null check (reviewed_count>=0),
  assessment text not null check (assessment in ('expected','confirmed_issue','inconclusive','follow_up')),
  brief text not null check (char_length(brief)<=2000 and char_length(btrim(brief))>=1),
  unique(case_id,reviewed_count)
);
revoke update,delete on case_conclusions from panoptes_app;
create trigger protect_conclusions before update or delete or truncate on case_conclusions
  for each statement execute function refuse_audit_edit();

-- Store classified changes rather than a second copy of notes, proposals or activity.
-- at is the source operation time. recorded_at breaks ties when a batch shares a clock.
create table case_transitions (
  id uuid primary key default gen_random_uuid(),
  case_id uuid not null references cases(id),
  record_id uuid not null,
  category text not null check (category in ('opening','status','severity','verdict','assignment',
    'alert','note','checklist','task','draft','proposal','conclusion')),
  at timestamptz not null,
  recorded_at timestamptz not null default clock_timestamp(),
  previous_state text,
  state text not null,
  severity text check (severity in ('info','low','medium','high','critical')),
  event_count integer check (event_count>=0),
  actor_kind text check (actor_kind in ('account','system','token')),
  actor_id uuid,
  assignee_id uuid,
  reconstructed boolean not null default false
);
create index case_transitions_order on case_transitions(case_id,at,recorded_at,id);
create index case_transitions_by_kind on case_transitions(case_id,category,at,recorded_at,id);
revoke insert,update,delete on case_transitions from panoptes_app;
create trigger protect_transitions before update or delete or truncate on case_transitions
  for each statement execute function refuse_audit_edit();

create function capture_case_changes() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
begin
  if tg_op='INSERT' then
    insert into public.case_transitions(case_id,record_id,category,at,state,severity,actor_kind,actor_id)
      values(new.id,new.id,'opening',new.opened_at,'opened',new.severity,new.written_by_kind,new.written_by_id);
  end if;
  -- written_by describes the original author. It cannot establish who made a later change.
  if (tg_op='INSERT' and new.status<>'open') or (tg_op='UPDATE' and new.status<>old.status) then
    insert into public.case_transitions(case_id,record_id,category,at,previous_state,state)
      values(new.id,new.id,'status',new.updated_at,old.status,new.status);
  end if;
  if tg_op='UPDATE' and new.severity<>old.severity then
    insert into public.case_transitions(case_id,record_id,category,at,previous_state,state)
      values(new.id,new.id,'severity',new.updated_at,old.severity,new.severity);
  end if;
  if (tg_op='INSERT' and new.verdict<>'undetermined') or (tg_op='UPDATE' and new.verdict<>old.verdict) then
    insert into public.case_transitions(case_id,record_id,category,at,previous_state,state)
      values(new.id,new.id,'verdict',new.updated_at,old.verdict,new.verdict);
  end if;
  if new.assignee_account_id is distinct from old.assignee_account_id then
    insert into public.case_transitions(case_id,record_id,category,at,state,assignee_id)
      values(new.id,new.id,'assignment',new.updated_at,
        case when new.assignee_account_id is null then 'unassigned'
          when old.assignee_account_id is null then 'assigned' else 'reassigned' end,new.assignee_account_id);
  end if;
  return null;
end
$$;
revoke all on function capture_case_changes() from public;
create trigger timeline_case after insert or update on cases
  for each row execute function capture_case_changes();

create function capture_case_work() returns trigger
language plpgsql security definer set search_path=pg_catalog,pg_temp as $$
declare
  operated_at timestamptz;
  operator_id uuid;
begin
  if tg_table_name='alerts' then
    if tg_op='UPDATE' and old.case_id is distinct from new.case_id and old.case_id is not null then
      insert into public.case_transitions(case_id,record_id,category,at,previous_state,state,severity,event_count)
        values(old.case_id,new.id,'alert',new.updated_at,old.state,'removed',old.severity,old.event_count);
    end if;
    if new.case_id is null or (tg_op='UPDATE' and
      row(new.case_id,new.state,new.severity,new.event_count,new.event_ids,new.last_event_at) is not distinct from
      row(old.case_id,old.state,old.severity,old.event_count,old.event_ids,old.last_event_at)) then
      return null;
    end if;
    insert into public.case_transitions(case_id,record_id,category,at,previous_state,state,severity,event_count)
      values(new.case_id,new.id,'alert',case when tg_op='INSERT' then new.at else new.updated_at end,
        case when new.case_id=old.case_id then old.state end,new.state,new.severity,new.event_count);
  elsif tg_table_name='case_notes' then
    insert into public.case_transitions(case_id,record_id,category,at,state,actor_kind,actor_id)
      values(new.case_id,new.id,'note',new.created_at,'added',new.author_kind,new.author_id);
  elsif tg_table_name='playbook_runs' then
    insert into public.case_transitions(case_id,record_id,category,at,state,actor_kind,actor_id)
      values(new.case_id,new.id,'checklist',new.created_at,new.mode,new.actor_kind,new.actor_id);
  elsif tg_table_name='playbook_tasks' then
    if tg_op='UPDATE' and new.done=old.done then return null; end if;
    insert into public.case_transitions(case_id,record_id,category,at,previous_state,state,actor_kind,actor_id)
      values(new.case_id,new.id,'task',case when tg_op='INSERT' then new.created_at else new.updated_at end,
        case when old.done then 'done' when not old.done then 'pending' end,
        case when new.done then 'done' else 'pending' end,new.updated_by_kind,new.updated_by_id);
  elsif tg_table_name='investigator_runs' then
    if tg_op='UPDATE' and new.outcome=old.outcome then return null; end if;
    operated_at:=case when tg_op='INSERT' then new.started_at
      when new.reviewed_at is not null then new.reviewed_at
      when new.finished_at is distinct from old.finished_at then new.finished_at
      else statement_timestamp() end;
    insert into public.case_transitions(case_id,record_id,category,at,previous_state,state,actor_kind,actor_id)
      values(new.case_id,new.id,'draft',operated_at,old.outcome,new.outcome,
        case when new.reviewed_by is not null then 'account' end,new.reviewed_by);
  elsif tg_table_name='response_actions' then
    if new.case_id is null or (tg_op='UPDATE' and new.state=old.state) then return null; end if;
    operator_id:=case when tg_op='INSERT' then new.proposed_by_id
      when new.state='rejected' then new.rejected_by_account_id
      when new.state<>'expired' then new.approved_by_account_id end;
    insert into public.case_transitions(case_id,record_id,category,at,previous_state,state,actor_kind,actor_id)
      values(new.case_id,new.id,'proposal',case when tg_op='INSERT' then new.created_at else new.updated_at end,
        old.state,new.state,case when tg_op='INSERT' then new.proposed_by_kind
          when operator_id is not null then 'account' end,operator_id);
  elsif tg_table_name='case_conclusions' then
    insert into public.case_transitions(case_id,record_id,category,at,state,actor_kind,actor_id)
      values(new.case_id,new.id,'conclusion',new.signed_at,new.assessment,'account',new.author_id);
  end if;
  return null;
end
$$;
revoke all on function capture_case_work() from public;
create trigger timeline_alert after insert or update on alerts
  for each row execute function capture_case_work();
create trigger timeline_note after insert on case_notes
  for each row execute function capture_case_work();
create trigger timeline_checklist after insert on playbook_runs
  for each row execute function capture_case_work();
create trigger timeline_task after insert or update on playbook_tasks
  for each row execute function capture_case_work();
create trigger timeline_draft after insert or update on investigator_runs
  for each row execute function capture_case_work();
create trigger timeline_proposal after insert or update on response_actions
  for each row execute function capture_case_work();
create trigger timeline_conclusion after insert on case_conclusions
  for each row execute function capture_case_work();

-- Prior mutable values are unknown. Use the migration time for current snapshots,
-- original times for facts with their own dates, and never invent intermediate states.
insert into case_transitions(case_id,record_id,category,at,state,actor_kind,actor_id,reconstructed)
  select id,id,'opening',opened_at,'opened',written_by_kind,written_by_id,true from cases;
insert into case_transitions(case_id,record_id,category,at,state,assignee_id,reconstructed)
  select id,id,v.category,statement_timestamp(),v.state,v.assignee,true from cases
  cross join lateral (values
    ('status',status,null::uuid),('severity',severity,null::uuid),('verdict',verdict,null::uuid),
    ('assignment',case when assignee_account_id is null then 'unassigned' else 'assigned' end,assignee_account_id)
  ) v(category,state,assignee);
insert into case_transitions(case_id,record_id,category,at,state,severity,event_count,reconstructed)
  select case_id,id,'alert',statement_timestamp(),state,severity,event_count,true from alerts where case_id is not null;
insert into case_transitions(case_id,record_id,category,at,state,actor_kind,actor_id,reconstructed)
  select case_id,id,'note',created_at,'added',author_kind,author_id,true from case_notes
  union all select case_id,id,'checklist',created_at,mode,actor_kind,actor_id,true from playbook_runs
  union all select case_id,id,'task',statement_timestamp(),case when done then 'done' else 'pending' end,
    updated_by_kind,updated_by_id,true from playbook_tasks;
insert into case_transitions(case_id,record_id,category,at,state,actor_kind,actor_id,reconstructed)
  select case_id,id,'draft',coalesce(reviewed_at,statement_timestamp()),outcome,
    case when reviewed_by is not null then 'account' end,reviewed_by,true from investigator_runs;
insert into case_transitions(case_id,record_id,category,at,state,actor_kind,actor_id,reconstructed)
  select case_id,id,'proposal',created_at,'proposed',proposed_by_kind,proposed_by_id,true
    from response_actions where case_id is not null
  union all select case_id,id,'proposal',approved_at,'approved','account',approved_by_account_id,true
    from response_actions where case_id is not null and approved_at is not null and approved_by_account_id is not null;
insert into case_transitions(case_id,record_id,category,at,state,reconstructed)
  select case_id,id,'proposal',updated_at,state,true from response_actions
  where case_id is not null and state<>'proposed'
    and (state<>'approved' or approved_at is null or approved_by_account_id is null);
