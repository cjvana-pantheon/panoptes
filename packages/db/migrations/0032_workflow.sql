-- Internal tickets are projections of findings and cases. Changing the
-- policy moves active deadlines while each resolution keeps its own target.
create table workflow_policy (
  singleton boolean primary key default true check (singleton),
  revision uuid not null default gen_random_uuid(),
  require_review boolean not null default false,
  critical integer not null default 7 check (critical between 1 and 3650),
  high integer not null default 30 check (high between 1 and 3650),
  medium integer not null default 90 check (medium between 1 and 3650),
  low integer not null default 180 check (low between 1 and 3650)
);
insert into workflow_policy default values;
revoke insert, delete on workflow_policy from panoptes_app;

create table workflow_ticket_meta (
  kind text not null check (kind in ('finding','case','alert')),
  id uuid not null,
  labels text[] not null default '{}',
  due_days integer check (due_days between 1 and 3650),
  change_id uuid,
  closed_target_at timestamptz,
  primary key (kind,id)
);

create function workflow_deadline(at_time timestamptz, urgency text, days integer)
returns timestamptz language sql stable set search_path=pg_catalog,public as $$
  select at_time + coalesce(days, case urgency
    when 'critical' then p.critical when 'high' then p.high
    when 'medium' then p.medium when 'low' then p.low end) * interval '24 hours'
  from workflow_policy p
$$;

create view workflow_tickets with (security_invoker=true) as
with records as (
  select 'case'::text as kind, id, title, severity, status, opened_at,
    assignee_account_id as owner_account_id, status='open' as active
  from cases
  union all
  select 'finding', id, title, severity, status, first_seen_at,
    owner_account_id, status in ('open','triaged','awaiting_promotion')
  from findings
), targets as (
  select r.*, coalesce(m.labels,'{}'::text[]) as labels,
    case when r.active then workflow_deadline(r.opened_at,r.severity,m.due_days)
      else m.closed_target_at end as target_at
  from records r left join workflow_ticket_meta m using(kind,id)
)
select targets.*, case when active then target_at end as due_at from targets;

-- A record resolved before this migration had no observed target.
-- Leave that target unknown instead of counting it as late or on time.
create table workflow_rules (
  id uuid primary key default gen_random_uuid(),
  name text not null check(length(btrim(name)) between 1 and 80),
  kind text not null check(kind in ('finding','alert')),
  filters jsonb not null check(jsonb_typeof(filters)='object'),
  actions jsonb not null check(jsonb_typeof(actions)='object'),
  created_at timestamptz not null default now(),
  removed_at timestamptz
);
create unique index workflow_live_rule on workflow_rules(lower(name)) where removed_at is null;

create table workflow_applications (
  id uuid primary key default gen_random_uuid(),
  rule_id uuid not null references workflow_rules,
  kind text not null check(kind in ('finding','alert')),
  subject_id uuid not null,
  severity text not null check(severity in ('info','low','medium','high','critical')),
  change_id uuid not null,
  applied_at timestamptz not null,
  outcome jsonb not null check(jsonb_typeof(outcome)='object'),
  notify boolean not null default false,
  playbook text check(playbook is null or (kind='alert' and playbook='case_review')),
  unique(rule_id,kind,subject_id,change_id)
);
create index workflow_applications_at on workflow_applications(applied_at desc,id desc);
revoke delete, update on workflow_applications from panoptes_app;

create table workflow_exceptions (
  id uuid primary key default gen_random_uuid(),
  finding_id uuid not null references findings,
  state text not null default 'pending' check(state in ('pending','approved','declined','expired','superseded')),
  initial_status text not null check(initial_status in ('open','triaged','awaiting_promotion')),
  severity text not null check(severity in ('info','low','medium','high')),
  reason text not null check(length(btrim(reason)) between 1 and 2000),
  days integer not null check(days between 1 and 90),
  requested_at timestamptz not null,
  requested_by_account_id uuid references accounts,
  rule_id uuid references workflow_rules,
  reviewed_by_account_id uuid references accounts,
  decided_at timestamptz,
  review_note text check(length(btrim(review_note)) between 1 and 2000),
  expires_at timestamptz,
  check(num_nonnulls(requested_by_account_id,rule_id)=1),
  check(state not in ('approved','declined') or num_nonnulls(reviewed_by_account_id,decided_at,review_note)=3),
  check(state <> 'approved' or (expires_at is not null and expires_at > decided_at))
);
create unique index workflow_single_live_review on workflow_exceptions(finding_id)
  where state in ('pending','approved');
create index workflow_exception_history on workflow_exceptions(requested_at desc,id desc);
create index workflow_exception_expiry on workflow_exceptions(expires_at) where state='approved';

-- A decision is about an exact severity and status. A changed open finding
-- needs a fresh request. A new severity also ends an active acceptance.
create function workflow_end_review() returns trigger language plpgsql
set search_path=pg_catalog,public as $$
declare previous_status text;
begin
  if old.status<>new.status or old.severity<>new.severity then
    update workflow_exceptions set state='superseded'
      where finding_id=old.id and state='pending';
  end if;
  if old.status='accepted_risk' and
    (old.status,old.severity,old.resolved_at,old.suppressed_reason)
      is distinct from (new.status,new.severity,new.resolved_at,new.suppressed_reason) then
    update workflow_exceptions set state='superseded'
      where finding_id=old.id and state='approved'
      returning initial_status into previous_status;
    if found and old.status=new.status then
      new.status:=previous_status;
      new.resolved_at:=null;
      new.suppressed_reason:=null;
    end if;
  end if;
  return new;
end
$$;
create trigger workflow_end_review before update on findings
  for each row execute function workflow_end_review();

-- A fresh occurrence begins on severity change. Retain the
-- first resolution target if a closed record is edited.
create function workflow_record_change() returns trigger language plpgsql
set search_path=pg_catalog,public as $$
declare
  k text:=tg_argv[0];
  opened timestamptz;
  finished boolean:=false;
  previously_finished boolean:=false;
  changed boolean:=tg_op='UPDATE' and old.severity<>new.severity;
begin
  case k
    when 'case' then
      opened:=new.opened_at;
      finished:=new.status='closed';
      previously_finished:=tg_op='UPDATE' and old.status='closed';
    when 'finding' then
      opened:=new.first_seen_at;
      finished:=new.status not in ('open','triaged','awaiting_promotion');
      previously_finished:=tg_op='UPDATE' and old.status not in ('open','triaged','awaiting_promotion');
    else null;
  end case;
  if changed or finished<>previously_finished then
    insert into workflow_ticket_meta as m(kind,id,change_id,closed_target_at)
      values(k,new.id,case when changed then gen_random_uuid() end,
             case when finished and not previously_finished then workflow_deadline(opened,new.severity,null) end)
      on conflict(kind,id) do update set
        change_id=coalesce(excluded.change_id,m.change_id),
        closed_target_at=case when not finished then null
          when previously_finished then m.closed_target_at
          else workflow_deadline(opened,new.severity,m.due_days) end;
  end if;
  return null;
end
$$;
create trigger workflow_track after insert or update on findings
  for each row execute function workflow_record_change('finding');
create trigger workflow_track after insert or update on cases
  for each row execute function workflow_record_change('case');
create trigger workflow_track after update of severity on alerts
  for each row execute function workflow_record_change('alert');

-- A rule can route a declared finding or handle an existing alert. Both
-- preview and processing read this projection, restricted to active records.
create view workflow_matches with (security_invoker=true) as
with subjects as (
  select 'finding'::text as kind, f.id, f.title, f.severity, f.source, f.rule_id,
    a.kind as asset_kind, a.key as asset_key, coalesce(parent.key,a.key) as root_key,
    f.location, null::uuid as case_id
  from findings f join assets a on a.id=f.asset_id
    left join assets parent on parent.id=a.parent_id and parent.kind='repo'
  where f.status in ('open','triaged','awaiting_promotion')
  union all
  select 'alert', a.id, coalesce(a.summary,d.title), a.severity, 'detection', d.key,
    null,null,null,null,a.case_id
  from alerts a join detections d on d.id=a.detection_id
    left join cases c on c.id=a.case_id
  where a.state<>'closed' and (a.case_id is null or c.status='open')
)
select s.*,coalesce(m.change_id,s.id) as change_id
from subjects s left join workflow_ticket_meta m using(kind,id);

create function workflow_eligible(s workflow_matches, conditions jsonb, effects jsonb)
returns boolean language sql immutable as $$
  select (not conditions ? 'severity' or s.severity=conditions->>'severity')
    and (not conditions ? 'source' or s.source=conditions->>'source')
    and (not conditions ? 'rule_id' or s.rule_id=conditions->>'rule_id')
    and (not conditions ? 'asset_kind' or s.asset_kind=conditions->>'asset_kind')
    and (not conditions ? 'repo' or s.root_key='repo:'||(conditions->>'repo'))
    and (not conditions ? 'path_prefix' or
      starts_with(s.location->>'path',conditions->>'path_prefix') or
      exists (select 1 from jsonb_array_elements_text(
        case when jsonb_typeof(s.location->'files')='array' then s.location->'files' else '[]' end
      ) as files(path) where starts_with(files.path,conditions->>'path_prefix')))
    and (not effects ? 'exception' or s.severity<>'critical')
$$;
