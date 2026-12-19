-- Local delivery is transactional. A relay is optional and must be enabled by
-- topic. Notice history holds only application ids, fixed values and counts.
create table inbox_topics(
  kind text primary key check(kind in (
    'alert','case_opened','case_raised','digest','finding','job_failed',
    'overdue','playbook','proposal','provider_stale','response','workflow')),
  inbox boolean default true not null,
  discord boolean default false not null,
  version integer default 1 not null check(version > 0)
);
insert into inbox_topics(kind) values
  ('alert'),('case_opened'),('case_raised'),('digest'),('finding'),('job_failed'),
  ('overdue'),('playbook'),('proposal'),('provider_stale'),('response'),('workflow');

create table inbox_runtime(
  singleton boolean primary key default true check(singleton),
  installed_at timestamptz not null default now(),
  checked_at timestamptz,
  channel text default 'off' not null check(channel in ('off','ready','invalid')),
  paused_until timestamptz
);
insert into inbox_runtime default values;
revoke insert,delete on inbox_runtime,inbox_topics from panoptes_app;

create table inbox_notices(
  id uuid default gen_random_uuid() primary key,
  kind text not null check(kind in (
    'alert','case_opened','case_raised','digest','finding','job_failed','overdue',
    'playbook','proposal','provider_stale','response','workflow','test')),
  event_key uuid not null,
  subject text not null check(subject in ('finding','alert','case','job','provider','response','summary')),
  subject_id uuid,
  severity text check(severity in ('critical','high','medium','low','info')),
  outcome text check(outcome in ('done','failed','refused','not_found','no_change')),
  total integer default 1 not null check(total>=0),
  cases integer default 0 not null check(cases>=0),
  overdue integer default 0 not null check(overdue>=0),
  created_at timestamptz default now() not null,
  delivery text default 'off' not null check(delivery in (
    'off','queued','posting','sent','unknown','failed','grouped','skipped')),
  attempts integer default 0 not null check(attempts between 0 and 3),
  retry_at timestamptz,
  grouped integer default 0 not null check(grouped>=0),
  unique(kind,event_key),
  check((subject_id is null)=(subject='summary'))
);
create index inbox_newest on inbox_notices(created_at desc,id desc);
create index inbox_pending on inbox_notices(delivery,created_at,id)
  where delivery in ('queued','posting');
create index inbox_last_test on inbox_notices(created_at desc) where kind='test';

create table inbox_recipients(
  account_id uuid references accounts on delete cascade not null,
  notice_id uuid references inbox_notices on delete cascade not null,
  read_at timestamptz,
  primary key(account_id,notice_id)
);
create index inbox_fanout on inbox_recipients(notice_id);
create index inbox_unseen on inbox_recipients(account_id) where read_at is null;

create table inbox_attempts(
  notice_id uuid references inbox_notices not null,
  attempt integer not null check(attempt between 1 and 3),
  started_at timestamptz not null,
  result text not null check(result in ('posting','sent','unknown','refused','unavailable','limited')),
  primary key(notice_id,attempt)
);
create index inbox_budget on inbox_attempts(started_at desc);
revoke delete on inbox_attempts from panoptes_app;

-- Rotate the incident id after a successful job or a fresh feed checkpoint.
create table inbox_health(
  id uuid default gen_random_uuid() primary key,
  kind text not null check(kind in ('job','provider')),
  fingerprint uuid not null,
  since_at timestamptz not null,
  failures integer default 0 not null check(failures>=0),
  unique(kind,fingerprint)
);

-- Event uniqueness covers retries and concurrent workers. Only accounts active
-- when the item appears get an unread receipt. Nothing imports older events.
create function inbox_publish(
  topic text, occurrence uuid, resource text, item uuid, urgency text, moment timestamptz,
  resolution text default null, amount integer default 1, open_cases integer default 0,
  late integer default 0
) returns void language sql set search_path=pg_catalog,public as $$
  with published as (
    insert into inbox_notices(kind,event_key,subject,subject_id,severity,created_at,
          outcome,total,cases,overdue,delivery)
      select topic,occurrence,resource,item,urgency,moment,resolution,amount,open_cases,late,
        case when t.discord and r.channel='ready' and r.checked_at>=moment-interval '5 minutes'
          then 'queued' else 'off' end
      from inbox_topics t cross join inbox_runtime r where t.kind=topic
      on conflict(kind,event_key) do nothing returning id
  )
  insert into inbox_recipients(account_id,notice_id)
    select a.id,p.id from accounts a cross join published p
    where a.disabled_at is null and (select inbox from inbox_topics where kind=topic);
$$;

create function inbox_notify(
  topic text, resource text, item uuid, operation uuid, urgency text, moment timestamptz
) returns void language plpgsql set search_path=pg_catalog,public as $$
begin
  if topic not in ('workflow','playbook') or resource not in ('case','alert','finding') then
    raise exception 'Unknown notification category';
  end if;
  perform inbox_publish(topic,operation,resource,item,urgency,moment);
end $$;

create function inbox_on_write() returns trigger language plpgsql
set search_path=pg_catalog,public as $$
declare
  levels text[] := array['info','low','medium','high','critical'];
  streak inbox_health;
begin
  case tg_table_name
    when 'alerts' then
      if new.state<>'closed' then
        perform inbox_publish('alert',new.id,'alert',new.id,new.severity,now(),null,new.event_count);
      end if;
    when 'findings' then
      if new.status in ('open','triaged','awaiting_promotion')
         and new.severity in ('critical','high')
         and (tg_op='INSERT' or old.severity not in ('critical','high')) then
        perform inbox_publish('finding',new.id,'finding',new.id,new.severity,now());
      end if;
    when 'cases' then
      if new.status='open' then
        if tg_op='INSERT' or old.status='closed' then
          perform inbox_publish('case_opened',new.id,'case',new.id,new.severity,now());
        elsif array_position(levels,new.severity)>array_position(levels,old.severity) then
          perform inbox_publish('case_raised',md5(new.id::text||new.severity)::uuid,'case',new.id,new.severity,now());
        end if;
      end if;
    when 'response_actions' then
      if tg_op='INSERT' and new.state='proposed' then
        perform inbox_publish('proposal',new.id,'response',new.id,null,now());
      elsif tg_op='UPDATE' and new.state in ('done','failed','refused','not_found','no_change') then
        perform inbox_publish('response',new.id,'response',new.id,null,now(),new.state);
      end if;
    when 'workflow_applications' then
      if new.notify then
        perform inbox_notify('workflow',new.kind,new.subject_id,new.id,new.severity,new.applied_at);
      end if;
    when 'jobs' then
      if tg_op='UPDATE' and new.state=old.state then return null; end if;
      if new.state='done' then
        delete from inbox_health where kind='job' and fingerprint=md5(new.kind)::uuid;
      elsif new.state='failed' then
        insert into inbox_health(kind,fingerprint,since_at,failures)
          values('job',md5(new.kind)::uuid,now(),1)
          on conflict(kind,fingerprint) do update set failures=inbox_health.failures+1
          returning * into streak;
        if streak.failures=3 then
          perform inbox_publish('job_failed',streak.id,'job',new.id,null,now(),null,3);
        end if;
      end if;
  end case;
  return null;
end $$;

create trigger inbox_alert after insert on alerts for each row execute function inbox_on_write();
create trigger inbox_finding after insert or update of severity on findings for each row execute function inbox_on_write();
create trigger inbox_case after insert or update of status,severity on cases for each row execute function inbox_on_write();
create trigger inbox_response after insert or update of state on response_actions for each row execute function inbox_on_write();
create trigger inbox_workflow after insert on workflow_applications for each row execute function inbox_on_write();
create trigger inbox_job after insert or update of state on jobs for each row
  when(new.state in ('done','failed')) execute function inbox_on_write();
