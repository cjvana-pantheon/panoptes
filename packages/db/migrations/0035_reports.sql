-- Opening dates and the latest resolutions can be reconstructed for older findings. Preserve
-- every later transition as it happens, including the target then in force and accepted reasons.
create table report_finding_history (
  id bigserial primary key,
  finding_id uuid not null,
  transition text not null check (transition in ('opened','reopened','fixed','accepted_risk','false_positive')),
  at timestamptz not null,
  source text not null check (source in ('scanner','intel','deep_analysis','detection','posture')),
  severity text not null check (severity in ('info','low','medium','high','critical')),
  first_seen_at timestamptz not null,
  target_at timestamptz,
  reason text,
  reconstructed boolean not null default false
);
create index report_finding_history_at_idx on report_finding_history (at);
create index report_finding_history_subject_idx on report_finding_history (finding_id, at);
revoke insert, update, delete on report_finding_history from panoptes_app;

-- The same row can close more than once. A severity change alone does not revise a prior week.
create function capture_finding_history() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  if tg_op = 'UPDATE' and new.status = old.status then return null; end if;
  if tg_op = 'INSERT' then
    insert into public.report_finding_history(finding_id, transition, at, source, severity, first_seen_at)
      values(new.id, 'opened', new.first_seen_at, new.source, new.severity, new.first_seen_at);
  end if;
  if new.status in ('fixed','accepted_risk','false_positive') then
    insert into public.report_finding_history
      (finding_id, transition, at, source, severity, first_seen_at, target_at, reason)
      values(new.id, new.status, coalesce(new.resolved_at,statement_timestamp()), new.source,
        new.severity, new.first_seen_at,
        (select closed_target_at from public.workflow_ticket_meta where kind='finding' and id=new.id),
        case when new.status = 'accepted_risk' then new.suppressed_reason end);
  elsif tg_op = 'UPDATE' and old.status in ('fixed','accepted_risk','false_positive') then
    insert into public.report_finding_history(finding_id, transition, at, source, severity, first_seen_at)
      values(new.id, 'reopened', statement_timestamp(), new.source, new.severity, new.first_seen_at);
  end if;
  return null;
end
$$;
revoke all on function capture_finding_history() from public;

-- Trigger order is alphabetical. Read the closed target after the workflow_track trigger.
create trigger zz_report_transition after insert or update on findings
  for each row execute function capture_finding_history();

insert into report_finding_history(finding_id, transition, at, source, severity, first_seen_at, reconstructed)
  select id, 'opened', first_seen_at, source, severity, first_seen_at, true from findings;
insert into report_finding_history
  (finding_id, transition, at, source, severity, first_seen_at, target_at, reason, reconstructed)
  select f.id, f.status, f.resolved_at, f.source, f.severity, f.first_seen_at, m.closed_target_at,
    case when f.status='accepted_risk' then f.suppressed_reason end, true
  from findings f left join workflow_ticket_meta m on m.kind='finding' and m.id=f.id
  where f.resolved_at is not null and f.status in ('fixed','accepted_risk','false_positive');

-- Keep structured case citations after a saved hunt expires. Alert event_ids already have a
-- durable home. No user text, addresses or second copy of the events are needed.
create table report_case_events (
  case_id uuid not null references cases(id) on delete cascade,
  event_id bigint not null references events(id),
  primary key (case_id, event_id)
);
create index report_case_event_idx on report_case_events(event_id);
create index alerts_event_ids_idx on alerts using gin(event_ids);
revoke insert, update, delete on report_case_events from panoptes_app;

-- Existing structured case timelines and evidence can include an event_id or event_ids.
-- Only read explicit references. Never infer references from a note or description.
create function case_event_ids(items jsonb) returns setof bigint
language sql stable set search_path = pg_catalog, pg_temp as $$
  select distinct case when pg_input_is_valid(ref.value, 'bigint') then ref.value::bigint end
  from jsonb_array_elements(items) as item(value)
  cross join lateral jsonb_array_elements_text(
    jsonb_build_array(item.value->'event_id') ||
    case when item.value->>'type' = 'event' then jsonb_build_array(item.value->'id') else '[]' end ||
    case when jsonb_typeof(item.value->'event_ids')='array' then item.value->'event_ids' else '[]' end
  ) as ref(value)
$$;
revoke all on function case_event_ids(jsonb) from public;

create function hold_case_events() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  if tg_table_name = 'hunt_matches' then
    insert into public.report_case_events(case_id, event_id)
      select new.case_id, e.id from public.events e where e.id = any(new.sample_event_ids)
      on conflict do nothing;
  elsif new.timeline <> '[]' or new.evidence <> '[]' then
    insert into public.report_case_events(case_id, event_id)
      select new.id, e.id from public.case_event_ids(new.timeline || new.evidence) r(id)
      join public.events e using (id)
      on conflict do nothing;
  end if;
  return null;
end
$$;
revoke all on function hold_case_events() from public;

create trigger report_hunt_case_hold after insert or update of case_id, sample_event_ids on hunt_matches
  for each row when (new.case_id is not null) execute function hold_case_events();
create trigger report_case_hold after insert or update of timeline, evidence on cases
  for each row execute function hold_case_events();

insert into report_case_events(case_id,event_id)
  select h.case_id, e.id from hunt_matches h
  cross join lateral unnest(h.sample_event_ids) r(id)
  join events e on e.id=r.id where h.case_id is not null
  on conflict do nothing;
insert into report_case_events(case_id,event_id)
  select c.id, e.id from cases c
  cross join lateral case_event_ids(c.timeline || c.evidence) r(id)
  join events e on e.id=r.id where c.timeline <> '[]' or c.evidence <> '[]'
  on conflict do nothing;

-- Each batch commits its removals, checkpoint and audit together. The runtime role still cannot
-- delete activity directly, choose a cutoff or change the retained references or checkpoints.
create table report_retention_runs (
  day timestamptz primary key,
  cutoff timestamptz not null,
  updated_at timestamptz not null,
  removed bigint not null check (removed >= 0),
  batches integer not null check (batches > 0),
  complete boolean not null
);
revoke insert, update, delete on report_retention_runs from panoptes_app;

create function prune_activity_batch() returns boolean
language plpgsql security definer set search_path = pg_catalog, pg_temp set timezone = 'UTC' as $$
declare
  today timestamptz := date_trunc('day', now());
  boundary timestamptz;
  finished boolean;
  n integer;
begin
  if not pg_try_advisory_xact_lock(hashtextextended('events.retention',0)) then return false; end if;
  select cutoff, complete into boundary, finished from public.report_retention_runs where day=today;
  if finished then return false; end if;
  boundary := coalesce(boundary, now() - interval '13 months');

  -- An active case or alert writer takes precedence. Yield and try again on the next cycle.
  begin
    lock table public.alerts, public.hunt_matches, public.cases in share mode nowait;
  exception when lock_not_available then
    return false;
  end;
  with expired as (
    select e.id from public.events e
    where e.at < boundary
      and not exists (select 1 from public.report_case_events c where c.event_id=e.id)
      and not exists (select 1 from public.alerts a where a.event_ids @> array[e.id])
    order by e.at, e.id limit 5000
  )
  delete from public.events e using expired where e.id=expired.id;
  get diagnostics n = row_count;
  finished := n < 5000;
  insert into public.report_retention_runs as r(day, cutoff, updated_at, removed, batches, complete)
    values(today, boundary, now(), n, 1, finished)
    on conflict (day) do update set updated_at=now(), removed=r.removed+n,
      batches=r.batches+1, complete=finished;
  insert into public.audit_log(actor_kind, capability, outcome, args)
    values('system','retention.prune','ok',
      jsonb_build_object('cutoff',boundary,'removed',n,'complete',finished));
  return not finished;
end
$$;
revoke all on function prune_activity_batch() from public;
grant execute on function prune_activity_batch() to panoptes_app;
