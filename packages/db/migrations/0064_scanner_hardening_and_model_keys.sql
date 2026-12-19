-- Encrypted UI-managed model provider keys, least-privilege panoptes_scanner role (S6),
-- and bounded scan_jobs retention + scheduling index (S7).

-- ---------------------------------------------------------------------------
-- Part A: Encrypted model provider secrets (AES-256-GCM envelope encryption).
-- Plaintext provider keys never enter this table, audit_log or backups.
-- ---------------------------------------------------------------------------
create table model_provider_secrets (
  provider text primary key check (provider = 'openrouter'),
  key_version smallint not null default 1 check (key_version = 1),
  iv bytea not null check (octet_length(iv) = 12),
  ciphertext bytea not null check (octet_length(ciphertext) between 1 and 1024),
  auth_tag bytea not null check (octet_length(auth_tag) = 16),
  key_masked text not null check (length(key_masked) between 10 and 64),
  key_fingerprint text not null check (key_fingerprint ~ '^[0-9a-f]{64}$'),
  updated_at timestamptz not null default now(),
  updated_by uuid references accounts(id) on delete set null
);

-- 0046 revoked default DELETE on public tables from panoptes_app. Grant full CRUD on
-- model_provider_secrets to panoptes_app so signed-in admins can save, rotate and clear UI keys.
grant select, insert, update, delete on model_provider_secrets to panoptes_app;

-- ---------------------------------------------------------------------------
-- Part B (S6): Least-privilege panoptes_scanner database role.
-- Starts NOLOGIN; prepareDatabase enables login when PANOPTES_SCANNER_DB_PASSWORD is supplied.
-- Zero privileges on accounts, sessions, signin_links or api_tokens.
-- ---------------------------------------------------------------------------
do $$
begin
  begin
    create role panoptes_scanner nologin noinherit nosuperuser nocreatedb nocreaterole nobypassrls noreplication;
  exception when duplicate_object or unique_violation then
    null;
  end;
  if exists (
    select 1 from pg_catalog.pg_roles r
    where r.rolname = 'panoptes_scanner' and (
      r.rolsuper or r.rolcreatedb or r.rolcreaterole or r.rolbypassrls or r.rolreplication
      or exists(select 1 from pg_catalog.pg_auth_members m where m.member = r.oid)
      or exists(select 1 from pg_catalog.pg_database d where d.datname = current_database() and d.datdba = r.oid)
    )
  ) then
    raise exception 'Scanner role has elevated privileges';
  end if;
  execute format('revoke temporary, create on database %I from panoptes_scanner', current_database());
end $$;

revoke all on schema public from panoptes_scanner;
grant usage on schema public to panoptes_scanner;

-- Findings triggers fire inbox_on_write() when high/critical findings are inserted or raised.
-- Pin search_path = pg_catalog across inbox_publish, inbox_notify and inbox_on_write and schema-
-- qualify all public.* references so SECURITY DEFINER trigger execution cannot search pg_temp or
-- public while keeping inbox delivery working without granting panoptes_scanner access to accounts
-- or inbox_* tables.
create or replace function public.inbox_publish(
  topic text, occurrence uuid, resource text, item uuid, urgency text, moment timestamptz,
  resolution text default null, amount integer default 1, open_cases integer default 0,
  late integer default 0
) returns void language sql set search_path = pg_catalog as $$
  with published as (
    insert into public.inbox_notices(kind,event_key,subject,subject_id,severity,created_at,
          outcome,total,cases,overdue,delivery)
      select topic,occurrence,resource,item,urgency,moment,resolution,amount,open_cases,late,
        case when t.discord and r.channel='ready' and r.checked_at>=moment-interval '5 minutes'
          then 'queued' else 'off' end
      from public.inbox_topics t cross join public.inbox_runtime r where t.kind=topic
      on conflict(kind,event_key) do nothing returning id
  )
  insert into public.inbox_recipients(account_id,notice_id)
    select a.id,p.id from public.accounts a cross join published p
    where a.disabled_at is null and (select inbox from public.inbox_topics where kind=topic);
$$;

create or replace function public.inbox_notify(
  topic text, resource text, item uuid, operation uuid, urgency text, moment timestamptz
) returns void language plpgsql set search_path = pg_catalog as $$
begin
  if topic not in ('workflow','playbook') or resource not in ('case','alert','finding') then
    raise exception 'Unknown notification category';
  end if;
  perform public.inbox_publish(topic,operation,resource,item,urgency,moment);
end $$;

create or replace function public.inbox_on_write() returns trigger language plpgsql
security definer set search_path = pg_catalog as $$
declare
  levels text[] := array['info','low','medium','high','critical'];
  streak public.inbox_health;
begin
  case tg_table_name
    when 'alerts' then
      if new.state<>'closed' then
        perform public.inbox_publish('alert',new.id,'alert',new.id,new.severity,now(),null,new.event_count);
      end if;
    when 'findings' then
      if new.status in ('open','triaged','awaiting_promotion')
         and new.severity in ('critical','high')
         and (tg_op='INSERT' or old.severity not in ('critical','high')) then
        perform public.inbox_publish('finding',new.id,'finding',new.id,new.severity,now());
      end if;
    when 'cases' then
      if new.status='open' then
        if tg_op='INSERT' or old.status='closed' then
          perform public.inbox_publish('case_opened',new.id,'case',new.id,new.severity,now());
        elsif array_position(levels,new.severity)>array_position(levels,old.severity) then
          perform public.inbox_publish('case_raised',md5(new.id::text||new.severity)::uuid,'case',new.id,new.severity,now());
        end if;
      end if;
    when 'response_actions' then
      if tg_op='INSERT' and new.state='proposed' then
        perform public.inbox_publish('proposal',new.id,'response',new.id,null,now());
      elsif tg_op='UPDATE' and new.state in ('done','failed','refused','not_found','no_change') then
        perform public.inbox_publish('response',new.id,'response',new.id,null,now(),new.state);
      end if;
    when 'workflow_applications' then
      if new.notify then
        perform public.inbox_notify('workflow',new.kind,new.subject_id,new.id,new.severity,new.applied_at);
      end if;
    when 'jobs' then
      if tg_op='UPDATE' and new.state=old.state then return null; end if;
      if new.state='done' then
        delete from public.inbox_health where kind='job' and fingerprint=md5(new.kind)::uuid;
      elsif new.state='failed' then
        insert into public.inbox_health as h(kind,fingerprint,since_at,failures)
          values('job',md5(new.kind)::uuid,now(),1)
          on conflict(kind,fingerprint) do update set failures=h.failures+1
          returning * into streak;
        if streak.failures=3 then
          perform public.inbox_publish('job_failed',streak.id,'job',new.id,null,now(),null,3);
        end if;
      end if;
  end case;
  return null;
end $$;
revoke all on function public.inbox_on_write() from public;

-- Explicitly narrow privileges for scanner engines only.
grant select, update on repos to panoptes_scanner;
grant select, insert, update, delete on inventory_items to panoptes_scanner;
grant select, insert, update on scan_jobs to panoptes_scanner;
grant select, insert, update on findings to panoptes_scanner;
grant select, insert on finding_comments to panoptes_scanner;
grant select, insert, update on assets to panoptes_scanner;
grant select, insert on intake_reports, intake_entries to panoptes_scanner;
grant select, insert, update on intel_items, intel_signals to panoptes_scanner;
grant select, insert, update, delete on intel_matches, eol_cycles to panoptes_scanner;
grant select, insert, update on address_sources to panoptes_scanner;
grant select, insert, delete on address_ranges, address_list_entries to panoptes_scanner;
grant usage on sequence address_ranges_id_seq, address_list_entries_id_seq to panoptes_scanner;
grant select, insert, update on registry_versions, supply_seen, release_notes to panoptes_scanner;
grant select, insert, update, delete on image_refs to panoptes_scanner;
grant select, insert, update on image_digests to panoptes_scanner;
grant select, insert, update on graph_nodes, graph_edges, chains to panoptes_scanner;
grant select on graph_target_marks to panoptes_scanner;
grant select, insert, update on pull_requests to panoptes_scanner;
grant select, update on domains to panoptes_scanner;
grant select, insert, update on discovered_hosts, discovered_repos, discovery_runs to panoptes_scanner;
grant select, insert, update on activity_sources, activity_views to panoptes_scanner;
grant select, insert, update, delete on activity_state to panoptes_scanner;
grant select, insert on events to panoptes_scanner;
grant usage on sequence events_id_seq to panoptes_scanner;
grant select, insert, update on identities to panoptes_scanner;
grant select on alerts, detections to panoptes_scanner;
grant select, insert, update, delete on identity_risk to panoptes_scanner;
grant select, insert, update on deep_audit_runs, deep_audit_units, deep_audit_findings to panoptes_scanner;
grant select, insert on ciem_snapshots to panoptes_scanner;
grant select, insert, delete on ciem_access_entries to panoptes_scanner;
grant select, insert, update, delete on data_classifications to panoptes_scanner;
grant select on hosted_baselines to panoptes_scanner;
grant select, insert on hosted_drift_checks to panoptes_scanner;
grant select on service_workspaces to panoptes_scanner;
grant select on workflow_policy to panoptes_scanner;
grant select, insert, update on workflow_ticket_meta to panoptes_scanner;
grant select, update on workflow_exceptions to panoptes_scanner;
grant select on model_settings to panoptes_scanner;
grant select, insert on model_calls to panoptes_scanner;
grant update (
  state, model_used, cost_micros, cost_source, tokens_in, tokens_out, tokens_cached,
  provider_request_id, error_class, finished_at
) on model_calls to panoptes_scanner;
grant select on model_provider_secrets to panoptes_scanner;
grant insert on audit_log to panoptes_scanner;
grant usage on sequence audit_log_id_seq to panoptes_scanner;
grant execute on function address_intel(inet) to panoptes_scanner;
grant execute on function enrich_event_addresses(integer) to panoptes_scanner;
grant execute on function truncate_event_addresses(timestamptz, integer) to panoptes_scanner;

-- Defense in depth: ensure zero access to identity and credential tables.
revoke all on accounts, sessions, signin_links, api_tokens from panoptes_scanner;

-- ---------------------------------------------------------------------------
-- Part B (S7): Bounded scan_jobs retention and per-repo scheduling index.
-- ---------------------------------------------------------------------------
create index scan_jobs_kind_repo_created_idx
  on scan_jobs (kind, (payload ->> 'repo'), created_at desc);

create index scan_jobs_finished_prune_idx
  on scan_jobs ((coalesce(finished_at, created_at)), id)
  where state in ('done', 'failed');

create function prune_scan_jobs_batch(cutoff timestamptz, max_rows integer)
returns integer
language plpgsql
security definer
set search_path = pg_catalog
set timezone = 'UTC'
as $$
declare
  batch_limit integer;
  removed integer;
begin
  if cutoff is null or max_rows is null or max_rows < 1 then
    return 0;
  end if;
  batch_limit := least(max_rows, 10000);
  with expired as (
    select id
    from public.scan_jobs
    where state in ('done', 'failed')
      and coalesce(finished_at, created_at) < cutoff
      and coalesce(finished_at, created_at) < now() - interval '30 days'
    order by coalesce(finished_at, created_at), id
    limit batch_limit
    for update skip locked
  )
  delete from public.scan_jobs j
  using expired e
  where j.id = e.id;
  get diagnostics removed = row_count;
  return removed;
end;
$$;
revoke all on function prune_scan_jobs_batch(timestamptz, integer) from public;
grant execute on function prune_scan_jobs_batch(timestamptz, integer) to panoptes_app;
