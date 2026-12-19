-- Round 2 security, performance and operational hardening:
-- - Partial and GIN indexes for rundown.list, graph.neighbors and enrich_event_addresses.
-- - Guard NULL/non-positive max_rows in enrich_event_addresses.
-- - Permit one-time bound -> bound anomaly recording in guard_model_call without lowering cost
--   or mutating immutable reservation fields.
-- - Track worker-observed secret file presence in model_settings.file_key_present.
-- - Add bounded attempt tracking and 30-day retention pruning for security_searches.

-- ---------------------------------------------------------------------------
-- Part A: Hot-path indexes for rundown.list, graph.neighbors and events enrichment.
-- ---------------------------------------------------------------------------
create index intel_matches_open_finding_idx
  on intel_matches (finding_id)
  where state = 'open' and finding_id is not null;

create index ciem_access_overly_repo_idx
  on ciem_access_entries (repo_id, resource_name)
  where overly_permissive and repo_id is not null;

create index data_classifications_exposed_idx
  on data_classifications (repo_id, asset_id)
  where exposure = 'public'
     or (data_class in ('pii', 'financial', 'credentials')
         and exposure in ('public', 'authenticated'));

create index chains_open_steps_gin_idx
  on chains using gin (steps jsonb_path_ops)
  where status = 'open';

create index events_intel_truncated_pending_idx
  on events (id)
  where ip is not null and ip_truncated_at is not null and intel_at is null;

-- ---------------------------------------------------------------------------
-- Part B: Guard NULL / non-positive max_rows in enrich_event_addresses.
-- ---------------------------------------------------------------------------
create or replace function public.enrich_event_addresses(max_rows integer)
returns table (enriched integer, not_enrichable integer)
language plpgsql
security definer
set search_path = pg_catalog
as $$
declare
  batch_limit integer;
  filled integer;
begin
  if max_rows is null or max_rows < 1 then
    return query select 0, 0;
    return;
  end if;
  if not exists (select 1 from public.address_sources s where s.last_ok_at is not null) then
    return query select 0, 0;
    return;
  end if;
  batch_limit := least(max_rows, 10000);
  with picked as (
    select e.id, e.ip from public.events e
    where e.ip is not null and e.ip_truncated_at is null and e.intel_at is null
    order by e.id
    limit batch_limit
    for update skip locked
  ), found as (
    select p.id, i.country, i.asn, i.asn_name, i.lists
    from picked p cross join lateral public.address_intel(p.ip) i
  )
  update public.events e set
    country = coalesce(e.country, f.country),
    asn = coalesce(e.asn, f.asn),
    asn_name = f.asn_name,
    address_lists = f.lists,
    intel_at = now()
  from found f
  where e.id = f.id;
  get diagnostics filled = row_count;
  return query
    select filled,
           (select count(*)::integer from public.events e
            where e.ip is not null and e.ip_truncated_at is not null and e.intel_at is null);
end;
$$;
revoke all on function public.enrich_event_addresses(integer) from public;
grant execute on function public.enrich_event_addresses(integer) to panoptes_app, panoptes_scanner;

-- ---------------------------------------------------------------------------
-- Part C: Permit late bound -> bound anomaly recording in guard_model_call.
-- ---------------------------------------------------------------------------
create or replace function public.guard_model_call()
returns trigger
language plpgsql
set search_path = pg_catalog
as $$
begin
  if old.state = 'reserved' and new.state <> 'reserved' then
    return new;
  end if;
  if new.id = old.id
     and new.profile = old.profile
     and new.purpose = old.purpose
     and new.router = old.router
     and new.requested_models = old.requested_models
     and new.reserved_micros = old.reserved_micros
     and new.actor_kind = old.actor_kind
     and new.actor_id is not distinct from old.actor_id
     and new.reserved_at = old.reserved_at then
    if old.state = 'settled' and old.error_class = 'abandoned' and old.cost_source = 'bound'
       and new.state = 'settled' and new.cost_source = 'reported'
       and (new.cost_micros <= old.cost_micros or new.error_class = 'cost_over_bound') then
      return new;
    end if;
    if old.state = 'settled'
       and (old.error_class = 'abandoned' or old.error_class is null)
       and old.cost_source = 'bound'
       and new.state = 'settled' and new.cost_source = 'bound'
       and new.cost_micros >= old.cost_micros
       and (new.cost_micros = old.cost_micros or new.error_class = 'cost_over_bound')
       and new.error_class in ('cost_over_bound', 'unexpected_model') then
      return new;
    end if;
  end if;
  raise exception 'a model call records its outcome once';
end;
$$;

-- ---------------------------------------------------------------------------
-- Part D: Persist worker-observed secret file presence in model_settings.
-- ---------------------------------------------------------------------------
alter table model_settings
  add column file_key_present boolean not null default false;

update model_settings ms
set file_key_present = true
where ms.key_present
  and not exists (
    select 1 from model_provider_secrets s where s.provider = 'openrouter'
  );

-- ---------------------------------------------------------------------------
-- Part E: Bounded attempts and 30-day retention pruner for security_searches.
-- ---------------------------------------------------------------------------
alter table security_searches
  add column attempts integer not null default 0 check (attempts >= 0);

create index security_searches_finished_prune_idx
  on security_searches (finished_at, id)
  where state = 'done';

create function public.prune_security_searches_batch(cutoff timestamptz, max_rows integer)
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
    from public.security_searches
    where state = 'done'
      and finished_at < cutoff
      and finished_at < now() - interval '30 days'
    order by finished_at, id
    limit batch_limit
    for update skip locked
  )
  delete from public.security_searches s
  using expired e
  where s.id = e.id;
  get diagnostics removed = row_count;
  return removed;
end;
$$;
revoke all on function public.prune_security_searches_batch(timestamptz, integer) from public;
grant execute on function public.prune_security_searches_batch(timestamptz, integer) to panoptes_app;

-- Refresh planner statistics on small/low-row tables queried by rundown.list.
analyze workflow_policy, alerts, cases, domains, chains,
        ciem_access_entries, data_classifications, intel_matches, intel_signals;
