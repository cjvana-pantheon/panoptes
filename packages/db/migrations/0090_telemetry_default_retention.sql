-- Telemetry default-partition bounded retention and rolling 24h SIEM rule hit buckets.
--
-- 1. Adds public.prune_default_telemetry_events_batch(timestamptz, integer), a hardened
--    SECURITY DEFINER helper so panoptes_app (API + worker runtime) can delete expired rows
--    inside public.edr_events_default and public.siem_events_default in bounded batches
--    without granting direct DELETE privileges on append-only telemetry tables and without
--    ever dropping the default partitions. Enforces the same mandatory 7-day UTC retention
--    floor as drop_expired_telemetry_partitions(date).
-- 2. Adds hit_buckets jsonb on public.siem_correlation_rules so siem.rules_list and
--    siem.ingest maintain true rolling 24-hour match counts in O(1) instead of monotonic
--    lifetime counters.
--
-- Least-privilege role contract:
-- - panoptes_app: EXECUTE on prune_default_telemetry_events_batch(timestamptz, integer);
--   existing SELECT/INSERT/UPDATE on siem_correlation_rules covers hit_buckets; direct
--   DELETE on edr_events_default and siem_events_default stays revoked.
-- - panoptes_scanner & PUBLIC: zero privileges.

alter table public.siem_correlation_rules
  add column hit_buckets jsonb not null default '{}'::jsonb
  check (jsonb_typeof(hit_buckets) = 'object');

create function public.prune_default_telemetry_events_batch(
  p_cutoff timestamptz,
  p_max_rows integer
) returns integer
language plpgsql
security definer
set search_path = pg_catalog
set timezone = 'UTC'
as $$
declare
  v_batch_limit integer;
  v_half_limit integer;
  v_floor timestamptz;
  v_effective_cutoff timestamptz;
  v_edr_removed integer := 0;
  v_edr_extra integer := 0;
  v_siem_removed integer := 0;
  v_siem_limit integer := 0;
  v_remaining integer := 0;
begin
  if p_cutoff is null then
    raise exception 'p_cutoff must not be null' using errcode = '22004';
  end if;
  if p_max_rows is null or p_max_rows < 1 then
    raise exception 'p_max_rows must be positive' using errcode = '22023';
  end if;

  v_batch_limit := least(p_max_rows, 10000);
  v_floor := ((pg_catalog.timezone('UTC', pg_catalog.now()))::date - 7)::timestamp at time zone 'UTC';
  v_effective_cutoff := least(p_cutoff, v_floor);

  -- Fair-share bounded deletion so neither default partition can starve the other while
  -- keeping total rows removed strictly <= v_batch_limit.
  v_half_limit := greatest(1, v_batch_limit / 2);

  with expired_edr as (
    select observed_at, id
    from public.edr_events_default
    where observed_at < v_effective_cutoff
    order by observed_at asc, id asc
    limit v_half_limit
    for update skip locked
  )
  delete from public.edr_events_default d
  using expired_edr e
  where d.observed_at = e.observed_at
    and d.id = e.id;
  get diagnostics v_edr_removed = row_count;

  v_siem_limit := v_batch_limit - v_edr_removed;
  if v_siem_limit > 0 then
    with expired_siem as (
      select observed_at, id
      from public.siem_events_default
      where observed_at < v_effective_cutoff
      order by observed_at asc, id asc
      limit v_siem_limit
      for update skip locked
    )
    delete from public.siem_events_default d
    using expired_siem e
    where d.observed_at = e.observed_at
      and d.id = e.id;
    get diagnostics v_siem_removed = row_count;
  end if;

  v_remaining := v_batch_limit - v_edr_removed - v_siem_removed;
  if v_remaining > 0 and v_edr_removed = v_half_limit then
    with expired_edr_extra as (
      select observed_at, id
      from public.edr_events_default
      where observed_at < v_effective_cutoff
      order by observed_at asc, id asc
      limit v_remaining
      for update skip locked
    )
    delete from public.edr_events_default d
    using expired_edr_extra e
    where d.observed_at = e.observed_at
      and d.id = e.id;
    get diagnostics v_edr_extra = row_count;
  end if;

  return v_edr_removed + v_edr_extra + v_siem_removed;
end
$$;

revoke all on function public.prune_default_telemetry_events_batch(timestamptz, integer)
  from public, panoptes_app, panoptes_scanner;
grant execute on function public.prune_default_telemetry_events_batch(timestamptz, integer)
  to panoptes_app;
