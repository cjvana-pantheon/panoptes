-- Expire the saved run, not its case. Match rows cascade from hunts. Structured
-- event holds belong to the case and survive both the cascade and case closure.
create index hunts_expiry on hunts(finished_at, id) where state in ('done','failed');

create function prune_hunts_batch() returns integer
language plpgsql security definer set search_path = pg_catalog, pg_temp set timezone = 'UTC' as $$
declare
  boundary timestamptz := now() - interval '90 days';
  expired uuid[];
  matches integer;
  removed integer;
begin
  if not pg_try_advisory_xact_lock(hashtextextended('events.retention',0)) then return 0; end if;

  -- At most 20 runs of up to 500 match groups per cycle. Never use the query
  -- window or creation time to shorten a slow or delayed run's result lifetime.
  select array_agg(candidate.id) into expired from (
    select id from public.hunts
    where state in ('done','failed') and finished_at < boundary
    order by finished_at, id limit 20 for update skip locked
  ) candidate;
  if expired is null then return 0; end if;

  -- Opening a case locks the match before writing the durable event holds.
  -- Yield the batch instead of waiting for that writer during the cascade.
  begin
    perform 1 from public.hunt_matches where hunt_id = any(expired) for update nowait;
    get diagnostics matches = row_count;
  exception when lock_not_available then
    return 0;
  end;

  delete from public.hunts where id = any(expired);
  get diagnostics removed = row_count;
  insert into public.audit_log(actor_kind, capability, outcome, args)
    values('system','retention.hunts','ok',
      jsonb_build_object('cutoff',boundary,'removed',removed,'matches',matches));
  return removed;
end
$$;
revoke all on function prune_hunts_batch() from public;
grant execute on function prune_hunts_batch() to panoptes_app;
