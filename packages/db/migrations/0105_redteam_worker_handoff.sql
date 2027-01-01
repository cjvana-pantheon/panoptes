-- The scanner hands one durable activity receipt to the worker for each workflow/run pair.
-- A live receipt is deduplicated; a terminal receipt is deduplicated only when the run is terminal.
-- A terminal receipt for an open run is requeued in place, preserving the single-row invariant.
-- Ten attempts let an active-run retry outlast the five-minute stale-run recovery window.
create function public.handoff_redteam_agent(p_workflow_id uuid, p_agent_run_id uuid)
returns table (job_id uuid, job_kind text, job_state text, deduplicated boolean)
language plpgsql
security definer
set search_path = pg_catalog
as $$
declare
  handoff_key text := 'redteam:agent:' || p_workflow_id::text || ':' || p_agent_run_id::text;
  wanted_payload jsonb := pg_catalog.jsonb_build_object(
    'workflow_id', p_workflow_id, 'agent_run_id', p_agent_run_id
  );
  run_state text;
  existing_id uuid;
  existing_kind text;
  existing_state text;
  existing_payload jsonb;
begin
  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(handoff_key, 1));

  select r.state into run_state
    from public.redteam_agent_runs r
    where r.id = p_agent_run_id and r.workflow_id = p_workflow_id
    for update;
  if not found then
    raise exception 'red-team agent run does not belong to the workflow'
      using errcode = '22023';
  end if;

  select j.id, j.kind, j.state, j.payload
    into existing_id, existing_kind, existing_state, existing_payload
    from public.jobs j
    where j.dedupe_key = handoff_key
    order by j.created_at desc, j.id desc
    limit 1;
  if found then
    if existing_kind <> 'redteam.agent' or existing_payload <> wanted_payload then
      raise exception 'conflicting red-team agent handoff' using errcode = '23505';
    end if;
    if existing_state in ('queued', 'claimed') or run_state in ('done', 'failed') then
      return query select existing_id, existing_kind, existing_state, true;
      return;
    end if;

    update public.jobs j
      set state = 'queued', attempts = 0, max_attempts = 10, run_after = pg_catalog.now(),
        claimed_at = null, claimed_by = null, heartbeat_at = null,
        finished_at = null, result = null, error = null
      where j.id = existing_id and j.state = existing_state
      returning j.id, j.kind, j.state into existing_id, existing_kind, existing_state;
    if not found then
      -- A worker won the state transition first; return its current receipt instead of inserting.
      return query
        select j.id, j.kind, j.state, true
        from public.jobs j
        where j.dedupe_key = handoff_key
        order by j.created_at desc, j.id desc
        limit 1;
      return;
    end if;
    return query select existing_id, existing_kind, existing_state, true;
    return;
  end if;

  insert into public.jobs
    (kind, payload, dedupe_key, priority, lease_seconds, max_attempts, created_at, run_after)
  values
    ('redteam.agent', wanted_payload, handoff_key, 10, 300, 10, pg_catalog.now(), pg_catalog.now())
  returning id, kind, state into existing_id, existing_kind, existing_state;

  return query select existing_id, existing_kind, existing_state, false;
end;
$$;

revoke all on public.jobs from panoptes_scanner;
revoke all on function public.handoff_redteam_agent(uuid, uuid) from public, panoptes_app;
grant execute on function public.handoff_redteam_agent(uuid, uuid) to panoptes_scanner;
