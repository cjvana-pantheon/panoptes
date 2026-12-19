-- Support server-side case investigations through the capped model provider,
-- plain-language security search requests, and late hold-anomaly recording
-- after a reservation was settled as abandoned.

-- A late answer after the reaper may arrive without a reported cost while
-- still naming an off-list model. Accept that anomaly once at the existing
-- bound so the profile is held without lowering counted spend.
create or replace function guard_model_call() returns trigger language plpgsql set search_path = '' as $$
begin
  if old.state = 'reserved' and new.state <> 'reserved' then
    return new;
  end if;
  if old.state = 'settled' and old.error_class = 'abandoned' and old.cost_source = 'bound'
     and new.state = 'settled' and new.cost_source = 'reported'
     and (new.cost_micros <= old.cost_micros or new.error_class = 'cost_over_bound') then
    return new;
  end if;
  if old.state = 'settled' and old.error_class = 'abandoned' and old.cost_source = 'bound'
     and new.state = 'settled' and new.cost_source = 'bound'
     and new.cost_micros = old.cost_micros
     and new.error_class in ('cost_over_bound', 'unexpected_model') then
    return new;
  end if;
  raise exception 'a model call records its outcome once';
end;
$$;

-- Server-owned investigator runs use the installation's model provider instead
-- of a personal Codex API token. Existing rows default to codex with runner_id.
alter table investigator_runs
  alter column runner_id drop not null,
  add column runner_kind text not null default 'codex'
    check (runner_kind in ('codex', 'model_provider')),
  add column model_call_id uuid references model_calls(id),
  add constraint investigator_runs_runner_check check (
    (runner_kind = 'codex' and runner_id is not null and model_call_id is null)
    or (runner_kind = 'model_provider' and runner_id is null)
  );
create index investigator_model_call_idx on investigator_runs(model_call_id)
  where model_call_id is not null;

-- Plain-language security search requests. The API queues a request for the
-- worker (which holds the optional provider key file) or completes it directly
-- with a deterministic keyword fallback when model use is off or unavailable.
create table security_searches (
  id uuid primary key default gen_random_uuid(),
  account_id uuid not null references accounts(id),
  question text not null check (char_length(btrim(question)) between 1 and 500),
  requested_targets text[] check (
    requested_targets is null
    or (
      array_ndims(requested_targets) = 1
      and cardinality(requested_targets) between 1 and 4
      and requested_targets <@ array['findings', 'cases', 'assets', 'events']::text[]
    )
  ),
  requested_limit integer not null default 10 check (requested_limit between 1 and 25),
  state text not null check (state in ('queued', 'running', 'done')),
  mode text check (mode in ('model', 'fallback')),
  fallback_reason text check (fallback_reason in (
    'switched_off',
    'key_missing',
    'profile_held',
    'budget_exceeded',
    'per_call_cap',
    'provider_error',
    'invalid_output'
  )),
  plan jsonb check (plan is null or jsonb_typeof(plan) = 'object'),
  explanation text check (explanation is null or char_length(explanation) <= 1000),
  model_call_id uuid references model_calls(id),
  created_at timestamptz not null,
  started_at timestamptz,
  finished_at timestamptz,
  check ((state = 'done') = (finished_at is not null)),
  check ((state = 'done') = (mode is not null)),
  check ((state = 'done') = (plan is not null)),
  check (mode is distinct from 'model' or fallback_reason is null),
  check (mode is distinct from 'fallback' or fallback_reason is not null)
);
create index security_searches_account_idx
  on security_searches(account_id, created_at desc, id desc);
create index security_searches_pending_idx on security_searches(created_at, id)
  where state in ('queued', 'running');
revoke delete, truncate on security_searches from panoptes_app;
