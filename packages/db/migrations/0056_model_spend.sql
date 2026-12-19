-- Model calls made by the installation itself are off until an administrator
-- turns them on. Amounts are whole micro-dollars. The provider credential is a
-- server-side file and never enters this database.
--
-- One hundred dollars a month is the highest cap this table accepts. Raising
-- that ceiling is a deliberate migration, not a setting.
create table model_settings (
  singleton boolean primary key default true check (singleton),
  revision integer not null default 1 check (revision >= 1),
  enabled boolean not null default false,
  monthly_cap_micros integer not null default 100000000
    check (monthly_cap_micros between 0 and 100000000),
  daily_cap_micros integer not null default 10000000
    check (daily_cap_micros between 0 and 100000000),
  profiles jsonb not null default '{}' check (jsonb_typeof(profiles) = 'object'),
  -- When an administrator last released the hold on a profile, by profile name.
  hold_releases jsonb not null default '{}' check (jsonb_typeof(hold_releases) = 'object'),
  -- The worker reports whether it can read the credential, when that last
  -- changed, and what the provider last said about the key's limit and usage.
  key_present boolean not null default false,
  key_seen_at timestamptz,
  key_check text check (key_check in ('ok','key_missing','unauthorized','forbidden',
    'rate_limited','unavailable','unreachable','timeout','malformed','invalid_setting')),
  key_checked_at timestamptz,
  key_limit_micros integer check (key_limit_micros between 0 and 2000000000),
  key_limit_reset text check (key_limit_reset in ('daily','weekly','monthly')),
  key_usage_month_micros integer check (key_usage_month_micros between 0 and 2000000000),
  key_usage_day_micros integer check (key_usage_day_micros between 0 and 2000000000),
  changed_by uuid references accounts,
  changed_at timestamptz,
  check (daily_cap_micros <= monthly_cap_micros)
);
insert into model_settings default values;
revoke insert, delete on model_settings from panoptes_app;

-- One row per attempted call. A reservation is written and committed before
-- the request leaves, so an interrupted process cannot spend unseen. Spend is
-- the cost of reserved and settled rows, or the reserved bound while the cost
-- is unknown. A reservation whose process stopped is settled at its bound.
create table model_calls (
  id uuid primary key default gen_random_uuid(),
  profile text not null
    check (profile in ('triage','search','unit_rank','investigation','audit_review')),
  purpose text not null check (valid_identifier(purpose)),
  router text not null check (router in ('auto','pinned')),
  requested_models text[] not null
    check (array_ndims(requested_models) = 1 and cardinality(requested_models) between 1 and 8),
  model_used text check (length(model_used) between 1 and 200),
  state text not null check (state in ('reserved','settled','failed','refused','released')),
  reserved_micros integer not null check (reserved_micros between 0 and 2000000000),
  cost_micros integer check (cost_micros between 0 and 2000000000),
  cost_source text check (cost_source in ('reported','bound')),
  tokens_in integer check (tokens_in >= 0),
  tokens_out integer check (tokens_out >= 0),
  tokens_cached integer check (tokens_cached >= 0),
  provider_request_id text check (length(provider_request_id) between 1 and 200),
  error_class text check (error_class in ('unauthorized','payment_required','limit_reached',
    'in_flight_budget','forbidden','rate_limited','no_allowed_model','bad_request','unavailable',
    'timeout','aborted','unreachable','disconnected','malformed','too_large','invalid_setting',
    'generation_error','budget_exceeded','per_call_cap','key_missing','invalid_output',
    'cost_over_bound','unexpected_model','abandoned')),
  actor_kind text not null check (actor_kind in ('system','account','token')),
  actor_id uuid,
  reserved_at timestamptz not null,
  finished_at timestamptz,
  check ((state = 'reserved') = (finished_at is null)),
  check ((cost_micros is null) = (cost_source is null)),
  check (state <> 'settled' or cost_micros is not null)
);
create index model_calls_recent on model_calls(reserved_at desc, id desc);
create index model_calls_open on model_calls(reserved_at) where state = 'reserved';
-- The two reads made under the reservation lock. Refused and released rows are
-- in neither index, so a caller that retries on a spent budget does not slow them.
create index model_calls_spend on model_calls(reserved_at) where state in ('reserved','settled');
create index model_calls_held on model_calls(profile, finished_at)
  where state = 'settled' and error_class in ('cost_over_bound','unexpected_model');

-- The application cannot erase a call or change what was reserved, for whom
-- or when.
revoke update, delete, truncate on model_calls from panoptes_app;
grant update(state,model_used,cost_micros,cost_source,tokens_in,tokens_out,tokens_cached,
  provider_request_id,error_class,finished_at) on model_calls to panoptes_app;

-- An outcome is recorded once: a row leaves `reserved` a single time and is
-- final after that. The one exception is a reservation that was given up and
-- settled at its bound: an answer that arrives late may replace the bound with
-- the cost the provider reported, which is lower unless it is recorded as the
-- anomaly that holds the profile.
create function guard_model_call() returns trigger language plpgsql set search_path = '' as $$
begin
  if old.state = 'reserved' and new.state <> 'reserved' then
    return new;
  end if;
  if old.state = 'settled' and old.error_class = 'abandoned' and old.cost_source = 'bound'
     and new.state = 'settled' and new.cost_source = 'reported'
     and (new.cost_micros <= old.cost_micros or new.error_class = 'cost_over_bound') then
    return new;
  end if;
  raise exception 'a model call records its outcome once';
end;
$$;
create trigger guard_model_call before update on model_calls
  for each row execute function guard_model_call();
