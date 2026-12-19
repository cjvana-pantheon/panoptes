-- Personal account budgets and a durable human review record.
create table investigator_runs (
  id uuid primary key default gen_random_uuid(),
  item_id uuid not null references analysis_items(id),
  case_id uuid not null references cases(id),
  runner_id uuid not null references api_tokens(id),
  evidence_hash text not null,
  started_at timestamptz not null,
  finished_at timestamptz,
  outcome text not null check (outcome in ('running','draft','failed','stale','accepted','dismissed')),
  failure text check (failure in ('timeout','unavailable','invalid','interrupted')),
  reviewed_by uuid references accounts(id),
  reviewed_at timestamptz,
  input_tokens integer check (input_tokens >= 0),
  output_tokens integer check (output_tokens >= 0)
);
create unique index investigator_running_idx on investigator_runs(item_id) where outcome='running';
create index investigator_queue_idx on investigator_runs(started_at desc);
create index investigator_item_idx on investigator_runs(item_id, started_at desc);
create index investigator_case_idx on investigator_runs(case_id, started_at desc);
revoke delete on investigator_runs from panoptes_app;

-- One opt-in per person. The desktop grants are separate from ChatGPT credentials.
create table investigator_preferences (
 account_id uuid primary key references accounts(id),
 paired_id uuid unique references api_tokens(id),
 revision integer not null default 1 check (revision >= 1),
 enabled boolean not null default false,
 attempt_limit integer not null default 5 check (attempt_limit between 1 and 100),
 reserve_percent integer not null default 25 check (reserve_percent between 0 and 95),
 checked_at timestamptz,
 runner_state text check (runner_state in ('connecting','online','limited','unavailable'))
);
revoke delete on investigator_preferences from panoptes_app;
