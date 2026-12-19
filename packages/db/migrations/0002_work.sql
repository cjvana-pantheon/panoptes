-- A repository is an asset. CI uploads can create assets without a repository connection.
create table assets (
  id uuid default gen_random_uuid() primary key,
  parent_id uuid references assets,
  key text unique not null check(valid_identifier(key)),
  name text not null,
  kind text not null check(kind in (
    'repo','branch','package','action_pin','container_image','runtime','database_object',
    'edge_function','site','domain','account','pull_request'
  )),
  first_seen_at timestamptz default now() not null,
  last_seen_at timestamptz default now() not null,
  retired_at timestamptz,
  attrs jsonb default '{}' not null check(jsonb_typeof(attrs)='object')
);
create index assets_parent on assets(parent_id);

create table findings (
  id uuid default gen_random_uuid() primary key,
  asset_id uuid not null references assets,
  fingerprint text unique not null,
  source text not null check(source in ('scanner','deep_analysis','posture','detection','intel')),
  rule_id text not null check(valid_identifier(rule_id)),
  severity text not null check(severity in ('critical','high','medium','low','info')),
  title text not null,
  status text default 'open' not null check(status in (
    'open','triaged','awaiting_promotion','fixed','false_positive','accepted_risk'
  )),
  owner_account_id uuid references accounts,
  suppressed_reason text,
  first_seen_at timestamptz default now() not null,
  last_seen_at timestamptz default now() not null,
  resolved_at timestamptz,
  description text,
  remediation text,
  location jsonb check(jsonb_typeof(location)='object'),
  evidence jsonb check(jsonb_typeof(evidence)='object'),
  seen_on jsonb default '{}' not null check(jsonb_typeof(seen_on)='object'
    and not jsonb_path_exists(seen_on,'strict $.* ? (@.type() != "string")','{}',true))
);
create index finding_subject on findings(asset_id);
create index finding_queue on findings(status,first_seen_at);

create table finding_comments (
  id uuid default gen_random_uuid() primary key,
  finding_id uuid not null references findings,
  body text not null,
  created_at timestamptz default now() not null,
  author_id uuid,
  author_kind text not null check(author_kind in ('system','account','token'))
);
create index finding_history on finding_comments(finding_id,created_at);

create table jobs (
  id uuid default gen_random_uuid() primary key,
  kind text not null check(valid_identifier(kind)),
  state text default 'queued' not null check(state in ('queued','claimed','done','failed')),
  priority integer default 0 not null,
  payload jsonb default '{}' not null check(jsonb_typeof(payload)='object'),
  dedupe_key text check(valid_identifier(dedupe_key)),
  created_at timestamptz default now() not null,
  run_after timestamptz default now() not null,
  lease_seconds integer default 300 not null,
  attempts integer default 0 not null,
  max_attempts integer default 3 not null,
  claimed_at timestamptz,
  claimed_by text check(valid_identifier(claimed_by)),
  heartbeat_at timestamptz,
  finished_at timestamptz,
  result jsonb check(jsonb_typeof(result)='object'),
  error text
);
create index job_order on jobs(state,priority desc,run_after);
create unique index job_live on jobs(dedupe_key)
  where dedupe_key is not null and state in ('queued','claimed');
