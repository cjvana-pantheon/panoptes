create table reference_lists (
  id uuid default gen_random_uuid() primary key,
  name text unique not null check(length(name) between 1 and 60 and lower(name)=name),
  description text check(length(description)<=2000),
  value_type text not null check(value_type in (
    'string','address','user_agent','email_domain','identity','asn','country'
  )),
  created_at timestamptz default now() not null,
  updated_at timestamptz default now() not null,
  created_by_kind text not null check(created_by_kind in ('system','account','token')),
  created_by_id uuid
);
create table reference_list_entries (
  id uuid default gen_random_uuid() primary key,
  list_id uuid not null references reference_lists on delete cascade,
  value text not null check(length(value) between 1 and 300),
  unique(list_id,value),
  reason text check(length(reason)<=1000),
  added_by_kind text not null check(added_by_kind in ('system','account','token')),
  added_by_id uuid,
  added_at timestamptz default now() not null,
  expires_at timestamptz
);

create table hunts (
  id uuid default gen_random_uuid() primary key,
  state text default 'queued' not null check(state in ('queued','running','done','failed')),
  started_by_kind text not null check(started_by_kind in ('system','account','token')),
  started_by_id uuid,
  since timestamptz not null,
  until timestamptz not null,
  check(since<until),
  detection_key text check(length(detection_key)<=60),
  rule_version integer check(rule_version>=1),
  document jsonb not null check(jsonb_typeof(document)='object'),
  result jsonb check(jsonb_typeof(result)='object'),
  created_at timestamptz default now() not null,
  finished_at timestamptz
);
create index recent_hunts on hunts(created_at desc);
create table hunt_matches (
  id uuid default gen_random_uuid() primary key,
  hunt_id uuid not null references hunts on delete cascade,
  case_id uuid references cases,
  severity text not null check(severity in ('critical','high','medium','low','info')),
  first_at timestamptz not null,
  last_at timestamptz not null,
  sample_event_ids bigint[] not null check(cardinality(sample_event_ids)<=10),
  event_count integer not null check(event_count>0),
  network text check(length(network)<=100),
  identity_key text check(length(identity_key)<=320),
  summary text check(length(summary)<=2000),
  evidence jsonb default '{}' not null check(jsonb_typeof(evidence)='object')
);
create index hunt_results on hunt_matches(hunt_id);
