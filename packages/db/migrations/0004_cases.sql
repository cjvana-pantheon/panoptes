create table detections (
  id uuid default gen_random_uuid() primary key,
  key text unique not null,
  title text not null,
  description text check(length(description)<=2000),
  severity text not null check(severity in ('critical','high','medium','low','info')),
  enabled boolean default false not null,
  enabled_at timestamptz,
  kind text default 'code' not null check(kind in ('rule','code')),
  version integer check(version>=1),
  check((version is not null)=(kind='rule')),
  builtin boolean default true not null,
  definition jsonb not null check(jsonb_typeof(definition)='object'),
  must_fire_replay text,
  must_not_fire_replay text,
  cursor_event_id bigint default 0 not null,
  last_run_at timestamptz,
  last_proved_at timestamptz,
  last_replay_at timestamptz,
  last_replay_passed boolean,
  created_by text not null,
  created_at timestamptz default now() not null,
  updated_at timestamptz default now() not null
);
create table detection_versions (
  id uuid default gen_random_uuid() primary key,
  detection_id uuid not null references detections on delete cascade,
  version integer not null check(version>0),
  unique(detection_id,version),
  document jsonb not null check(jsonb_typeof(document)='object'),
  created_at timestamptz default now() not null,
  created_by_kind text not null check(created_by_kind in ('system','account','token')),
  created_by_id uuid
);

create table cases (
  id uuid default gen_random_uuid() primary key,
  title text not null,
  severity text not null check(severity in ('critical','high','medium','low','info')),
  status text default 'open' not null check(status in ('open','closed')),
  verdict text default 'undetermined' not null check(verdict in ('undetermined','confirmed','benign','suspicious')),
  opened_at timestamptz default now() not null,
  closed_at timestamptz,
  updated_at timestamptz default now() not null,
  last_alert_at timestamptz default now() not null,
  written_by_kind text not null check(written_by_kind in ('system','account','token')),
  written_by_id uuid,
  assignee_account_id uuid references accounts,
  identity_keys text[] default '{}' not null,
  network_keys text[] default '{}' not null,
  evidence jsonb default '[]' not null check(jsonb_typeof(evidence)='array'),
  timeline jsonb default '[]' not null check(jsonb_typeof(timeline)='array'),
  recommended_action jsonb check(jsonb_typeof(recommended_action)='object')
);
create index active_cases on cases(status,last_alert_at desc);

create table case_notes (
  id uuid default gen_random_uuid() primary key,
  case_id uuid references cases on delete cascade not null,
  body text not null check(length(body) between 1 and 20000),
  author_id uuid,
  author_kind text not null check(author_kind in ('system','account','token')),
  created_at timestamptz default now() not null
);
create index case_history on case_notes(case_id,created_at);

create table alerts (
  id uuid default gen_random_uuid() primary key,
  detection_id uuid references detections not null,
  case_id uuid references cases,
  at timestamptz default now() not null,
  severity text not null check(severity in ('critical','high','medium','low','info')),
  state text default 'new' not null check(state in ('new','investigating','closed')),
  actor_kind text check(actor_kind in ('user','anonymous','admin','system','api_key','share_link')),
  actor_id text,
  network text check(length(network)<=100),
  event_ids bigint[] default '{}' not null,
  first_event_at timestamptz not null,
  last_event_at timestamptz not null,
  event_count integer default 0 not null check(event_count>=0),
  summary text,
  evidence jsonb default '{}' not null check(jsonb_typeof(evidence)='object'),
  rule_version integer check(rule_version>=1),
  updated_at timestamptz default now() not null
);
create index detection_activity on alerts(detection_id,last_event_at);
create index detection_period on alerts(detection_id,at);
create index related_alerts on alerts(case_id);

create table analysis_items (
  id uuid default gen_random_uuid() primary key,
  kind text not null check(kind='case'),
  subject_id uuid not null,
  priority integer default 0 not null,
  state text default 'queued' not null check(state in ('queued','claimed','done')),
  created_at timestamptz default now() not null,
  claims integer default 0 not null check(claims>=0),
  claimed_by text check(length(claimed_by)<=300),
  claimed_at timestamptz,
  heartbeat_at timestamptz,
  lease_seconds integer default 1800 not null check(lease_seconds between 60 and 86400),
  lease_expires_at timestamptz,
  completed_by_kind text check(completed_by_kind in ('system','account','token')),
  completed_by_id uuid,
  completed_at timestamptz,
  verdict text check(verdict in ('benign','true_positive','needs_more_data')),
  conclusion text check(length(conclusion)<=20000),
  proposals jsonb default '{}' not null check(jsonb_typeof(proposals)='object')
);
create index analysis_order on analysis_items(state,priority desc,created_at);
create unique index active_review on analysis_items(kind,subject_id) where state in ('queued','claimed');

create table response_actions (
  id uuid default gen_random_uuid() primary key,
  case_id uuid references cases,
  action text not null,
  state text default 'proposed' not null constraint response_actions_state_check
    check(state in ('proposed','approved','done','failed')),
  target_kind text not null,
  target_id text not null,
  proposed_by_id uuid,
  proposed_by_kind text not null check(proposed_by_kind in ('system','account','token')),
  approved_by_account_id uuid references accounts,
  result jsonb check(jsonb_typeof(result)='object'),
  undo jsonb check(jsonb_typeof(undo)='object'),
  created_at timestamptz default now() not null,
  updated_at timestamptz default now() not null
);
revoke delete on audit_log, cases, findings, case_notes, finding_comments, alerts, response_actions, detection_versions from panoptes_app;
