-- Security platform schema foundations:
-- - Feature #1: Generalised security_monitor views (25 core views + config-driven extra views)
--   and target-scoped alert subjects.
-- - Feature #2: finding_suppressions workspace suppression and auto-triage rules.
-- - Feature #3: deployed_commits multi-environment deployment-to-finding correlation.
-- - Feature #4: desktop_release_feeds and append-only desktop_release_checks.
-- - Feature #5: append-only finding_remediation_briefs cached advisory AI fix briefs.

-- ---------------------------------------------------------------------------
-- Feature #1: Ensure activity_views allows valid PostgreSQL view identifiers and add alerts.subject_key.
-- ---------------------------------------------------------------------------
alter table activity_views
  drop constraint activity_views_view_check,
  add constraint activity_views_view_check check (view ~ '^[a-z][a-z0-9_]{0,62}$');

alter table alerts
  add column subject_key text check (
    subject_key is null or (length(btrim(subject_key)) > 0 and length(subject_key) <= 300)
  );

create index alerts_detection_subject_idx
  on alerts (detection_id, subject_key, last_event_at desc)
  where subject_key is not null;

-- ---------------------------------------------------------------------------
-- Feature #2: Workspace suppression and auto-triage rules.
-- Soft-revoked rather than deleted so audit history remains intact.
-- ---------------------------------------------------------------------------
create table finding_suppressions (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(name) <= 120 and length(btrim(name)) between 1 and 120),
  repo_name text check (
    repo_name is null or (length(repo_name) <= 200 and length(btrim(repo_name)) > 0)
  ),
  source text check (source is null or (length(source) <= 64 and length(btrim(source)) > 0)),
  rule_pattern text not null check (
    length(rule_pattern) <= 200 and length(btrim(rule_pattern)) between 1 and 200
  ),
  path_glob text check (
    path_glob is null or (length(path_glob) <= 300 and length(btrim(path_glob)) > 0)
  ),
  action text not null check (
    action in ('suppress_at_scan', 'auto_false_positive', 'lower_severity')
  ),
  target_severity text check (
    target_severity is null or target_severity in ('low', 'info')
  ),
  reason text not null check (length(reason) <= 500 and length(btrim(reason)) between 4 and 500),
  expires_at timestamptz not null,
  allow_critical boolean not null default false,
  created_by uuid references accounts (id),
  created_at timestamptz not null default now(),
  revoked_at timestamptz,
  revoked_by uuid references accounts (id),
  hit_count integer not null default 0 check (hit_count >= 0),
  last_hit_at timestamptz,
  check (
    (
      action = 'lower_severity'
      and target_severity is not null
      and target_severity in ('low', 'info')
    )
    or (action <> 'lower_severity' and target_severity is null)
  )
);

create index finding_suppressions_active_idx
  on finding_suppressions (expires_at)
  where revoked_at is null;

create unique index finding_suppressions_active_name_idx
  on finding_suppressions (lower(btrim(name)))
  where revoked_at is null;

revoke update, delete, truncate on finding_suppressions from panoptes_app;
grant select, insert on finding_suppressions to panoptes_app;
grant update (revoked_at, revoked_by, hit_count, last_hit_at)
  on finding_suppressions to panoptes_app;
grant select on finding_suppressions to panoptes_scanner;
grant update (hit_count, last_hit_at) on finding_suppressions to panoptes_scanner;

-- ---------------------------------------------------------------------------
-- Feature #3: Multi-environment deployed commits for finding correlation.
-- ---------------------------------------------------------------------------
create table deployed_commits (
  repo_name text not null check (
    length(repo_name) <= 200 and length(btrim(repo_name)) between 1 and 200
  ),
  environment text not null check (environment in ('staging', 'production')),
  commit_sha text not null check (commit_sha ~ '^[0-9a-f]{7,64}$'),
  provider text not null check (provider in ('netlify', 'github', 'manual')),
  deployment_url text check (
    deployment_url is null or (length(deployment_url) <= 500 and length(btrim(deployment_url)) > 0)
  ),
  deployed_at timestamptz not null,
  updated_at timestamptz not null default now(),
  primary key (repo_name, environment)
);

grant select, insert, update on deployed_commits to panoptes_app;
revoke delete, truncate on deployed_commits from panoptes_app;
grant select on deployed_commits to panoptes_scanner;

-- ---------------------------------------------------------------------------
-- Feature #4: Desktop release feeds and append-only verification checks.
-- ---------------------------------------------------------------------------
create table desktop_release_feeds (
  id uuid primary key default gen_random_uuid(),
  app_key text not null unique check (app_key ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  repo_name text not null check (
    length(repo_name) <= 200 and length(btrim(repo_name)) between 1 and 200
  ),
  tag_prefix text not null check (
    length(tag_prefix) <= 64 and length(btrim(tag_prefix)) between 1 and 64
  ),
  feed_base_url text not null check (
    feed_base_url ~ '^https://[^/\s]+' and length(feed_base_url) <= 500
  ),
  manifest_files text[] not null check (
    cardinality(manifest_files) between 1 and 12
    and array_position(manifest_files, null) is null
    and array_position(manifest_files, '') is null
  ),
  enabled boolean not null default true,
  last_checked_at timestamptz,
  last_version text check (last_version is null or length(last_version) <= 64),
  last_status text not null default 'not_run' check (
    last_status in ('ok', 'drifted', 'not_run', 'error')
  ),
  last_snapshot jsonb not null default '{}'::jsonb check (jsonb_typeof(last_snapshot) = 'object'),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table desktop_release_checks (
  id uuid primary key default gen_random_uuid(),
  feed_id uuid not null references desktop_release_feeds (id) on delete cascade,
  checked_at timestamptz not null default now(),
  status text not null check (status in ('ok', 'drifted', 'not_run', 'error')),
  live_version text check (live_version is null or length(live_version) <= 64),
  github_release_tag text check (github_release_tag is null or length(github_release_tag) <= 128),
  diffs jsonb not null default '[]'::jsonb check (jsonb_typeof(diffs) = 'array'),
  observed jsonb not null default '{}'::jsonb check (jsonb_typeof(observed) = 'object')
);

create index desktop_release_checks_feed_checked_idx
  on desktop_release_checks (feed_id, checked_at desc);

grant select, insert, update on desktop_release_feeds to panoptes_app;
revoke delete, truncate on desktop_release_feeds from panoptes_app;
grant select on desktop_release_feeds to panoptes_scanner;
grant update (last_checked_at, last_version, last_status, last_snapshot, updated_at)
  on desktop_release_feeds to panoptes_scanner;

grant select, insert on desktop_release_checks to panoptes_app, panoptes_scanner;
revoke update, delete, truncate on desktop_release_checks from panoptes_app, panoptes_scanner;

-- ---------------------------------------------------------------------------
-- Feature #5: Append-only cached advisory AI remediation briefs.
-- ---------------------------------------------------------------------------
create table finding_remediation_briefs (
  id uuid primary key default gen_random_uuid(),
  finding_id uuid not null references findings (id) on delete cascade,
  evidence_hash text not null check (evidence_hash ~ '^[0-9a-f]{64}$'),
  brief jsonb not null check (jsonb_typeof(brief) = 'object'),
  model_call_id uuid references model_calls (id),
  created_by_kind text not null check (created_by_kind in ('account', 'token', 'system')),
  created_by_id uuid,
  created_at timestamptz not null default now(),
  unique (finding_id, evidence_hash)
);

create index finding_remediation_briefs_finding_idx
  on finding_remediation_briefs (finding_id, created_at desc);

grant select, insert on finding_remediation_briefs to panoptes_app;
revoke update, delete, truncate on finding_remediation_briefs from panoptes_app;
revoke all on finding_remediation_briefs from panoptes_scanner;
