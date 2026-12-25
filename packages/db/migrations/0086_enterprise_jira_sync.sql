-- Jira ticketing sync: policies, the tickets each policy tracks, the findings tied to each ticket,
-- and what every run did. A policy starts disabled and in preview mode. The worker runs it.
--
-- Least-privilege role contract:
-- - panoptes_app: SELECT, INSERT, UPDATE on policies, links and items; SELECT, INSERT on runs and
--   run actions (append-only). No DELETE or TRUNCATE.
-- - panoptes_scanner: no privileges on any of these tables.

create table ticketing_sync_policies (
  id uuid primary key default gen_random_uuid(),
  name text not null unique check (length(btrim(name)) between 1 and 120),
  alert_sink_id uuid references alert_sinks(id) on delete set null,
  project_key text not null check (project_key ~ '^[A-Z][A-Z0-9_]{1,15}$'),
  issue_type text not null default 'Task' check (length(btrim(issue_type)) between 1 and 64),
  mode text not null default 'preview' check (mode in ('preview', 'live')),
  grouping_mode text not null default 'per_resource_severity_date' check (
    grouping_mode in ('per_resource_severity_date', 'per_owner_remediation_unit', 'per_finding')
  ),
  min_severity text not null default 'medium' check (
    min_severity in ('critical', 'high', 'medium', 'low', 'info')
  ),
  kev_bypasses_min_severity boolean not null default true,
  require_fix_available boolean not null default true,
  bypass_fix_gate_for_kev boolean not null default true,
  exclude_sandbox boolean not null default true,
  skip_p2_not_exploitable boolean not null default true,
  honor_vex_not_affected boolean not null default false,
  allow_lower_only_writeback boolean not null default false,
  auto_close_resolved boolean not null default true,
  reopen_window_days integer not null default 7 check (reopen_window_days between 0 and 90),
  close_transitions text[] not null default array['Done', 'Closed', 'Resolved']::text[],
  reopen_transitions text[] not null default array['Reopen', 'Reopened', 'To Do', 'Open']::text[],
  max_creates_per_run integer not null default 25 check (max_creates_per_run between 1 and 200),
  sync_interval_minutes integer not null default 60 check (sync_interval_minutes between 15 and 1440),
  max_description_chars integer not null default 32000 check (
    max_description_chars between 4000 and 32000
  ),
  exclude_path_globs text[] not null default '{}'::text[],
  field_mapping jsonb not null default '{}'::jsonb check (jsonb_typeof(field_mapping) = 'object'),
  labels text[] not null default array['panoptes']::text[],
  enabled boolean not null default false,
  -- What an administrator approved for live mode. A change to any setting that decides what is
  -- written to Jira no longer matches it, so the policy goes back to preview.
  approved_config_hash text check (approved_config_hash ~ '^[0-9a-f]{64}$'),
  approved_by uuid references accounts(id) on delete set null,
  approved_at timestamptz,
  lease_id uuid,
  lease_expires_at timestamptz,
  next_run_at timestamptz,
  last_run_at timestamptz,
  last_run_status text check (last_run_status in ('ok', 'partial', 'error')),
  -- Each Jira account live runs have signed in as, with the last time. What it did until then was the
  -- sync, and what it did later was the person whose account it is.
  jira_accounts jsonb not null default '{}'::jsonb check (jsonb_typeof(jira_accounts) = 'object'),
  created_by uuid references accounts(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint ticketing_sync_policies_live_approved_check check (
    mode = 'preview' or (approved_config_hash is not null and approved_at is not null)
  ),
  constraint ticketing_sync_policies_lease_check check (
    (lease_id is null) = (lease_expires_at is null)
  )
);

-- One row per ticket. The row is written before the ticket is created, so a lost answer leaves a
-- row that says so. create_unknown: Jira may or may not have the ticket, and nothing creates it
-- again until a ticket with the marker is found or an administrator says there is none.
create table ticketing_sync_links (
  id uuid primary key default gen_random_uuid(),
  policy_id uuid not null references ticketing_sync_policies(id) on delete cascade,
  group_key text not null check (group_key ~ '^[0-9a-f]{64}$'),
  group_label text not null check (length(btrim(group_label)) between 1 and 400),
  part_index integer not null default 1 check (part_index >= 1),
  -- A label on the Jira ticket, derived from the policy, group and part, so a database restored
  -- from an older backup still finds the ticket.
  marker text not null unique check (marker ~ '^panoptes-[0-9a-f]{24}$'),
  site_url text not null check (site_url ~ '^https://[^/?#@]+$'),
  project_key text not null check (project_key ~ '^[A-Z][A-Z0-9_]{1,15}$'),
  external_issue_key text check (external_issue_key ~ '^[A-Z][A-Z0-9_]{1,15}-[0-9]{1,10}$'),
  external_issue_id text check (external_issue_id ~ '^[0-9]{1,20}$'),
  state text not null check (
    state in ('creating', 'create_unknown', 'create_failed', 'open', 'closed_by_automation',
              'closed_manual', 'missing')
  ),
  original_severity text not null check (
    original_severity in ('critical', 'high', 'medium', 'low', 'info')
  ),
  -- The level sent on create, then the one Jira last showed. Null when no severity field is
  -- mapped or its value is not.
  synced_severity text check (synced_severity in ('critical', 'high', 'medium', 'low', 'info')),
  -- Whether the ticket's KEV field last showed yes.
  kev_flagged boolean not null default false,
  -- Jira fields a person changed. Nothing writes them again.
  manual_override_fields text[] not null default '{}'::text[],
  -- content_hash: the findings the ticket was last told about. attachment_hash: the last CSV.
  content_hash text check (content_hash ~ '^[0-9a-f]{64}$'),
  attachment_hash text check (attachment_hash ~ '^[0-9a-f]{64}$'),
  -- Set before a transition is sent, so the next run can tell its own close from a person's.
  pending_action text check (pending_action in ('close', 'reopen')),
  -- The ticket's last status change before that, by Jira's clock. Later ones came after the request.
  pending_after timestamptz,
  excepted_at timestamptz,
  exception_until timestamptz,
  exception_note text check (length(exception_note) <= 1000),
  last_error text check (length(last_error) <= 1000),
  closed_at timestamptz,
  last_synced_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (policy_id, group_key, part_index),
  constraint ticketing_sync_links_key_check check (
    external_issue_key is not null or state in ('creating', 'create_unknown', 'create_failed')
  ),
  constraint ticketing_sync_links_closed_check check (
    closed_at is not null or state not in ('closed_by_automation', 'closed_manual')
  ),
  constraint ticketing_sync_links_pending_check check (
    (pending_action is null) = (pending_after is null)
  ),
  constraint ticketing_sync_links_exception_check check (
    excepted_at is not null or (exception_until is null and exception_note is null)
  )
);

create unique index ticketing_sync_links_issue_idx
  on ticketing_sync_links (site_url, external_issue_key)
  where external_issue_key is not null;
create index ticketing_sync_links_policy_state_idx
  on ticketing_sync_links (policy_id, state, created_at desc, id desc);

-- One row per finding on a ticket: one vulnerability in one package at one path on one resource. It
-- never moves to another ticket. Only resolved and resource_retired count toward closing. A finding
-- that comes back after its ticket closed for good gets a new row, and the old one is superseded.
create table ticketing_sync_items (
  id uuid primary key default gen_random_uuid(),
  policy_id uuid not null references ticketing_sync_policies(id) on delete cascade,
  link_id uuid not null references ticketing_sync_links(id) on delete cascade,
  vuln_id text not null check (
    vuln_id ~ '^(CVE-[0-9]{4}-[0-9]{4,19}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$'
  ),
  claimed_as text[] not null,
  cloud_resource_id uuid references cloud_resources(id) on delete set null,
  resource_uid text not null,
  resource_name text not null,
  owner_team text,
  software_ids uuid[] not null,
  package_name text not null,
  installed_versions text[] not null,
  fixed_versions text[] not null default '{}'::text[],
  fixed_os_builds text[] not null default '{}'::text[],
  source_layer text not null check (
    source_layer in ('os_package', 'image_layer', 'runtime_unpacked', 'library', 'kernel', 'userdata')
  ),
  location_path text not null default '',
  original_severity text not null check (
    original_severity in ('critical', 'high', 'medium', 'low', 'info')
  ),
  effective_severity text check (
    effective_severity in ('critical', 'high', 'medium', 'low', 'info')
  ),
  kev_state text not null check (kev_state in ('listed', 'not_listed', 'unknown')),
  first_detected date not null,
  -- The package list that last showed the finding. Only a newer complete list can resolve it.
  affected_at timestamptz not null,
  state text not null default 'open' check (
    state in ('open', 'resolved', 'withdrawn_claim', 'resource_retired', 'filtered_by_policy',
              'moved')
  ),
  state_reason text not null check (length(state_reason) between 1 and 80),
  state_changed_at timestamptz not null,
  -- When the ticket was first told about it: in its create, its description or a comment.
  listed_at timestamptz,
  superseded_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create unique index ticketing_sync_items_finding_idx
  on ticketing_sync_items
    (policy_id, cloud_resource_id, vuln_id, lower(package_name collate "C"), location_path)
  where superseded_at is null;
create index ticketing_sync_items_link_idx on ticketing_sync_items (link_id, id);

create table ticketing_sync_runs (
  id uuid primary key default gen_random_uuid(),
  policy_id uuid not null references ticketing_sync_policies(id) on delete cascade,
  mode text not null check (mode in ('preview', 'live')),
  status text not null check (status in ('ok', 'partial', 'error')),
  config_hash text not null check (config_hash ~ '^[0-9a-f]{64}$'),
  finding_count integer not null default 0 check (finding_count >= 0),
  tracked_count integer not null default 0 check (tracked_count >= 0),
  created_count integer not null default 0 check (created_count >= 0),
  updated_count integer not null default 0 check (updated_count >= 0),
  closed_count integer not null default 0 check (closed_count >= 0),
  reopened_count integer not null default 0 check (reopened_count >= 0),
  deferred_count integer not null default 0 check (deferred_count >= 0),
  error_count integer not null default 0 check (error_count >= 0),
  unresolved_create_count integer not null default 0 check (unresolved_create_count >= 0),
  skipped_counts jsonb not null default '{}'::jsonb check (jsonb_typeof(skipped_counts) = 'object'),
  field_check text not null check (field_check in ('ok', 'failed', 'not_checked')),
  field_problems text[] not null default '{}'::text[],
  coverage_status text check (coverage_status in ('complete', 'partial', 'no_data')),
  -- Null when the run failed before it had a plan.
  plan_hash text check (plan_hash ~ '^[0-9a-f]{64}$'),
  -- The earlier preview that holds this run's actions, when the plan has not changed since.
  plan_run_id uuid references ticketing_sync_runs(id) on delete cascade,
  summary text not null check (length(summary) between 1 and 2000),
  started_at timestamptz not null,
  finished_at timestamptz not null,
  constraint ticketing_sync_runs_plan_check check (plan_hash is not null or status = 'error')
);

create index ticketing_sync_runs_policy_started_idx
  on ticketing_sync_runs (policy_id, started_at desc, id desc);

create table ticketing_sync_run_actions (
  run_id uuid not null references ticketing_sync_runs(id) on delete cascade,
  position integer not null check (position >= 1),
  action text not null check (
    action in ('create', 'adopt', 'set_severity', 'set_kev', 'update_description', 'comment',
               'attach', 'close', 'reopen', 'attention')
  ),
  outcome text not null check (
    outcome in ('planned', 'done', 'deferred', 'blocked', 'failed', 'unknown')
  ),
  group_label text not null,
  part_index integer not null check (part_index >= 1),
  issue_key text,
  note text check (length(note) <= 1000),
  detail jsonb not null default '{}'::jsonb check (jsonb_typeof(detail) = 'object'),
  primary key (run_id, position)
);

revoke all on ticketing_sync_policies, ticketing_sync_links, ticketing_sync_items,
  ticketing_sync_runs, ticketing_sync_run_actions from public, panoptes_scanner;

grant select, insert, update on ticketing_sync_policies, ticketing_sync_links, ticketing_sync_items
  to panoptes_app;
revoke delete, truncate on ticketing_sync_policies, ticketing_sync_links, ticketing_sync_items
  from panoptes_app;

grant select, insert on ticketing_sync_runs, ticketing_sync_run_actions to panoptes_app;
revoke update, delete, truncate on ticketing_sync_runs, ticketing_sync_run_actions
  from panoptes_app;
