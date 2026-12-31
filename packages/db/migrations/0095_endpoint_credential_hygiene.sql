-- 0095_endpoint_credential_hygiene.sql
-- Endpoint plaintext credential-file hygiene policies, per-host remediation cases,
-- and append-only metadata file events (zero file contents or secret material stored).
-- Least privilege: zero DELETE/TRUNCATE for panoptes_app; zero grants for panoptes_scanner.

create table endpoint_credential_policies (
  credential_class text primary key check (
    credential_class in (
      'ssh_private_key',
      'cloud_sa_key',
      'aws_credentials',
      'kubeconfig',
      'docker_auth',
      'dotenv',
      'git_credentials',
      'netrc',
      'npmrc',
      'db_password_file',
      'cloud_user_creds',
      'cli_token'
    )
  ),
  mode text not null default 'report_only' check (mode in ('disabled', 'report_only', 'enforce_notify')),
  due_days integer not null default 21 check (due_days between 1 and 180),
  reminder_days integer not null default 7 check (reminder_days between 0 and 90),
  remediation_summary text not null check (
    length(btrim(remediation_summary)) between 3 and 500 and length(remediation_summary) <= 500
  ),
  guide_url text check (
    guide_url is null or (guide_url ~ '^https://[^[:space:][:cntrl:]]+$' and length(guide_url) <= 400)
  ),
  updated_by uuid references accounts (id) on delete set null,
  updated_at timestamptz not null default now(),
  check (reminder_days <= due_days)
);

create table endpoint_credential_cases (
  id uuid primary key default gen_random_uuid(),
  machine_key text not null check (length(btrim(machine_key)) between 1 and 160 and length(machine_key) <= 160),
  owner_handle text check (
    owner_handle is null or (length(btrim(owner_handle)) between 1 and 160 and length(owner_handle) <= 160)
  ),
  os_family text not null default 'unknown' check (os_family in ('macos', 'linux', 'windows', 'unknown')),
  credential_class text not null check (
    credential_class in (
      'ssh_private_key',
      'cloud_sa_key',
      'aws_credentials',
      'kubeconfig',
      'docker_auth',
      'dotenv',
      'git_credentials',
      'netrc',
      'npmrc',
      'db_password_file',
      'cloud_user_creds',
      'cli_token'
    )
  ),
  normalized_path text not null check (
    length(btrim(normalized_path)) between 1 and 500 and length(normalized_path) <= 500
  ),
  -- path_hash folds letter case except on linux. exact_path_hash never does, so a file keeps its
  -- identity when its machine turns out to run linux.
  path_hash text not null check (path_hash ~ '^[0-9a-f]{64}$'),
  exact_path_hash text not null check (exact_path_hash ~ '^[0-9a-f]{64}$'),
  process_name text check (
    process_name is null or (length(btrim(process_name)) between 1 and 160 and length(process_name) <= 160)
  ),
  status text not null default 'open' check (
    status in ('open', 'closed_deleted', 'closed_manual')
  ),
  policy_mode text not null check (policy_mode in ('disabled', 'report_only', 'enforce_notify')),
  first_seen_at timestamptz not null,
  last_write_at timestamptz not null,
  last_event_at timestamptz not null,
  due_at timestamptz,
  closed_at timestamptz,
  -- A CHECK below needs this account on a manual close, so deleting it is refused.
  closed_by uuid references accounts (id),
  close_reason text check (
    close_reason is null or (length(btrim(close_reason)) between 3 and 1000 and length(close_reason) <= 1000)
  ),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (status = 'open' or closed_at is not null),
  check (status <> 'closed_manual' or (closed_by is not null and close_reason is not null))
);

create unique index endpoint_credential_cases_open_uniq
  on endpoint_credential_cases (machine_key, path_hash)
  where status = 'open';
create index endpoint_credential_cases_closed_idx
  on endpoint_credential_cases (machine_key, path_hash, closed_at desc)
  where status <> 'open';
create index endpoint_credential_cases_status_due_idx
  on endpoint_credential_cases (status, due_at asc);
create index endpoint_credential_cases_class_idx
  on endpoint_credential_cases (credential_class, last_write_at desc);

create table endpoint_credential_events (
  id uuid primary key default gen_random_uuid(),
  source text not null check (length(btrim(source)) between 1 and 80 and length(source) <= 80),
  event_id text not null check (length(btrim(event_id)) between 1 and 160 and length(event_id) <= 160),
  event_kind text not null check (event_kind in ('created', 'modified', 'deleted')),
  machine_key text not null check (length(btrim(machine_key)) between 1 and 160 and length(machine_key) <= 160),
  owner_handle text check (
    owner_handle is null or (length(btrim(owner_handle)) between 1 and 160 and length(owner_handle) <= 160)
  ),
  os_family text not null default 'unknown' check (os_family in ('macos', 'linux', 'windows', 'unknown')),
  credential_class text not null check (
    credential_class in (
      'ssh_private_key',
      'cloud_sa_key',
      'aws_credentials',
      'kubeconfig',
      'docker_auth',
      'dotenv',
      'git_credentials',
      'netrc',
      'npmrc',
      'db_password_file',
      'cloud_user_creds',
      'cli_token'
    )
  ),
  normalized_path text not null check (
    length(btrim(normalized_path)) between 1 and 500 and length(normalized_path) <= 500
  ),
  path_hash text not null check (path_hash ~ '^[0-9a-f]{64}$'),
  exact_path_hash text not null check (exact_path_hash ~ '^[0-9a-f]{64}$'),
  process_name text check (
    process_name is null or (length(btrim(process_name)) between 1 and 160 and length(process_name) <= 160)
  ),
  case_id uuid references endpoint_credential_cases (id) on delete set null,
  observed_at timestamptz not null,
  ingested_at timestamptz not null default now(),
  unique (source, event_id)
);

create index endpoint_credential_events_window_idx
  on endpoint_credential_events (observed_at desc, credential_class, event_kind);
create index endpoint_credential_events_deleted_idx
  on endpoint_credential_events (machine_key, path_hash, observed_at desc)
  where event_kind = 'deleted';
-- Tells whether a machine has ever reported linux.
create index endpoint_credential_events_linux_idx
  on endpoint_credential_events (machine_key)
  where os_family = 'linux';

revoke all on
  endpoint_credential_policies,
  endpoint_credential_cases,
  endpoint_credential_events
from public, panoptes_scanner;

grant select, insert, update on
  endpoint_credential_policies,
  endpoint_credential_cases
to panoptes_app;

revoke delete, truncate on
  endpoint_credential_policies,
  endpoint_credential_cases
from panoptes_app;

grant select, insert on endpoint_credential_events to panoptes_app;
revoke update, delete, truncate on endpoint_credential_events from panoptes_app;
