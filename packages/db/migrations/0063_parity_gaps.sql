-- Platform parity gaps: CIEM access graph snapshots, DSPM data classifications,
-- declarative hosted configuration baselines with drift history, and compliance
-- framework rule mappings. Every scanner engine writing these tables is opt-in
-- and off by default.

-- One recorded CIEM evaluation pass over repository SQL/config and/or optional
-- catalog views. Append-only history for the runtime role.
create table ciem_snapshots (
  id uuid primary key default gen_random_uuid(),
  repo_id uuid references repos (id) on delete set null,
  branch text check (branch is null or length(branch) between 1 and 100),
  commit_sha text check (commit_sha is null or length(commit_sha) <= 64),
  source text not null check (source in ('repo_sql', 'catalog', 'combined')),
  summary jsonb not null default '{}' check (jsonb_typeof(summary) = 'object'),
  created_at timestamptz not null default now()
);
create index ciem_snapshots_recent on ciem_snapshots (created_at desc, id desc);

-- Current who-can-reach-what access graph entries for a repository branch or
-- catalog scope. Replaced atomically when a new CIEM scan finishes.
create table ciem_access_entries (
  id uuid primary key default gen_random_uuid(),
  snapshot_id uuid not null references ciem_snapshots (id) on delete cascade,
  repo_id uuid references repos (id) on delete cascade,
  branch text check (branch is null or length(branch) between 1 and 100),
  principal text not null check (length(btrim(principal)) between 1 and 200),
  principal_kind text not null check (
    principal_kind in ('role', 'definer', 'share_link', 'bucket', 'override', 'function')
  ),
  resource_kind text not null check (
    resource_kind in ('table', 'function', 'bucket', 'share_link', 'edge_function', 'policy', 'override')
  ),
  resource_name text not null check (length(btrim(resource_name)) between 1 and 300),
  privilege text not null check (
    privilege in ('read', 'write', 'execute', 'admin', 'public_access', 'bypass_rls')
  ),
  overly_permissive boolean not null default false,
  risk_reason text check (risk_reason is null or length(btrim(risk_reason)) between 1 and 500),
  source_path text check (source_path is null or length(source_path) <= 1000),
  attrs jsonb not null default '{}' check (jsonb_typeof(attrs) = 'object'),
  observed_at timestamptz not null default now()
);
create index ciem_access_repo_branch on ciem_access_entries (repo_id, branch);
create index ciem_access_recent on ciem_access_entries (observed_at desc, id desc);
create index ciem_access_overly on ciem_access_entries (overly_permissive, principal_kind, resource_kind)
  where overly_permissive;

-- DSPM registry mapping tables, columns, storage buckets, edge functions and
-- assets to data sensitivity classes, exposure and encryption posture. Manual
-- administrator overrides are preserved across automated rescans.
create table data_classifications (
  id uuid primary key default gen_random_uuid(),
  asset_id uuid references assets (id) on delete set null,
  repo_id uuid references repos (id) on delete cascade,
  resource_kind text not null check (
    resource_kind in ('table', 'column', 'bucket', 'edge_function', 'asset')
  ),
  resource_key text not null check (length(btrim(resource_key)) between 1 and 400),
  data_class text not null check (
    data_class in ('public', 'internal', 'pii', 'financial', 'credentials')
  ),
  exposure text not null default 'private' check (
    exposure in ('private', 'authenticated', 'public', 'unknown')
  ),
  encryption text not null default 'unknown' check (
    encryption in ('encrypted', 'hashed', 'plaintext', 'unknown')
  ),
  owner_account_id uuid references accounts (id) on delete set null,
  source text not null default 'scanner' check (source in ('scanner', 'manual')),
  manual_override boolean not null default false,
  source_path text check (source_path is null or length(source_path) <= 1000),
  reason text check (reason is null or length(btrim(reason)) between 1 and 500),
  attrs jsonb not null default '{}' check (jsonb_typeof(attrs) = 'object'),
  classified_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (resource_kind, resource_key)
);
create index data_classifications_class
  on data_classifications (data_class, exposure, updated_at desc, id desc);
create index data_classifications_repo
  on data_classifications (repo_id) where repo_id is not null;

-- Declarative expected configuration baselines for hosted providers (Supabase
-- Auth, Netlify headers including Ops CSP, Cloudflare Access/TLS, Stripe
-- webhooks and GitHub branch protection). Disabled rather than deleted so check
-- history stays intact.
create table hosted_baselines (
  id uuid primary key default gen_random_uuid(),
  provider text not null check (
    provider in (
      'supabase_auth',
      'netlify_headers',
      'cloudflare_access',
      'stripe_webhooks',
      'github_branch_protection'
    )
  ),
  target_key text not null check (valid_identifier(target_key)),
  target_url text check (target_url is null or length(target_url) between 1 and 2000),
  expected jsonb not null default '{}' check (jsonb_typeof(expected) = 'object'),
  enabled boolean not null default true,
  asset_key text check (asset_key is null or valid_identifier(asset_key)),
  updated_by uuid references accounts (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (provider, target_key)
);

-- Append-only history of hosted baseline drift checks.
create table hosted_drift_checks (
  id uuid primary key default gen_random_uuid(),
  baseline_id uuid not null references hosted_baselines (id) on delete cascade,
  provider text not null check (
    provider in (
      'supabase_auth',
      'netlify_headers',
      'cloudflare_access',
      'stripe_webhooks',
      'github_branch_protection'
    )
  ),
  target_key text not null check (valid_identifier(target_key)),
  status text not null check (status in ('passed', 'drifted', 'not_run', 'error')),
  diffs jsonb not null default '[]' check (jsonb_typeof(diffs) = 'array'),
  observed jsonb not null default '{}' check (jsonb_typeof(observed) = 'object'),
  error text check (error is null or length(error) <= 2000),
  checked_at timestamptz not null default now()
);
create index hosted_drift_latest on hosted_drift_checks (baseline_id, checked_at desc, id desc);
create index hosted_drift_recent on hosted_drift_checks (checked_at desc, id desc);

-- Database overrides and extensions for compliance framework rule mappings
-- (SOC 2, ISO 27001, OWASP ASVS, CIS) linked to desk control identifiers.
create table control_rule_mappings (
  id uuid primary key default gen_random_uuid(),
  framework text not null check (framework in ('soc2', 'iso27001', 'owasp_asvs', 'cis')),
  control_id text not null check (control_id ~ '^[A-Za-z0-9._-]{1,40}$'),
  control_title text not null check (length(btrim(control_title)) between 1 and 200),
  desk_control_id text check (desk_control_id is null or desk_control_id ~ '^[A-Z0-9.-]{1,40}$'),
  rule_prefix text not null check (valid_identifier(rule_prefix)),
  finding_source text check (
    finding_source is null
    or finding_source in ('scanner', 'intel', 'deep_analysis', 'detection', 'posture')
  ),
  enabled boolean not null default true,
  notes text check (notes is null or length(btrim(notes)) between 1 and 500),
  updated_by uuid references accounts (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (framework, control_id, rule_prefix)
);
create index control_rule_mappings_fw on control_rule_mappings (framework, control_id)
  where enabled;

-- Snapshot and drift check history are append-only for the runtime role.
-- Derived scanner rows can be replaced on rescan; baselines and mappings are
-- disabled rather than deleted.
revoke update, delete, truncate on ciem_snapshots, hosted_drift_checks from panoptes_app;
grant delete on ciem_access_entries, data_classifications to panoptes_app;
