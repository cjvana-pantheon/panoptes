-- Website checks, hostname discovery, GitHub repository discovery, and the PostgreSQL activity
-- collector and live catalog. Nothing here runs until the optional scanner service is started and
-- the corresponding engine setting is switched on.

-- A domain name an administrator added for the website check (https, lower case, no address).
-- check_state holds what the last check recorded (when, final status, header names, certificate
-- end, CSP text), written by the scanner and read back as untrusted.
create table domains (
  id uuid primary key default gen_random_uuid(),
  name text not null unique check (length(name) between 1 and 253 and name = lower(name)),
  added_by_kind text not null check (added_by_kind in ('account', 'token', 'system')),
  added_by_id uuid,
  created_at timestamptz not null default now(),
  check_state jsonb not null default '{}' check (jsonb_typeof(check_state) = 'object')
);

-- A hostname a watched repository named in its first-party files under a watched domain.
-- Resolved once with DNS alone (never scanned); an administrator adds it to domains or dismisses
-- it with a reason.
create table discovered_hosts (
  name text primary key check (length(name) between 3 and 253 and name = lower(name)),
  parent text not null check (length(parent) between 1 and 253),
  sources jsonb not null default '[]' check (jsonb_typeof(sources) = 'array'),
  first_seen_at timestamptz not null,
  last_seen_at timestamptz not null,
  resolved_at timestamptz,
  resolution text check (resolution in ('resolves', 'no_address', 'nxdomain', 'not_run')),
  not_run_class text check (
    not_run_class in (
      'no_token', 'unreachable', 'http_error', 'too_large', 'malformed', 'not_found',
      'rate_limited', 'not_permitted', 'off'
    )
  ),
  addresses text[] not null default '{}',
  dismissed_reason text check (length(dismissed_reason) between 1 and 500),
  dismissed_at timestamptz,
  check ((resolution = 'not_run') = (not_run_class is not null)),
  check ((dismissed_reason is null) = (dismissed_at is null))
);

-- A repository the daily read-only GitHub listing saw through the scanner's token. Text comes from
-- GitHub and is read back as untrusted.
create table discovered_repos (
  full_name text primary key check (length(full_name) between 3 and 201),
  owner text not null check (length(owner) between 1 and 100),
  name text not null check (length(name) between 1 and 100),
  visibility text check (visibility in ('public', 'private', 'internal')),
  archived boolean not null default false,
  default_branch text check (length(default_branch) between 1 and 300),
  pushed_at timestamptz,
  url text check (length(url) <= 2000),
  seen_at timestamptz not null,
  gone_at timestamptz
);

-- The last outcome of each discovery source per scope (GitHub owner or watched domain).
create table discovery_runs (
  kind text not null check (kind in ('github_repos', 'ct_log')),
  scope text not null check (length(scope) between 1 and 253),
  checked_at timestamptz not null,
  outcome text not null check (outcome in ('ok', 'not_run')),
  not_run_class text check (
    not_run_class in (
      'no_token', 'unreachable', 'http_error', 'too_large', 'malformed', 'not_found',
      'rate_limited', 'not_permitted', 'off'
    )
  ),
  seen integer check (seen >= 0),
  primary key (kind, scope),
  check ((outcome = 'ok') = (not_run_class is null))
);

-- The monitored read-only PostgreSQL activity source and its last live catalog snapshot. No
-- address, host, role or password of the source is ever stored here.
create table activity_sources (
  source text primary key check (source ~ '^[A-Za-z0-9._:/@+#~=-]+$' and length(source) <= 300),
  label text check (label in ('staging', 'production')),
  configured boolean not null default false,
  last_run_at timestamptz,
  last_outcome text check (last_outcome in ('collected', 'failed', 'not_run')),
  last_error_class text check (
    last_error_class in (
      'not_configured', 'invalid_setting', 'tls_required', 'ca_missing', 'unreachable',
      'connect_failed', 'certificate_untrusted', 'certificate_wrong_host', 'auth_failed',
      'settings_wrong', 'role_too_broad', 'timeout', 'not_permitted', 'query_failed',
      'too_many_rows'
    )
  ),
  tls text check (tls in ('verify-full', 'require', 'none')),
  updated_at timestamptz not null default now(),
  catalog_repo text,
  catalog_branch text,
  catalog_taken_at timestamptz,
  catalog_run_at timestamptz,
  catalog_outcome text check (catalog_outcome in ('read', 'failed', 'not_run')),
  catalog_error_class text check (
    catalog_error_class in (
      'not_configured', 'invalid_setting', 'tls_required', 'ca_missing', 'unreachable',
      'connect_failed', 'certificate_untrusted', 'certificate_wrong_host', 'auth_failed',
      'settings_wrong', 'role_too_broad', 'timeout', 'not_permitted', 'query_failed',
      'too_many_rows'
    )
  ),
  catalog_counts jsonb not null default '{}' check (jsonb_typeof(catalog_counts) = 'object'),
  catalog jsonb not null default '{}' check (jsonb_typeof(catalog) = 'object')
);

-- Per source and security_monitor view: watermark, row counts, lag and any failure class.
-- View names follow PostgreSQL identifier rules so deployments can monitor built-in views plus
-- custom app-specific views configured via PANOPTES_MONITOR_EXTRA_VIEWS / PANOPTES_MONITOR_CONFIG_PATH.
create table activity_views (
  source text not null references activity_sources (source) on delete cascade,
  view text not null check (view ~ '^[a-z][a-z0-9_]{0,62}$'),
  last_collected_at timestamptz,
  rows_read_last integer not null default 0 check (rows_read_last >= 0),
  rows_read_total bigint not null default 0 check (rows_read_total >= 0),
  watermark_at timestamptz,
  watermark_key text check (length(watermark_key) <= 300),
  lag_seconds integer check (lag_seconds >= 0),
  missing boolean not null default false,
  error_class text check (
    error_class in (
      'not_configured', 'invalid_setting', 'tls_required', 'ca_missing', 'unreachable',
      'connect_failed', 'certificate_untrusted', 'certificate_wrong_host', 'auth_failed',
      'settings_wrong', 'role_too_broad', 'timeout', 'not_permitted', 'query_failed',
      'too_many_rows'
    )
  ),
  initialised boolean not null default false,
  primary key (source, view)
);

-- Last stored copy of each row read as state, session, counter or identity context. Dead counter
-- windows older than 30 days are removed by events.truncate_addresses.
create table activity_state (
  source text not null references activity_sources (source) on delete cascade,
  view text not null check (view ~ '^[A-Za-z0-9._:/@+#~=-]+$' and length(view) <= 300),
  key text not null check (length(key) between 1 and 300),
  value jsonb not null default '{}' check (jsonb_typeof(value) = 'object'),
  version integer not null default 0 check (version >= 0),
  seen_at timestamptz not null,
  primary key (source, view, key)
);

-- An administrator can remove a watched domain, and the collector drops vanished state rows and
-- expired counter windows from activity_state. Discovered records and source history stay.
grant delete on domains, activity_state to panoptes_app;
