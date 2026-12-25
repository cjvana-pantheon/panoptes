-- Persistent cloud compute patch inventory, normalized software catalog, resource-to-software
-- mapping, per-account vulnerability claims, workload/customer binding patch status,
-- classification rules, rollout profiles, and rescan requests.
--
-- Least-privilege role contract:
-- - panoptes_app: SELECT, INSERT, UPDATE (NO DELETE, NO TRUNCATE).
-- - panoptes_scanner: ZERO privileges. No scanner code reads or writes these tables.

alter table cloud_accounts
  drop constraint cloud_accounts_environment_check,
  add constraint cloud_accounts_environment_check check (
    environment in ('production', 'staging', 'development', 'shared', 'sandbox')
  ),
  -- Ids of the api_tokens allowed to write this account's inventory. There is no foreign key
  -- because a backup keeps only the tokens investigator runs refer to.
  add column ingest_token_ids uuid[] not null default '{}'::uuid[],
  add column exclude_path_globs text[] not null default '{}'::text[],
  -- What the last collection could and could not read, one entry per section.
  add column collection_sections jsonb not null default '{}'::jsonb
    check (jsonb_typeof(collection_sections) = 'object'),
  -- The account's own labels and tags as last read in full, for when one can't be read.
  add column collected_labels jsonb not null default '{}'::jsonb
    check (jsonb_typeof(collected_labels) = 'object'),
  -- The last complete lists of resources and workload bindings that ingest sent. A partial one
  -- never moves these.
  add column resources_snapshot_id uuid,
  add column resources_snapshot_at timestamptz,
  add column bindings_snapshot_id uuid,
  add column bindings_snapshot_at timestamptz;

-- A provider's inventory is read less often than its audit log, so it has its own claim.
alter table provider_feeds
  add column inventory_lease_id uuid,
  add column inventory_next_at timestamptz,
  -- When the last stored listing began. A rescan request is answered by one that began after it.
  add column inventory_listed_at timestamptz,
  -- Set while the provider asked to be left alone. Nothing lists the project before then.
  add column inventory_retry_at timestamptz;

alter table cloud_resources
  drop constraint cloud_resources_resource_kind_check,
  add constraint cloud_resources_resource_kind_check check (
    resource_kind in (
      'vm_instance', 'storage_bucket', 'iam_role', 'iam_user', 'iam_policy',
      'security_group', 'database_instance', 'k8s_cluster', 'k8s_namespace',
      'k8s_workload', 'k8s_rbac', 'host_os', 'docker_daemon',
      'gke_node_pool', 'artifact_repository', 'cloud_run_service'
    )
  );

create table software_catalog (
  id uuid primary key default gen_random_uuid(),
  purl text not null unique check (length(btrim(purl)) between 1 and 400),
  ecosystem text not null check (length(btrim(ecosystem)) between 1 and 64),
  package_name text not null check (length(btrim(package_name)) between 1 and 200),
  version text not null check (length(version) <= 120),
  license_expression text check (license_expression is null or length(license_expression) <= 512),
  license_tier text not null default 'unknown' check (
    license_tier in (
      'permissive', 'weak_copyleft', 'strong_copyleft',
      'network_copyleft', 'prohibited', 'unknown'
    )
  ),
  source_kind text not null default 'library' check (
    source_kind in (
      'os_package', 'library', 'kernel', 'container_image',
      'runtime_unpacked', 'managed_service'
    )
  ),
  latest_fixed_version text check (latest_fixed_version is null or length(latest_fixed_version) <= 120),
  -- Other lowercase names accounts use for the package. A lookup by name matches any of them.
  aliases text[] not null default '{}'::text[],
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now()
);

create index software_catalog_name_idx
  on software_catalog (lower(package_name));
create index software_catalog_aliases_idx
  on software_catalog using gin (aliases);

create table cloud_resource_metadata (
  cloud_resource_id uuid primary key references cloud_resources(id) on delete cascade,
  -- A collector or the posture scan lists the resource itself, so its word on identity, exposure,
  -- environment and ownership wins over an ingest token's. Only a collector's complete listing
  -- can retire a collector's row.
  managed_by text not null default 'collector' check (
    managed_by in ('collector', 'scanner', 'ingest')
  ),
  cloud_project text not null check (length(btrim(cloud_project)) between 1 and 128),
  -- Null means nobody classified the resource. Never store a guess here.
  trust_level text check (trust_level in ('tl1', 'tl2', 'tl3', 'tl4', 'tl5')),
  trust_level_source text not null default 'default' check (
    trust_level_source in ('label', 'rule', 'ingest', 'default')
  ),
  owner_team text check (owner_team is null or length(btrim(owner_team)) between 1 and 120),
  resource_group text check (
    resource_group is null or length(btrim(resource_group)) between 1 and 200
  ),
  environment text not null default 'production' check (
    environment in ('production', 'staging', 'development', 'shared', 'sandbox')
  ),
  excluded boolean not null default false,
  -- What an ingest caller last said, kept apart from what a rule or label decided.
  declared_trust_level text check (declared_trust_level in ('tl1', 'tl2', 'tl3', 'tl4', 'tl5')),
  declared_owner_team text check (
    declared_owner_team is null or length(btrim(declared_owner_team)) between 1 and 120
  ),
  declared_resource_group text check (
    declared_resource_group is null or length(btrim(declared_resource_group)) between 1 and 200
  ),
  declared_environment text check (
    declared_environment in ('production', 'staging', 'development', 'shared')
  ),
  os_name text check (os_name is null or length(os_name) <= 160),
  os_build_id text check (os_build_id is null or length(os_build_id) <= 120),
  os_build_source text check (os_build_source in ('agent', 'image', 'label')),
  os_build_observed_at timestamptz,
  kernel_version text check (kernel_version is null or length(kernel_version) <= 120),
  patch_status text not null default 'unknown' check (
    patch_status in ('current', 'pending_patch', 'outdated', 'end_of_life', 'unknown')
  ),
  patch_status_at timestamptz,
  has_runtime_userdata boolean not null default false,
  active_image_refs text[] not null default '{}'::text[],
  -- The time the newest ingested report describes. An older report changes nothing it reported.
  reported_at timestamptz,
  listed_snapshot_id uuid,
  -- The last complete software snapshot. A partial one never moves these.
  software_snapshot_id uuid,
  software_snapshot_at timestamptz,
  -- When the least recently checked package of that snapshot was checked for vulnerabilities. Null
  -- when one never was.
  claims_at timestamptz,
  last_scanned_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index cloud_resource_metadata_filter_idx
  on cloud_resource_metadata (cloud_project, trust_level, owner_team, patch_status);

create table cloud_resource_software (
  id uuid primary key default gen_random_uuid(),
  cloud_resource_id uuid not null references cloud_resources(id) on delete cascade,
  software_id uuid not null references software_catalog(id) on delete cascade,
  source_layer text not null default 'library' check (
    source_layer in ('os_package', 'image_layer', 'runtime_unpacked', 'library', 'kernel', 'userdata')
  ),
  location_path text not null default '' check (length(location_path) <= 500),
  image_digest text check (image_digest is null or length(image_digest) <= 160),
  excluded_by_path boolean not null default false,
  last_snapshot_id uuid,
  -- The vulnerabilities this resource's own report gave for the package. Empty when a check found
  -- none, null when nobody checked. software_cves is what all of an account's reports add up to.
  claims jsonb check (claims is null or jsonb_typeof(claims) = 'array'),
  claims_at timestamptz,
  first_seen_at timestamptz not null default now(),
  last_seen_at timestamptz not null default now(),
  removed_at timestamptz,
  unique (cloud_resource_id, software_id, location_path)
);

create index cloud_resource_software_software_idx
  on cloud_resource_software (software_id)
  where removed_at is null;
create index cloud_resource_software_excluded_idx
  on cloud_resource_software (cloud_resource_id)
  where removed_at is null and excluded_by_path;

-- Software is shared by every account, so each account's vulnerability claims are kept apart. A
-- package is affected while any account claims it. An account withdraws only its own claims, and
-- only once none of its resources makes them.
create table software_cves (
  software_id uuid not null references software_catalog(id) on delete cascade,
  cloud_account_id uuid not null references cloud_accounts(id) on delete cascade,
  vuln_id text not null check (
    vuln_id ~ '^(CVE-[0-9]{4}-[0-9]{4,19}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$'
  ),
  severity text check (severity in ('info', 'low', 'medium', 'high', 'critical')),
  fixed_version text check (fixed_version is null or length(btrim(fixed_version)) between 1 and 120),
  fixed_os_builds text[] not null default '{}'::text[],
  first_seen_at timestamptz not null,
  last_seen_at timestamptz not null,
  withdrawn_at timestamptz,
  primary key (software_id, cloud_account_id, vuln_id)
);

create index software_cves_vuln_idx
  on software_cves (vuln_id)
  where withdrawn_at is null;

create table workload_bindings (
  id uuid primary key default gen_random_uuid(),
  cloud_account_id uuid not null references cloud_accounts(id) on delete cascade,
  binding_key text not null check (length(btrim(binding_key)) between 1 and 200),
  tenant_id text not null check (length(btrim(tenant_id)) between 1 and 120),
  environment_name text not null check (length(btrim(environment_name)) between 1 and 64),
  plan_tier text check (plan_tier is null or length(plan_tier) <= 64),
  cloud_resource_id uuid references cloud_resources(id) on delete set null,
  runtime_name text not null check (length(btrim(runtime_name)) between 1 and 80),
  runtime_version text not null check (length(btrim(runtime_version)) between 1 and 120),
  image_digest text check (image_digest is null or length(image_digest) <= 160),
  patch_status text not null default 'unknown' check (
    patch_status in ('current', 'pending_converge', 'converge_failed', 'outdated', 'unknown')
  ),
  last_converged_at timestamptz,
  last_snapshot_id uuid,
  -- The time the newest report of the binding describes, not when it arrived.
  last_seen_at timestamptz not null default now(),
  removed_at timestamptz,
  updated_at timestamptz not null default now(),
  unique (cloud_account_id, binding_key)
);

create index workload_bindings_resource_idx
  on workload_bindings (cloud_resource_id, patch_status)
  where removed_at is null;
create index workload_bindings_tenant_idx
  on workload_bindings (tenant_id, environment_name)
  where removed_at is null;

-- One row at most. Without it the application's defaults apply.
create table inventory_settings (
  singleton boolean primary key default true check (singleton),
  default_trust_level text not null check (
    default_trust_level in ('tl1', 'tl2', 'tl3', 'tl4', 'tl5')
  ),
  trust_level_keys text[] not null,
  owner_keys text[] not null,
  environment_keys text[] not null,
  resource_group_keys text[] not null,
  environment_values jsonb not null check (jsonb_typeof(environment_values) = 'object'),
  -- Whether the worker reviews vulnerabilities and answers rescan requests on its own.
  cve_reviews_enabled boolean not null default true,
  rescans_enabled boolean not null default true,
  updated_by uuid references accounts(id) on delete set null,
  updated_at timestamptz not null default now()
);

-- The enabled rule with the lowest priority number that matches a resource decides alone. Rules
-- are disabled, never deleted. Only a rule can mark a resource excluded or sandbox.
create table resource_classification_rules (
  id uuid primary key default gen_random_uuid(),
  name text not null unique check (valid_identifier(name) and length(name) <= 120),
  priority integer not null check (priority between 1 and 10000),
  enabled boolean not null default true,
  match_project text check (match_project is null or length(btrim(match_project)) between 1 and 200),
  match_name text check (match_name is null or length(btrim(match_name)) between 1 and 300),
  match_uid text check (match_uid is null or length(btrim(match_uid)) between 1 and 400),
  match_label_key text check (
    match_label_key is null or length(btrim(match_label_key)) between 1 and 128
  ),
  match_label_value text check (
    match_label_value is null or length(btrim(match_label_value)) between 1 and 256
  ),
  trust_level text check (trust_level in ('tl1', 'tl2', 'tl3', 'tl4', 'tl5')),
  owner_team text check (owner_team is null or length(btrim(owner_team)) between 1 and 120),
  environment text check (
    environment in ('production', 'staging', 'development', 'shared', 'sandbox')
  ),
  resource_group text check (
    resource_group is null or length(btrim(resource_group)) between 1 and 200
  ),
  excluded boolean not null default false,
  note text check (note is null or length(btrim(note)) between 1 and 500),
  updated_by uuid references accounts(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint resource_classification_rules_matches check (
    num_nonnulls(match_project, match_name, match_uid, match_label_key) > 0
  ),
  constraint resource_classification_rules_label check (
    (match_label_key is null) = (match_label_value is null)
  ),
  constraint resource_classification_rules_sets check (
    excluded or num_nonnulls(trust_level, owner_team, environment, resource_group) > 0
  )
);

create table rollout_profiles (
  id uuid primary key default gen_random_uuid(),
  group_key text not null unique check (length(btrim(group_key)) between 1 and 160),
  owner_team text check (owner_team is null or length(btrim(owner_team)) between 1 and 120),
  trust_level text not null default 'tl3' check (trust_level in ('tl1', 'tl2', 'tl3', 'tl4', 'tl5')),
  update_mechanism text not null check (
    update_mechanism in (
      'gke_auto_upgrade', 'gke_manual_pool', 'cos_inplace_reboot', 'runtime_converge',
      'k8s_rolling_deploy', 'cloud_run_revision', 'managed_db_maintenance', 'vm_replace'
    )
  ),
  requires_maintenance_window boolean not null default false,
  impact_scope text not null default 'none' check (
    impact_scope in ('none', 'non_site_serving', 'site_serving_degraded', 'site_serving_downtime')
  ),
  unit_count integer not null default 1 check (unit_count >= 1),
  parallelism_limit integer not null default 1 check (parallelism_limit >= 1),
  unit_duration_minutes integer not null default 10 check (unit_duration_minutes >= 1),
  prep_overhead_minutes integer not null default 0 check (prep_overhead_minutes >= 0),
  customer_notice_lead_days integer not null default 0 check (customer_notice_lead_days >= 0),
  upstream_dependencies text[] not null default '{}'::text[],
  open_patchable_cves integer not null default 0 check (open_patchable_cves >= 0),
  active boolean not null default true,
  updated_at timestamptz not null default now()
);

create table rescan_requests (
  id uuid primary key default gen_random_uuid(),
  trigger_source text not null check (
    trigger_source in ('github_deployment', 'gcp_api_event', 'registry_push', 'cve_drop', 'manual')
  ),
  resource_group text not null check (length(btrim(resource_group)) between 1 and 200),
  cloud_project text check (cloud_project is null or length(btrim(cloud_project)) between 1 and 128),
  target_resource_uids text[] not null default '{}'::text[],
  event_ref text check (event_ref is null or length(event_ref) <= 240),
  status text not null default 'queued' check (status in ('queued', 'running', 'completed', 'failed')),
  requested_by_kind text not null check (requested_by_kind in ('account', 'token', 'system')),
  requested_by_id uuid,
  requested_at timestamptz not null default now(),
  -- The provider feeds it waits for, worked out once. A rescan may retire the very resources that
  -- led to them.
  sources text[] not null default '{}'::text[],
  started_at timestamptz,
  completed_at timestamptz,
  -- Why it failed, or what a completed one could not read.
  reason text check (reason is null or length(btrim(reason)) between 1 and 300)
);

create index rescan_requests_status_idx
  on rescan_requests (status, requested_at desc);

revoke all on software_catalog, cloud_resource_metadata, cloud_resource_software, software_cves,
  workload_bindings, inventory_settings, resource_classification_rules, rollout_profiles,
  rescan_requests from public, panoptes_scanner;

grant select, insert, update on software_catalog, cloud_resource_metadata,
  cloud_resource_software, software_cves, workload_bindings, inventory_settings,
  resource_classification_rules, rollout_profiles, rescan_requests
  to panoptes_app;
revoke delete, truncate on software_catalog, cloud_resource_metadata,
  cloud_resource_software, software_cves, workload_bindings, inventory_settings,
  resource_classification_rules, rollout_profiles, rescan_requests
  from panoptes_app;
