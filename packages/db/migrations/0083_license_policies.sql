-- Distribution-aware open-source license policy engine and auditable scoped ignore rules.
--
-- Least-privilege role contract:
-- - panoptes_app: SELECT, INSERT, UPDATE (soft revocation via active/revoked_at; NO DELETE, TRUNCATE).
-- - panoptes_scanner: SELECT on license_policies; SELECT + UPDATE (hit_count, last_hit_at,
--   last_evaluated_at, evaluated_on) on license_ignore_rules (NO INSERT, DELETE, TRUNCATE).

alter table ci_gate_policies
  add column if not exists fail_on_license_violation boolean not null default false;

create table license_policies (
  id uuid primary key default gen_random_uuid(),
  scope_kind text not null check (scope_kind in ('org', 'repo', 'service')),
  scope_target text not null check (length(scope_target) between 1 and 200),
  distribution_context text not null check (
    distribution_context in (
      'saas_internal',
      'distributed_customer',
      'open_source_library',
      'internal_only'
    )
  ),
  permissive_action text not null check (permissive_action in ('allow', 'warn', 'deny')),
  weak_copyleft_action text not null check (weak_copyleft_action in ('allow', 'warn', 'deny')),
  strong_copyleft_action text not null check (strong_copyleft_action in ('allow', 'warn', 'deny')),
  network_copyleft_action text not null check (network_copyleft_action in ('allow', 'warn', 'deny')),
  prohibited_action text not null check (prohibited_action in ('allow', 'warn', 'deny')),
  unknown_action text not null check (unknown_action in ('allow', 'warn', 'deny')),
  allow_licenses text[] not null default '{}'::text[],
  deny_licenses text[] not null default '{}'::text[],
  -- Name globs of the organisation's own packages, which may carry no license.
  first_party_packages text[] not null default '{}'::text[],
  active boolean not null default true,
  notes text,
  created_by uuid references accounts(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- Repository names are matched without regard to case, so one repository can't hold two policies.
create unique index license_policies_scope_idx on license_policies (scope_kind, lower(scope_target));

create table license_ignore_rules (
  id uuid primary key default gen_random_uuid(),
  policy_id uuid references license_policies(id) on delete set null,
  repo_pattern text check (repo_pattern is null or length(repo_pattern) between 1 and 200),
  package_pattern text check (package_pattern is null or length(package_pattern) between 1 and 200),
  ecosystem text check (ecosystem is null or length(ecosystem) between 1 and 64),
  license_pattern text check (license_pattern is null or length(license_pattern) between 1 and 200),
  path_pattern text check (path_pattern is null or length(path_pattern) between 1 and 300),
  target_stage text not null default 'all' check (target_stage in ('all', 'code', 'runtime')),
  ticket_ref text check (ticket_ref is null or length(ticket_ref) <= 120),
  rationale text not null check (length(trim(rationale)) between 3 and 2000),
  approved_by text check (approved_by is null or length(approved_by) <= 200),
  expires_at timestamptz not null,
  revoked_at timestamptz,
  revoked_by uuid references accounts(id) on delete set null,
  hit_count integer not null default 0 check (hit_count >= 0),
  last_hit_at timestamptz,
  -- The last scan of any repository that read everything the rule could match there.
  last_evaluated_at timestamptz,
  -- When that was for each repository, by repository id. A rule can cover several, so hit_count = 0
  -- says it is unused only when every one of them is here.
  evaluated_on jsonb not null default '{}'::jsonb check (jsonb_typeof(evaluated_on) = 'object'),
  created_by uuid references accounts(id) on delete set null,
  created_at timestamptz not null default now(),
  check (expires_at > created_at and expires_at <= created_at + interval '366 days'),
  check (
    repo_pattern is not null
    or package_pattern is not null
    or ecosystem is not null
    or license_pattern is not null
    or path_pattern is not null
  )
);

create index license_ignore_rules_active_idx
  on license_ignore_rules (created_at desc)
  where revoked_at is null;

revoke all on license_policies from public;
grant select, insert, update on license_policies to panoptes_app;
revoke delete, truncate on license_policies from panoptes_app;
grant select on license_policies to panoptes_scanner;
revoke insert, update, delete, truncate on license_policies from panoptes_scanner;

revoke all on license_ignore_rules from public;
grant select, insert, update on license_ignore_rules to panoptes_app;
revoke delete, truncate on license_ignore_rules from panoptes_app;
grant select on license_ignore_rules to panoptes_scanner;
grant update (hit_count, last_hit_at, last_evaluated_at, evaluated_on)
  on license_ignore_rules to panoptes_scanner;
revoke insert, delete, truncate on license_ignore_rules from panoptes_scanner;
