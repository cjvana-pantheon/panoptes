-- 0089_interim_mitigations_and_rescan_triggers.sql
-- Time-bounded non-remediating interim mitigations (WAF rules, seccomp profiles, firewall
-- blocks, rate limits, feature flags) linked to real fix tracking, plus opt-in event-driven
-- fleet rescan trigger setting on inventory_settings.
-- Least privilege: zero DELETE/TRUNCATE for panoptes_app; zero grants for panoptes_scanner.

alter table inventory_settings
  add column auto_rescan_on_events boolean not null default false;

create table interim_mitigations (
  id uuid primary key default gen_random_uuid(),
  control_kind text not null check (
    control_kind in (
      'waf_rule',
      'seccomp_profile',
      'firewall_rule',
      'rate_limit',
      'feature_flag',
      'network_policy',
      'other'
    )
  ),
  engine text not null check (
    engine in (
      'cloudflare',
      'fastly',
      'modsecurity',
      'aws_waf',
      'cloud_armor',
      'linux_seccomp',
      'k8s_netpol',
      'application',
      'other'
    )
  ),
  rule_ref text not null check (length(btrim(rule_ref)) between 1 and 300 and length(rule_ref) <= 300),
  scope text not null check (length(btrim(scope)) between 1 and 300 and length(scope) <= 300),
  cve_id text check (
    cve_id is null
    or cve_id ~ '^(CVE-[0-9]{4}-[0-9]{4,19}|GHSA(-[23456789cfghjmpqrvwx]{4}){3})$'
  ),
  case_id uuid references cases (id) on delete set null,
  finding_id uuid references findings (id) on delete set null,
  mode text not null default 'draft' check (mode in ('draft', 'dry_run', 'enforcing', 'retired')),
  remediation_status text not null default 'unfixed' check (
    remediation_status in ('unfixed', 'fix_in_progress', 'fix_verified')
  ),
  remediation_ref text check (
    remediation_ref is null
    or (length(btrim(remediation_ref)) between 1 and 300 and length(remediation_ref) <= 300)
  ),
  effective_at timestamptz,
  expires_at timestamptz not null,
  verified_by uuid references accounts (id) on delete set null,
  verified_at timestamptz,
  verification_evidence text check (
    verification_evidence is null
    or (length(btrim(verification_evidence)) between 3 and 2000 and length(verification_evidence) <= 2000)
  ),
  retired_by uuid references accounts (id) on delete set null,
  retired_at timestamptz,
  created_by uuid references accounts (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (cve_id is not null or case_id is not null or finding_id is not null),
  check (expires_at > created_at),
  check (expires_at <= updated_at + interval '90 days'),
  check (effective_at is null or effective_at <= expires_at),
  check (mode <> 'draft' or verified_at is null),
  check ((verified_at is null) = (verified_by is null)),
  check ((verified_at is null) = (verification_evidence is null)),
  check ((retired_at is null) = (retired_by is null)),
  check (mode <> 'retired' or retired_at is not null)
);

create index interim_mitigations_active_expiry_idx
  on interim_mitigations (expires_at asc)
  where mode <> 'retired';
create index interim_mitigations_cve_idx
  on interim_mitigations (cve_id)
  where cve_id is not null;
create index interim_mitigations_case_idx
  on interim_mitigations (case_id)
  where case_id is not null;
create index interim_mitigations_finding_idx
  on interim_mitigations (finding_id)
  where finding_id is not null;
create index rescan_requests_event_ref_idx
  on rescan_requests (event_ref)
  where event_ref is not null;
create index software_cves_account_first_seen_idx
  on software_cves (cloud_account_id, first_seen_at desc)
  where withdrawn_at is null;

revoke all on interim_mitigations from public, panoptes_scanner;
grant select, insert, update on interim_mitigations to panoptes_app;
revoke delete, truncate on interim_mitigations from panoptes_app;
