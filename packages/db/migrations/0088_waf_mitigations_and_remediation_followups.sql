-- Temporary WAF/edge mitigations and paired root-cause remediation follow-ups.
--
-- A WAF mitigation is strictly a bounded temporary perimeter control (never a remediation)
-- capped at 90 days (2160 hours, timezone-invariant) and paired with tracked root-cause
-- remediation follow-up records.
--
-- Least-privilege role contract:
-- - panoptes_app (API and worker runtime): SELECT, INSERT, UPDATE (no DELETE or TRUNCATE).
-- - panoptes_scanner: zero privileges.

create table public.finding_mitigations (
  id uuid primary key default gen_random_uuid(),
  finding_id uuid not null references public.findings (id),
  case_id uuid references public.cases (id),
  mitigation_kind text not null check (
    mitigation_kind in ('waf_rule', 'rate_limit', 'edge_block', 'feature_flag', 'network_acl')
  ),
  provider text not null check (
    provider in (
      'cloudflare',
      'aws_waf',
      'modsecurity',
      'nginx',
      'cloud_armor',
      'fastly',
      'envoy',
      'other'
    )
  ),
  rule_name text not null check (
    length(btrim(rule_name)) between 1 and 200 and rule_name !~ '[[:cntrl:]]'
  ),
  rule_expression text not null check (length(btrim(rule_expression)) between 1 and 8000),
  rule_mode text not null default 'suggested' check (
    rule_mode in ('suggested', 'audit_only', 'enforcing', 'retired', 'rejected')
  ),
  target_scope text not null check (
    length(btrim(target_scope)) between 1 and 500 and target_scope !~ '[[:cntrl:]]'
  ),
  false_positive_risk text not null check (
    false_positive_risk in ('low', 'medium', 'high')
  ),
  coverage_gaps jsonb not null default '[]'::jsonb check (
    jsonb_typeof(coverage_gaps) = 'array'
  ),
  rollout_notes text check (
    rollout_notes is null or length(btrim(rollout_notes)) between 1 and 4000
  ),
  deployed_reference text check (
    deployed_reference is null
    or (length(btrim(deployed_reference)) between 1 and 300 and deployed_reference !~ '[[:cntrl:]]')
  ),
  deployed_at timestamptz,
  expires_at timestamptz not null,
  retired_at timestamptz,
  retirement_reason text check (
    retirement_reason is null or length(btrim(retirement_reason)) between 1 and 2000
  ),
  created_by_kind text not null check (
    created_by_kind in ('account', 'token', 'system')
  ),
  created_by_id uuid,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  -- 90 days = 2160 hours (timezone-invariant across DST transitions and restore).
  constraint finding_mitigations_ttl_check check (
    expires_at > created_at and expires_at <= created_at + interval '2160 hours'
  ),
  constraint finding_mitigations_retired_meta_check check (
    rule_mode <> 'retired' or (retired_at is not null and retirement_reason is not null)
  )
);

create index finding_mitigations_finding_mode_idx
  on public.finding_mitigations (finding_id, rule_mode, expires_at asc);

create index finding_mitigations_active_expiry_idx
  on public.finding_mitigations (rule_mode, expires_at asc)
  where rule_mode in ('audit_only', 'enforcing');

create table public.remediation_followups (
  id uuid primary key default gen_random_uuid(),
  finding_id uuid not null references public.findings (id),
  mitigation_id uuid references public.finding_mitigations (id),
  title text not null check (
    length(btrim(title)) between 1 and 300 and title !~ '[[:cntrl:]]'
  ),
  root_cause_summary text not null check (
    length(btrim(root_cause_summary)) between 1 and 4000
  ),
  fix_plan text not null check (length(btrim(fix_plan)) between 1 and 8000),
  verification_criteria text not null check (
    length(btrim(verification_criteria)) between 1 and 4000
  ),
  remediation_kind text not null check (
    remediation_kind in (
      'code_fix',
      'dependency_upgrade',
      'config_hardening',
      'architecture_change',
      'secret_rotation'
    )
  ),
  status text not null default 'open' check (
    status in (
      'open',
      'in_progress',
      'pr_opened',
      'awaiting_verification',
      'verified_fixed',
      'blocked',
      'cancelled'
    )
  ),
  priority text not null default 'p1_urgent' check (
    priority in ('p0_immediate', 'p1_urgent', 'p2_scheduled', 'p3_backlog')
  ),
  owner_account_id uuid references public.accounts (id),
  due_at timestamptz not null,
  tracking_ref text check (
    tracking_ref is null
    or (length(btrim(tracking_ref)) between 1 and 500 and tracking_ref !~ '[[:cntrl:]]')
  ),
  verification_evidence jsonb check (
    verification_evidence is null or jsonb_typeof(verification_evidence) = 'object'
  ),
  waf_cleanup_required boolean not null default false,
  waf_retired_at timestamptz,
  completed_at timestamptz,
  verified_at timestamptz,
  verified_by_account_id uuid references public.accounts (id),
  created_by_kind text not null check (
    created_by_kind in ('account', 'token', 'system')
  ),
  created_by_id uuid,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint remediation_followups_verified_meta_check check (
    status <> 'verified_fixed' or verified_at is not null
  )
);

create index remediation_followups_finding_status_idx
  on public.remediation_followups (finding_id, status, due_at asc);

create index remediation_followups_active_due_idx
  on public.remediation_followups (status, due_at asc)
  where status not in ('verified_fixed', 'cancelled');

create index remediation_followups_mitigation_idx
  on public.remediation_followups (mitigation_id)
  where mitigation_id is not null;

create index remediation_followups_owner_status_idx
  on public.remediation_followups (owner_account_id, status, due_at asc)
  where owner_account_id is not null;

revoke all on public.finding_mitigations, public.remediation_followups
  from public, panoptes_app, panoptes_scanner;
grant select, insert, update on public.finding_mitigations, public.remediation_followups
  to panoptes_app;
revoke delete, truncate on public.finding_mitigations, public.remediation_followups
  from panoptes_app;
