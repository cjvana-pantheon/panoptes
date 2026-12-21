-- Panoptes-configurable remote CI gate policies and budgeted PR diff audit metadata.
--
-- Desk-wide default policy is stored under repo = '*'. Per-repository rows override the desk
-- default. Additive columns on deep_audit_runs record diff-hash cache keys, trigger origin,
-- and bounded deterministic scan context for CI-initiated reviews.
--
-- Least-privilege role contract:
-- - panoptes_app: SELECT, INSERT, UPDATE on ci_gate_policies (no DELETE or TRUNCATE).
-- - panoptes_scanner: SELECT only on ci_gate_policies (no INSERT, UPDATE, DELETE, TRUNCATE).

create table ci_gate_policies (
  id uuid primary key default gen_random_uuid(),
  repo text not null unique check (
    repo = '*'
    or (
      length(repo) <= 100
      and repo ~ '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$'
      and repo !~ '(^|/)[.][.]?(/|$)'
    )
  ),
  enabled boolean not null default true,
  engines jsonb not null default '["opengrep","gitleaks","trivy","zizmor","actionlint","pqc","agent-guard","auth-parity","hndl-pqc"]'::jsonb
    check (jsonb_typeof(engines) = 'array'),
  fail_on text not null default 'high'
    check (fail_on in ('critical', 'high', 'medium', 'low', 'none')),
  fail_on_partial_engine boolean not null default true,
  fail_on_new_attack_paths boolean not null default false,
  fail_on_toxic_combinations boolean not null default false,
  fail_on_reachable_only boolean not null default false,
  honor_risk_exceptions boolean not null default true,
  honor_vex_not_affected boolean not null default false,
  post_pr_comment boolean not null default true,
  include_fix_hints boolean not null default true,
  llm_audit_mode text not null default 'off'
    check (llm_audit_mode in ('off', 'manual_label', 'risk_triggered', 'every_pr', 'release_branch_only')),
  llm_audit_trigger_label text not null default 'panoptes-audit'
    check (length(btrim(llm_audit_trigger_label)) between 1 and 80),
  llm_audit_sensitive_paths jsonb not null default '["auth","middleware","sql","migrations","billing","webhook","crypto","iam","rbac","rls","security","session","oidc","token"]'::jsonb
    check (jsonb_typeof(llm_audit_sensitive_paths) = 'array'),
  llm_audit_per_pr_budget_micros integer not null default 500000
    check (llm_audit_per_pr_budget_micros between 0 and 25000000),
  llm_audit_monthly_budget_micros integer not null default 15000000
    check (llm_audit_monthly_budget_micros between 0 and 100000000),
  llm_audit_block_on text not null default 'advisory'
    check (llm_audit_block_on in ('advisory', 'confirmed_critical', 'confirmed_high_critical')),
  llm_audit_allow_forks boolean not null default false,
  llm_audit_release_branches jsonb not null default '["main","master","production","release"]'::jsonb
    check (jsonb_typeof(llm_audit_release_branches) = 'array'),
  updated_by_account_id uuid references accounts (id),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

insert into ci_gate_policies (repo)
values ('*')
on conflict (repo) do nothing;

alter table deep_audit_runs
  add column diff_hash text
    check (diff_hash is null or diff_hash ~ '^[0-9a-f]{64}$'),
  add column trigger_source text not null default 'manual'
    check (trigger_source in ('manual', 'schedule', 'ci_gate')),
  add column ci_context jsonb not null default '{}'::jsonb
    check (jsonb_typeof(ci_context) = 'object');

create index deep_audit_runs_ci_cache
  on deep_audit_runs (repo, diff_hash, skill_version, created_at desc)
  where diff_hash is not null and state in ('done', 'budget_capped');

create index deep_audit_runs_ci_month
  on deep_audit_runs (repo, created_at desc)
  where trigger_source = 'ci_gate';

revoke all on ci_gate_policies from public, panoptes_app, panoptes_scanner;
grant select, insert, update on ci_gate_policies to panoptes_app;
revoke delete, truncate on ci_gate_policies from panoptes_app;
grant select on ci_gate_policies to panoptes_scanner;
revoke insert, update, delete, truncate on ci_gate_policies from panoptes_scanner;
