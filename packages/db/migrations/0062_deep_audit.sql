-- Budgeted deep security audits powered by the vendored cloudflare/security-audit-skill.
-- Runs are off by default until both PANOPTES_SCANNER_DEEP_AUDIT_ENABLED and model_settings.enabled
-- are switched on. Refuted and unclear findings are kept for auditability and never deleted.

create table deep_audit_runs (
  id uuid primary key default gen_random_uuid(),
  repo text not null check (
    length(repo) <= 100 and repo ~ '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$'
    and repo !~ '(^|/)[.][.]?(/|$)'
  ),
  branch text not null check (length(branch) between 1 and 100),
  commit text check (commit ~ '^[0-9a-f]{40,64}$'),
  mode text not null check (mode in ('unit', 'diff')),
  pr_number integer check (pr_number >= 1),
  budget_micros integer not null check (budget_micros between 0 and 100000000),
  spent_micros integer not null default 0 check (spent_micros between 0 and 2000000000),
  units_planned integer not null default 0 check (units_planned >= 0),
  units_reviewed integer not null default 0 check (units_reviewed >= 0),
  state text not null default 'queued'
    check (state in ('queued', 'running', 'done', 'budget_capped', 'failed')),
  model_profile text not null default 'audit_review'
    check (model_profile in ('triage', 'search', 'unit_rank', 'investigation', 'audit_review')),
  skill_commit text not null check (skill_commit ~ '^[0-9a-f]{40}$'),
  skill_version text not null check (skill_version ~ '^[0-9a-f]{12}$'),
  created_at timestamptz not null default now(),
  finished_at timestamptz
);
create index deep_audit_runs_recent on deep_audit_runs (created_at desc, id desc);
create index deep_audit_runs_repo_branch on deep_audit_runs (repo, branch, created_at desc);

create table deep_audit_units (
  id uuid primary key default gen_random_uuid(),
  run_id uuid not null references deep_audit_runs (id),
  unit_id text not null check (unit_id ~ '^(u[0-9]{3,6}|diff)$'),
  files jsonb not null default '[]' check (jsonb_typeof(files) = 'array'),
  risk_score integer not null default 0 check (risk_score >= 0),
  risk_reasons jsonb not null default '[]' check (jsonb_typeof(risk_reasons) = 'array'),
  blob_hash text not null check (blob_hash ~ '^[0-9a-f]{64}$'),
  status text not null default 'planned' check (
    status in ('planned', 'skipped_unchanged', 'skipped_budget', 'reviewing', 'reviewed', 'failed')
  ),
  model_call_id uuid references model_calls (id),
  findings_count integer not null default 0 check (findings_count >= 0),
  unique (run_id, unit_id)
);
create index deep_audit_units_run_risk on deep_audit_units (run_id, risk_score desc, unit_id);
create index deep_audit_units_blob on deep_audit_units (blob_hash, status);

create table deep_audit_findings (
  id uuid primary key default gen_random_uuid(),
  run_id uuid not null references deep_audit_runs (id),
  unit_id text not null check (unit_id ~ '^(u[0-9]{3,6}|diff)$'),
  finding_id uuid references findings (id),
  verdict text not null
    check (verdict in ('confirmed', 'primitive', 'refuted', 'not_security', 'unclear')),
  severity text not null check (severity in ('info', 'low', 'medium', 'high', 'critical')),
  confidence text not null check (confidence in ('high', 'medium', 'low')),
  title text not null check (length(title) between 1 and 500),
  file_path text not null check (length(file_path) between 1 and 1000),
  evidence jsonb not null default '{}' check (jsonb_typeof(evidence) = 'object'),
  model_call_id uuid not null references model_calls (id),
  verify_call_id uuid references model_calls (id),
  created_at timestamptz not null default now(),
  foreign key (run_id, unit_id) references deep_audit_units (run_id, unit_id)
);
create index deep_audit_findings_run on deep_audit_findings (run_id, created_at desc, id desc);
create index deep_audit_findings_verdict on deep_audit_findings (verdict, severity, created_at desc);
create index deep_audit_findings_finding on deep_audit_findings (finding_id)
  where finding_id is not null;
