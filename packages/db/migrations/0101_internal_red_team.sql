-- Authorized internal red-team workflows. Network traffic is admitted only by an explicit
-- workflow start and is constrained by the scope, principal, method, environment and rate rules.

create table redteam_workflows (
  id uuid primary key default gen_random_uuid(),
  engagement_id uuid not null references pentest_engagements (id) on delete cascade,
  name text not null check (length(btrim(name)) between 1 and 200),
  mode text not null check (mode in ('internal', 'bounty')),
  environment text not null check (environment in ('local', 'staging', 'prod')),
  source_repo text check (source_repo is null or length(source_repo) between 1 and 100),
  source_branch text check (source_branch is null or length(source_branch) between 1 and 100),
  source_commit text check (source_commit is null or source_commit ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'),
  base_url text check (base_url is null or length(base_url) <= 2000),
  rate_limit integer not null default 5 check (rate_limit between 1 and 100),
  forbidden_classes text[] not null default '{}',
  forbidden_methods text[] not null default '{}',
  write_acknowledged boolean not null default false,
  execution_mode text not null default 'scans' check (execution_mode in ('scans', 'agents', 'hybrid')),
  auto_advance boolean not null default true,
  budget_micros integer not null default 1000000 check (budget_micros between 0 and 100000000),
  spent_micros integer not null default 0 check (spent_micros between 0 and 100000000),
  stage text not null default 'intake' check (stage in ('intake', 'mapping', 'planned', 'testing', 'review', 'closing', 'reported', 'failed')),
  summary text check (summary is null or length(summary) <= 10000),
  report_markdown text check (report_markdown is null or length(report_markdown) <= 1000000),
  report_digest_sha256 text check (report_digest_sha256 is null or report_digest_sha256 ~ '^[0-9a-f]{64}$'),
  created_by uuid references accounts (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index redteam_workflows_stage_idx on redteam_workflows (auto_advance, stage, updated_at desc);
create index redteam_workflows_engagement_idx on redteam_workflows (engagement_id, created_at desc);

create table redteam_scope_rules (
  id uuid primary key default gen_random_uuid(),
  workflow_id uuid not null references redteam_workflows (id) on delete cascade,
  pattern text not null check (length(btrim(pattern)) between 1 and 512),
  exclude boolean not null default false,
  note text check (note is null or length(note) <= 1000),
  created_at timestamptz not null default now(),
  unique (workflow_id, pattern, exclude)
);
create index redteam_scope_rules_workflow_idx on redteam_scope_rules (workflow_id, created_at);

create table redteam_principals (
  id uuid primary key default gen_random_uuid(),
  workflow_id uuid not null references redteam_workflows (id) on delete cascade,
  name text not null check (length(btrim(name)) between 1 and 100),
  role text not null check (length(btrim(role)) between 1 and 100),
  tenant text not null check (length(btrim(tenant)) between 1 and 100),
  description text check (description is null or length(description) <= 2000),
  authorization_iv bytea,
  authorization_ciphertext bytea,
  authorization_auth_tag bytea,
  authorization_masked text check (authorization_masked is null or length(authorization_masked) between 4 and 64),
  authorization_fingerprint text check (authorization_fingerprint is null or authorization_fingerprint ~ '^[0-9a-f]{64}$'),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (workflow_id, name),
  check (
    (authorization_iv is null and authorization_ciphertext is null and authorization_auth_tag is null
      and authorization_masked is null and authorization_fingerprint is null)
    or
    (authorization_iv is not null and authorization_ciphertext is not null and authorization_auth_tag is not null
      and authorization_masked is not null and authorization_fingerprint is not null)
  )
);
create index redteam_principals_workflow_idx on redteam_principals (workflow_id, name);

create table redteam_surfaces (
  id uuid primary key default gen_random_uuid(),
  workflow_id uuid not null references redteam_workflows (id) on delete cascade,
  dedupe_key text not null unique,
  kind text not null check (kind in ('route', 'service', 'ipc', 'cli', 'file', 'datastore', 'flow', 'dependency', 'ai_tool', 'update', 'webview', 'config', 'scheme')),
  location text not null check (length(btrim(location)) between 1 and 2000),
  method text check (method is null or method in ('GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE')),
  reach text not null check (reach in ('anyone', 'user', 'admin', 'local-process', 'local-user', 'adjacent', 'unknown')),
  params jsonb not null default '[]'::jsonb check (jsonb_typeof(params) = 'array'),
  tags text[] not null default '{}',
  note text check (note is null or length(note) <= 4000),
  source text not null check (length(source) between 1 and 500),
  source_path text check (source_path is null or length(source_path) <= 1000),
  source_line integer check (source_line is null or source_line between 1 and 10000000),
  origin text not null default 'deterministic' check (origin in ('deterministic', 'manual', 'agent')),
  review_status text not null default 'not_required' check (review_status in ('not_required', 'pending', 'accepted', 'rejected', 'superseded')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index redteam_surfaces_workflow_idx on redteam_surfaces (workflow_id, created_at, id);

create table redteam_checks (
  id uuid primary key default gen_random_uuid(),
  workflow_id uuid not null references redteam_workflows (id) on delete cascade,
  surface_id uuid not null references redteam_surfaces (id) on delete cascade,
  check_class text not null check (check_class in ('authn', 'authz-function', 'authz-object', 'mass-assignment', 'sqli', 'xss', 'cmdi', 'ssti', 'path-traversal', 'ssrf', 'open-redirect', 'xxe', 'upload', 'auth-flow', 'session', 'rate-limit', 'webhook-auth', 'business-logic', 'graphql', 'llm', 'exposure', 'transport', 'known-vulns', 'service-auth', 'ipc-authz', 'parser', 'deep-link', 'update-integrity', 'webview-config', 'privilege', 'availability', 'secrets-at-rest', 'datastore-policy', 'job-trust', 'supply-chain')),
  risk_score integer not null check (risk_score between 0 and 100),
  priority text not null check (priority in ('critical', 'high', 'medium', 'low')),
  rationale text not null check (length(rationale) between 1 and 1000),
  status text not null default 'todo' check (status in ('todo', 'pass', 'finding', 'blocked', 'na')),
  note text check (note is null or length(note) <= 10000),
  unblock_reason text check (unblock_reason is null or length(unblock_reason) <= 4000),
  required_principals text not null check (required_principals in ('none', 'one', 'two', 'roles')),
  auto_probe text not null check (auto_probe in ('http', 'tls', 'none')),
  review_status text not null default 'not_required' check (review_status in ('not_required', 'pending', 'accepted', 'rejected', 'superseded')),
  finding_id uuid references findings (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (workflow_id, surface_id, check_class)
);
create index redteam_checks_workflow_idx on redteam_checks (workflow_id, status, review_status, risk_score desc);
create index redteam_checks_review_idx on redteam_checks (workflow_id, review_status) where review_status = 'pending';

create table redteam_evidence (
  id uuid primary key default gen_random_uuid(),
  workflow_id uuid not null references redteam_workflows (id) on delete cascade,
  check_id uuid references redteam_checks (id) on delete cascade,
  kind text not null check (kind in ('probe', 'source', 'agent', 'manual')),
  summary text not null check (length(btrim(summary)) between 1 and 10000),
  request_meta jsonb not null default '{}'::jsonb check (jsonb_typeof(request_meta) = 'object'),
  response_meta jsonb not null default '{}'::jsonb check (jsonb_typeof(response_meta) = 'object'),
  digest_sha256 text not null check (digest_sha256 ~ '^[0-9a-f]{64}$'),
  model_call_id uuid references model_calls (id) on delete set null,
  created_at timestamptz not null default now()
);
create index redteam_evidence_workflow_idx on redteam_evidence (workflow_id, created_at, id);
create index redteam_evidence_check_idx on redteam_evidence (check_id, created_at);

create table redteam_agent_runs (
  id uuid primary key default gen_random_uuid(),
  workflow_id uuid not null references redteam_workflows (id) on delete cascade,
  check_id uuid references redteam_checks (id) on delete cascade,
  surface_id uuid references redteam_surfaces (id) on delete cascade,
  role text not null check (role in ('recon', 'hunt', 'verify')),
  state text not null default 'queued' check (state in ('queued', 'running', 'done', 'failed')),
  model_call_id uuid references model_calls (id) on delete set null,
  provider text check (provider is null or length(provider) <= 40),
  model_used text check (model_used is null or length(model_used) <= 300),
  requested_provider text check (requested_provider is null or requested_provider in ('openrouter', 'anthropic', 'openai', 'gemini', 'ollama', 'llamacpp', 'litellm')),
  requested_profile text check (requested_profile is null or requested_profile in ('triage', 'search', 'unit_rank', 'investigation', 'audit_review')),
  output jsonb check (output is null or jsonb_typeof(output) = 'object'),
  review_status text not null default 'not_required' check (review_status in ('not_required', 'pending', 'accepted', 'rejected', 'superseded')),
  review_note text check (review_note is null or length(review_note) <= 10000),
  error text check (error is null or length(error) <= 2000),
  budget_bound_micros integer not null default 0 check (budget_bound_micros between 0 and 100000000),
  billed_micros integer not null default 0 check (billed_micros between 0 and 100000000),
  created_at timestamptz not null default now(),
  started_at timestamptz,
  finished_at timestamptz,
  updated_at timestamptz not null default now()
);
create index redteam_agent_runs_workflow_idx on redteam_agent_runs (workflow_id, created_at, id);
create index redteam_agent_runs_review_idx on redteam_agent_runs (workflow_id, review_status) where review_status = 'pending';
create index redteam_agent_runs_check_idx on redteam_agent_runs (check_id, created_at desc);

create table redteam_findings (
  id uuid primary key default gen_random_uuid(),
  workflow_id uuid not null references redteam_workflows (id) on delete cascade,
  check_id uuid references redteam_checks (id) on delete set null,
  surface_id uuid references redteam_surfaces (id) on delete set null,
  title text not null check (length(btrim(title)) between 1 and 500),
  severity text not null check (severity in ('critical', 'high', 'medium', 'low', 'info')),
  confidence text not null check (confidence in ('confirmed', 'likely')),
  reproduction text not null check (length(btrim(reproduction)) between 1 and 10000),
  impact text not null check (length(btrim(impact)) between 1 and 10000),
  remediation text not null check (length(btrim(remediation)) between 1 and 10000),
  finding_id uuid unique references findings (id) on delete set null,
  agent_run_id uuid references redteam_agent_runs (id) on delete set null,
  rechecked boolean not null default false,
  review_status text not null default 'accepted' check (review_status in ('not_required', 'pending', 'accepted', 'rejected', 'superseded')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index redteam_findings_workflow_idx on redteam_findings (workflow_id, created_at, id);
create index redteam_findings_check_idx on redteam_findings (check_id);
create unique index redteam_findings_agent_run_idx on redteam_findings (agent_run_id)
  where agent_run_id is not null;

create table redteam_artifacts (
  id uuid primary key default gen_random_uuid(),
  workflow_id uuid not null references redteam_workflows (id) on delete cascade,
  description text not null check (length(btrim(description)) between 1 and 2000),
  cleanup text not null check (length(btrim(cleanup)) between 1 and 4000),
  status text not null default 'open' check (status in ('open', 'done')),
  created_at timestamptz not null default now(),
  done_at timestamptz,
  updated_at timestamptz not null default now()
);
create index redteam_artifacts_workflow_idx on redteam_artifacts (workflow_id, status, created_at);

-- A short-lived slot ledger makes the per-host request rate shared by every scanner replica.
create table redteam_request_slots (
  id uuid primary key default gen_random_uuid(),
  workflow_id uuid not null references redteam_workflows (id) on delete cascade,
  host text not null,
  slot timestamptz not null
);
create index redteam_request_slots_age_idx on redteam_request_slots (slot);

revoke all on redteam_workflows, redteam_scope_rules, redteam_principals, redteam_surfaces,
  redteam_checks, redteam_evidence, redteam_agent_runs, redteam_findings, redteam_artifacts,
  redteam_request_slots from public, panoptes_app, panoptes_scanner;

grant select, insert, update on redteam_workflows, redteam_principals, redteam_surfaces,
  redteam_checks, redteam_agent_runs, redteam_findings, redteam_artifacts to panoptes_app;
grant select, insert on redteam_scope_rules, redteam_evidence to panoptes_app;
grant delete on redteam_scope_rules to panoptes_app;
revoke delete, truncate on redteam_workflows, redteam_principals, redteam_surfaces,
  redteam_checks, redteam_evidence, redteam_agent_runs, redteam_findings, redteam_artifacts from panoptes_app;

grant select on redteam_workflows, redteam_scope_rules, redteam_principals to panoptes_scanner;
grant select, update on redteam_workflows, redteam_surfaces, redteam_checks,
  redteam_agent_runs, redteam_findings, redteam_artifacts to panoptes_scanner;
grant select, insert on redteam_surfaces, redteam_checks, redteam_evidence,
  redteam_agent_runs, redteam_findings to panoptes_scanner;
grant select on redteam_evidence to panoptes_scanner;
grant select, insert, delete on redteam_request_slots to panoptes_scanner;
revoke delete, truncate on redteam_workflows, redteam_surfaces, redteam_checks,
  redteam_evidence, redteam_agent_runs, redteam_findings, redteam_artifacts from panoptes_scanner;
