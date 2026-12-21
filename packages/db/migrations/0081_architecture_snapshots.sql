-- Living architecture security snapshots for continuous commit-to-commit threat-model diffing.
--
-- Captures deterministic static security surface inventories (HTTP routes and auth guards,
-- SQL tables and RLS policy coverage, outbound production domains, MCP tool surfaces, and
-- sensitive environment variable names -- never secret values) per (repo, branch, commit).
--
-- Least-privilege role contract:
-- - panoptes_app: SELECT, INSERT (append-only; no UPDATE, DELETE, TRUNCATE).
-- - panoptes_scanner: SELECT, INSERT (append-only; no UPDATE, DELETE, TRUNCATE).

create table architecture_snapshots (
  id uuid primary key default gen_random_uuid(),
  repo text not null check (
    length(repo) <= 100
    and repo ~ '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$'
    and repo !~ '(^|/)[.][.]?(/|$)'
  ),
  branch text not null check (length(branch) between 1 and 100),
  commit text not null check (commit ~ '^[0-9a-f]{40,64}$'),
  snapshot_hash text not null check (snapshot_hash ~ '^[0-9a-f]{64}$'),
  routes jsonb not null default '[]'::jsonb check (jsonb_typeof(routes) = 'array'),
  tables_rls jsonb not null default '[]'::jsonb check (jsonb_typeof(tables_rls) = 'array'),
  outbound_domains jsonb not null default '[]'::jsonb check (jsonb_typeof(outbound_domains) = 'array'),
  mcp_tools jsonb not null default '[]'::jsonb check (jsonb_typeof(mcp_tools) = 'array'),
  env_secrets jsonb not null default '[]'::jsonb check (jsonb_typeof(env_secrets) = 'array'),
  summary jsonb not null default '{}'::jsonb check (jsonb_typeof(summary) = 'object'),
  captured_at timestamptz not null default now()
);

create unique index architecture_snapshots_repo_branch_commit_idx
  on architecture_snapshots (repo, branch, commit);

create index architecture_snapshots_repo_branch_captured_idx
  on architecture_snapshots (repo, branch, captured_at desc, id desc);

revoke all on architecture_snapshots from public;
grant select, insert on architecture_snapshots to panoptes_app;
revoke update, delete, truncate on architecture_snapshots from panoptes_app;
grant select, insert on architecture_snapshots to panoptes_scanner;
revoke update, delete, truncate on architecture_snapshots from panoptes_scanner;
