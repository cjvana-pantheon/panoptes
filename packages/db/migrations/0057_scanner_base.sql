-- Repository scanning. An optional scanner service reads watched repositories and files what it
-- finds through the existing finding and report paths. Nothing here runs until that service is
-- started and an engine is switched on.

-- A watched repository. The name is the report receipt's repository name, so the asset
-- repo:<name> is the one a CI report for the same repository uses. The URL is an https address
-- without credentials or an absolute local path; the capability that writes it enforces that.
-- Each state column maps a branch name to counts, times and commit ids recorded by one engine.
create table repos (
  id uuid primary key default gen_random_uuid(),
  name text not null unique check (
    length(name) <= 100 and name ~ '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$'
    and name !~ '(^|/)[.][.]?(/|$)'
  ),
  url text not null check (length(url) between 1 and 2000),
  branches text[] not null check (cardinality(branches) between 1 and 20),
  enabled boolean not null default true,
  sync_state jsonb not null default '{}' check (jsonb_typeof(sync_state) = 'object'),
  scan_state jsonb not null default '{}' check (jsonb_typeof(scan_state) = 'object'),
  not_shipped_roots text[] not null default '{}' check (cardinality(not_shipped_roots) <= 50),
  match_state jsonb not null default '{}' check (jsonb_typeof(match_state) = 'object'),
  history_state jsonb not null default '{}' check (jsonb_typeof(history_state) = 'object'),
  graph_state jsonb not null default '{}' check (jsonb_typeof(graph_state) = 'object'),
  ai_state jsonb not null default '{}' check (jsonb_typeof(ai_state) = 'object'),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- One package, pin, image or runtime version declared by one file of one watched branch, as of
-- the commit last read. A read replaces the branch's rows in one transaction. The package,
-- version, path and attributes come from the repository and are read as untrusted text.
create table inventory_items (
  id uuid primary key default gen_random_uuid(),
  repo_id uuid not null references repos (id) on delete cascade,
  branch text not null check (length(branch) <= 100),
  commit_sha text not null check (length(commit_sha) <= 64),
  ecosystem text not null check (
    ecosystem in ('npm', 'cargo', 'pypi', 'github_actions', 'docker', 'deno', 'jsr', 'runtime')
  ),
  kind text not null check (
    kind in ('dependency', 'override', 'patch', 'action', 'image', 'runtime')
  ),
  package text not null check (length(package) <= 500),
  version text not null check (length(version) <= 500),
  source_path text not null check (length(source_path) <= 1000),
  attrs jsonb not null default '{}' check (jsonb_typeof(attrs) = 'object'),
  synced_at timestamptz not null default now(),
  scope text not null default 'unknown' check (scope in ('prod', 'dev', 'unknown'))
);
create index inventory_repo_branch on inventory_items (repo_id, branch);
create index inventory_package on inventory_items (ecosystem, package);

-- The scanner's own queue, with the columns of the activity queue. The activity worker claims
-- only its four kinds from jobs and never reads this table. A scan result is a JSON object that
-- can quote repository text, so readers treat payload, result and error as untrusted.
create table scan_jobs (
  id uuid default gen_random_uuid() primary key,
  kind text not null check (valid_identifier(kind)),
  state text default 'queued' not null check (state in ('queued', 'claimed', 'done', 'failed')),
  priority integer default 0 not null check (priority between -100 and 100),
  payload jsonb default '{}' not null check (jsonb_typeof(payload) = 'object'),
  dedupe_key text check (valid_identifier(dedupe_key)),
  created_at timestamptz default now() not null,
  run_after timestamptz default now() not null,
  lease_seconds integer default 300 not null check (lease_seconds between 10 and 86400),
  attempts integer default 0 not null,
  max_attempts integer default 3 not null check (max_attempts between 1 and 10),
  claimed_at timestamptz,
  claimed_by text check (valid_identifier(claimed_by)),
  heartbeat_at timestamptz,
  finished_at timestamptz,
  result jsonb check (jsonb_typeof(result) = 'object'),
  error text check (length(error) <= 10000)
);
create index scan_job_order on scan_jobs (state, priority desc, run_after);
create index scan_job_recent on scan_jobs (created_at desc, id desc);
create unique index scan_job_live on scan_jobs (dedupe_key)
  where dedupe_key is not null and state in ('queued', 'claimed');

-- New tables give the runtime role select, insert and update. An administrator can stop
-- watching a repository, and a read replaces a branch's inventory. Scan history stays.
grant delete on repos, inventory_items to panoptes_app;
