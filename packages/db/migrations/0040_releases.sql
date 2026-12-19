-- Each change appends one row, including retirement. The largest version in
-- an exact repository, workspace and branch is authoritative.
create table release_policies (
  id uuid primary key default gen_random_uuid(),
  repository text not null check (length(repository) between 1 and 100),
  workspace text not null check (length(workspace) between 1 and 300),
  branch text not null check (length(branch) between 1 and 100),
  version integer not null check (version > 0),
  active boolean not null,
  threshold text not null check (threshold in ('info','low','medium','high','critical')),
  baseline_branch text not null check (length(baseline_branch) between 1 and 100),
  baseline_sha text not null check (baseline_sha ~ '^([a-f0-9]{40}|[a-f0-9]{64})$'),
  -- The ordered list contains a format, exact channel and immutable baseline receipt ID.
  streams jsonb not null check (jsonb_typeof(streams)='array' and jsonb_array_length(streams) between 1 and 4),
  created_by uuid not null references accounts,
  created_at timestamptz not null default clock_timestamp(),
  unique (repository,workspace,branch,version)
);
create index release_policy_history on release_policies(created_at desc,id desc);

-- A decision is evidence from one evaluation. Its outcome is never edited when
-- another report, policy or disposition arrives.
create table release_decisions (
  id uuid primary key default gen_random_uuid(),
  policy_id uuid not null references release_policies,
  commit_sha text not null check (commit_sha ~ '^([a-f0-9]{40}|[a-f0-9]{64})$'),
  actor_kind text not null check (actor_kind in ('account','token','system')),
  actor_id uuid,
  checked_at timestamptz not null,
  outcome text not null check (outcome in ('pass','block','incomplete')),
  introduced integer not null check (introduced between 0 and 2000),
  existing integer not null check (existing between 0 and 2000),
  omitted integer not null check (omitted between 0 and 2000),
  blocked integer not null check (blocked between 0 and introduced),
  evidence jsonb not null check (jsonb_typeof(evidence)='array' and jsonb_array_length(evidence) between 1 and 4),
  items jsonb not null check (jsonb_typeof(items)='array' and jsonb_array_length(items)=introduced+existing+omitted),
  check ((actor_id is null)=(actor_kind='system')),
  check (introduced+existing<=2000 and existing+omitted<=2000),
  check (outcome='incomplete' or (outcome='block')=(blocked>0))
);
create index release_checks_recent on release_decisions(checked_at desc,id desc);
create index release_checks_policy on release_decisions(policy_id,commit_sha,checked_at desc,id desc);

revoke update, delete, truncate on release_policies, release_decisions from panoptes_app;
grant select, insert on release_policies, release_decisions to panoptes_app;
