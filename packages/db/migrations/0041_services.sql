-- Explicit ownership for imported workspaces. A service is independent of
-- finding assignments and of the local account's role.
create table services (
  id uuid primary key default gen_random_uuid(),
  name text not null check (name=btrim(name) and char_length(name) between 1 and 80),
  owner_account_id uuid not null references accounts,
  criticality text not null check (criticality in ('unassessed','low','medium','high','critical')),
  sensitivity text not null check (sensitivity in ('unassessed','public','internal','confidential','restricted')),
  revision uuid not null default gen_random_uuid(),
  created_at timestamptz not null default now(),
  changed_at timestamptz not null default now(),
  changed_by uuid not null references accounts,
  archived_at timestamptz
);
create unique index services_name on services(lower(name));
create index services_owner on services(owner_account_id) where archived_at is null;

-- A receipt proves the exact repository and path existed when they were
-- attached. Subsequent reports for the same pair join automatically.
create unique index intake_report_workspace on intake_reports(id,repository,workspace);
create table service_workspaces (
  id uuid primary key default gen_random_uuid(),
  service_id uuid not null references services,
  report_id uuid not null,
  repository text not null,
  workspace text not null,
  added_at timestamptz not null default now(),
  added_by uuid not null references accounts,
  removed_at timestamptz,
  removed_by uuid references accounts,
  foreign key (report_id,repository,workspace) references intake_reports(id,repository,workspace),
  check ((removed_at is null) = (removed_by is null))
);
create unique index service_single_owner on service_workspaces(repository,workspace)
  where removed_at is null;
create index service_current_members on service_workspaces(service_id)
  where removed_at is null;
revoke delete, truncate on services, service_workspaces from panoptes_app;
