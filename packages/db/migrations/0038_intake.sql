-- A stream is one branch of one workspace and one kind of submitted output.
-- Receipts form a chain in arrival order. Import retries reuse the original node.
create table intake_reports (
  id uuid primary key default gen_random_uuid(),
  previous_id uuid unique references intake_reports,
  digest text not null unique check (digest ~ '^[0-9a-f]{64}$'),
  repository text not null check (length(repository) between 1 and 100),
  workspace text not null check (length(workspace) between 1 and 300),
  branch text not null check (length(branch) between 1 and 100),
  commit_sha text not null check (commit_sha ~ '^([a-f0-9]{40}|[a-f0-9]{64})$'),
  channel text not null check (length(channel) between 1 and 96),
  format text not null check (format in ('issues','sarif','cyclonedx')),
  count integer not null check (count >= 0),
  duplicates integer not null check (duplicates >= 0),
  skipped integer not null check (skipped >= 0),
  actor_kind text not null check (actor_kind in ('account','token','system')),
  actor_id uuid,
  created_at timestamptz not null default clock_timestamp(),
  check (previous_id is distinct from id),
  check ((actor_id is null) = (actor_kind = 'system')),
  check (count + duplicates + skipped <= case when format='cyclonedx' then 4000 else 500 end)
);

create unique index intake_first_report
  on intake_reports(repository,workspace,branch,channel,format) where previous_id is null;
create index intake_by_commit on intake_reports(commit_sha);
create index intake_recent_reports on intake_reports(created_at desc,id desc);
create index intake_recent_series
  on intake_reports(repository,workspace,branch,channel,format,created_at desc,id desc);

-- These are snapshots. Later observations may update the linked finding independently.
create table intake_entries (
  report_id uuid not null references intake_reports,
  ordinal integer not null check (ordinal between 1 and 4000),
  asset_id uuid not null references assets,
  finding_id uuid references findings,
  name text not null check (length(name) between 1 and 500),
  path text check (length(path) between 1 and 1000),
  line integer check (line >= 1),
  severity text check (severity in ('critical','high','medium','low','info')),
  primary key (report_id,ordinal),
  check ((finding_id is null) = (path is null)),
  check ((finding_id is null) = (severity is null)),
  check (line is null or path is not null)
);

create unique index intake_unique_finding
  on intake_entries(report_id,finding_id) where finding_id is not null;
create unique index intake_unique_component
  on intake_entries(report_id,asset_id) where finding_id is null;
create index intake_asset_receipts on intake_entries(asset_id);
create index intake_finding_receipts on intake_entries(finding_id) where finding_id is not null;

revoke update, delete, truncate on intake_reports, intake_entries from panoptes_app;
grant select, insert on intake_reports, intake_entries to panoptes_app;
