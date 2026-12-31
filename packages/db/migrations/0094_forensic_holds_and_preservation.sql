-- 0094_forensic_holds_and_preservation.sql
-- Forensic evidence preservation deadlines, active cloud-resource maintenance holds,
-- and dependency-ordered credential containment plans tied to incident cases.
-- Least privilege: zero DELETE/TRUNCATE for panoptes_app; zero grants for panoptes_scanner.

create table case_evidence_preservations (
  id uuid primary key default gen_random_uuid(),
  case_id uuid not null references cases (id) on delete cascade,
  source_kind text not null check (
    source_kind in (
      'cdn_logs',
      'idp_logs',
      'cloud_audit_logs',
      'host_disk_snapshot',
      'database_backup',
      'application_logs',
      'other'
    )
  ),
  source_ref text not null check (length(btrim(source_ref)) between 1 and 300 and length(source_ref) <= 300),
  window_start timestamptz,
  window_end timestamptz,
  retention_expires_at timestamptz not null,
  status text not null default 'requested' check (
    status in ('requested', 'preserved', 'verified', 'expired', 'not_needed')
  ),
  archive_ref text check (
    archive_ref is null or (length(btrim(archive_ref)) between 1 and 400 and length(archive_ref) <= 400)
  ),
  sha256_digest text check (sha256_digest is null or sha256_digest ~ '^[0-9a-f]{64}$'),
  owner_account_id uuid references accounts (id) on delete set null,
  -- A CHECK below needs this account, so deleting it is refused. Same for released_by, completed_by.
  verified_by uuid references accounts (id),
  verified_at timestamptz,
  notes text check (notes is null or (length(btrim(notes)) between 1 and 2000 and length(notes) <= 2000)),
  created_by uuid references accounts (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (case_id, source_kind, source_ref),
  check (window_start is null or window_end is null or window_end >= window_start),
  check (status <> 'requested' or retention_expires_at > created_at),
  check ((verified_at is null) = (verified_by is null)),
  check (status <> 'verified' or verified_at is not null)
);

create index case_evidence_preservations_case_idx
  on case_evidence_preservations (case_id, retention_expires_at asc);
create index case_evidence_preservations_expiry_idx
  on case_evidence_preservations (retention_expires_at asc)
  where status = 'requested';

create table case_asset_holds (
  id uuid primary key default gen_random_uuid(),
  case_id uuid not null references cases (id) on delete cascade,
  cloud_resource_id uuid references cloud_resources (id) on delete set null,
  resource_uid text not null check (length(btrim(resource_uid)) between 1 and 400 and length(resource_uid) <= 400),
  resource_group text check (
    resource_group is null or (length(btrim(resource_group)) between 1 and 200 and length(resource_group) <= 200)
  ),
  hold_kind text not null check (
    hold_kind in ('no_reboot', 'no_delete', 'no_modify', 'snapshot_required')
  ),
  reason text not null check (length(btrim(reason)) between 3 and 1000 and length(reason) <= 1000),
  placed_by uuid references accounts (id) on delete set null,
  placed_at timestamptz not null default now(),
  expires_at timestamptz,
  released_by uuid references accounts (id),
  released_at timestamptz,
  release_reason text check (
    release_reason is null or (length(btrim(release_reason)) between 3 and 1000 and length(release_reason) <= 1000)
  ),
  check (expires_at is null or expires_at > placed_at),
  check ((released_at is null) = (released_by is null)),
  check ((released_at is null) = (release_reason is null))
);

create unique index case_asset_holds_active_uniq
  on case_asset_holds (case_id, resource_uid, hold_kind)
  where released_at is null;
create index case_asset_holds_resource_idx
  on case_asset_holds (cloud_resource_id)
  where released_at is null;
create index case_asset_holds_uid_idx
  on case_asset_holds (resource_uid)
  where released_at is null;

create table case_containment_steps (
  id uuid primary key default gen_random_uuid(),
  case_id uuid not null references cases (id) on delete cascade,
  step_order integer not null check (step_order between 1 and 500),
  phase text not null check (
    phase in (
      'preserve_evidence',
      'revoke_root_identity',
      'revoke_derived_tokens',
      'disable_keys',
      'close_entry_vector',
      'rotate_secrets',
      'verify'
    )
  ),
  title text not null check (length(btrim(title)) between 3 and 240 and length(title) <= 240),
  target_ref text check (
    target_ref is null or (length(btrim(target_ref)) between 1 and 300 and length(target_ref) <= 300)
  ),
  credential_expires_at timestamptz,
  depends_on_step_id uuid,
  status text not null default 'pending' check (status in ('pending', 'completed', 'skipped')),
  completed_by uuid references accounts (id),
  completed_at timestamptz,
  completion_note text check (
    completion_note is null or (length(btrim(completion_note)) between 1 and 1000 and length(completion_note) <= 1000)
  ),
  override_reason text check (
    override_reason is null or (length(btrim(override_reason)) between 3 and 1000 and length(override_reason) <= 1000)
  ),
  created_by uuid references accounts (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (id, case_id),
  unique (case_id, step_order),
  foreign key (depends_on_step_id, case_id)
    references case_containment_steps (id, case_id)
    on delete set null (depends_on_step_id)
    deferrable initially deferred,
  check (depends_on_step_id is null or depends_on_step_id <> id),
  check ((completed_at is null) = (completed_by is null)),
  check (status = 'pending' or completed_at is not null)
);

create index case_containment_steps_case_idx
  on case_containment_steps (case_id, step_order asc);

revoke all on
  case_evidence_preservations,
  case_asset_holds,
  case_containment_steps
from public, panoptes_scanner;

grant select, insert, update on
  case_evidence_preservations,
  case_asset_holds,
  case_containment_steps
to panoptes_app;

revoke delete, truncate on
  case_evidence_preservations,
  case_asset_holds,
  case_containment_steps
from panoptes_app;
