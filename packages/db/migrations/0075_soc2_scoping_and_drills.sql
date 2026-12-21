-- Service-specific SOC 2 / framework scoping, evidence ownership, review dates,
-- expiry tracking, and append-only operational drill records.
--
-- Extends control_changes with safe nullable/defaulted metadata columns so
-- existing revisions stay untouched, and adds the append-only control_drills
-- ledger for incident response, backup restore, access review, key rotation,
-- failover, and tabletop exercises across all 7 compliance frameworks.
--
-- Least-privilege role contract:
-- - panoptes_app: SELECT, INSERT on control_drills (append-only; no UPDATE, DELETE, TRUNCATE).
-- - panoptes_scanner: no privileges on control_drills.

alter table control_changes
  add column service_id uuid references services (id) on delete set null,
  add column evidence_owner_account_id uuid references accounts (id) on delete set null,
  add column evidence_kind text not null default 'document'
    check (evidence_kind in ('document', 'check', 'drill', 'policy', 'ticket')),
  add column reviewed_at timestamptz,
  add column drill_outcome text
    check (drill_outcome is null or drill_outcome in ('passed', 'issues_found', 'scheduled')),
  add column next_due_at timestamptz,
  add constraint control_changes_metadata_check check (
    (
      action = 'assign'
      and evidence_owner_account_id is null
      and evidence_kind = 'document'
      and reviewed_at is null
      and drill_outcome is null
      and next_due_at is null
    )
    or
    (
      action <> 'assign'
      and (drill_outcome is null or evidence_kind = 'drill')
      and (next_due_at is null or next_due_at >= at)
    )
  );

create index control_latest_scoped
  on control_changes (framework, service_id, control_id, slot, revision desc);

create table control_drills (
  id uuid primary key default gen_random_uuid(),
  framework text not null check (
    framework in ('soc2', 'iso27001', 'nist_csf_2', 'cis', 'owasp_asvs', 'owasp_llm', 'cnsa2_pqc')
  ),
  control_id text not null check (control_id ~ '^[A-Za-z0-9._-]{1,40}$'),
  service_id uuid references services (id) on delete set null,
  drill_kind text not null check (
    drill_kind in (
      'incident_response',
      'backup_restore',
      'access_review',
      'key_rotation',
      'failover',
      'tabletop'
    )
  ),
  title text not null check (length(btrim(title)) between 1 and 200),
  owner_account_id uuid references accounts (id) on delete set null,
  outcome text not null check (outcome in ('passed', 'issues_found', 'scheduled')),
  performed_at timestamptz not null,
  reviewed_at timestamptz,
  next_due_at timestamptz,
  expires_at timestamptz,
  evidence_ref text check (
    evidence_ref is null
    or evidence_ref ~ '^[A-Za-z0-9][A-Za-z0-9 ._/#-]{0,95}$'
  ),
  notes text check (notes is null or length(btrim(notes)) between 1 and 1000),
  recorded_by uuid not null references accounts (id),
  created_at timestamptz not null default now(),
  check (next_due_at is null or next_due_at >= performed_at),
  check (expires_at is null or expires_at >= performed_at)
);

create index control_drills_fw_ctrl_idx
  on control_drills (framework, control_id, performed_at desc, id desc);
create index control_drills_service_idx
  on control_drills (service_id, framework, performed_at desc, id desc);

revoke all on control_drills from public;
grant select, insert on control_drills to panoptes_app;
revoke update, delete, truncate on control_drills from panoptes_app;
