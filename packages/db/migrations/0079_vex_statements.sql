-- Inbound OpenVEX v0.2.0 and CycloneDX 1.4-1.6 VEX statements for advisory provenance.
--
-- Vendor VEX statements are strictly advisory provenance and never auto-close findings.
-- Revoked rows stay in place with actor and reason metadata to preserve audit immutability.
--
-- Least-privilege role contract:
-- - panoptes_app: SELECT, INSERT, UPDATE (no DELETE or TRUNCATE).
-- - panoptes_scanner: zero privileges.

create table vex_statements (
  id uuid primary key default gen_random_uuid(),
  format text not null check (format in ('openvex', 'cyclonedx')),
  document_id text not null check (length(btrim(document_id)) between 1 and 500),
  author text not null check (length(btrim(author)) between 1 and 300),
  issued_at timestamptz not null,
  vuln_id text not null check (length(btrim(vuln_id)) between 1 and 120),
  product_id text not null check (length(btrim(product_id)) between 1 and 500),
  status text not null check (
    status in ('not_affected', 'affected', 'fixed', 'under_investigation')
  ),
  justification text check (
    justification is null
    or justification in (
      'component_not_present',
      'vulnerable_code_not_present',
      'vulnerable_code_not_in_execute_path',
      'vulnerable_code_cannot_be_controlled_by_adversary',
      'inline_mitigations_already_exist'
    )
  ),
  impact_statement text check (
    impact_statement is null or length(btrim(impact_statement)) between 1 and 2000
  ),
  action_statement text check (
    action_statement is null or length(btrim(action_statement)) between 1 and 2000
  ),
  imported_by_account_id uuid references accounts (id),
  imported_at timestamptz not null default now(),
  revoked_at timestamptz,
  revoked_by_account_id uuid references accounts (id),
  revocation_reason text check (
    revocation_reason is null or length(btrim(revocation_reason)) between 1 and 500
  ),
  check (
    status <> 'not_affected'
    or justification is not null
    or impact_statement is not null
  ),
  check (
    (revoked_at is null and revoked_by_account_id is null and revocation_reason is null)
    or (revoked_at is not null and revocation_reason is not null)
  )
);

create unique index vex_statements_active_dedupe_idx
  on vex_statements (format, document_id, vuln_id, product_id)
  where revoked_at is null;

create index vex_statements_vuln_active_idx
  on vex_statements (upper(vuln_id))
  where revoked_at is null;

create index vex_statements_imported_idx
  on vex_statements (imported_at desc, id desc);

revoke all on vex_statements from public, panoptes_scanner;
grant select, insert, update on vex_statements to panoptes_app;
revoke delete, truncate on vex_statements from panoptes_app;
