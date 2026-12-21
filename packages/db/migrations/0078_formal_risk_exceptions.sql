-- Formal SOC 2 / ISO 27001 risk exception workflow metadata, bounded critical exception guards,
-- early revocation audit fields, and renewal lineage tracking on workflow_exceptions.
--
-- Upgrade safety:
-- - Pre-0078 rows contain zero severity='critical' entries and zero state='revoked' entries,
--   so adding the bounded critical guard and revoked metadata constraints is 100% safe on
--   every existing database without rewriting history.
-- - Existing table-level grants for panoptes_app and panoptes_scanner remain least-privilege
--   and unchanged (panoptes_app: SELECT, INSERT, UPDATE; panoptes_scanner: SELECT, UPDATE for
--   finding severity trigger supersession only, zero DELETE/TRUNCATE).

do $$
declare
  rec record;
begin
  for rec in
    select c.conname
    from pg_catalog.pg_constraint c
    join pg_catalog.pg_attribute a
      on a.attrelid = c.conrelid
     and c.conkey = array[a.attnum]
    where c.conrelid = 'public.workflow_exceptions'::regclass
      and c.contype = 'c'
      and a.attname in ('state', 'severity')
  loop
    execute pg_catalog.format(
      'alter table public.workflow_exceptions drop constraint %I',
      rec.conname
    );
  end loop;
end
$$;

alter table public.workflow_exceptions
  add column compensating_controls text
    check (
      compensating_controls is null
      or length(btrim(compensating_controls)) between 1 and 2000
    ),
  add column risk_owner_account_id uuid references public.accounts(id),
  add column revoked_by_account_id uuid references public.accounts(id),
  add column revoked_at timestamptz,
  add column revocation_note text
    check (
      revocation_note is null
      or length(btrim(revocation_note)) between 1 and 2000
    ),
  add column renewed_from_id uuid references public.workflow_exceptions(id);

alter table public.workflow_exceptions
  add constraint workflow_exceptions_state_check
    check (state in ('pending', 'approved', 'declined', 'revoked', 'expired', 'superseded')),
  add constraint workflow_exceptions_severity_check
    check (severity in ('info', 'low', 'medium', 'high', 'critical')),
  add constraint workflow_exceptions_critical_guard_check
    check (
      severity <> 'critical'
      or (
        rule_id is null
        and days <= 30
        and compensating_controls is not null
        and length(btrim(compensating_controls)) >= 1
      )
    ),
  add constraint workflow_exceptions_revoked_metadata_check
    check (
      state <> 'revoked'
      or num_nonnulls(revoked_by_account_id, revoked_at, revocation_note) = 3
    ),
  add constraint workflow_exceptions_renewed_from_self_check
    check (renewed_from_id is null or renewed_from_id <> id);

create index workflow_exceptions_renewed_from_idx
  on public.workflow_exceptions (renewed_from_id)
  where renewed_from_id is not null;

-- Preserve least-privilege role posture explicitly: no DELETE or TRUNCATE for runtime roles,
-- and panoptes_scanner retains only SELECT/UPDATE needed when findings severity changes fire
-- workflow_end_review().
revoke delete, truncate on public.workflow_exceptions from public, panoptes_app, panoptes_scanner;
revoke insert on public.workflow_exceptions from public, panoptes_scanner;
