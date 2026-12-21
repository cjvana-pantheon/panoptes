-- First-class retired finding status and repository retirement audit/idempotency ledger.
-- Distinguishes decommissioned repository findings (`retired`) from code fixes (`fixed`)
-- across findings, report_finding_history, and workflow_tickets.
--
-- Least-privilege role contract:
-- - panoptes_app: SELECT, INSERT on repo_retirement_runs (append-only; no UPDATE, DELETE, TRUNCATE).
-- - panoptes_scanner: no privileges on repo_retirement_runs.

alter table findings
  drop constraint findings_status_check,
  add constraint findings_status_check check (
    status in (
      'open',
      'triaged',
      'awaiting_promotion',
      'fixed',
      'false_positive',
      'accepted_risk',
      'retired'
    )
  );

alter table report_finding_history
  drop constraint report_finding_history_transition_check,
  add constraint report_finding_history_transition_check check (
    transition in (
      'opened',
      'reopened',
      'fixed',
      'accepted_risk',
      'false_positive',
      'retired'
    )
  );

create or replace function public.capture_finding_history() returns trigger
language plpgsql security definer set search_path = pg_catalog as $$
begin
  if tg_op = 'UPDATE' and new.status = old.status then return null; end if;
  if tg_op = 'INSERT' then
    insert into public.report_finding_history(finding_id, transition, at, source, severity, first_seen_at)
      values(new.id, 'opened', new.first_seen_at, new.source, new.severity, new.first_seen_at);
  end if;
  if new.status in ('fixed', 'accepted_risk', 'false_positive', 'retired') then
    insert into public.report_finding_history
      (finding_id, transition, at, source, severity, first_seen_at, target_at, reason)
      values(
        new.id,
        new.status,
        coalesce(new.resolved_at, statement_timestamp()),
        new.source,
        new.severity,
        new.first_seen_at,
        (select closed_target_at from public.workflow_ticket_meta where kind = 'finding' and id = new.id),
        case when new.status in ('accepted_risk', 'retired') then new.suppressed_reason end
      );
  elsif tg_op = 'UPDATE' and old.status in ('fixed', 'accepted_risk', 'false_positive', 'retired') then
    insert into public.report_finding_history(finding_id, transition, at, source, severity, first_seen_at)
      values(new.id, 'reopened', statement_timestamp(), new.source, new.severity, new.first_seen_at);
  end if;
  return null;
end
$$;
revoke all on function public.capture_finding_history() from public;

create table repo_retirement_runs (
  id uuid primary key default gen_random_uuid(),
  repo_name text not null check (
    length(repo_name) between 1 and 100
    and repo_name ~ '^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$'
    and repo_name !~ '(^|/)[.][.]?(/|$)'
  ),
  include_pulls boolean not null default true,
  idempotency_key text check (
    idempotency_key is null
    or (
      length(idempotency_key) between 8 and 128
      and idempotency_key = btrim(idempotency_key)
      and idempotency_key !~ '[[:cntrl:]]'
    )
  ),
  scope_digest text not null check (scope_digest ~ '^[0-9a-f]{64}$'),
  reason text not null check (
    length(reason) <= 500
    and length(btrim(reason)) between 8 and 500
  ),
  actor_account_id uuid not null references accounts (id),
  retired_count integer not null check (retired_count >= 0),
  skipped_already_closed integer not null check (skipped_already_closed >= 0),
  retired_finding_ids uuid[] not null default '{}',
  created_at timestamptz not null default now(),
  check (cardinality(retired_finding_ids) = retired_count)
);

create unique index repo_retirement_runs_repo_idempotency_idx
  on repo_retirement_runs (repo_name, idempotency_key)
  where idempotency_key is not null;
create index repo_retirement_runs_repo_created_idx
  on repo_retirement_runs (repo_name, created_at desc, id desc);
create index repo_retirement_runs_created_idx
  on repo_retirement_runs (created_at desc, id desc);

revoke all on repo_retirement_runs from public;
revoke all on repo_retirement_runs from panoptes_scanner;
grant select, insert on repo_retirement_runs to panoptes_app;
revoke update, delete, truncate on repo_retirement_runs from panoptes_app;
