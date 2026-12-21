-- Remediation verification visibility, regression reopen tracking, and false-positive drift
-- metadata on findings. All columns are nullable or safely defaulted so existing rows require
-- no backfill and no breaking schema changes occur.

alter table findings
  add column reopened_at timestamptz,
  add column fresh_review_required boolean not null default false,
  add column fresh_review_reason text
    check (
      fresh_review_reason is null
      or (
        length(btrim(fresh_review_reason)) between 1 and 300
        and fresh_review_reason !~ '[[:cntrl:]]'
      )
    ),
  add column verified_absent_at timestamptz,
  add column closure_evidence jsonb
    check (closure_evidence is null or jsonb_typeof(closure_evidence) = 'object');

create index findings_fresh_review_idx
  on findings (fresh_review_required, last_seen_at desc, id desc)
  where fresh_review_required;

-- Record reopened_at whenever a closed finding returns to an active status, and clear stale
-- absence/closure metadata unless explicitly supplied by the update. Runs after
-- workflow_end_review so accepted_risk expirations/supersessions also populate reopened_at.
create function track_finding_reopen() returns trigger
language plpgsql set search_path = pg_catalog, public as $$
begin
  if old.status not in ('open', 'triaged', 'awaiting_promotion')
     and new.status in ('open', 'triaged', 'awaiting_promotion') then
    if new.reopened_at is not distinct from old.reopened_at then
      new.reopened_at := statement_timestamp();
    end if;
    if new.verified_absent_at is not distinct from old.verified_absent_at then
      new.verified_absent_at := null;
    end if;
    if new.closure_evidence is not distinct from old.closure_evidence then
      new.closure_evidence := null;
    end if;
    if old.status = 'false_positive'
       and new.fresh_review_required is not distinct from old.fresh_review_required then
      new.fresh_review_required := false;
      new.fresh_review_reason := null;
    end if;
  end if;
  return new;
end
$$;
revoke all on function track_finding_reopen() from public;

create trigger zz_finding_track_reopen before update on findings
  for each row execute function track_finding_reopen();
