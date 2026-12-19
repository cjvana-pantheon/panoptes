-- Ownership (slot 0) and five references use one ordered, append-only history
-- per declared control. A revision changes just one slot. No attachment bytes.
create table control_changes (
  id uuid primary key default gen_random_uuid(),
  framework text not null check (length(framework) between 1 and 80),
  control_id text not null check (control_id ~ '^[A-Z0-9.-]{1,40}$'),
  revision integer not null check (revision > 0),
  slot smallint not null check (slot between 0 and 5),
  action text not null check (action in ('assign','submit','correct','approve','return','expire')),
  actor_id uuid not null references accounts,
  owner_account_id uuid references accounts,
  reference text check (reference ~ '^[A-Za-z0-9][A-Za-z0-9 ._/#-]{0,95}$'),
  summary text check (length(btrim(summary)) between 1 and 300),
  review_note text check (length(btrim(review_note)) between 1 and 300),
  expires_at timestamptz,
  at timestamptz not null,
  unique(framework, control_id, revision),
  check (
    (action='assign' and slot=0 and reference is null and summary is null
      and expires_at is null and review_note is null)
    or
    (action<>'assign' and slot>0 and owner_account_id is null and reference is not null
      and summary is not null and expires_at is not null
      and (review_note is not null)=(action in ('approve','return','expire'))
      and case when action='expire' then expires_at=at else expires_at>at end)
  )
);
create index control_latest on control_changes(framework,control_id,slot,revision desc);
revoke update,delete,truncate on control_changes from panoptes_app;
grant select,insert on control_changes to panoptes_app;
