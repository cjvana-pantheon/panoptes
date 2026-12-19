-- Each row is the complete local ticket reference after one operator action.
-- The sequence is scoped to a finding. A removed link stays in its history.
create table sharing_events (
  id uuid primary key default gen_random_uuid(),
  finding_id uuid not null references findings(id),
  actor_account_id uuid not null references accounts(id),
  link_id uuid not null,
  sequence_no integer not null check (sequence_no > 0),
  provider text not null check (provider in ('github','jira','linear')),
  reference text not null check (length(reference) between 3 and 153),
  state text not null check (state in ('open','in_progress','blocked','done')),
  action text not null check (action in ('linked','updated','removed')),
  at timestamptz not null,
  unique (finding_id, sequence_no),
  check (
    (provider='github'
      and reference ~ '^[a-z0-9]([a-z0-9-]{0,37}[a-z0-9])?/[a-z0-9_.-]{1,100}#[1-9][0-9]{0,11}$'
      and split_part(split_part(reference,'/',2),'#',1) not in ('.','..'))
    or (provider in ('jira','linear') and reference ~ '^[A-Z][A-Z0-9_]{0,31}-[1-9][0-9]{0,11}$')
  )
);
create index sharing_recent on sharing_events(finding_id,link_id,sequence_no desc);
create unique index sharing_one_start on sharing_events(link_id) where action='linked';
create unique index sharing_one_end on sharing_events(link_id) where action='removed';
revoke update,delete,truncate on sharing_events from panoptes_app;
