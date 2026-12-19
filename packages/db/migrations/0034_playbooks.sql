-- A successful run records its version and the counts seen at run time. A failed
-- transaction leaves the trigger available for another worker tick.
create table playbook_runs (
  id uuid primary key,
  mode text not null check (mode in ('alert','workflow','manual')),
  case_id uuid not null references cases(id),
  alert_id uuid references alerts(id),
  key text not null check (key ~ '^[a-z][a-z_]{0,59}$'),
  title text not null check (length(title) between 1 and 100),
  version integer not null check (version>0),
  actor_kind text not null check (actor_kind in ('account','token','system')),
  actor_id uuid,
  created_at timestamptz not null,
  steps jsonb not null check (jsonb_typeof(steps)='array'),
  context jsonb not null check (jsonb_typeof(context)='object'),
  check ((mode='manual') = (alert_id is null)),
  check ((actor_kind='system') = (actor_id is null))
);
create unique index playbook_alert_once on playbook_runs(alert_id) where mode='alert';
create unique index playbook_review_once on playbook_runs(case_id,key,version) where mode<>'alert';
create index playbook_recent on playbook_runs(created_at desc,id desc);
create index playbook_case_recent on playbook_runs(case_id,created_at desc,id desc);
revoke update,delete on playbook_runs from panoptes_app;

create table playbook_tasks (
  id uuid primary key default gen_random_uuid(),
  case_id uuid not null references cases(id),
  run_id uuid references playbook_runs(id) deferrable initially deferred,
  position integer not null check (position between 1 and 200),
  title text not null check (length(btrim(title)) between 1 and 240),
  revision integer not null default 1 check (revision>0),
  done boolean not null default false,
  created_at timestamptz not null,
  updated_at timestamptz not null,
  updated_by_kind text not null check (updated_by_kind in ('account','token','system')),
  updated_by_id uuid,
  check ((updated_by_kind='system') = (updated_by_id is null)),
  unique(case_id,title),
  unique(case_id,position)
);
revoke update,delete on playbook_tasks from panoptes_app;
grant update (done,revision,updated_at,updated_by_kind,updated_by_id) on playbook_tasks to panoptes_app;
