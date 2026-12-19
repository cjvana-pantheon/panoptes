-- Definitions contain form fields only. Sharing never writes to an event table.
create table saved_event_views (
  id uuid primary key default gen_random_uuid(),
  owner_account_id uuid not null references accounts,
  name text not null check (
    char_length(name) between 1 and 80 and btrim(name)=name and name !~ '[[:cntrl:]]'
  ),
  definition jsonb not null check (
    jsonb_typeof(definition)='object' and definition ? 'kind'
    and definition->>'kind' in ('search','hunt') and definition ? 'window'
    and jsonb_typeof(definition->'window')='object' and length(definition::text)<=4096
  ),
  shared boolean not null default false,
  revision integer not null default 1 check(revision>0),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create unique index saved_view_name
  on saved_event_views(owner_account_id,(definition->>'kind'),lower(name));
create index saved_view_owner
  on saved_event_views(owner_account_id,updated_at desc,id desc);
create index saved_view_visible
  on saved_event_views(updated_at desc,id desc) where shared;

-- A change to filters creates a separate private view. An existing share
-- cannot silently replace the filters another person has reviewed.
revoke update on saved_event_views from panoptes_app;
grant update (name,shared,revision,updated_at) on saved_event_views to panoptes_app;

-- Changing the account back later must not republish a previous share.
create function withdraw_event_views() returns trigger language plpgsql
set search_path=pg_catalog,public as $$
begin
  update saved_event_views set shared=false,revision=revision+1,updated_at=now()
    where owner_account_id=new.id and shared;
  return null;
end $$;
create trigger withdraw_event_views after update of role,disabled_at on accounts
  for each row when(new.role<>'admin' or new.disabled_at is not null)
  execute function withdraw_event_views();
