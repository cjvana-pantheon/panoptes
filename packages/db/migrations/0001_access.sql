-- Access and audit for a dedicated application database. The owner runs migrations
-- and the runtime principal never owns schema objects.
create extension if not exists citext;
do $$
begin
  begin
    create role panoptes_app nologin noinherit nosuperuser nocreatedb nocreaterole nobypassrls noreplication;
  exception when duplicate_object or unique_violation then
    null;
  end;
  if exists (
    select 1 from pg_catalog.pg_roles r
    where r.rolname='panoptes_app' and (
      r.rolsuper or r.rolcreatedb or r.rolcreaterole or r.rolbypassrls or r.rolreplication
      or exists(select 1 from pg_catalog.pg_auth_members m where m.member=r.oid)
      or exists(select 1 from pg_catalog.pg_database d where d.datname=current_database() and d.datdba=r.oid)
    )
  ) then
    raise exception 'Runtime role has elevated privileges';
  end if;
  execute format('revoke temporary, create on database %I from public, panoptes_app',current_database());
end $$;

revoke create on schema public from public, panoptes_app;
grant usage on schema public to panoptes_app;
grant select on schema_migrations to panoptes_app;
alter default privileges in schema public grant usage on sequences to panoptes_app;
alter default privileges in schema public grant select, insert, update, delete on tables to panoptes_app;

create function valid_identifier(value text) returns boolean language sql immutable strict
  set search_path = pg_catalog as $$
    select length(value) <= 300 and value ~ '^[a-zA-Z0-9_:/@+#~.=-]+$'
  $$;

create function unique_scopes(values_in text[]) returns boolean language sql immutable strict
  set search_path = pg_catalog as $$
    select cardinality(values_in) = count(distinct scope) from unnest(values_in) scope
  $$;

create table accounts (
  id uuid default gen_random_uuid() primary key,
  role text not null check(role in ('member','admin')),
  email citext unique not null,
  display_name text not null,
  created_at timestamptz default now() not null,
  disabled_at timestamptz
);

create table signin_links (
  id uuid default gen_random_uuid() primary key,
  account_id uuid references accounts not null,
  token_hash text unique not null,
  expires_at timestamptz not null,
  used_at timestamptz
);
create index signin_owner on signin_links(account_id);

create table sessions (
  id uuid default gen_random_uuid() primary key,
  account_id uuid references accounts not null,
  token_hash text unique not null,
  expires_at timestamptz not null,
  last_seen_at timestamptz default now() not null,
  created_at timestamptz default now() not null
);
create index sessions_owner on sessions(account_id);

create table api_tokens (
  id uuid default gen_random_uuid() primary key,
  owner_account_id uuid references accounts not null,
  name text not null,
  token_hash text unique not null,
  prefix text not null,
  scopes text[] not null,
  expires_at timestamptz not null,
  revoked_at timestamptz,
  last_used_at timestamptz,
  created_at timestamptz default now() not null,
  constraint valid_scopes check(cardinality(scopes)>0 and array_ndims(scopes)=1 and unique_scopes(scopes)),
  constraint api_tokens_scopes_check1
    check(scopes <@ array['read','triage','run','respond','investigate','admin'])
);
create index tokens_owner on api_tokens(owner_account_id);

create table audit_log (
  id bigserial primary key,
  at timestamptz default now() not null,
  capability text not null check(valid_identifier(capability)),
  actor_id uuid,
  actor_kind text not null check(actor_kind in ('system','account','token')),
  target_kind text check(valid_identifier(target_kind)),
  target_id text,
  outcome text not null check(outcome in ('ok','denied','error')),
  error_code text check(error_code in ('internal','unauthenticated','forbidden','invalid_input',
    'conflict','rate_limited','not_found')),
  args jsonb default '{}' not null check(jsonb_typeof(args)='object')
);
create index audit_timeline on audit_log(at desc,id desc);
revoke delete, update on audit_log from panoptes_app;

-- Prevent accidental historical edits even from an owner connection.
create function refuse_audit_edit() returns trigger language plpgsql
set search_path=pg_catalog as $$
begin
  raise exception 'Audit entries are append-only';
end $$;
create trigger protect_audit before update or delete or truncate on audit_log
for each statement execute function refuse_audit_edit();
