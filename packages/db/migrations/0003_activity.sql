-- Records supplied by the installation. Only the minimization function below and
-- the policy migration can change retained activity under the application role.
create table events (
  id bigserial primary key,
  ingest_key text unique not null check(valid_identifier(ingest_key)),
  source text not null check(valid_identifier(source)),
  at timestamptz not null,
  action text not null check(valid_identifier(action)),
  outcome text not null check(outcome in ('denied','success','failure')),
  actor_id text,
  actor_kind text not null check(actor_kind in ('user','anonymous','admin','system','api_key','share_link')),
  target_kind text check(valid_identifier(target_kind)),
  target_id text,
  org_id uuid,
  project_id uuid,
  user_agent text,
  ip inet,
  ip_truncated_at timestamptz,
  asn integer,
  asn_name text check(length(asn_name)<=300),
  country text check(country ~ '^[A-Z]{2}$'),
  address_lists text[] default '{}' not null check(address_lists <@ array['feodo','spamhaus_drop','tor_exit']),
  intel_at timestamptz,
  attrs jsonb default '{}' not null check(jsonb_typeof(attrs)='object')
);
revoke update, delete on events from panoptes_app;
create index events_chronological on events(at,id);
create index events_actor on events(actor_kind,actor_id,at);
create index events_by_action on events(action,at);
create index events_full_address on events(at,id) where ip is not null and ip_truncated_at is null;

create table identities (
  id uuid default gen_random_uuid() primary key,
  kind text not null check(kind in ('organisation','user','api_key','share_link')),
  external_id text not null check(length(external_id) between 1 and 300),
  unique (kind,external_id),
  display_name text check(length(display_name)<=300),
  account_created_at timestamptz,
  role text check(length(role)<=100),
  plan text check(length(plan)<=100),
  team_admin boolean,
  org_ids uuid[] default '{}' not null check(cardinality(org_ids)<=100),
  project_ids uuid[] default '{}' not null check(cardinality(project_ids)<=500),
  attrs jsonb default '{}' not null check(jsonb_typeof(attrs)='object'),
  created_at timestamptz default now() not null,
  updated_at timestamptz default now() not null
);

create table identity_risk (
  identity_key text primary key check(length(identity_key) between 3 and 320),
  score integer not null check(score>=0),
  computed_at timestamptz not null,
  contributions jsonb default '[]' not null check(jsonb_typeof(contributions)='array'),
  above_threshold boolean default false not null
);
create index ranked_identities on identity_risk(score desc,identity_key);

create table baselines (
  id uuid default gen_random_uuid() primary key,
  subject_kind text not null,
  subject_id text not null,
  metric text not null,
  window_name text not null,
  unique(subject_kind,subject_id,metric,window_name),
  sample_count integer default 0 not null,
  stats jsonb default '{}' not null check(jsonb_typeof(stats)='object'),
  computed_at timestamptz default now() not null
);

-- Passive lookups use only existing local reference data.
create table address_sources (
  source text primary key check(source in ('iptoasn','feodo','tor_exit','spamhaus_drop_v4','spamhaus_drop_v6')),
  last_ok_at timestamptz,
  last_run_at timestamptz not null,
  last_outcome text not null check(last_outcome in ('ok','not_run')),
  last_class text check(last_class in ('too_large','http_error','unreachable','malformed')),
  last_bytes integer check(last_bytes>=0),
  last_rows integer check(last_rows>=0),
  last_sha256 text check(last_sha256 ~ '^[0-9a-f]{64}$'),
  check((last_class is null) = (last_outcome = 'ok'))
);
create table address_ranges (
  id bigserial primary key,
  first_ip inet not null,
  last_ip inet not null,
  check(first_ip<=last_ip and family(first_ip)=family(last_ip)),
  country text check(country ~ '^[A-Z]{2}$'),
  asn bigint check(asn between 1 and 4294967295),
  asn_name text check(length(asn_name)<=300)
);
create index address_range_start on address_ranges(first_ip);
create table address_list_entries (
  id bigserial primary key,
  source text not null check(source in ('iptoasn','feodo','tor_exit','spamhaus_drop_v4','spamhaus_drop_v6')),
  network cidr not null,
  list text not null check(list in ('feodo','spamhaus_drop','tor_exit'))
);
create index address_match on address_list_entries using gist(network inet_ops);

create function address_intel(addr inet)
returns table(country text,asn integer,asn_name text,lists text[],looked boolean)
language sql stable set search_path=pg_catalog as $$
  select a.country,case when a.asn<=2147483647 then a.asn::integer end,a.asn_name,
    array(select distinct e.list from public.address_list_entries e where e.network >>= addr order by e.list),
    exists(select 1 from public.address_sources s where s.last_ok_at is not null)
  from (values (true)) as one(n)
  left join lateral (
    select r.country,r.asn,r.asn_name from public.address_ranges r
    where r.first_ip<=addr and r.last_ip>=addr order by r.first_ip desc limit 1
  ) a on true
$$;
revoke execute on function address_intel(inet) from public;
grant execute on function address_intel(inet) to panoptes_app;

create function truncate_event_addresses(cutoff timestamptz,max_rows integer)
returns integer language plpgsql security definer set search_path=pg_catalog set timezone='UTC' as $$
declare
  changed integer;
begin
  with due as (
    select id from public.events
    where ip is not null and ip_truncated_at is null and at<cutoff and at<now()-interval '30 days'
    order by at,id limit least(10000,greatest(0,max_rows)) for update skip locked
  )
  update public.events e set
    ip=network(set_masklen(ip,case family(ip) when 4 then 24 else 48 end)),
    ip_truncated_at=now()
  from due where e.id=due.id;
  get diagnostics changed=row_count;
  return changed;
end $$;
revoke execute on function truncate_event_addresses(timestamptz,integer) from public;
grant execute on function truncate_event_addresses(timestamptz,integer) to panoptes_app;
