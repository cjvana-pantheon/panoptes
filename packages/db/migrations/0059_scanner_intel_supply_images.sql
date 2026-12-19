-- Advisory intelligence, runtime end-of-life, supply chain and container image scanning, plus
-- event address enrichment for the free address sources already declared in 0003_activity.sql.
--
-- Table shapes follow the earlier desk schema so existing records can be copied cleanly at
-- cutover. Every CHECK list below matches a closed list in @panoptes/core (packages/db/src/
-- vocabulary.test.ts checks them).

-- One advisory or exploit report from OSV or GitHub. affected holds one entry per affected
-- package: {"ecosystem", "package", "ranges", "versions"}.
create table intel_items (
  id uuid primary key default gen_random_uuid(),
  key text not null unique,
  identifiers jsonb not null default '[]' check (jsonb_typeof(identifiers) = 'array'),
  title text not null,
  summary text,
  affected jsonb not null default '[]' check (jsonb_typeof(affected) = 'array'),
  exploited boolean not null default false,
  exploit_available boolean not null default false,
  severity text check (severity in ('info', 'low', 'medium', 'high', 'critical')),
  sources jsonb not null default '[]' check (jsonb_typeof(sources) = 'array'),
  review_state text not null check (review_state in ('matched', 'needs_range', 'ignored')),
  published_at timestamptz,
  modified_at timestamptz
);

-- One advisory matched against one package of one repository, across its watched branches.
-- Keyed by (repo_id, intel_item_id, ecosystem, package) rather than inventory_items.id so branch
-- resyncs never break foreign keys or orphan matches.
create table intel_matches (
  id uuid primary key default gen_random_uuid(),
  repo_id uuid not null references repos (id) on delete cascade,
  intel_item_id uuid not null references intel_items (id),
  ecosystem text not null check (
    ecosystem in ('npm', 'cargo', 'pypi', 'github_actions', 'docker', 'deno', 'jsr', 'runtime')
  ),
  package text not null check (length(package) <= 500),
  state text not null check (state in ('open', 'awaiting_promotion', 'suppressed', 'gone')),
  versions jsonb not null default '{}' check (jsonb_typeof(versions) = 'object'),
  suppressed_reason text,
  finding_id uuid references findings (id),
  first_matched_at timestamptz not null default now(),
  last_matched_at timestamptz not null default now(),
  unique (repo_id, intel_item_id, ecosystem, package)
);
create index intel_matches_intel_item_id_idx on intel_matches (intel_item_id);

-- Priority signals for one CVE: CISA KEV, EPSS, and open exploit collections.
create table intel_signals (
  cve text primary key check (length(cve) <= 40),
  kev boolean not null default false,
  kev_added_at timestamptz,
  kev_ransomware boolean,
  epss double precision,
  epss_percentile double precision,
  epss_at timestamptz,
  updated_at timestamptz not null default now(),
  exploit_sources text[] not null default '{}'
    check (exploit_sources <@ array['exploit_db', 'metasploit', 'nuclei_templates']::text[]),
  exploit_at timestamptz
);

-- Release cycles of the runtimes the scanner checks (endoflife.date); a cycle with no end date
-- keeps eol null.
create table eol_cycles (
  product text not null check (length(product) between 1 and 60),
  cycle text not null check (length(cycle) between 1 and 40),
  eol date,
  release_date date,
  latest text check (length(latest) <= 60),
  updated_at timestamptz not null default now(),
  primary key (product, cycle)
);

-- Cached registry facts for one locked npm, crates.io or PyPI version. Every text value came from
-- a package registry or publisher and is read back as untrusted text.
create table registry_versions (
  ecosystem text not null check (ecosystem in ('npm', 'cargo', 'pypi')),
  package text not null check (length(package) between 1 and 500),
  version text not null check (length(version) between 1 and 500),
  checked_at timestamptz not null,
  outcome text not null check (outcome in ('ok', 'not_run')),
  not_run_class text check (
    not_run_class in (
      'unreachable', 'http_error', 'too_large', 'malformed', 'not_found', 'rate_limited'
    )
  ),
  published_at timestamptz,
  deprecated text check (length(deprecated) <= 2000),
  yanked boolean not null default false,
  yank_reason text check (length(yank_reason) <= 2000),
  removed text check (removed in ('version_removed', 'security_placeholder')),
  licence text check (length(licence) <= 500),
  publisher text check (length(publisher) <= 200),
  install_script boolean,
  repository text check (length(repository) <= 1000),
  latest text check (length(latest) <= 500),
  risk_read boolean not null default false,
  previous_version text check (length(previous_version) <= 500),
  previous_install_script boolean,
  previous_publisher text check (length(previous_publisher) <= 200),
  primary key (ecosystem, package, version)
);
create index registry_versions_checked_idx on registry_versions (checked_at);

-- Locked versions each repository's supply check has already seen, so new or bumped versions can
-- be identified on later runs.
create table supply_seen (
  repo_id uuid not null references repos (id) on delete cascade,
  ecosystem text not null check (ecosystem in ('npm', 'cargo', 'pypi')),
  package text not null check (length(package) between 1 and 500),
  version text not null check (length(version) between 1 and 500),
  first_seen_at timestamptz not null,
  primary key (repo_id, ecosystem, package, version)
);

-- Cached GitHub release notes of a package's source repository, keeping only lines matched by
-- security-fix rules.
create table release_notes (
  repository text primary key check (length(repository) between 3 and 201),
  checked_at timestamptz not null,
  outcome text not null check (outcome in ('ok', 'not_run')),
  not_run_class text check (
    not_run_class in (
      'unreachable', 'http_error', 'too_large', 'malformed', 'not_found', 'rate_limited'
    )
  ),
  releases jsonb not null default '[]' check (jsonb_typeof(releases) = 'array')
);

-- Container image reference resolution cache (tag to digest by HEAD, or why it was not read).
create table image_refs (
  reference text primary key check (length(reference) between 3 and 400),
  checked_at timestamptz not null,
  outcome text not null check (outcome in ('ok', 'not_run')),
  not_run_class text check (
    not_run_class in (
      'not_allowed', 'needs_login', 'not_found', 'rate_limited', 'unreachable', 'http_error',
      'malformed', 'too_large', 'timeout', 'private_address', 'no_platform', 'unsupported_layer',
      'no_os', 'unsupported_os', 'no_packages'
    )
  ),
  digest text check (length(digest) = 71),
  check ((outcome = 'ok') = (digest is not null and not_run_class is null))
);

-- Container image digest contents cache: OS release, OSV ecosystem and installed source packages.
create table image_digests (
  digest text primary key check (length(digest) = 71),
  reference text not null check (length(reference) between 3 and 400),
  read_at timestamptz not null,
  outcome text not null check (outcome in ('ok', 'not_run')),
  not_run_class text check (
    not_run_class in (
      'not_allowed', 'needs_login', 'not_found', 'rate_limited', 'unreachable', 'http_error',
      'malformed', 'too_large', 'timeout', 'private_address', 'no_platform', 'unsupported_layer',
      'no_os', 'unsupported_os', 'no_packages'
    )
  ),
  os_id text check (length(os_id) <= 100),
  os_version text check (length(os_version) <= 100),
  ecosystem text check (length(ecosystem) <= 100),
  layers integer check (layers >= 0),
  bytes bigint check (bytes >= 0),
  packages jsonb not null default '[]' check (jsonb_typeof(packages) = 'array'),
  check ((outcome = 'ok') = (not_run_class is null))
);

-- Address intelligence refresh support for the tables created in 0003_activity.sql.
create index address_list_entries_source_idx on address_list_entries (source);
create index events_intel_pending_idx on events (id)
  where ip is not null and ip_truncated_at is null and intel_at is null;

-- Events stay append-only for panoptes_app. This controlled function enriches events stored before
-- an address source loaded, only while their full IP address is still retained.
create function enrich_event_addresses(max_rows integer)
returns table (enriched integer, not_enrichable integer)
language plpgsql security definer
set search_path = pg_catalog
as $$
declare
  filled integer;
begin
  if not exists (select 1 from public.address_sources s where s.last_ok_at is not null) then
    return query select 0, 0;
    return;
  end if;
  with picked as (
    select e.id, e.ip from public.events e
    where e.ip is not null and e.ip_truncated_at is null and e.intel_at is null
    order by e.id
    limit greatest(1, least(max_rows, 10000))
    for update skip locked
  ), found as (
    select p.id, i.country, i.asn, i.asn_name, i.lists
    from picked p cross join lateral public.address_intel(p.ip) i
  )
  update public.events e set
    country = coalesce(e.country, f.country),
    asn = coalesce(e.asn, f.asn),
    asn_name = f.asn_name,
    address_lists = f.lists,
    intel_at = now()
  from found f
  where e.id = f.id;
  get diagnostics filled = row_count;
  return query
    select filled,
           (select count(*)::integer from public.events e
            where e.ip is not null and e.ip_truncated_at is not null and e.intel_at is null);
end;
$$;
revoke all on function enrich_event_addresses(integer) from public;
grant execute on function enrich_event_addresses(integer) to panoptes_app;

-- 0046 revoked default DELETE. Grant explicit DELETE only on derived/refreshed cache tables.
grant delete on address_ranges, address_list_entries, eol_cycles, intel_matches, image_refs
  to panoptes_app;
