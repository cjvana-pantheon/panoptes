-- eBPF Kernel EDR telemetry/detections and High-Volume Partitioned SIEM tables.
--
-- Native PostgreSQL 17 range-partitioned tables (edr_events, siem_events) store
-- append-only runtime and SIEM telemetry with daily UTC partitions managed through
-- hardened SECURITY DEFINER lifecycle helpers. Operational tables (edr_sensors,
-- edr_detections, siem_rollups_hourly, siem_iocs, siem_correlation_rules) store
-- fleet state, detections, hourly rollups, IOCs, and correlation rule metadata.
--
-- Least-privilege role contract (matches 0001..0083: panoptes_app serves both API
-- and worker; panoptes_scanner has zero access to EDR/SIEM telemetry and rules):
-- - panoptes_app:
--   * SELECT, INSERT (append-only; no UPDATE/DELETE/TRUNCATE) on edr_events,
--     edr_events_default, siem_events, siem_events_default, and all daily partitions.
--   * SELECT, INSERT, UPDATE (no DELETE/TRUNCATE) on edr_sensors, edr_detections,
--     siem_rollups_hourly, siem_iocs, and siem_correlation_rules.
--   * USAGE on edr_events_id_seq and siem_events_id_seq.
--   * EXECUTE on ensure_telemetry_partitions(date, integer) and
--     drop_expired_telemetry_partitions(date).
-- - panoptes_scanner & PUBLIC: zero privileges on all EDR/SIEM tables, partitions,
--   sequences, and lifecycle functions.

-- ---------------------------------------------------------------------------
-- Part A: eBPF Kernel EDR sensors, partitioned events, and runtime detections.
-- ---------------------------------------------------------------------------
create table public.edr_sensors (
  id uuid primary key default gen_random_uuid(),
  sensor_key text not null unique check (
    length(btrim(sensor_key)) between 1 and 200
    and sensor_key !~ '[[:cntrl:]]'
  ),
  producer text not null check (
    producer in ('panoptes_ebpf', 'tetragon', 'falco', 'auditd', 'osquery')
  ),
  hostname text not null check (
    length(btrim(hostname)) between 1 and 255
    and hostname !~ '[[:cntrl:]]'
  ),
  os_kernel text check (
    os_kernel is null
    or (length(btrim(os_kernel)) between 1 and 200 and os_kernel !~ '[[:cntrl:]]')
  ),
  arch text check (
    arch is null
    or arch in ('amd64', 'arm64', 'x86_64', 'aarch64', 'unknown')
  ),
  sensor_version text not null check (
    length(btrim(sensor_version)) between 1 and 64
    and sensor_version !~ '[[:cntrl:]]'
  ),
  status text not null default 'online' check (
    status in ('online', 'degraded', 'offline', 'retired')
  ),
  ebpf_programs text[] not null default '{}',
  events_ingested bigint not null default 0 check (events_ingested >= 0),
  events_dropped bigint not null default 0 check (events_dropped >= 0),
  labels jsonb not null default '{}'::jsonb check (jsonb_typeof(labels) = 'object'),
  last_heartbeat_at timestamptz not null default now(),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index edr_sensors_status_heartbeat_idx
  on public.edr_sensors (status, last_heartbeat_at desc);

create index edr_sensors_hostname_idx
  on public.edr_sensors (hostname);

create table public.edr_events (
  id bigint generated always as identity,
  observed_at timestamptz not null,
  received_at timestamptz not null default now(),
  sensor_id uuid references public.edr_sensors (id),
  producer text not null check (
    producer in ('panoptes_ebpf', 'tetragon', 'falco', 'auditd', 'osquery')
  ),
  event_kind text not null check (
    event_kind in (
      'process_exec',
      'file_access',
      'network_connect',
      'ptrace',
      'namespace_escape',
      'mount_op',
      'memfd_exec',
      'kernel_module',
      'privilege_change',
      'container_drift',
      'bpf_load',
      'io_uring_setup',
      'userfaultfd'
    )
  ),
  severity text not null default 'info' check (
    severity in ('info', 'low', 'medium', 'high', 'critical')
  ),
  hostname text not null check (
    length(btrim(hostname)) between 1 and 255
    and hostname !~ '[[:cntrl:]]'
  ),
  pid integer not null check (pid >= 0),
  ppid integer not null default 0 check (ppid >= 0),
  uid integer not null default 0 check (uid >= 0),
  gid integer not null default 0 check (gid >= 0),
  comm text not null check (
    length(btrim(comm)) between 1 and 128
    and comm !~ '[[:cntrl:]]'
  ),
  exe text check (exe is null or length(exe) <= 1024),
  cmdline text check (cmdline is null or length(cmdline) <= 4096),
  sha256 text check (sha256 is null or sha256 ~ '^[0-9a-f]{64}$'),
  cgroup_id text check (cgroup_id is null or length(cgroup_id) <= 256),
  container_id text check (container_id is null or length(container_id) <= 128),
  image_digest text check (image_digest is null or length(image_digest) <= 256),
  k8s_namespace text check (k8s_namespace is null or length(k8s_namespace) <= 128),
  k8s_pod text check (k8s_pod is null or length(k8s_pod) <= 256),
  target_path text check (target_path is null or length(target_path) <= 1024),
  dest_ip inet,
  dest_port integer check (dest_port is null or dest_port between 0 and 65535),
  syscall text check (syscall is null or length(syscall) <= 64),
  mitre_techniques text[] not null default '{}',
  attrs jsonb not null default '{}'::jsonb check (jsonb_typeof(attrs) = 'object'),
  raw_digest text not null check (raw_digest ~ '^[0-9a-f]{64}$'),
  primary key (observed_at, id),
  unique (observed_at, raw_digest)
) partition by range (observed_at);

create index edr_events_observed_brin_idx
  on public.edr_events using brin (observed_at);

create index edr_events_hostname_observed_idx
  on public.edr_events (hostname, observed_at desc);

create index edr_events_severity_observed_idx
  on public.edr_events (severity, observed_at desc)
  where severity in ('medium', 'high', 'critical');

create index edr_events_container_observed_idx
  on public.edr_events (container_id, observed_at desc)
  where container_id is not null;

create table public.edr_events_default partition of public.edr_events default;

create table public.edr_detections (
  id uuid primary key default gen_random_uuid(),
  fingerprint text not null unique check (
    length(btrim(fingerprint)) between 1 and 128
    and fingerprint !~ '[[:cntrl:]]'
  ),
  rule_id text not null check (
    length(btrim(rule_id)) between 1 and 120
    and rule_id !~ '[[:cntrl:]]'
  ),
  sensor_id uuid references public.edr_sensors (id),
  hostname text not null check (
    length(btrim(hostname)) between 1 and 255
    and hostname !~ '[[:cntrl:]]'
  ),
  container_id text check (container_id is null or length(container_id) <= 128),
  image_digest text check (image_digest is null or length(image_digest) <= 256),
  severity text not null check (
    severity in ('info', 'low', 'medium', 'high', 'critical')
  ),
  status text not null default 'open' check (
    status in ('open', 'investigating', 'mitigated', 'resolved', 'false_positive')
  ),
  title text not null check (
    length(btrim(title)) between 1 and 300
    and title !~ '[[:cntrl:]]'
  ),
  summary text not null check (length(btrim(summary)) between 1 and 4000),
  mitre_techniques text[] not null default '{}',
  process_chain jsonb not null default '[]'::jsonb check (
    jsonb_typeof(process_chain) = 'array'
  ),
  runtime_evidence jsonb not null default '{}'::jsonb check (
    jsonb_typeof(runtime_evidence) = 'object'
  ),
  event_count integer not null default 1 check (event_count >= 1),
  linked_finding_id uuid references public.findings (id) on delete set null,
  case_id uuid references public.cases (id) on delete set null,
  first_seen_at timestamptz not null,
  last_seen_at timestamptz not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint edr_detections_seen_order_check check (last_seen_at >= first_seen_at)
);

create index edr_detections_status_severity_seen_idx
  on public.edr_detections (status, severity, last_seen_at desc);

create index edr_detections_hostname_seen_idx
  on public.edr_detections (hostname, last_seen_at desc);

create index edr_detections_case_idx
  on public.edr_detections (case_id)
  where case_id is not null;

create index edr_detections_finding_idx
  on public.edr_detections (linked_finding_id)
  where linked_finding_id is not null;

-- ---------------------------------------------------------------------------
-- Part B: High-volume partitioned SIEM events, hourly rollups, IOCs, and rules.
-- ---------------------------------------------------------------------------
create table public.siem_events (
  id bigint generated always as identity,
  observed_at timestamptz not null,
  received_at timestamptz not null default now(),
  source_type text not null check (
    source_type in (
      'ocsf',
      'cef',
      'syslog',
      'cloud_audit',
      'waf_http',
      'k8s_audit',
      'dns_query',
      'scm_audit',
      'ebpf_edr',
      'app_activity',
      'custom'
    )
  ),
  source_name text not null check (
    length(btrim(source_name)) between 1 and 120
    and source_name !~ '[[:cntrl:]]'
  ),
  category text not null check (
    length(btrim(category)) between 1 and 80
    and category !~ '[[:cntrl:]]'
  ),
  action text not null check (
    length(btrim(action)) between 1 and 120
    and action !~ '[[:cntrl:]]'
  ),
  outcome text not null default 'unknown' check (
    outcome in ('success', 'failure', 'denied', 'blocked', 'logged', 'unknown')
  ),
  severity text not null default 'info' check (
    severity in ('info', 'low', 'medium', 'high', 'critical')
  ),
  host text check (host is null or length(host) <= 255),
  actor text check (actor is null or length(actor) <= 300),
  target text check (target is null or length(target) <= 500),
  src_ip inet,
  dest_ip inet,
  src_country text check (src_country is null or src_country ~ '^[A-Z]{2}$'),
  http_method text check (http_method is null or length(http_method) <= 16),
  http_path text check (http_path is null or length(http_path) <= 1024),
  http_status integer check (http_status is null or http_status between 100 and 599),
  waf_action text check (
    waf_action is null
    or waf_action in ('log', 'count', 'challenge', 'block', 'allow', 'rate_limit')
  ),
  waf_rule_id text check (waf_rule_id is null or length(waf_rule_id) <= 200),
  user_agent text check (user_agent is null or length(user_agent) <= 512),
  message text check (message is null or length(message) <= 2000),
  tags text[] not null default '{}',
  indicators text[] not null default '{}',
  mitre_techniques text[] not null default '{}',
  attrs jsonb not null default '{}'::jsonb check (jsonb_typeof(attrs) = 'object'),
  raw_digest text not null check (raw_digest ~ '^[0-9a-f]{64}$'),
  primary key (observed_at, id),
  unique (observed_at, raw_digest)
) partition by range (observed_at);

create index siem_events_observed_brin_idx
  on public.siem_events using brin (observed_at);

create index siem_events_tags_gin_idx
  on public.siem_events using gin (tags);

create index siem_events_indicators_gin_idx
  on public.siem_events using gin (indicators);

create index siem_events_source_observed_idx
  on public.siem_events (source_type, observed_at desc);

create index siem_events_waf_rule_observed_idx
  on public.siem_events (waf_rule_id, observed_at desc)
  where waf_rule_id is not null;

create index siem_events_severity_observed_idx
  on public.siem_events (severity, observed_at desc)
  where severity in ('medium', 'high', 'critical');

create table public.siem_events_default partition of public.siem_events default;

create table public.siem_rollups_hourly (
  bucket_start timestamptz not null,
  source_type text not null check (
    source_type in (
      'ocsf',
      'cef',
      'syslog',
      'cloud_audit',
      'waf_http',
      'k8s_audit',
      'dns_query',
      'scm_audit',
      'ebpf_edr',
      'app_activity',
      'custom'
    )
  ),
  source_name text not null check (
    length(btrim(source_name)) between 1 and 120
    and source_name !~ '[[:cntrl:]]'
  ),
  event_count bigint not null default 0 check (event_count >= 0),
  error_count bigint not null default 0 check (error_count >= 0),
  blocked_count bigint not null default 0 check (blocked_count >= 0),
  high_crit_count bigint not null default 0 check (high_crit_count >= 0),
  distinct_hosts integer not null default 0 check (distinct_hosts >= 0),
  distinct_actors integer not null default 0 check (distinct_actors >= 0),
  distinct_src_ips integer not null default 0 check (distinct_src_ips >= 0),
  updated_at timestamptz not null default now(),
  primary key (bucket_start, source_type, source_name)
);

create index siem_rollups_hourly_source_bucket_idx
  on public.siem_rollups_hourly (source_type, bucket_start desc);

create table public.siem_iocs (
  id uuid primary key default gen_random_uuid(),
  ioc_type text not null check (
    ioc_type in ('ip', 'cidr', 'domain', 'sha256', 'user_agent', 'ja3')
  ),
  ioc_value text not null check (
    length(btrim(ioc_value)) between 1 and 512
    and ioc_value !~ '[[:cntrl:]]'
  ),
  severity text not null default 'high' check (
    severity in ('info', 'low', 'medium', 'high', 'critical')
  ),
  confidence integer not null default 80 check (confidence between 1 and 100),
  source text not null check (
    length(btrim(source)) between 1 and 120
    and source !~ '[[:cntrl:]]'
  ),
  description text check (
    description is null
    or length(btrim(description)) between 1 and 1000
  ),
  tags text[] not null default '{}',
  active boolean not null default true,
  expires_at timestamptz,
  created_by_kind text not null check (
    created_by_kind in ('account', 'token', 'system')
  ),
  created_by_id uuid,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (ioc_type, ioc_value)
);

create index siem_iocs_active_type_idx
  on public.siem_iocs (ioc_type, ioc_value)
  where active;

create index siem_iocs_expires_idx
  on public.siem_iocs (expires_at)
  where active and expires_at is not null;

create index siem_iocs_tags_gin_idx
  on public.siem_iocs using gin (tags);

create table public.siem_correlation_rules (
  id uuid primary key default gen_random_uuid(),
  rule_key text not null unique check (
    rule_key ~ '^[a-z][a-z0-9_:-]{1,99}$'
  ),
  title text not null check (
    length(btrim(title)) between 1 and 200
    and title !~ '[[:cntrl:]]'
  ),
  description text not null check (length(btrim(description)) between 1 and 2000),
  severity text not null check (
    severity in ('info', 'low', 'medium', 'high', 'critical')
  ),
  enabled boolean not null default true,
  builtin boolean not null default false,
  definition jsonb not null check (jsonb_typeof(definition) = 'object'),
  mitre_techniques text[] not null default '{}',
  last_run_at timestamptz,
  hits_24h integer not null default 0 check (hits_24h >= 0),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index siem_correlation_rules_enabled_idx
  on public.siem_correlation_rules (enabled, severity, rule_key);

-- ---------------------------------------------------------------------------
-- Part C: Least-privilege grants on all tables, default partitions & sequences.
-- Explicit REVOKE ALL overrides default privileges from 0001/0046 so append-only
-- telemetry tables never inherit UPDATE for panoptes_app.
-- ---------------------------------------------------------------------------
revoke all on table
  public.edr_sensors,
  public.edr_events,
  public.edr_events_default,
  public.edr_detections,
  public.siem_events,
  public.siem_events_default,
  public.siem_rollups_hourly,
  public.siem_iocs,
  public.siem_correlation_rules
from public, panoptes_app, panoptes_scanner;

-- Append-only telemetry parents and default partitions: SELECT, INSERT only.
grant select, insert on table
  public.edr_events,
  public.edr_events_default,
  public.siem_events,
  public.siem_events_default
to panoptes_app;

-- Operational state tables: SELECT, INSERT, UPDATE only (no DELETE or TRUNCATE).
grant select, insert, update on table
  public.edr_sensors,
  public.edr_detections,
  public.siem_rollups_hourly,
  public.siem_iocs,
  public.siem_correlation_rules
to panoptes_app;

-- Identity sequences for partitioned telemetry streams.
revoke all on sequence
  public.edr_events_id_seq,
  public.siem_events_id_seq
from public, panoptes_app, panoptes_scanner;

grant usage on sequence
  public.edr_events_id_seq,
  public.siem_events_id_seq
to panoptes_app;

-- ---------------------------------------------------------------------------
-- Part D: Hardened SECURITY DEFINER partition lifecycle functions.
-- ---------------------------------------------------------------------------
create function public.ensure_telemetry_partitions(
  p_start_date date,
  p_days_ahead integer
) returns integer
language plpgsql
security definer
set search_path = pg_catalog
set timezone = 'UTC'
as $$
declare
  v_parent text;
  v_default text;
  v_offset integer;
  v_day date;
  v_suffix text;
  v_part text;
  v_from timestamptz;
  v_to timestamptz;
  v_has_default_rows boolean;
  v_stage text;
  v_created integer := 0;
begin
  if p_start_date is null then
    raise exception 'p_start_date must not be null' using errcode = '22004';
  end if;
  if p_start_date < date '2020-01-01' or p_start_date > date '2100-12-31' then
    raise exception 'p_start_date out of supported range' using errcode = '22003';
  end if;
  if p_days_ahead is null or p_days_ahead < 1 or p_days_ahead > 90 then
    raise exception 'p_days_ahead must be between 1 and 90' using errcode = '22023';
  end if;

  perform pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended('telemetry_partitions', 1)
  );

  foreach v_parent in array array['edr_events', 'siem_events'] loop
    v_default := v_parent || '_default';
    for v_offset in 0..p_days_ahead loop
      v_day := p_start_date + v_offset;
      v_suffix := pg_catalog.to_char(v_day, 'YYYYMMDD');
      if v_suffix !~ '^[0-9]{8}$' then
        raise exception 'Invalid partition date suffix' using errcode = '22007';
      end if;
      v_part := v_parent || '_' || v_suffix;

      if pg_catalog.to_regclass(pg_catalog.format('public.%I', v_part)) is null then
        v_from := (v_day::timestamp at time zone 'UTC');
        v_to := ((v_day + 1)::timestamp at time zone 'UTC');

        -- Acquire locks strictly in parent -> child order (consistent with
        -- concurrent INSERTs into public.<parent>) before inspecting or
        -- relocating rows out of *_default, avoiding lock-order deadlocks
        -- and TOCTOU inserts into *_default before partition attachment.
        execute pg_catalog.format(
          'lock table public.%I in access exclusive mode',
          v_parent
        );
        execute pg_catalog.format(
          'lock table public.%I in access exclusive mode',
          v_default
        );

        -- If telemetry for this day arrived before the daily partition was created,
        -- relocate matching rows out of *_default atomically so PostgreSQL accepts
        -- the tighter default partition constraint without losing rows or IDs.
        execute pg_catalog.format(
          'select exists (select 1 from public.%I where observed_at >= $1 and observed_at < $2 limit 1)',
          v_default
        )
        into v_has_default_rows
        using v_from, v_to;

        if v_has_default_rows then
          v_stage := '_telemetry_relocate_' || v_parent;
          execute pg_catalog.format('drop table if exists pg_temp.%I', v_stage);
          execute pg_catalog.format(
            'create temporary table pg_temp.%I (like public.%I) on commit drop',
            v_stage,
            v_parent
          );
          execute pg_catalog.format(
            'with moved as (delete from public.%I where observed_at >= $1 and observed_at < $2 returning *) insert into pg_temp.%I select * from moved',
            v_default,
            v_stage
          )
          using v_from, v_to;
        end if;

        execute pg_catalog.format(
          'create table public.%I partition of public.%I for values from (%L) to (%L)',
          v_part,
          v_parent,
          v_from,
          v_to
        );

        if v_has_default_rows then
          execute pg_catalog.format(
            'insert into public.%I overriding system value select * from pg_temp.%I',
            v_part,
            v_stage
          );
          execute pg_catalog.format('drop table if exists pg_temp.%I', v_stage);
        end if;

        execute pg_catalog.format(
          'revoke all on table public.%I from public, panoptes_app, panoptes_scanner',
          v_part
        );
        execute pg_catalog.format(
          'grant select, insert on table public.%I to panoptes_app',
          v_part
        );

        v_created := v_created + 1;
      end if;
    end loop;
  end loop;

  return v_created;
end
$$;

revoke all on function public.ensure_telemetry_partitions(date, integer)
  from public, panoptes_app, panoptes_scanner;
grant execute on function public.ensure_telemetry_partitions(date, integer)
  to panoptes_app;

create function public.drop_expired_telemetry_partitions(
  p_cutoff_date date
) returns integer
language plpgsql
security definer
set search_path = pg_catalog
set timezone = 'UTC'
as $$
declare
  v_today date;
  v_effective_cutoff date;
  v_rec record;
  v_suffix text;
  v_part_date date;
  v_dropped integer := 0;
begin
  if p_cutoff_date is null then
    raise exception 'p_cutoff_date must not be null' using errcode = '22004';
  end if;

  -- Enforce a mandatory minimum 7-day UTC retention floor regardless of caller cutoff.
  v_today := (pg_catalog.timezone('UTC', pg_catalog.now()))::date;
  v_effective_cutoff := least(p_cutoff_date, v_today - 7);

  perform pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended('telemetry_partitions', 1)
  );

  for v_rec in
    select parent.relname as parent_name, child.relname as part_name
    from pg_catalog.pg_inherits inh
    join pg_catalog.pg_class child
      on child.oid = inh.inhrelid
    join pg_catalog.pg_class parent
      on parent.oid = inh.inhparent
    join pg_catalog.pg_namespace child_ns
      on child_ns.oid = child.relnamespace
    join pg_catalog.pg_namespace parent_ns
      on parent_ns.oid = parent.relnamespace
    where parent_ns.nspname = 'public'
      and child_ns.nspname = 'public'
      and parent.relname in ('siem_events', 'edr_events')
      and child.relkind = 'r'
      and child.relispartition
      and child.relname ~ '^(siem|edr)_events_[0-9]{8}$'
      and (
        (parent.relname = 'siem_events' and child.relname ~ '^siem_events_[0-9]{8}$')
        or (parent.relname = 'edr_events' and child.relname ~ '^edr_events_[0-9]{8}$')
      )
    order by parent.relname, child.relname
  loop
    v_suffix := pg_catalog.right(v_rec.part_name, 8);
    begin
      v_part_date := pg_catalog.to_date(v_suffix, 'YYYYMMDD');
    exception when others then
      continue;
    end;
    if pg_catalog.to_char(v_part_date, 'YYYYMMDD') <> v_suffix then
      continue;
    end if;
    if v_part_date < v_effective_cutoff then
      -- Lock parent partitioned table before dropping child partition so lock
      -- order remains strictly parent -> child consistent with concurrent DML.
      execute pg_catalog.format(
        'lock table public.%I in access exclusive mode',
        v_rec.parent_name
      );
      execute pg_catalog.format('drop table public.%I', v_rec.part_name);
      v_dropped := v_dropped + 1;
    end if;
  end loop;

  return v_dropped;
end
$$;

revoke all on function public.drop_expired_telemetry_partitions(date)
  from public, panoptes_app, panoptes_scanner;
grant execute on function public.drop_expired_telemetry_partitions(date)
  to panoptes_app;
