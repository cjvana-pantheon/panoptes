import { createHash } from 'node:crypto';
import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Sql } from 'postgres';
import { describe, expect, it } from 'vitest';
import { createDb } from './client.js';
import { migrate, MIGRATIONS_DIR } from './migrate.js';
import { initializeRuntime, initializeScanner, RUNTIME_ROLE, SCANNER_ROLE } from './runtime.js';
import { testDatabaseUrl, testRuntimePassword, withEmptyTestDb } from './testing.js';

const STEP = '0089_edr_and_high_volume_siem.sql';

async function temporaryDirectory(run: (directory: string) => Promise<void>) {
  const directory = await mkdtemp(join(tmpdir(), 'desk-edr-siem-migrations-'));
  try {
    await run(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

function roleUrl(connection: string, role: string, password: string): string {
  const url = new URL(connection);
  url.username = role;
  url.password = password;
  return url.toString();
}

function utcDateOffset(baseUtc: Date, daysOffset: number): string {
  const shifted = new Date(
    Date.UTC(baseUtc.getUTCFullYear(), baseUtc.getUTCMonth(), baseUtc.getUTCDate() + daysOffset)
  );
  return shifted.toISOString().slice(0, 10);
}

function dateSuffix(isoDate: string): string {
  return isoDate.replaceAll('-', '');
}

function sha256Hex(input: string): string {
  return createHash('sha256').update(input).digest('hex');
}

interface RoleClients {
  owner: Sql;
  app: Sql;
  scanner: Sql;
}

async function withEdrSiemRolesDb<T>(run: (clients: RoleClients) => Promise<T>): Promise<T> {
  return withEmptyTestDb(async (owner, connection) => {
    const password = testRuntimePassword();
    await migrate(owner);
    const server = createDb(testDatabaseUrl());
    try {
      await initializeRuntime(server, password, true);
      await initializeScanner(server, password, true);
    } finally {
      await server.end({ timeout: 5 });
    }
    const app = createDb(roleUrl(connection, RUNTIME_ROLE, password));
    const scanner = createDb(roleUrl(connection, SCANNER_ROLE, password));
    try {
      return await run({ owner, app, scanner });
    } finally {
      await Promise.all([app.end({ timeout: 5 }), scanner.end({ timeout: 5 })]);
    }
  });
}

describe('0089_edr_and_high_volume_siem migration', () => {
  it('upgrades atomically on top of 0001..0086 with rollback safety and hardened function metadata', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name <= '0086_zzzz.sql') {
            await writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
          }
        }
        await migrate(owner, dir);

        // Verify none of the 0089 tables exist prior to applying 0089.
        for (const tbl of [
          'edr_sensors',
          'edr_events',
          'edr_events_default',
          'edr_detections',
          'siem_events',
          'siem_events_default',
          'siem_rollups_hourly',
          'siem_iocs',
          'siem_correlation_rules',
        ]) {
          expect(await owner`select to_regclass(${'public.' + tbl}) as t`).toEqual([{ t: null }]);
        }

        // Atomic rollback test: a broken migration after 0089 rolls back 0089 cleanly.
        await writeFile(join(dir, STEP), await readFile(join(MIGRATIONS_DIR, STEP)));
        const bad = join(dir, '0090_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, dir)).rejects.toThrow('Failed to apply 0090_rollback_test.sql');
        expect(await owner`select to_regclass('public.edr_events') as t`).toEqual([{ t: null }]);
        expect(await owner`select to_regclass('public.siem_events') as t`).toEqual([{ t: null }]);
        await rm(bad);

        // Clean upgrade directly on top of 0086 (independent of 0087/0088).
        expect(await migrate(owner, dir)).toEqual([STEP]);
        expect(await migrate(owner, dir)).toEqual([]);

        // Verify partitioned parents have relkind = 'p' and default partitions exist.
        const relkinds = await owner<
          { relname: string; relkind: string; relispartition: boolean }[]
        >`
          select c.relname, c.relkind::text as relkind, c.relispartition
          from pg_catalog.pg_class c
          join pg_catalog.pg_namespace n on n.oid = c.relnamespace
          where n.nspname = 'public'
            and c.relname in ('edr_events', 'edr_events_default', 'siem_events', 'siem_events_default')
          order by c.relname`;
        expect(relkinds).toEqual([
          { relname: 'edr_events', relkind: 'p', relispartition: false },
          { relname: 'edr_events_default', relkind: 'r', relispartition: true },
          { relname: 'siem_events', relkind: 'p', relispartition: false },
          { relname: 'siem_events_default', relkind: 'r', relispartition: true },
        ]);

        // Verify SECURITY DEFINER + pinned search_path + UTC timezone on both lifecycle helpers.
        const funcs = await owner<
          { proname: string; prosecdef: boolean; proconfig: string[] | null }[]
        >`
          select p.proname, p.prosecdef, p.proconfig
          from pg_catalog.pg_proc p
          join pg_catalog.pg_namespace n on n.oid = p.pronamespace
          where n.nspname = 'public'
            and p.proname in ('ensure_telemetry_partitions', 'drop_expired_telemetry_partitions')
          order by p.proname`;
        expect(funcs).toHaveLength(2);
        for (const fn of funcs) {
          expect(fn.prosecdef, fn.proname).toBe(true);
          expect(fn.proconfig, fn.proname).toContain('search_path=pg_catalog');
          expect(fn.proconfig, fn.proname).not.toContain('search_path=pg_catalog, public');
          expect(fn.proconfig, fn.proname).toContain('TimeZone=UTC');
        }
      });
    }));

  it('creates, relocates from default, routes high-volume batches, prunes safely with 7-day floor, and verifies BRIN/GIN indexes', () =>
    withEdrSiemRolesDb(async ({ owner, app }) => {
      const [nowRow] = await owner<{ db_now: Date }[]>`select now() as db_now`;
      expect(nowRow?.db_now).toBeInstanceOf(Date);
      const dbNow = new Date(nowRow!.db_now);

      // Strict input validation on partition helpers.
      await expect(app`select public.ensure_telemetry_partitions(null, 7)`).rejects.toMatchObject({
        code: '22004',
      });
      await expect(
        app`select public.ensure_telemetry_partitions(date '1999-12-31', 7)`
      ).rejects.toMatchObject({ code: '22003' });
      await expect(
        app`select public.ensure_telemetry_partitions(date '2101-01-01', 7)`
      ).rejects.toMatchObject({ code: '22003' });
      for (const badDays of [null, 0, -3, 91, 365]) {
        await expect(
          app`select public.ensure_telemetry_partitions(${utcDateOffset(dbNow, 0)}::date, ${badDays})`
        ).rejects.toMatchObject({ code: '22023' });
      }
      await expect(
        app`select public.drop_expired_telemetry_partitions(null)`
      ).rejects.toMatchObject({ code: '22004' });

      // Seed a sensor for FK references.
      const [sensor] = await app<{ id: string }[]>`
        insert into public.edr_sensors (
          sensor_key, producer, hostname, os_kernel, arch, sensor_version, ebpf_programs
        ) values (
          'northwind-node-01', 'panoptes_ebpf', 'api-node-01.example.com',
          '6.8.0-panoptes', 'amd64', '1.4.0', array['sched_process_exec', 'sys_enter_openat']
        ) returning id`;
      expect(sensor?.id).toBeTruthy();

      // Insert early rows for day +40 before its daily partition exists -> lands in *_default.
      const dayPlus40 = utcDateOffset(dbNow, 40);
      const dayPlus40Ts = `${dayPlus40}T14:22:00Z`;
      const [earlyEdr] = await app<{ id: string; part: string }[]>`
        insert into public.edr_events (
          observed_at, sensor_id, producer, event_kind, severity, hostname, pid, comm, raw_digest
        ) values (
          ${dayPlus40Ts}::timestamptz, ${sensor!.id}, 'panoptes_ebpf', 'process_exec', 'medium',
          'api-node-01.example.com', 4242, 'curl', ${sha256Hex('early-edr-plus40')}
        ) returning id::text as id, tableoid::regclass::text as part`;
      expect(earlyEdr?.part).toBe('edr_events_default');

      const [earlySiem] = await app<{ id: string; part: string }[]>`
        insert into public.siem_events (
          observed_at, source_type, source_name, category, action, outcome, severity,
          tags, indicators, raw_digest
        ) values (
          ${dayPlus40Ts}::timestamptz, 'waf_http', 'acme-edge-waf', 'http', 'request', 'blocked',
          'high', array['waf', 'sqli'], array['198.51.100.42'], ${sha256Hex('early-siem-plus40')}
        ) returning id::text as id, tableoid::regclass::text as part`;
      expect(earlySiem?.part).toBe('siem_events_default');

      // Calling ensure_telemetry_partitions for day +40 relocates default rows cleanly preserving IDs.
      const [relocatedRow] = await app<{ created: number }[]>`
        select public.ensure_telemetry_partitions(${dayPlus40}::date, 1) as created`;
      expect(relocatedRow?.created).toBe(4); // 2 days * 2 tables

      const [relocatedEdr] = await app<{ id: string; part: string }[]>`
        select id::text as id, tableoid::regclass::text as part
        from public.edr_events
        where raw_digest = ${sha256Hex('early-edr-plus40')}`;
      expect(relocatedEdr).toEqual({
        id: earlyEdr!.id,
        part: `edr_events_${dateSuffix(dayPlus40)}`,
      });
      const [relocatedSiem] = await app<{ id: string; part: string }[]>`
        select id::text as id, tableoid::regclass::text as part
        from public.siem_events
        where raw_digest = ${sha256Hex('early-siem-plus40')}`;
      expect(relocatedSiem).toEqual({
        id: earlySiem!.id,
        part: `siem_events_${dateSuffix(dayPlus40)}`,
      });

      // Create daily partitions under a non-UTC caller session timezone to prove UTC boundary pinning.
      const dayMinus2 = utcDateOffset(dbNow, -2);
      const dayMinus1 = utcDateOffset(dbNow, -1);
      const day0 = utcDateOffset(dbNow, 0);
      const dayPlus1 = utcDateOffset(dbNow, 1);

      const createdMain = await app.begin(async (tx) => {
        await tx`set local timezone = 'America/New_York'`;
        const [res] = await tx<{ created: number }[]>`
          select public.ensure_telemetry_partitions(${dayMinus2}::date, 3) as created`;
        return res?.created;
      });
      expect(createdMain).toBe(8); // 4 days * 2 tables

      // Re-running ensure_telemetry_partitions on the same range is idempotent (0 newly created).
      const [idempotentRow] = await app<{ created: number }[]>`
        select public.ensure_telemetry_partitions(${dayMinus2}::date, 3) as created`;
      expect(idempotentRow?.created).toBe(0);

      // Verify exact UTC midnight partition boundaries.
      const [boundRow] = await owner<{ expr: string }[]>`
        select pg_catalog.pg_get_expr(c.relpartbound, c.oid) as expr
        from pg_catalog.pg_class c
        join pg_catalog.pg_namespace n on n.oid = c.relnamespace
        where n.nspname = 'public'
          and c.relname = ${`siem_events_${dateSuffix(day0)}`}`;
      expect(boundRow?.expr).toContain(`${day0} 00:00:00+00`);
      expect(boundRow?.expr).toContain(`${dayPlus1} 00:00:00+00`);

      // High-volume batch inserts across 3 days (300 EDR + 300 SIEM rows) as panoptes_app.
      const days = [dayMinus1, day0, dayPlus1];
      const edrBatch = Array.from({ length: 300 }, (_, i) => {
        const day = days[i % 3]!;
        const hour = String(i % 24).padStart(2, '0');
        const minute = String((i * 7) % 60).padStart(2, '0');
        return {
          observed_at: `${day}T${hour}:${minute}:00Z`,
          sensor_id: sensor!.id,
          producer: i % 2 === 0 ? 'panoptes_ebpf' : 'tetragon',
          event_kind: i % 5 === 0 ? 'network_connect' : 'process_exec',
          severity: i % 10 === 0 ? 'high' : 'info',
          hostname: `worker-${i % 4}.example.com`,
          pid: 1000 + i,
          ppid: 1,
          uid: 0,
          gid: 0,
          comm: i % 5 === 0 ? 'curl' : 'node',
          container_id: i % 3 === 0 ? `ctr-${i % 6}` : null,
          dest_ip: i % 5 === 0 ? '198.51.100.42' : null,
          dest_port: i % 5 === 0 ? 443 : null,
          mitre_techniques: i % 10 === 0 ? ['T1059.004'] : [],
          attrs: { batch: i },
          raw_digest: sha256Hex(`edr-batch-${i}`),
        };
      });
      await app`insert into public.edr_events ${app(edrBatch)}`;

      const siemBatch = Array.from({ length: 300 }, (_, i) => {
        const day = days[i % 3]!;
        const hour = String(i % 24).padStart(2, '0');
        const minute = String((i * 11) % 60).padStart(2, '0');
        return {
          observed_at: `${day}T${hour}:${minute}:00Z`,
          source_type: i % 2 === 0 ? 'waf_http' : 'cloud_audit',
          source_name: i % 2 === 0 ? 'acme-edge-waf' : 'acme-cloudtrail',
          category: i % 2 === 0 ? 'http' : 'iam',
          action: i % 2 === 0 ? 'request' : 'AssumeRole',
          outcome: i % 4 === 0 ? 'blocked' : 'success',
          severity: i % 6 === 0 ? 'critical' : 'info',
          host: `edge-${i % 5}.example.com`,
          actor: `svc-user-${i % 10}`,
          target: '/api/v1/orders',
          src_ip: `203.0.113.${(i % 200) + 1}`,
          src_country: 'US',
          http_method: i % 2 === 0 ? 'POST' : null,
          http_path: i % 2 === 0 ? '/api/v1/orders' : null,
          http_status: i % 2 === 0 ? (i % 4 === 0 ? 403 : 200) : null,
          waf_action: i % 2 === 0 ? (i % 4 === 0 ? 'block' : 'allow') : null,
          waf_rule_id: i % 4 === 0 ? 'panoptes:waf:sqli-orders' : null,
          tags: i % 4 === 0 ? ['waf', 'sqli', 'blocked'] : ['routine'],
          indicators: i % 4 === 0 ? ['203.0.113.10', 'sqli-probe'] : [],
          mitre_techniques: i % 6 === 0 ? ['T1190'] : [],
          attrs: { batch: i },
          raw_digest: sha256Hex(`siem-batch-${i}`),
        };
      });
      await app`insert into public.siem_events ${app(siemBatch)}`;

      // Verify exact partition routing (100 rows per day, 0 in default).
      const edrRouting = await app<{ part: string; n: number }[]>`
        select tableoid::regclass::text as part, count(*)::int as n
        from public.edr_events
        group by tableoid::regclass::text
        order by part`;
      expect(edrRouting).toEqual([
        { part: `edr_events_${dateSuffix(dayMinus1)}`, n: 100 },
        { part: `edr_events_${dateSuffix(day0)}`, n: 100 },
        { part: `edr_events_${dateSuffix(dayPlus1)}`, n: 100 },
        { part: `edr_events_${dateSuffix(dayPlus40)}`, n: 1 },
      ]);

      const siemRouting = await app<{ part: string; n: number }[]>`
        select tableoid::regclass::text as part, count(*)::int as n
        from public.siem_events
        group by tableoid::regclass::text
        order by part`;
      expect(siemRouting).toEqual([
        { part: `siem_events_${dateSuffix(dayMinus1)}`, n: 100 },
        { part: `siem_events_${dateSuffix(day0)}`, n: 100 },
        { part: `siem_events_${dateSuffix(dayPlus1)}`, n: 100 },
        { part: `siem_events_${dateSuffix(dayPlus40)}`, n: 1 },
      ]);

      // Verify deduplication on (observed_at, raw_digest).
      await expect(
        app`insert into public.siem_events ${app([siemBatch[0]!])}`
      ).rejects.toMatchObject({ code: '23505' });
      await app`insert into public.siem_events ${app([siemBatch[0]!])} on conflict (observed_at, raw_digest) do nothing`;

      // Verify GIN array lookups and partition pruning plan on a single-day range.
      const [wafRow] = await app<{ n: number }[]>`
        select count(*)::int as n
        from public.siem_events
        where tags @> array['waf', 'sqli']
          and indicators @> array['203.0.113.10']`;
      expect(wafRow?.n).toBe(75);

      const explainRows = await app<{ 'QUERY PLAN': unknown }[]>`
        explain (format json)
        select count(*)
        from public.siem_events
        where observed_at >= ${`${day0}T00:00:00Z`}::timestamptz
          and observed_at < ${`${dayPlus1}T00:00:00Z`}::timestamptz`;
      const planText = JSON.stringify(explainRows[0]?.['QUERY PLAN'] ?? '');
      expect(planText).toContain(`siem_events_${dateSuffix(day0)}`);
      expect(planText).not.toContain(`siem_events_${dateSuffix(dayMinus1)}`);
      expect(planText).not.toContain(`siem_events_${dateSuffix(dayPlus1)}`);

      // Verify BRIN, GIN, btree, and partial indexes exist on parents and are inherited on child partitions.
      const indexInfo = await owner<
        { tablename: string; indexname: string; amname: string; indexdef: string }[]
      >`
        select
          t.relname as tablename,
          i.relname as indexname,
          am.amname,
          pg_catalog.pg_get_indexdef(i.oid) as indexdef
        from pg_catalog.pg_index ix
        join pg_catalog.pg_class t on t.oid = ix.indrelid
        join pg_catalog.pg_class i on i.oid = ix.indexrelid
        join pg_catalog.pg_am am on am.oid = i.relam
        join pg_catalog.pg_namespace n on n.oid = t.relnamespace
        where n.nspname = 'public'
          and t.relname in ('edr_events', 'siem_events')
        order by t.relname, i.relname`;

      const byName = new Map(indexInfo.map((r) => [r.indexname, r]));
      expect(byName.get('edr_events_observed_brin_idx')?.amname).toBe('brin');
      expect(byName.get('edr_events_hostname_observed_idx')?.amname).toBe('btree');
      expect(byName.get('edr_events_severity_observed_idx')?.indexdef).toContain('WHERE');
      expect(byName.get('edr_events_container_observed_idx')?.indexdef).toContain(
        'container_id IS NOT NULL'
      );
      expect(byName.get('siem_events_observed_brin_idx')?.amname).toBe('brin');
      expect(byName.get('siem_events_tags_gin_idx')?.amname).toBe('gin');
      expect(byName.get('siem_events_indicators_gin_idx')?.amname).toBe('gin');
      expect(byName.get('siem_events_source_observed_idx')?.amname).toBe('btree');
      expect(byName.get('siem_events_waf_rule_observed_idx')?.indexdef).toContain(
        'waf_rule_id IS NOT NULL'
      );
      expect(byName.get('siem_events_severity_observed_idx')?.indexdef).toContain('WHERE');

      // Confirm child partitions inherit BRIN and GIN indexes automatically.
      const childAms = await owner<{ amname: string }[]>`
        select distinct am.amname
        from pg_catalog.pg_index ix
        join pg_catalog.pg_class t on t.oid = ix.indrelid
        join pg_catalog.pg_class i on i.oid = ix.indexrelid
        join pg_catalog.pg_am am on am.oid = i.relam
        join pg_catalog.pg_namespace n on n.oid = t.relnamespace
        where n.nspname = 'public'
          and t.relname = ${`siem_events_${dateSuffix(day0)}`}
        order by am.amname`;
      expect(childAms.map((r) => r.amname)).toEqual(['brin', 'btree', 'gin']);

      // Create expired historical partitions (today - 20 .. today - 18) plus exact 7-day boundary.
      const dayMinus20 = utcDateOffset(dbNow, -20);
      const dayMinus8 = utcDateOffset(dbNow, -8);
      const dayMinus7 = utcDateOffset(dbNow, -7);
      await app`select public.ensure_telemetry_partitions(${dayMinus20}::date, 2)`;
      await app`select public.ensure_telemetry_partitions(${dayMinus8}::date, 1)`;

      // Create an unattached decoy table matching the naming regex to prove pg_inherits validation.
      await owner`create table public.siem_events_20210101 (id integer)`;

      // Attempt aggressive prune with future cutoff -> 7-day UTC safety floor MUST protect recent partitions!
      const [dropRow] = await app<{ dropped: number }[]>`
        select public.drop_expired_telemetry_partitions(${utcDateOffset(dbNow, 30)}::date) as dropped`;
      // Drops day-20, day-19, day-18, and day-8 across both tables = 4 * 2 = 8 partitions.
      expect(dropRow?.dropped).toBe(8);

      // Expired partitions are gone.
      for (const gone of [
        dayMinus20,
        utcDateOffset(dbNow, -19),
        utcDateOffset(dbNow, -18),
        dayMinus8,
      ]) {
        expect(
          await owner`select to_regclass(${`public.siem_events_${dateSuffix(gone)}`}) as t`
        ).toEqual([{ t: null }]);
        expect(
          await owner`select to_regclass(${`public.edr_events_${dateSuffix(gone)}`}) as t`
        ).toEqual([{ t: null }]);
      }

      // 7-day boundary, recent/future partitions, default partitions, AND unattached decoy table MUST survive!
      for (const kept of [
        `siem_events_${dateSuffix(dayMinus7)}`,
        `edr_events_${dateSuffix(dayMinus7)}`,
        `siem_events_${dateSuffix(day0)}`,
        `edr_events_${dateSuffix(day0)}`,
        `siem_events_${dateSuffix(dayPlus40)}`,
        `edr_events_${dateSuffix(dayPlus40)}`,
        'siem_events_default',
        'edr_events_default',
        'siem_events_20210101',
      ]) {
        const [res] = await owner<{ t: string | null }[]>`
          select to_regclass(${'public.' + kept})::text as t`;
        expect(res?.t, kept).toBe(kept);
      }
    }));

  it('enforces CHECK constraints, FKs, and unique constraints across all 7 EDR and SIEM tables', () =>
    withEdrSiemRolesDb(async ({ owner, app }) => {
      const now = new Date('2026-12-28T12:00:00Z');
      const digestA = sha256Hex('check-a');
      const digestB = sha256Hex('check-b');

      // Seed asset, finding, and case to verify edr_detections FKs.
      const [asset] = await owner<{ id: string }[]>`
        insert into public.assets (kind, key, name, first_seen_at, last_seen_at)
        values ('repo', 'repo:demo/api-service', 'demo/api-service', ${now}, ${now})
        returning id`;
      const [finding] = await owner<{ id: string }[]>`
        insert into public.findings (
          asset_id, fingerprint, source, rule_id, title, severity, first_seen_at, last_seen_at
        ) values (
          ${asset!.id}, ${sha256Hex('finding-demo')}, 'scanner', 'opengrep:exec',
          'Command execution in service', 'high', ${now}, ${now}
        ) returning id`;
      const [caseRow] = await owner<{ id: string }[]>`
        insert into public.cases (title, severity, written_by_kind)
        values ('Runtime escalation review', 'high', 'system')
        returning id`;

      // 1. edr_sensors
      const [sensor] = await app<{ id: string }[]>`
        insert into public.edr_sensors (
          sensor_key, producer, hostname, os_kernel, arch, sensor_version
        ) values (
          'northwind-host-1', 'panoptes_ebpf', 'node-1.example.com',
          '6.8.12', 'x86_64', '1.4.0'
        ) returning id`;
      await expect(
        app`insert into public.edr_sensors (sensor_key, producer, hostname, sensor_version)
            values ('northwind-host-1', 'panoptes_ebpf', 'node-1.example.com', '1.4.0')`
      ).rejects.toMatchObject({ code: '23505' });

      for (const badSensor of [
        app`insert into public.edr_sensors (sensor_key, producer, hostname, sensor_version)
            values ('   ', 'panoptes_ebpf', 'node-1.example.com', '1.4.0')`,
        app`insert into public.edr_sensors (sensor_key, producer, hostname, sensor_version)
            values (${'bad\nkey'}, 'panoptes_ebpf', 'node-1.example.com', '1.4.0')`,
        app`insert into public.edr_sensors (sensor_key, producer, hostname, sensor_version)
            values ('k1', 'unknown_agent', 'node-1.example.com', '1.4.0')`,
        app`insert into public.edr_sensors (sensor_key, producer, hostname, arch, sensor_version)
            values ('k2', 'falco', 'node-1.example.com', 'mips64', '1.4.0')`,
        app`insert into public.edr_sensors (sensor_key, producer, hostname, status, sensor_version)
            values ('k3', 'falco', 'node-1.example.com', 'paused', '1.4.0')`,
        app`insert into public.edr_sensors (sensor_key, producer, hostname, sensor_version, events_ingested)
            values ('k4', 'falco', 'node-1.example.com', '1.4.0', -1)`,
        app`insert into public.edr_sensors (sensor_key, producer, hostname, sensor_version, events_dropped)
            values ('k5', 'falco', 'node-1.example.com', '1.4.0', -1)`,
        app`insert into public.edr_sensors (sensor_key, producer, hostname, sensor_version, labels)
            values ('k6', 'falco', 'node-1.example.com', '1.4.0', '[]'::jsonb)`,
      ]) {
        await expect(badSensor).rejects.toMatchObject({ code: '23514' });
      }

      // 2. edr_events (verify new v2 kernel tracepoint kinds are accepted and invalid ones rejected)
      for (const [idx, kind] of (
        ['bpf_load', 'io_uring_setup', 'userfaultfd'] as const
      ).entries()) {
        await app`
          insert into public.edr_events (
            observed_at, sensor_id, producer, event_kind, severity, hostname, pid, comm, raw_digest
          ) values (
            ${now}, ${sensor!.id}, 'panoptes_ebpf', ${kind}, 'high',
            'node-1.example.com', ${500 + idx}, 'probe', ${sha256Hex(`edr-v2-${kind}`)}
          )`;
      }

      for (const badEdr of [
        app`insert into public.edr_events (observed_at, producer, event_kind, hostname, pid, comm, raw_digest)
            values (${now}, 'bad_producer', 'process_exec', 'node-1.example.com', 10, 'sh', ${digestA})`,
        app`insert into public.edr_events (observed_at, producer, event_kind, hostname, pid, comm, raw_digest)
            values (${now}, 'panoptes_ebpf', 'bad_kind', 'node-1.example.com', 10, 'sh', ${digestA})`,
        app`insert into public.edr_events (observed_at, producer, event_kind, severity, hostname, pid, comm, raw_digest)
            values (${now}, 'panoptes_ebpf', 'process_exec', 'urgent', 'node-1.example.com', 10, 'sh', ${digestA})`,
        app`insert into public.edr_events (observed_at, producer, event_kind, hostname, pid, comm, raw_digest)
            values (${now}, 'panoptes_ebpf', 'process_exec', 'node-1.example.com', -1, 'sh', ${digestA})`,
        app`insert into public.edr_events (observed_at, producer, event_kind, hostname, pid, comm, sha256, raw_digest)
            values (${now}, 'panoptes_ebpf', 'process_exec', 'node-1.example.com', 10, 'sh', 'not-hex', ${digestA})`,
        app`insert into public.edr_events (observed_at, producer, event_kind, hostname, pid, comm, dest_port, raw_digest)
            values (${now}, 'panoptes_ebpf', 'network_connect', 'node-1.example.com', 10, 'curl', 70000, ${digestA})`,
        app`insert into public.edr_events (observed_at, producer, event_kind, hostname, pid, comm, attrs, raw_digest)
            values (${now}, 'panoptes_ebpf', 'process_exec', 'node-1.example.com', 10, 'sh', '[]'::jsonb, ${digestA})`,
        app`insert into public.edr_events (observed_at, producer, event_kind, hostname, pid, comm, raw_digest)
            values (${now}, 'panoptes_ebpf', 'process_exec', 'node-1.example.com', 10, 'sh', 'SHORT')`,
      ]) {
        await expect(badEdr).rejects.toMatchObject({ code: '23514' });
      }

      // 3. edr_detections
      const [det] = await app<{ id: string }[]>`
        insert into public.edr_detections (
          fingerprint, rule_id, sensor_id, hostname, severity, title, summary,
          mitre_techniques, process_chain, runtime_evidence,
          linked_finding_id, case_id, first_seen_at, last_seen_at
        ) values (
          'edr-fp-001', 'edr:web_or_db_spawns_shell', ${sensor!.id}, 'node-1.example.com',
          'critical', 'Web worker spawned interactive shell',
          'Observed nginx worker process spawning /bin/sh inside production container.',
          array['T1059.004'], '[{"pid":10,"comm":"nginx"},{"pid":11,"comm":"sh"}]'::jsonb,
          '{"container":"api-01"}'::jsonb,
          ${finding!.id}, ${caseRow!.id}, ${now}, ${now}
        ) returning id`;
      expect(det?.id).toBeTruthy();
      await app`update public.edr_detections set status = 'investigating', event_count = 2 where id = ${det!.id}`;

      await expect(
        app`insert into public.edr_detections (
              fingerprint, rule_id, hostname, severity, title, summary, first_seen_at, last_seen_at
            ) values ('edr-fp-001', 'edr:dup', 'node-1.example.com', 'high', 'Dup', 'Dup summary', ${now}, ${now})`
      ).rejects.toMatchObject({ code: '23505' });

      const earlier = new Date('2026-12-28T11:00:00Z');
      for (const badDet of [
        app`insert into public.edr_detections (
              fingerprint, rule_id, hostname, severity, title, summary, first_seen_at, last_seen_at
            ) values ('fp-bad-1', 'edr:r', 'node-1.example.com', 'high', 'Title', 'Summary', ${now}, ${earlier})`,
        app`insert into public.edr_detections (
              fingerprint, rule_id, hostname, severity, status, title, summary, first_seen_at, last_seen_at
            ) values ('fp-bad-2', 'edr:r', 'node-1.example.com', 'high', 'closed', 'Title', 'Summary', ${now}, ${now})`,
        app`insert into public.edr_detections (
              fingerprint, rule_id, hostname, severity, title, summary, process_chain, first_seen_at, last_seen_at
            ) values ('fp-bad-3', 'edr:r', 'node-1.example.com', 'high', 'Title', 'Summary', '{}'::jsonb, ${now}, ${now})`,
        app`insert into public.edr_detections (
              fingerprint, rule_id, hostname, severity, title, summary, runtime_evidence, first_seen_at, last_seen_at
            ) values ('fp-bad-4', 'edr:r', 'node-1.example.com', 'high', 'Title', 'Summary', '[]'::jsonb, ${now}, ${now})`,
        app`insert into public.edr_detections (
              fingerprint, rule_id, hostname, severity, title, summary, event_count, first_seen_at, last_seen_at
            ) values ('fp-bad-5', 'edr:r', 'node-1.example.com', 'high', 'Title', 'Summary', 0, ${now}, ${now})`,
      ]) {
        await expect(badDet).rejects.toMatchObject({ code: '23514' });
      }

      // 4. siem_events (verify new v2 dns_query and scm_audit source types are accepted)
      for (const srcType of ['dns_query', 'scm_audit', 'network_flow', 'vault_audit'] as const) {
        await app`
          insert into public.siem_events (
            observed_at, source_type, source_name, category, action, raw_digest
          ) values (
            ${now}, ${srcType}, ${`acme-${srcType}`}, ${srcType}, 'observed', ${sha256Hex(`siem-v2-${srcType}`)}
          )`;
      }

      for (const badSiem of [
        app`insert into public.siem_events (observed_at, source_type, source_name, category, action, raw_digest)
            values (${now}, 'invalid_src', 'acme', 'auth', 'login', ${digestB})`,
        app`insert into public.siem_events (observed_at, source_type, source_name, category, action, outcome, raw_digest)
            values (${now}, 'ocsf', 'acme', 'auth', 'login', 'weird', ${digestB})`,
        app`insert into public.siem_events (observed_at, source_type, source_name, category, action, src_country, raw_digest)
            values (${now}, 'ocsf', 'acme', 'auth', 'login', 'usa', ${digestB})`,
        app`insert into public.siem_events (observed_at, source_type, source_name, category, action, http_status, raw_digest)
            values (${now}, 'waf_http', 'acme', 'http', 'get', 99, ${digestB})`,
        app`insert into public.siem_events (observed_at, source_type, source_name, category, action, http_status, raw_digest)
            values (${now}, 'waf_http', 'acme', 'http', 'get', 600, ${digestB})`,
        app`insert into public.siem_events (observed_at, source_type, source_name, category, action, waf_action, raw_digest)
            values (${now}, 'waf_http', 'acme', 'http', 'get', 'drop', ${digestB})`,
        app`insert into public.siem_events (observed_at, source_type, source_name, category, action, attrs, raw_digest)
            values (${now}, 'ocsf', 'acme', 'auth', 'login', '[]'::jsonb, ${digestB})`,
        app`insert into public.siem_events (observed_at, source_type, source_name, category, action, raw_digest)
            values (${now}, 'ocsf', 'acme', 'auth', 'login', 'ZZZZ')`,
      ]) {
        await expect(badSiem).rejects.toMatchObject({ code: '23514' });
      }

      // 5. siem_rollups_hourly (verify dns_query and scm_audit rollups are accepted)
      for (const srcType of ['dns_query', 'scm_audit', 'network_flow', 'vault_audit'] as const) {
        await app`
          insert into public.siem_rollups_hourly (
            bucket_start, source_type, source_name, event_count
          ) values (${now}, ${srcType}, ${`acme-${srcType}`}, 42)`;
      }

      await app`
        insert into public.siem_rollups_hourly (
          bucket_start, source_type, source_name, event_count, error_count, blocked_count,
          high_crit_count, distinct_hosts, distinct_actors, distinct_src_ips
        ) values (${now}, 'waf_http', 'acme-edge-waf', 1000, 12, 45, 7, 3, 2, 18)`;
      await app`
        insert into public.siem_rollups_hourly (
          bucket_start, source_type, source_name, event_count
        ) values (${now}, 'waf_http', 'acme-edge-waf', 250)
        on conflict (bucket_start, source_type, source_name)
        do update set event_count = public.siem_rollups_hourly.event_count + excluded.event_count`;
      expect(
        await app`select event_count::int as n from public.siem_rollups_hourly where source_name = 'acme-edge-waf'`
      ).toEqual([{ n: 1250 }]);

      for (const badRollup of [
        app`insert into public.siem_rollups_hourly (bucket_start, source_type, source_name, event_count)
            values (${now}, 'waf_http', 'neg-1', -1)`,
        app`insert into public.siem_rollups_hourly (bucket_start, source_type, source_name, distinct_src_ips)
            values (${now}, 'waf_http', 'neg-2', -5)`,
        app`insert into public.siem_rollups_hourly (bucket_start, source_type, source_name)
            values (${now}, 'bad_type', 'neg-3')`,
      ]) {
        await expect(badRollup).rejects.toMatchObject({ code: '23514' });
      }

      // 6. siem_iocs
      await app`
        insert into public.siem_iocs (
          ioc_type, ioc_value, severity, confidence, source, description, tags, created_by_kind
        ) values (
          'cidr', '198.51.100.0/24', 'high', 95, 'northwind-threat-feed',
          'Synthetic test C2 block', array['c2', 'botnet'], 'system'
        )`;
      await expect(
        app`insert into public.siem_iocs (ioc_type, ioc_value, source, created_by_kind)
            values ('cidr', '198.51.100.0/24', 'dup-feed', 'system')`
      ).rejects.toMatchObject({ code: '23505' });

      for (const badIoc of [
        app`insert into public.siem_iocs (ioc_type, ioc_value, source, created_by_kind)
            values ('email', 'test@example.com', 'feed', 'system')`,
        app`insert into public.siem_iocs (ioc_type, ioc_value, confidence, source, created_by_kind)
            values ('ip', '198.51.100.5', 0, 'feed', 'system')`,
        app`insert into public.siem_iocs (ioc_type, ioc_value, confidence, source, created_by_kind)
            values ('ip', '198.51.100.6', 101, 'feed', 'system')`,
        app`insert into public.siem_iocs (ioc_type, ioc_value, source, created_by_kind)
            values ('ip', '198.51.100.7', 'feed', 'unknown')`,
      ]) {
        await expect(badIoc).rejects.toMatchObject({ code: '23514' });
      }

      // 7. siem_correlation_rules
      await app`
        insert into public.siem_correlation_rules (
          rule_key, title, description, severity, builtin, definition, mitre_techniques
        ) values (
          'siem:waf_probe_to_5xx', 'WAF probe followed by origin 5xx spike',
          'Correlates blocked WAF SQLi probes with origin HTTP 5xx responses.',
          'high', true, '{"kind":"sequence","window_seconds":300}'::jsonb, array['T1190']
        )`;
      await expect(
        app`insert into public.siem_correlation_rules (
              rule_key, title, description, severity, definition
            ) values ('siem:waf_probe_to_5xx', 'Dup', 'Dup desc', 'high', '{}'::jsonb)`
      ).rejects.toMatchObject({ code: '23505' });

      for (const badRule of [
        app`insert into public.siem_correlation_rules (rule_key, title, description, severity, definition)
            values ('BadKey', 'Title', 'Desc', 'high', '{}'::jsonb)`,
        app`insert into public.siem_correlation_rules (rule_key, title, description, severity, definition)
            values ('x', 'Title', 'Desc', 'high', '{}'::jsonb)`,
        app`insert into public.siem_correlation_rules (rule_key, title, description, severity, definition)
            values ('siem:bad_def', 'Title', 'Desc', 'high', '[]'::jsonb)`,
        app`insert into public.siem_correlation_rules (rule_key, title, description, severity, definition, hits_24h)
            values ('siem:neg_hits', 'Title', 'Desc', 'high', '{}'::jsonb, -1)`,
      ]) {
        await expect(badRule).rejects.toMatchObject({ code: '23514' });
      }
    }));

  it('enforces least-privilege role grants for panoptes_app and complete denial for panoptes_scanner and PUBLIC', () =>
    withEdrSiemRolesDb(async ({ owner, app, scanner }) => {
      expect(await app`select current_user as r`).toEqual([{ r: RUNTIME_ROLE }]);
      expect(await scanner`select current_user as r`).toEqual([{ r: SCANNER_ROLE }]);

      // Create a daily partition as panoptes_app so we also verify dynamic child partition grants!
      const [nowRow] = await owner<{ db_now: Date }[]>`select now() as db_now`;
      const day0 = utcDateOffset(new Date(nowRow!.db_now), 0);
      await app`select public.ensure_telemetry_partitions(${day0}::date, 1)`;

      const appendOnlyTables = [
        'edr_events',
        'edr_events_default',
        `edr_events_${dateSuffix(day0)}`,
        'siem_events',
        'siem_events_default',
        `siem_events_${dateSuffix(day0)}`,
      ];
      const operationalTables = [
        'edr_sensors',
        'edr_detections',
        'siem_rollups_hourly',
        'siem_iocs',
        'siem_correlation_rules',
      ];
      const allTables = [...appendOnlyTables, ...operationalTables];

      for (const tbl of appendOnlyTables) {
        const qualified = `public.${tbl}`;
        const [privs] = await owner`
          select
            has_table_privilege('panoptes_app', ${qualified}, 'SELECT') as app_sel,
            has_table_privilege('panoptes_app', ${qualified}, 'INSERT') as app_ins,
            has_table_privilege('panoptes_app', ${qualified}, 'UPDATE') as app_upd,
            has_table_privilege('panoptes_app', ${qualified}, 'DELETE') as app_del,
            has_table_privilege('panoptes_app', ${qualified}, 'TRUNCATE') as app_trunc,
            has_table_privilege('panoptes_scanner', ${qualified}, 'SELECT') as sc_sel,
            has_table_privilege('panoptes_scanner', ${qualified}, 'INSERT') as sc_ins,
            has_table_privilege('panoptes_scanner', ${qualified}, 'UPDATE') as sc_upd,
            has_table_privilege('panoptes_scanner', ${qualified}, 'DELETE') as sc_del,
            has_table_privilege('panoptes_scanner', ${qualified}, 'TRUNCATE') as sc_trunc,
            has_table_privilege('public', ${qualified}, 'SELECT') as pub_sel,
            has_table_privilege('public', ${qualified}, 'INSERT') as pub_ins`;
        expect(privs, qualified).toEqual({
          app_sel: true,
          app_ins: true,
          app_upd: false,
          app_del: false,
          app_trunc: false,
          sc_sel: false,
          sc_ins: false,
          sc_upd: false,
          sc_del: false,
          sc_trunc: false,
          pub_sel: false,
          pub_ins: false,
        });
      }

      for (const tbl of operationalTables) {
        const qualified = `public.${tbl}`;
        const [privs] = await owner`
          select
            has_table_privilege('panoptes_app', ${qualified}, 'SELECT') as app_sel,
            has_table_privilege('panoptes_app', ${qualified}, 'INSERT') as app_ins,
            has_table_privilege('panoptes_app', ${qualified}, 'UPDATE') as app_upd,
            has_table_privilege('panoptes_app', ${qualified}, 'DELETE') as app_del,
            has_table_privilege('panoptes_app', ${qualified}, 'TRUNCATE') as app_trunc,
            has_table_privilege('panoptes_scanner', ${qualified}, 'SELECT') as sc_sel,
            has_table_privilege('panoptes_scanner', ${qualified}, 'INSERT') as sc_ins,
            has_table_privilege('panoptes_scanner', ${qualified}, 'UPDATE') as sc_upd,
            has_table_privilege('panoptes_scanner', ${qualified}, 'DELETE') as sc_del,
            has_table_privilege('panoptes_scanner', ${qualified}, 'TRUNCATE') as sc_trunc,
            has_table_privilege('public', ${qualified}, 'SELECT') as pub_sel,
            has_table_privilege('public', ${qualified}, 'INSERT') as pub_ins`;
        expect(privs, qualified).toEqual({
          app_sel: true,
          app_ins: true,
          app_upd: true,
          app_del: false,
          app_trunc: false,
          sc_sel: false,
          sc_ins: false,
          sc_upd: false,
          sc_del: false,
          sc_trunc: false,
          pub_sel: false,
          pub_ins: false,
        });
      }

      // Verify sequence USAGE privileges on identity sequences.
      for (const seq of ['public.edr_events_id_seq', 'public.siem_events_id_seq']) {
        const [seqPrivs] = await owner`
          select
            has_sequence_privilege('panoptes_app', ${seq}, 'USAGE') as app_use,
            has_sequence_privilege('panoptes_scanner', ${seq}, 'USAGE') as sc_use,
            has_sequence_privilege('public', ${seq}, 'USAGE') as pub_use`;
        expect(seqPrivs, seq).toEqual({
          app_use: true,
          sc_use: false,
          pub_use: false,
        });
      }

      // Verify function EXECUTE privileges.
      const [fnPrivs] = await owner`
        select
          has_function_privilege('panoptes_app', 'public.ensure_telemetry_partitions(date, integer)', 'EXECUTE') as app_ensure,
          has_function_privilege('panoptes_scanner', 'public.ensure_telemetry_partitions(date, integer)', 'EXECUTE') as sc_ensure,
          has_function_privilege('public', 'public.ensure_telemetry_partitions(date, integer)', 'EXECUTE') as pub_ensure,
          has_function_privilege('panoptes_app', 'public.drop_expired_telemetry_partitions(date)', 'EXECUTE') as app_drop,
          has_function_privilege('panoptes_scanner', 'public.drop_expired_telemetry_partitions(date)', 'EXECUTE') as sc_drop,
          has_function_privilege('public', 'public.drop_expired_telemetry_partitions(date)', 'EXECUTE') as pub_drop`;
      expect(fnPrivs).toEqual({
        app_ensure: true,
        sc_ensure: false,
        pub_ensure: false,
        app_drop: true,
        sc_drop: false,
        pub_drop: false,
      });

      // Real runtime denial proofs (42501 insufficient_privilege).
      // 1. panoptes_app cannot update append-only telemetry events, delete/truncate any table, or run DDL.
      await expect(
        app`update public.edr_events set severity = 'low' where false`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        app`update public.siem_events set severity = 'low' where false`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(app`create table public.rogue_table (id int)`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(app`create temporary table rogue_temp (id int)`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(
        app`drop table public.${app(`siem_events_${dateSuffix(day0)}`)}`
      ).rejects.toMatchObject({ code: '42501' });
      for (const tbl of allTables) {
        await expect(
          app`delete from public.${app(tbl)} where false`,
          `app delete ${tbl}`
        ).rejects.toMatchObject({ code: '42501' });
        await expect(app`truncate public.${app(tbl)}`, `app truncate ${tbl}`).rejects.toMatchObject(
          { code: '42501' }
        );
      }

      // 2. panoptes_scanner is denied SELECT on every EDR/SIEM table & partition AND denied both functions.
      for (const tbl of allTables) {
        await expect(
          scanner`select 1 from public.${scanner(tbl)} limit 1`,
          `scanner select ${tbl}`
        ).rejects.toMatchObject({ code: '42501' });
      }
      await expect(
        scanner`select public.ensure_telemetry_partitions(${day0}::date, 1)`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        scanner`select public.drop_expired_telemetry_partitions(${day0}::date)`
      ).rejects.toMatchObject({ code: '42501' });
    }));

  it('acquires parent table locks before child/_default partitions to stay deadlock-free under concurrent inserts', () =>
    withEdrSiemRolesDb(async ({ owner, app }) => {
      const [ensureDef] = await owner<{ def: string }[]>`
        select pg_catalog.pg_get_functiondef(
          'public.ensure_telemetry_partitions(date, integer)'::regprocedure
        ) as def`;
      const ensureSql = ensureDef?.def ?? '';
      const lockParentIdx = ensureSql.indexOf(
        "lock table public.%I in access exclusive mode',\n          v_parent"
      );
      const lockDefaultIdx = ensureSql.indexOf(
        "lock table public.%I in access exclusive mode',\n          v_default"
      );
      const inspectDefaultIdx = ensureSql.indexOf('select exists (select 1 from public.%I');
      expect(lockParentIdx).toBeGreaterThan(-1);
      expect(lockDefaultIdx).toBeGreaterThan(lockParentIdx);
      expect(inspectDefaultIdx).toBeGreaterThan(lockDefaultIdx);

      const [dropDef] = await owner<{ def: string }[]>`
        select pg_catalog.pg_get_functiondef(
          'public.drop_expired_telemetry_partitions(date)'::regprocedure
        ) as def`;
      const dropSql = dropDef?.def ?? '';
      const dropLockParentIdx = dropSql.indexOf("lock table public.%I in access exclusive mode'");
      const dropTableIdx = dropSql.indexOf("drop table public.%I'");
      expect(dropLockParentIdx).toBeGreaterThan(-1);
      expect(dropTableIdx).toBeGreaterThan(dropLockParentIdx);

      // Run concurrent inserts into edr_events and siem_events while ensure_telemetry_partitions
      // creates and relocates rows out of *_default on multiple connections.
      const [nowRow] = await owner<{ db_now: Date }[]>`select now() as db_now`;
      const targetDay = utcDateOffset(new Date(nowRow!.db_now), 55);
      const targetTs = `${targetDay}T09:30:00Z`;

      // Seed initial default rows so relocation path is exercised.
      await app`
        insert into public.edr_events (
          observed_at, producer, event_kind, hostname, pid, comm, raw_digest
        ) values (
          ${targetTs}::timestamptz, 'panoptes_ebpf', 'process_exec',
          'concurrent-node.example', 100, 'init', ${sha256Hex('concurrent-edr-seed')}
        )`;
      await app`
        insert into public.siem_events (
          observed_at, source_type, source_name, category, action, raw_digest
        ) values (
          ${targetTs}::timestamptz, 'waf_http', 'acme-waf', 'http', 'request',
          ${sha256Hex('concurrent-siem-seed')}
        )`;

      const tasks: Array<Promise<unknown>> = [
        app`select public.ensure_telemetry_partitions(${targetDay}::date, 1)`,
      ];
      for (let i = 0; i < 16; i += 1) {
        tasks.push(
          app`
            insert into public.edr_events (
              observed_at, producer, event_kind, hostname, pid, comm, raw_digest
            ) values (
              ${targetTs}::timestamptz, 'panoptes_ebpf', 'process_exec',
              'concurrent-node.example', ${200 + i}, 'worker', ${sha256Hex(`concurrent-edr-${i}`)}
            )`
        );
        tasks.push(
          app`
            insert into public.siem_events (
              observed_at, source_type, source_name, category, action, raw_digest
            ) values (
              ${targetTs}::timestamptz, 'waf_http', 'acme-waf', 'http', 'request',
              ${sha256Hex(`concurrent-siem-${i}`)}
            )`
        );
      }

      await Promise.all(tasks);

      const [edrCount] = await app<{ n: number }[]>`
        select count(*)::int as n
        from public.edr_events
        where tableoid = ${`public.edr_events_${dateSuffix(targetDay)}`}::regclass`;
      const [siemCount] = await app<{ n: number }[]>`
        select count(*)::int as n
        from public.siem_events
        where tableoid = ${`public.siem_events_${dateSuffix(targetDay)}`}::regclass`;
      expect(edrCount?.n).toBe(17);
      expect(siemCount?.n).toBe(17);
    }));

  it('upgrades to 0090_telemetry_default_retention with bounded default-partition pruning, 7-day floor, hit_buckets check, and least-privilege grants', () =>
    withEdrSiemRolesDb(async ({ owner, app, scanner }) => {
      // Verify SECURITY DEFINER + pinned search_path + UTC timezone on prune_default_telemetry_events_batch.
      const [fnMeta] = await owner<
        { proname: string; prosecdef: boolean; proconfig: string[] | null }[]
      >`
        select p.proname, p.prosecdef, p.proconfig
        from pg_catalog.pg_proc p
        join pg_catalog.pg_namespace n on n.oid = p.pronamespace
        where n.nspname = 'public'
          and p.proname = 'prune_default_telemetry_events_batch'`;
      expect(fnMeta).toBeDefined();
      expect(fnMeta?.prosecdef).toBe(true);
      expect(fnMeta?.proconfig).toContain('search_path=pg_catalog');
      expect(fnMeta?.proconfig).toContain('TimeZone=UTC');

      // Verify execute privileges: panoptes_app allowed, panoptes_scanner and PUBLIC denied.
      const [fnPrivs] = await owner`
        select
          has_function_privilege('panoptes_app', 'public.prune_default_telemetry_events_batch(timestamptz, integer)', 'EXECUTE') as app_exec,
          has_function_privilege('panoptes_scanner', 'public.prune_default_telemetry_events_batch(timestamptz, integer)', 'EXECUTE') as sc_exec,
          has_function_privilege('public', 'public.prune_default_telemetry_events_batch(timestamptz, integer)', 'EXECUTE') as pub_exec`;
      expect(fnPrivs).toEqual({
        app_exec: true,
        sc_exec: false,
        pub_exec: false,
      });

      await expect(
        scanner`select public.prune_default_telemetry_events_batch(now() - interval '30 days', 100)`
      ).rejects.toMatchObject({ code: '42501' });

      // Strict input validation.
      await expect(
        app`select public.prune_default_telemetry_events_batch(null, 100)`
      ).rejects.toMatchObject({ code: '22004' });
      for (const badMax of [null, 0, -5]) {
        await expect(
          app`select public.prune_default_telemetry_events_batch(now() - interval '30 days', ${badMax})`
        ).rejects.toMatchObject({ code: '22023' });
      }

      // hit_buckets column rejects non-object JSONB.
      await expect(
        app`insert into public.siem_correlation_rules (
              rule_key, title, description, severity, definition, hit_buckets
            ) values ('siem:bad_buckets', 'Bad', 'Bad buckets', 'low', '{}'::jsonb, '[]'::jsonb)`
      ).rejects.toMatchObject({ code: '23514' });

      // Seed 3 expired EDR + 3 expired SIEM rows + 1 recent (3-day-old) row per default partition.
      const [nowRow] = await owner<{ db_now: Date }[]>`select now() as db_now`;
      const dbNow = new Date(nowRow!.db_now);
      const oldTs = new Date(dbNow.getTime() - 45 * 86_400_000);
      const recentTs = new Date(dbNow.getTime() - 3 * 86_400_000);

      for (let i = 0; i < 3; i += 1) {
        await app`
          insert into public.edr_events (
            observed_at, producer, event_kind, hostname, pid, comm, raw_digest
          ) values (
            ${new Date(oldTs.getTime() + i * 1000)}, 'panoptes_ebpf', 'process_exec',
            'default-old.example.com', ${100 + i}, 'sh', ${sha256Hex(`def-edr-old-${i}`)}
          )`;
        await app`
          insert into public.siem_events (
            observed_at, source_type, source_name, category, action, raw_digest
          ) values (
            ${new Date(oldTs.getTime() + i * 1000)}, 'waf_http', 'acme-waf', 'http', 'req',
            ${sha256Hex(`def-siem-old-${i}`)}
          )`;
      }
      await app`
        insert into public.edr_events (
          observed_at, producer, event_kind, hostname, pid, comm, raw_digest
        ) values (
          ${recentTs}, 'panoptes_ebpf', 'process_exec',
          'default-recent.example.com', 999, 'node', ${sha256Hex('def-edr-recent')}
        )`;
      await app`
        insert into public.siem_events (
          observed_at, source_type, source_name, category, action, raw_digest
        ) values (
          ${recentTs}, 'waf_http', 'acme-waf', 'http', 'recent', ${sha256Hex('def-siem-recent')}
        )`;

      // Bounded sweep with p_max_rows = 2 removes exactly 2 rows total (1 EDR + 1 SIEM via fair-share).
      const futureCutoff = new Date(dbNow.getTime() + 30 * 86_400_000);
      const [step1] = await app<{ n: number }[]>`
        select public.prune_default_telemetry_events_batch(${futureCutoff}, 2) as n`;
      expect(step1?.n).toBe(2);

      // Next sweep removes remaining 4 expired rows; 7-day floor protects the 3-day-old rows!
      const [step2] = await app<{ n: number }[]>`
        select public.prune_default_telemetry_events_batch(${futureCutoff}, 100) as n`;
      expect(step2?.n).toBe(4);

      const [step3] = await app<{ n: number }[]>`
        select public.prune_default_telemetry_events_batch(${futureCutoff}, 100) as n`;
      expect(step3?.n).toBe(0);

      expect(await app`select hostname from public.edr_events_default`).toEqual([
        { hostname: 'default-recent.example.com' },
      ]);
      expect(await app`select action from public.siem_events_default`).toEqual([
        { action: 'recent' },
      ]);
    }));

  it('upgrades to 0100 with events in place and takes the new sources in every partition', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (dir) => {
        const names = (await readdir(MIGRATIONS_DIR)).filter((n) => n.endsWith('.sql')).sort();
        const step = names.find((name) => name.startsWith('0100_'))!;
        const copy = async (name: string) =>
          writeFile(join(dir, name), await readFile(join(MIGRATIONS_DIR, name)));
        for (const name of names.filter((name) => name < step)) await copy(name);
        await migrate(owner, dir);

        const day = (offset: number) => `${utcDateOffset(new Date(), offset)}T12:00:00.000Z`;
        const add = (at: string, source: string) => owner`
          insert into public.siem_events (
            observed_at, source_type, source_name, category, action, raw_digest
          ) values (
            ${at}, ${source}, 'demo', 'demo', 'seen', ${sha256Hex(`${at} ${source}`)}
          )`;
        const rollup = (source: string) => owner`
          insert into public.siem_rollups_hourly (bucket_start, source_type, source_name)
          values (${day(0)}, ${source}, 'demo')`;
        await owner`select public.ensure_telemetry_partitions(${utcDateOffset(new Date(), 0)}::date, 1)`;
        await add(day(0), 'syslog');
        await rollup('syslog');
        for (const refused of [add(day(0), 'network_flow'), rollup('vault_audit')])
          await expect(refused).rejects.toMatchObject({ code: '23514' });

        await copy(step);
        expect(await migrate(owner, dir)).toEqual([step]);
        await owner`select public.ensure_telemetry_partitions(${utcDateOffset(new Date(), 2)}::date, 1)`;
        // An existing partition, one made after the upgrade, and the default partition.
        for (const at of [day(0), day(2), day(60)]) {
          await add(at, 'network_flow');
          await add(at, 'vault_audit');
          await expect(add(at, 'netflow')).rejects.toMatchObject({ code: '23514' });
        }
        await rollup('network_flow');
        await rollup('vault_audit');
        await expect(rollup('netflow')).rejects.toMatchObject({ code: '23514' });
        expect(
          await owner`
            select tableoid::regclass::text as part, count(*)::int as n
            from public.siem_events group by 1 order by 1`
        ).toEqual([
          { part: `siem_events_${dateSuffix(utcDateOffset(new Date(), 0))}`, n: 3 },
          { part: `siem_events_${dateSuffix(utcDateOffset(new Date(), 2))}`, n: 2 },
          { part: 'siem_events_default', n: 2 },
        ]);
      });
    }));
});
