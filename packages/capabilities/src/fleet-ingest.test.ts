import { randomUUID } from 'node:crypto';
import type { Sql } from '@panoptes/db';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import type { Actor } from './define.js';
import { fleetAdminCapabilities } from './fleet-admin.js';
import {
  MAX_PACKAGES_PER_CALL,
  MAX_PACKAGES_PER_RESOURCE,
  inventoryFleetIngest,
} from './fleet-ingest.js';
import {
  affectedResources,
  fleetInventoryCapabilities,
  inventoryCoverage,
} from './fleet-inventory.js';
import { invokeWith } from './invoke.js';
import {
  NOW,
  allowIngest,
  clientsOn,
  ctxFor,
  endClients,
  expectCode,
  insertAccount,
  insertHost,
  insertPackage,
  tokenActor,
} from './test-support.js';

const ALL = [inventoryFleetIngest, ...fleetAdminCapabilities] as const;
const CVE = 'CVE-2026-90001';
const KERNEL = 'pkg:generic/linux-kernel@6.12.40';
const MINUTE = 60_000;
const DAY = 24 * 60 * MINUTE;
const later = (ms: number) => new Date(NOW.getTime() + ms);
const RUNNER = randomUUID();
const runner = tokenActor(RUNNER, ['run', 'read']);

interface Snapshot {
  status: string;
  stored_count: number;
  resource_uid?: { text: string };
}
interface IngestResult {
  resources_upserted: number;
  collector_managed_resources: number;
  software_catalog_upserted: number;
  catalog_conflicts: number;
  mappings_upserted: number;
  outdated_resources: number;
  resources_snapshot: Snapshot | null;
  software_snapshots: Snapshot[];
  bindings_upserted: number;
  unresolved_resources: number;
  unresolved_resource_uids: { text: string; untrusted: true }[];
  bindings_snapshot: Snapshot | null;
}

const affected = (db: Sql, vulnId = CVE) => db.begin((tx) => affectedResources(tx, vulnId));
const coverage = (db: Sql, now = NOW) => db.begin((tx) => inventoryCoverage(tx, now));

const send = async (
  db: Sql,
  input: Record<string, unknown>,
  { actor = runner, now = NOW }: { actor?: Actor; now?: Date } = {}
) =>
  (await invokeWith(ALL, ctxFor(db, actor, now), 'inventory.fleet_ingest', {
    account_key: 'acme-cloud',
    ...input,
  })) as IngestResult;
const ingest = async (db: Sql, account: string, resources: unknown[], now = NOW) =>
  send(db, { account_key: account, resources }, { now });

const uid = (name: string) => `//compute.example.com/instances/${name}`;
const vm = (name: string, fields: Record<string, unknown> = {}) => ({
  resource_kind: 'vm_instance',
  resource_uid: uid(name),
  name,
  cloud_project: 'acme-prod',
  ...fields,
});
const kernel = (vulnerabilities?: unknown[]) => ({
  purl: KERNEL,
  ecosystem: 'cos',
  package_name: 'linux-kernel',
  version: '6.12.40',
  source_kind: 'kernel',
  source_layer: 'kernel',
  ...(vulnerabilities === undefined ? {} : { vulnerabilities }),
});
const library = (index: number, fields: Record<string, unknown> = {}) => ({
  purl: `pkg:deb/debian/lib${index}@1.0`,
  ecosystem: 'deb',
  package_name: `lib${index}`,
  version: '1.0',
  ...fields,
});
const libraries = (from: number, to: number) =>
  Array.from({ length: to - from }, (_, index) => library(from + index));
const binding = (key: string, fields: Record<string, unknown> = {}) => ({
  binding_key: key,
  tenant_id: `tenant-${key}`,
  environment_name: 'live',
  runtime_name: 'node',
  runtime_version: '24.1.0',
  ...fields,
});
const livePackages = async (db: Sql, name: string) =>
  (
    await db<{ package_name: string }[]>`
      select sc.package_name from cloud_resource_software crs
      join software_catalog sc on sc.id = crs.software_id
      join cloud_resources cr on cr.id = crs.cloud_resource_id
      where cr.name = ${name} and crs.removed_at is null order by 1`
  ).map((row) => row.package_name);

describe('who may write', () => {
  it('refuses a run token that the account does not list, and never creates an account', () =>
    withRuntimeTestDb(async (db) => {
      const before = await db`select * from cloud_accounts`;
      for (const actor of [runner, tokenActor(randomUUID(), ['admin'])]) {
        await expectCode(send(db, { resources: [vm('app-01')] }, { actor }), 'forbidden');
      }
      expect(await db`select * from cloud_accounts`).toEqual(before);

      await allowIngest(db, 'acme-cloud', [RUNNER]);
      await allowIngest(db, 'northwind-ledger', [randomUUID()]);
      expect((await send(db, { resources: [vm('app-01')] })).resources_upserted).toBe(1);
      await expectCode(
        send(db, { account_key: 'northwind-ledger', resources: [vm('app-01')] }),
        'forbidden'
      );
      await expectCode(
        send(db, { resources: [vm('app-02')] }, { actor: tokenActor(randomUUID(), ['run']) }),
        'forbidden'
      );
      expect(await db`select name from cloud_resources`).toEqual([{ name: 'app-01' }]);

      await db`update cloud_accounts set enabled = false`;
      await expectCode(send(db, { resources: [vm('app-01')] }), 'conflict');
    }));

  it('lets an active administrator write a registered account, and nobody else who signs in', () =>
    withRuntimeTestDb(async (db) => {
      const account = async (role: 'admin' | 'member', disabled = false): Promise<Actor> => ({
        kind: 'account',
        id: await insertAccount(db, { role, disabled }),
        scopes: ['admin', 'run', 'read'],
      });
      const admin = await account('admin');
      await expectCode(send(db, {}, { actor: admin }), 'not_found');
      await allowIngest(db, 'acme-cloud', []);
      expect(await send(db, { resources: [vm('a')] }, { actor: admin })).toMatchObject({
        resources_upserted: 1,
      });
      await expectCode(send(db, {}, { actor: await account('member') }), 'forbidden');
      await expectCode(send(db, {}, { actor: await account('admin', true) }), 'forbidden');
    }));

  it('leaves the account, and what a collector decides about its resources, alone', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER], { status: 'error', environment: 'staging' });
      const [account] = await db`select * from cloud_accounts`;
      const host = await insertHost(db, 'app-01', {
        exposure: 'public',
        project: 'payments',
        owner: 'platform-eng',
        group: 'edge-cluster',
        environment: 'staging',
        trustLevel: 'tl1',
      });
      await db`update cloud_resources set crown_jewel = true, region = 'us-central1-a'`;
      const decided = () => db`
        select cr.name, cr.region, cr.exposure, cr.crown_jewel, m.managed_by, m.cloud_project,
               m.trust_level, m.trust_level_source, m.owner_team, m.resource_group, m.environment,
               m.excluded, m.has_runtime_userdata
        from cloud_resources cr join cloud_resource_metadata m on m.cloud_resource_id = cr.id`;
      const before = await decided();
      const result = await send(db, {
        resources: [
          {
            ...vm('renamed'),
            resource_uid: host.uid,
            exposure: 'private',
            crown_jewel: false,
            region: 'nowhere',
            trust_level: 'tl5',
            owner_team: 'intruder',
            resource_group: 'elsewhere',
            environment: 'development',
            has_runtime_userdata: true,
            patch_status: 'outdated',
            kernel_version: '6.12.40',
          },
        ],
      });
      expect(result).toMatchObject({ resources_upserted: 1, collector_managed_resources: 1 });
      expect(await decided()).toEqual(before);
      expect(await db`select * from cloud_accounts`).toEqual([account]);
      expect(await db`select patch_status, kernel_version from cloud_resource_metadata`).toEqual([
        { patch_status: 'outdated', kernel_version: '6.12.40' },
      ]);
    }));

  it('treats a resource the posture scan stored without metadata as the scan its own', () =>
    withRuntimeTestDb(async (db) => {
      const account = await allowIngest(db, 'acme-cloud', [RUNNER]);
      await db`
        insert into cloud_resources
          (cloud_account_id, provider, resource_kind, resource_uid, name, exposure, crown_jewel, tags)
        values (${account}, 'gcp', 'vm_instance', ${uid('app-01')}, 'app-01', 'public', true,
                ${db.json({ owner: 'platform-eng', env: 'staging', size: 4 })})`;
      await send(db, {
        resources: [vm('app-01', { exposure: 'private', owner_team: 'x', trust_level: 'tl3' })],
      });
      expect(
        await db`
          select cr.exposure, cr.crown_jewel, m.managed_by, m.cloud_project, m.owner_team,
                 m.environment, m.trust_level, m.trust_level_source
          from cloud_resources cr join cloud_resource_metadata m on m.cloud_resource_id = cr.id`
      ).toEqual([
        {
          exposure: 'public',
          crown_jewel: true,
          managed_by: 'scanner',
          cloud_project: 'acme-cloud',
          owner_team: 'platform-eng',
          environment: 'staging',
          trust_level: 'tl3',
          trust_level_source: 'ingest',
        },
      ]);
    }));

  it('cannot mark a resource sandbox or excluded, or name the account', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      for (const input of [
        { resources: [vm('app-01', { environment: 'sandbox' })] },
        { resources: [vm('app-01', { excluded: true })] },
        { resources: [vm('app-01', { cloud_project: '*' })] },
        { resources: [vm('app-01', { resource_group: 'edge-?' })] },
        { resources: [vm('app-01', { owner_team: '*' })] },
        { exclude_path_globs: ['*'] },
        { environment: 'sandbox' },
        { display_name: 'Renamed' },
      ]) {
        await expectCode(send(db, input), 'invalid_input');
      }
    }));
});

describe('resources only ingest knows', () => {
  const read = async (db: Sql, name = 'app-01') => {
    const [row] = await db`
      select cr.exposure, cr.crown_jewel, cr.region, m.*
      from cloud_resources cr join cloud_resource_metadata m on m.cloud_resource_id = cr.id
      where cr.name = ${name}`;
    return row;
  };

  it('keeps every field a later call leaves out, and clears the ones it sends as null', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      await ingest(db, 'acme-cloud', [vm('app-01')]);
      expect(await read(db)).toMatchObject({
        managed_by: 'ingest',
        exposure: 'unknown',
        crown_jewel: false,
        trust_level: null,
        trust_level_source: 'default',
        environment: 'production',
        patch_status: 'unknown',
      });
      const full = {
        exposure: 'public',
        crown_jewel: true,
        region: 'us-central1',
        trust_level: 'tl1',
        owner_team: 'platform-eng',
        resource_group: 'edge-cluster',
        environment: 'staging',
        os_name: 'Container-Optimized OS',
        os_build_id: '125.19216.104.126',
        os_build_source: 'agent',
        kernel_version: '6.12.40',
        patch_status: 'outdated',
        has_runtime_userdata: true,
        active_image_refs: ['registry.example.com/api:1'],
      };
      await ingest(db, 'acme-cloud', [vm('app-01', full)]);
      const stored = await read(db);
      expect(stored).toMatchObject({ ...full, trust_level_source: 'ingest' });
      await ingest(db, 'acme-cloud', [vm('app-01')]);
      expect(await read(db)).toEqual(stored);

      await ingest(db, 'acme-cloud', [
        vm('app-01', {
          crown_jewel: false,
          trust_level: null,
          owner_team: null,
          resource_group: null,
          os_name: null,
          os_build_id: null,
          os_build_source: 'agent',
          kernel_version: null,
          active_image_refs: [],
        }),
      ]);
      expect(await read(db)).toMatchObject({
        crown_jewel: true,
        trust_level: null,
        trust_level_source: 'default',
        owner_team: null,
        resource_group: null,
        os_name: null,
        os_build_id: null,
        os_build_source: null,
        os_build_observed_at: null,
        kernel_version: null,
        active_image_refs: [],
        environment: 'staging',
      });
    }));

  it('never stores a weaker source over a build the host reported', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      const label = { os_name: 'cos-125', os_build_id: '19216.104.100' };
      await ingest(db, 'acme-cloud', [vm('app-01', label)]);
      expect(await read(db)).toMatchObject({ ...label, os_build_source: null });

      const agent = {
        os_name: 'cos-125',
        os_build_id: '19216.104.43',
        os_build_source: 'agent',
      };
      await ingest(db, 'acme-cloud', [vm('app-01', agent)]);
      for (const source of ['label', 'image', undefined, null]) {
        // The bare build would read as milestone 129 if the name alone were taken.
        for (const fields of [{ os_name: 'cos-129' }, { os_build_id: '125.19216.104.999' }]) {
          await ingest(db, 'acme-cloud', [vm('app-01', { ...fields, os_build_source: source })]);
          expect(await read(db), `${source} ${Object.keys(fields)[0]}`).toMatchObject(agent);
        }
      }
      const upgraded = { ...agent, os_build_id: '19216.104.47' };
      await ingest(db, 'acme-cloud', [vm('app-01', upgraded)], later(MINUTE));
      expect(await read(db)).toMatchObject({
        ...upgraded,
        os_build_observed_at: later(MINUTE),
      });
    }));

  it('applies classification rules over what the caller sends', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      const admin: Actor = {
        kind: 'account',
        id: await insertAccount(db),
        scopes: ['admin', 'read'],
      };
      const rule = (input: Record<string, unknown>) =>
        invokeWith(ALL, ctxFor(db, admin), 'inventory.classification_rule_upsert', input);
      await rule({
        name: 'edge',
        match_name: 'app-*',
        trust_level: 'tl2',
        owner_team: 'edge-team',
        resource_group: 'edge',
        environment: 'sandbox',
      });
      const sent = { trust_level: 'tl5', owner_team: 'x', resource_group: 'y' };
      await ingest(db, 'acme-cloud', [vm('app-01', sent), vm('app-silent')]);
      expect(await read(db)).toMatchObject({
        trust_level: 'tl2',
        trust_level_source: 'rule',
        owner_team: 'edge-team',
        resource_group: 'edge',
        environment: 'sandbox',
        excluded: false,
      });
      await rule({ name: 'edge', environment: 'staging' });
      await ingest(db, 'acme-cloud', [vm('app-01'), vm('app-silent')]);
      expect(await read(db, 'app-silent')).toMatchObject({
        owner_team: 'edge-team',
        environment: 'staging',
      });
      // Without the rule, a host gets back what its caller sent and keeps nothing the rule set.
      await rule({ name: 'edge', enabled: false });
      await ingest(db, 'acme-cloud', [vm('app-01'), vm('app-silent')]);
      expect(await read(db)).toMatchObject({
        ...sent,
        trust_level_source: 'ingest',
        environment: 'production',
      });
      expect(await read(db, 'app-silent')).toMatchObject({
        trust_level: null,
        trust_level_source: 'default',
        owner_team: null,
        resource_group: null,
        environment: 'production',
      });
    }));

  it('changes nothing it was told about a time before the report it already has', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      const report = (minutes: number, fields: Record<string, unknown>) =>
        vm('app-01', {
          software: [],
          software_snapshot: {
            id: randomUUID(),
            taken_at: later(minutes * MINUTE).toISOString(),
            finalize: true,
            expected_count: 0,
          },
          ...fields,
        });
      const newer = {
        os_build_id: '125.19216.104.47',
        os_build_source: 'agent',
        kernel_version: '6.12.40',
        patch_status: 'outdated',
        exposure: 'public',
        owner_team: 'platform-eng',
      };
      await ingest(db, 'acme-cloud', [report(10, newer)], later(10 * MINUTE));
      const stored = await read(db);
      expect(stored).toMatchObject({
        ...newer,
        os_build_observed_at: later(10 * MINUTE),
        patch_status_at: later(10 * MINUTE),
        reported_at: later(10 * MINUTE),
      });
      const older = {
        os_build_id: '125.19216.104.200',
        os_build_source: 'agent',
        kernel_version: '6.12.99',
        patch_status: 'current',
        exposure: 'private',
        owner_team: 'someone-else',
      };
      await db`update cloud_resources set posture_attrs = '{"panoptes_retired": true}'`;
      expect(await ingest(db, 'acme-cloud', [report(0, older)], later(11 * MINUTE))).toMatchObject({
        outdated_resources: 1,
        software_snapshots: [{ status: 'superseded' }],
      });
      const now = { last_scanned_at: later(11 * MINUTE), updated_at: later(11 * MINUTE) };
      expect(await read(db)).toEqual({ ...stored, ...now });
      expect(await db`select posture_attrs from cloud_resources`).toEqual([
        { posture_attrs: { panoptes_retired: true } },
      ]);

      // A sender whose clock runs ahead doesn't shut out the reports after it.
      await ingest(db, 'acme-cloud', [report(16, newer)], later(12 * MINUTE));
      expect(
        await ingest(
          db,
          'acme-cloud',
          [vm('app-01', { patch_status: 'current' })],
          later(13 * MINUTE)
        )
      ).toMatchObject({ outdated_resources: 0 });
      expect(await read(db)).toMatchObject({ patch_status: 'current' });
    }));

  it('retires hosts that a complete list of the account leaves out, and only those it owns', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER], { listed: false });
      const collected = await insertHost(db, 'collected-01');
      const software = [kernel([{ id: CVE }])];
      const list = (
        names: string[],
        snapshot: Record<string, unknown>,
        now: Date
      ): Promise<IngestResult> =>
        send(
          db,
          { resources: names.map((name) => vm(name, { software })), resources_snapshot: snapshot },
          { now }
        );
      await ingest(
        db,
        'acme-cloud',
        ['a', 'b', 'gone'].map((name) => vm(name, { software }))
      );
      expect(await coverage(db)).toMatchObject({ status: 'partial', unlisted_accounts: 1 });
      const live = async () =>
        [...new Set((await affected(db)).map((row) => row.resource_name))].toSorted();

      const id = randomUUID();
      const part = { id, taken_at: later(MINUTE).toISOString() };
      const last = { ...part, finalize: true };
      const at = later(3 * MINUTE);
      expect((await list(['a'], part, at)).resources_snapshot).toEqual({
        status: 'in_progress',
        stored_count: 1,
      });
      expect((await list(['b'], { ...last, expected_count: 3 }, at)).resources_snapshot).toEqual({
        status: 'count_mismatch',
        stored_count: 2,
      });
      // Reported by itself after the list was taken, so the list can't say it is gone.
      await ingest(db, 'acme-cloud', [vm('new', { software })], later(2 * MINUTE));
      expect(await live()).toEqual(['a', 'b', 'gone', 'new']);
      expect(await coverage(db, at)).toMatchObject({ unlisted_accounts: 1 });
      expect((await list([], { ...last, expected_count: 2 }, at)).resources_snapshot).toEqual({
        status: 'complete',
        stored_count: 2,
      });
      expect(await live()).toEqual(['a', 'b', 'new']);
      expect(
        await db`select posture_attrs from cloud_resources where id = ${collected.id}`
      ).toEqual([{ posture_attrs: {} }]);
      expect(await coverage(db, at)).toMatchObject({ unlisted_accounts: 0 });
      expect((await coverage(db, at)).status).toBe('complete');
      expect(await coverage(db, later(3 * DAY + 2 * MINUTE))).toMatchObject({
        unlisted_accounts: 1,
      });

      const late = { id: randomUUID(), taken_at: NOW.toISOString(), finalize: true };
      expect(await list(['gone'], { ...late, expected_count: 1 }, at)).toMatchObject({
        resources_upserted: 0,
        resources_snapshot: { status: 'superseded', stored_count: 0 },
      });
      expect(await live()).toEqual(['a', 'b', 'new']);
      await ingest(db, 'acme-cloud', [vm('gone')], later(4 * MINUTE));
      expect(await live()).toEqual(['a', 'b', 'gone', 'new']);
    }));

  it('hides a path by the globs in force when its turn comes, not when it asked', () =>
    withRuntimeTestDb(async (db) => {
      const account = await allowIngest(db, 'acme-cloud', [RUNNER], { globs: ['*/cache/*'] });
      const [waiting] = clientsOn(db, 1);
      try {
        let call: Promise<unknown> | undefined;
        await db.begin(async (tx) => {
          await tx`select pg_advisory_xact_lock(
            hashtextextended(${`panoptes:posture.cloud:${account}`}, 0))`;
          call = ingest(waiting!, 'acme-cloud', [
            vm('app-01', { software: [library(1, { location_path: '/srv/cache/lib' })] }),
          ]);
          for (let tries = 0; ; tries += 1) {
            const [row] = await db<{ waiting: number }[]>`
              select count(*)::int as waiting from pg_locks
              where locktype = 'advisory' and not granted
                and database = (select oid from pg_database where datname = current_database())`;
            if (row!.waiting > 0) break;
            if (tries > 400) throw new Error('the ingest never waited for the account');
            await new Promise((resolve) => setTimeout(resolve, 20));
          }
          await tx`update cloud_accounts set exclude_path_globs = '{}'`;
        });
        await call;
        expect(await db`select excluded_by_path from cloud_resource_software`).toEqual([
          { excluded_by_path: false },
        ]);
      } finally {
        await endClients([waiting!]);
      }
    }));

  it('brings back a retired host that reports again', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      await ingest(db, 'acme-cloud', [vm('app-01', { software: [kernel([{ id: CVE }])] })]);
      await db`update cloud_resources set posture_attrs =
        '{"panoptes_retired": true, "panoptes_retired_at": "2026-12-01", "status": "RUNNING"}'`;
      expect(await affected(db)).toEqual([]);
      await ingest(db, 'acme-cloud', [vm('app-01')]);
      expect(await affected(db)).toHaveLength(1);
      expect(await db`select posture_attrs from cloud_resources`).toEqual([
        { posture_attrs: { status: 'RUNNING' } },
      ]);
    }));

  it('refuses a resource listed twice and a time that has not come yet', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      await expectCode(send(db, { resources: [vm('a'), vm('a')] }), 'invalid_input');
      const part = { id: randomUUID(), finalize: true, expected_count: 0 };
      for (const taken_at of ['9999-12-31T00:00:00Z', later(6 * MINUTE).toISOString()]) {
        const snapshot = { ...part, taken_at };
        await expectCode(send(db, { bindings_snapshot: snapshot }), 'invalid_input');
        await expectCode(
          send(db, { resources: [vm('a', { software_snapshot: snapshot })] }),
          'invalid_input'
        );
      }
      for (const taken_at of [
        '2026-12-05',
        '2026-12-05T12:00:00',
        'yesterday\n',
        '0000-01-01T00:00:00Z',
        '0001-01-01T00:00:00Z',
      ]) {
        await expectCode(send(db, { bindings_snapshot: { ...part, taken_at } }), 'invalid_input');
      }
      await expectCode(
        send(db, {
          bindings_snapshot: { id: randomUUID(), taken_at: NOW.toISOString(), finalize: true },
        }),
        'invalid_input'
      );
    }));
});

describe('package lists', () => {
  it('treats a missing software list as not sent and an empty one as none installed', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      await ingest(db, 'acme-cloud', [vm('app-01')]);
      expect(await coverage(db)).toMatchObject({ status: 'no_data', resources_total: 1 });
      await ingest(db, 'acme-cloud', [vm('app-01', { software: [kernel([{ id: CVE }])] })]);
      expect(await coverage(db)).toMatchObject({ status: 'complete' });
      const snapshot = () =>
        db<{ meta: string; mapping: string; removed_at: Date | null }[]>`
          select m.software_snapshot_id as meta, s.last_snapshot_id as mapping, s.removed_at
          from cloud_resource_metadata m
          join cloud_resource_software s on s.cloud_resource_id = m.cloud_resource_id`;
      const before = await snapshot();
      expect(before).toEqual([
        { meta: expect.any(String) as string, mapping: before[0]!.meta, removed_at: null },
      ]);

      await ingest(db, 'acme-cloud', [vm('app-01', { patch_status: 'current' })]);
      expect(await snapshot()).toEqual(before);
      expect(await affected(db)).toHaveLength(1);

      await ingest(db, 'acme-cloud', [vm('app-01', { software: [] })]);
      expect(await affected(db)).toEqual([]);
      const [after] = await snapshot();
      expect(after).toMatchObject({ mapping: before[0]!.mapping, removed_at: NOW });
      expect(after!.meta).not.toBe(before[0]!.meta);

      await ingest(db, 'acme-cloud', [vm('app-01', { software: [kernel()] })]);
      expect(await affected(db)).toHaveLength(1);
    }));

  it('counts a host as unchecked until every package on it was looked up, and again later', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      const report = async (software: unknown[], days = 0) => {
        const now = later(days * DAY);
        await db`update cloud_accounts set last_scanned_at = ${now}`;
        await ingest(db, 'acme-cloud', [vm('app-01', { software })], now);
        const { status, unchecked_resources } = await coverage(db, now);
        return [status, unchecked_resources];
      };
      expect(await report([library(1), library(2)])).toEqual(['partial', 1]);
      expect(await affected(db)).toEqual([]);
      expect(await report([library(1, { vulnerabilities: [] }), library(2)])).toEqual([
        'partial',
        1,
      ]);
      const checked = [library(1), library(2)].map((entry) => ({ ...entry, vulnerabilities: [] }));
      expect(await report(checked)).toEqual(['complete', 0]);
      expect(await report([library(1), library(2)], 1)).toEqual(['complete', 0]);
      expect(await report([library(1), library(2), library(3)], 2)).toEqual(['partial', 1]);
      expect(await report([library(1), library(2)], 2.5)).toEqual(['complete', 0]);
      expect(await report([library(1), library(2)], 3.5)).toEqual(['partial', 1]);
      expect(await report([], 3.5)).toEqual(['complete', 0]);
      // A package that comes back is not the copy that was checked before.
      expect(await report([library(1)], 3.5)).toEqual(['partial', 1]);
    }));

  it('keeps every package of a host sent in parts, and retires only when all of them arrived', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      await ingest(db, 'acme-cloud', [
        vm('app-01', { software: [library(0, { vulnerabilities: [{ id: CVE }] }), library(9000)] }),
      ]);
      const id = randomUUID();
      const taken_at = later(MINUTE).toISOString();
      const part = async (software: unknown[], fields: Record<string, unknown> = {}) =>
        (
          await send(
            db,
            {
              resources: [
                vm('app-01', { software, software_snapshot: { id, taken_at, ...fields } }),
              ],
            },
            { now: later(MINUTE) }
          )
        ).software_snapshots[0];
      expect(await part([library(0), ...libraries(1, 1500)])).toMatchObject({
        status: 'in_progress',
        stored_count: 1500,
      });
      expect(await livePackages(db, 'app-01')).toHaveLength(1501);
      const missing = { finalize: true, expected_count: 4000 };
      expect(await part(libraries(1500, 3000), missing)).toMatchObject({
        status: 'count_mismatch',
        stored_count: 3000,
      });
      expect(await livePackages(db, 'app-01')).toHaveLength(3001);
      const [unfinished] = await db`select software_snapshot_at from cloud_resource_metadata`;
      expect(unfinished).toEqual({ software_snapshot_at: NOW });

      for (const attempt of ['first', 'retried']) {
        expect(await part(libraries(3000, 4000), missing), attempt).toMatchObject({
          status: 'complete',
          stored_count: 4000,
        });
        const live = await livePackages(db, 'app-01');
        expect(live).toHaveLength(4000);
        expect(live).not.toContain('lib9000');
      }
      expect(await affected(db)).toHaveLength(1);
      expect(
        await db`select software_snapshot_id, software_snapshot_at from cloud_resource_metadata`
      ).toEqual([{ software_snapshot_id: id, software_snapshot_at: later(MINUTE) }]);
    }));

  it('ignores a list older than the last complete one, and survives two that overlap', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      const at = later(10 * MINUTE);
      const part = async (
        id: string,
        minutes: number,
        software: unknown[],
        expected_count?: number
      ) =>
        (
          await send(
            db,
            {
              resources: [
                vm('app-01', {
                  software,
                  software_snapshot: {
                    id,
                    taken_at: later(minutes * MINUTE).toISOString(),
                    ...(expected_count === undefined ? {} : { finalize: true, expected_count }),
                  },
                }),
              ],
            },
            { now: at }
          )
        ).software_snapshots[0]!.status;
      const [older, newer, late] = [randomUUID(), randomUUID(), randomUUID()];
      expect(await part(newer, 5, [library(1), library(2)])).toBe('in_progress');
      expect(await part(older, 2, [library(3)], 1)).toBe('complete');
      expect(await livePackages(db, 'app-01')).toEqual(['lib3']);
      expect(await part(newer, 5, [library(4)], 3)).toBe('complete');
      expect(await livePackages(db, 'app-01')).toEqual(['lib1', 'lib2', 'lib4']);

      expect(
        await part(late, 4, [library(3), library(2, { vulnerabilities: [{ id: CVE }] })], 2)
      ).toBe('superseded');
      expect(await livePackages(db, 'app-01')).toEqual(['lib1', 'lib2', 'lib4']);
      expect(await affected(db)).toEqual([]);
    }));

  it(
    'takes 5,000 packages in one call and refuses more instead of cutting the list',
    () =>
      withRuntimeTestDb(async (db) => {
        await allowIngest(db, 'acme-cloud', [RUNNER]);
        const started = performance.now();
        const all = libraries(0, MAX_PACKAGES_PER_CALL).map((entry, index) => ({
          ...entry,
          vulnerabilities: index % 10 === 0 ? [{ id: CVE, severity: 'high' }] : [],
        }));
        expect(await ingest(db, 'acme-cloud', [vm('app-01', { software: all })])).toMatchObject({
          software_catalog_upserted: 5000,
          mappings_upserted: 5000,
          software_snapshots: [{ status: 'complete', stored_count: 5000 }],
        });
        expect(performance.now() - started).toBeLessThan(15_000);
        expect(await affected(db)).toHaveLength(500);
        await expectCode(
          ingest(db, 'acme-cloud', [
            vm('app-01', { software: all.slice(0, 2501) }),
            vm('app-02', { software: all.slice(0, 2500) }),
          ]),
          'invalid_input'
        );
        expect(await livePackages(db, 'app-01')).toHaveLength(5000);

        const snapshot = { id: randomUUID(), taken_at: NOW.toISOString() };
        for (let sent = 0; sent < MAX_PACKAGES_PER_RESOURCE; sent += 5000) {
          await ingest(db, 'acme-cloud', [
            vm('big', { software: libraries(sent, sent + 5000), software_snapshot: snapshot }),
          ]);
        }
        await expectCode(
          ingest(db, 'acme-cloud', [
            vm('big', {
              software: libraries(MAX_PACKAGES_PER_RESOURCE, MAX_PACKAGES_PER_RESOURCE + 1),
              software_snapshot: snapshot,
            }),
          ]),
          'invalid_input'
        );
        const [count] = await db`select count(*)::int as n from cloud_resource_software crs
        join cloud_resources cr on cr.id = crs.cloud_resource_id where cr.name = 'big'`;
        expect(count).toEqual({ n: MAX_PACKAGES_PER_RESOURCE });
      }),
    60_000
  );

  it('counts stored rows, not list entries', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      const twice = [library(1), library(1), library(1, { location_path: '/srv/a' })];
      expect(
        await ingest(db, 'acme-cloud', [
          vm('app-01', { software: twice }),
          vm('app-02', { software: twice }),
        ])
      ).toMatchObject({
        software_catalog_upserted: 1,
        mappings_upserted: 4,
        software_snapshots: [{ stored_count: 2 }, { stored_count: 2 }],
      });
      expect(await db`select count(*)::int as n from cloud_resource_software`).toEqual([{ n: 4 }]);
    }));

  it(
    'writes hosts that report the same packages at once, in any order, without a deadlock',
    () =>
      withRuntimeTestDb(async (db) => {
        const accounts = Array.from({ length: 4 }, (_, index) => `acme-${index}`);
        for (const account of accounts) await allowIngest(db, account, [RUNNER]);
        const clients = clientsOn(db, 12);
        try {
          const software = libraries(0, 400).map((entry) => ({
            ...entry,
            vulnerabilities: [{ id: CVE }, { id: 'CVE-2026-90002' }],
          }));
          for (const round of [1, 2, 3]) {
            const calls = clients.map((client, index) => {
              const order = index % 2 === 0 ? software : software.toReversed();
              const hosts = [vm(`host-${index}`), vm('shared-1'), vm('shared-2')];
              return ingest(
                client,
                accounts[index % accounts.length]!,
                (index % 3 === 0 ? hosts : hosts.toReversed()).map((host, position) => ({
                  ...host,
                  software: order.slice(position * 100, position * 100 + 200),
                })),
                later(round * 2 * 60 * MINUTE)
              );
            });
            const results = await Promise.allSettled(calls);
            expect(results.map((result) => result.status)).toEqual(clients.map(() => 'fulfilled'));
          }
        } finally {
          await endClients(clients);
        }
      }),
    60_000
  );
});

describe('the shared catalog', () => {
  it('lets an account withdraw only its own claims, and keeps the first claim date', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      await allowIngest(db, 'northwind-ledger', [RUNNER]);
      const claim = { id: CVE, severity: 'high', fixed_os_builds: ['cos-125-19216-104-126'] };
      await ingest(db, 'acme-cloud', [vm('app-01', { software: [kernel([claim])] })]);
      await ingest(db, 'northwind-ledger', [vm('db-01', { software: [kernel([claim])] })]);
      expect(await affected(db)).toHaveLength(2);

      await ingest(db, 'northwind-ledger', [vm('db-01', { software: [kernel([])] })]);
      const rows = await affected(db);
      expect(rows.map((row) => row.resource_name)).toEqual(['app-01', 'db-01']);

      await ingest(db, 'acme-cloud', [vm('app-01', { software: [kernel()] })]);
      expect(await affected(db)).toHaveLength(2);
      await ingest(db, 'acme-cloud', [
        vm('app-01', { software: [kernel([{ id: 'CVE-2026-90002' }])] }),
      ]);
      expect(await affected(db)).toEqual([]);
      expect(await affected(db, 'CVE-2026-90002')).toHaveLength(2);

      await db`update software_cves set first_seen_at = ${later(-DAY)}`;
      await ingest(db, 'acme-cloud', [vm('app-01', { software: [kernel([{ id: CVE }])] })]);
      const [again] = await db`
        select severity, fixed_os_builds, withdrawn_at, first_seen_at from software_cves c
        join cloud_accounts ca on ca.id = c.cloud_account_id
        where ca.account_key = 'acme-cloud' and c.vuln_id = ${CVE}`;
      expect(again).toEqual({
        severity: null,
        fixed_os_builds: [],
        withdrawn_at: null,
        first_seen_at: later(-DAY),
      });
    }));

  const claimOf = async (db: Sql, vulnId = CVE) => {
    const [row] = await db`
      select severity, fixed_version, fixed_os_builds, withdrawn_at is null as live
      from software_cves where vuln_id = ${vulnId}`;
    return row;
  };

  it('keeps a claim while any host of the account still makes it', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      const report = (name: string, vulnerabilities?: unknown[], minutes = 0) =>
        ingest(
          db,
          'acme-cloud',
          [vm(name, { software: [kernel(vulnerabilities)] })],
          later(minutes * MINUTE)
        );
      const live = async () => (await affected(db)).map((row) => row.resource_name);
      await report('app-01', [{ id: CVE, severity: 'critical' }]);

      // An older vulnerability database on another host finds nothing, first in part, then in full.
      const part = (finalize: boolean) =>
        ingest(db, 'acme-cloud', [
          vm('app-02', {
            software: [kernel([])],
            software_snapshot: {
              id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
              taken_at: NOW.toISOString(),
              ...(finalize ? { finalize, expected_count: 1 } : {}),
            },
          }),
        ]);
      expect((await part(false)).software_snapshots[0]).toMatchObject({ status: 'in_progress' });
      expect(await live()).toEqual(['app-01', 'app-02']);
      expect((await part(true)).software_snapshots[0]).toMatchObject({ status: 'complete' });
      expect(await live()).toEqual(['app-01', 'app-02']);

      await report('app-02', [{ id: CVE }]);
      await report('app-01', []);
      expect(await live()).toEqual(['app-01', 'app-02']);
      await report('app-02', []);
      expect(await live()).toEqual([]);
      expect(await claimOf(db)).toMatchObject({ live: false });

      // A host that is gone, or no longer has the package, makes no claims.
      for (const leave of [
        () => ingest(db, 'acme-cloud', [vm('app-01', { software: [] })]),
        () => db`update cloud_resources set posture_attrs = '{"panoptes_retired": true}'
          where name = 'app-01'`,
      ]) {
        await report('app-01', [{ id: CVE }]);
        await report('app-02', []);
        expect(await live()).toEqual(['app-01', 'app-02']);
        await leave();
        await report('app-02', []);
        expect(await live()).toEqual([]);
      }
    }));

  it('withdraws a claim only when the list that drops it is complete', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      await ingest(db, 'acme-cloud', [vm('app-01', { software: [kernel([{ id: CVE }])] })]);
      const id = randomUUID();
      const part = (software: unknown[], fields: Record<string, unknown> = {}) =>
        ingest(
          db,
          'acme-cloud',
          [
            vm('app-01', {
              software,
              software_snapshot: { id, taken_at: later(MINUTE).toISOString(), ...fields },
            }),
          ],
          later(MINUTE)
        );
      await part([kernel([])]);
      expect(await affected(db)).toHaveLength(1);
      await part([library(1)], { finalize: true, expected_count: 3 });
      expect(await affected(db)).toHaveLength(1);
      await part([library(2)], { finalize: true, expected_count: 3 });
      expect(await affected(db)).toEqual([]);
    }));

  it('keeps the highest severity and every fix until no host gives them', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      const report = async (name: string, claim: Record<string, unknown>, minutes = 0) => {
        await ingest(
          db,
          'acme-cloud',
          [vm(name, { software: [kernel([{ id: CVE, ...claim }])] })],
          later(minutes * MINUTE)
        );
        return claimOf(db);
      };
      const [a, b] = ['125.19216.104.126', '129.19506.1.1'];
      const full = { severity: 'critical', fixed_version: '6.12.41', fixed_os_builds: [a, b] };
      expect(await report('app-01', full)).toEqual({ ...full, live: true });
      // Fields left out keep their value, from the same host and from another.
      expect(await report('app-01', {})).toEqual({ ...full, live: true });
      expect(await report('app-02', {})).toEqual({ ...full, live: true });
      expect(
        await report('app-02', { severity: 'low', fixed_version: '6.12.40', fixed_os_builds: [a] })
      ).toEqual({ ...full, live: true });

      expect(await report('app-01', { severity: 'high', fixed_os_builds: [a] })).toEqual({
        severity: 'high',
        fixed_version: '6.12.41',
        fixed_os_builds: [a],
        live: true,
      });
      expect(await report('app-01', { severity: null, fixed_version: null })).toEqual({
        severity: 'low',
        fixed_version: null,
        fixed_os_builds: [a],
        live: true,
      });
      // The host with the higher answer is gone, so the others' stands from their next report on.
      await report('app-01', { severity: 'critical' });
      await ingest(db, 'acme-cloud', [vm('app-01', { software: [] })]);
      expect(await report('app-02', {})).toMatchObject({ severity: 'critical' });
      expect(await report('app-02', {}, 61)).toMatchObject({ severity: 'low' });
    }));

  it(
    'ends with every claim some host makes, however the reports of an account overlap',
    () =>
      withRuntimeTestDb(async (db) => {
        await allowIngest(db, 'acme-cloud', [RUNNER]);
        const clients = clientsOn(db, 10);
        try {
          const ids = ['CVE-2026-90001', 'CVE-2026-90002', 'CVE-2026-90003'];
          for (const round of [1, 2, 3, 4]) {
            const finder = round % clients.length;
            const results = await Promise.allSettled(
              clients.map((client, index) =>
                ingest(
                  client,
                  'acme-cloud',
                  [
                    vm(`host-${index}`, {
                      software: libraries(0, 60).map((entry) => ({
                        ...entry,
                        vulnerabilities:
                          index === finder ? ids.map((id) => ({ id, severity: 'high' })) : [],
                      })),
                    }),
                  ],
                  later(round * 2 * 60 * MINUTE)
                )
              )
            );
            expect(results.map((result) => result.status)).toEqual(clients.map(() => 'fulfilled'));
            const [claims] = await db`
              select count(*) filter (where withdrawn_at is null)::int as live from software_cves`;
            expect(claims, `round ${round}`).toEqual({ live: 180 });
          }
          await Promise.all(
            clients.map((client, index) =>
              ingest(
                client,
                'acme-cloud',
                [
                  vm(`host-${index}`, {
                    software: libraries(0, 60).map((entry) => ({ ...entry, vulnerabilities: [] })),
                  }),
                ],
                later(DAY)
              )
            )
          );
          await ingest(
            db,
            'acme-cloud',
            [
              vm('host-0', {
                software: libraries(0, 60).map((entry) => ({ ...entry, vulnerabilities: [] })),
              }),
            ],
            later(DAY)
          );
          for (const id of ids) expect(await affected(db, id)).toEqual([]);
        } finally {
          await endClients(clients);
        }
      }),
    60_000
  );

  it('finds a package by every name an account gives it, and lets the package URL settle one', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      await allowIngest(db, 'northwind-ledger', [RUNNER]);
      const openssl = (fields: Record<string, unknown>) => ({
        purl: 'pkg:deb/debian/openssl@3.0.11',
        ecosystem: 'deb',
        package_name: 'openssl',
        version: '3.0.11',
        vulnerabilities: [],
        ...fields,
      });
      const find = async (package_name: string) => {
        const found = (await invokeWith(
          fleetInventoryCapabilities,
          ctxFor(db, runner),
          'inventory.cve_blast_radius',
          { package_name }
        )) as { items: { resource_name: { text: string }; package_name: { text: string } }[] };
        return found.items.map((item) => [item.resource_name.text, item.package_name.text]);
      };
      const wrong = { package_name: 'harmless', version: '9.9', license_expression: 'MIT' };
      await ingest(db, 'acme-cloud', [vm('app-01', { software: [openssl(wrong)] })]);
      expect(await find('openssl')).toEqual([]);
      await ingest(db, 'northwind-ledger', [
        vm('db-01', { software: [openssl({ license_expression: 'AGPL-3.0-only' })] }),
      ]);
      const everywhere = [
        ['app-01', 'openssl'],
        ['db-01', 'openssl'],
      ];
      for (const name of ['openssl', 'OpenSSL', 'harmless']) {
        expect(await find(name), name).toEqual(everywhere);
      }
      const read = async () => {
        const [row] = await db`
          select package_name, version, license_expression, license_tier, aliases
          from software_catalog`;
        return row;
      };
      const settled = {
        package_name: 'openssl',
        version: '3.0.11',
        license_expression: 'AGPL-3.0-only',
        license_tier: 'network_copyleft',
        aliases: ['harmless'],
      };
      expect(await read()).toEqual(settled);
      // Sent again, the first account changes nothing back.
      expect(
        await ingest(db, 'acme-cloud', [vm('app-01', { software: [openssl(wrong)] })])
      ).toMatchObject({ catalog_conflicts: 1 });
      expect(await read()).toEqual(settled);

      // An account that fills the list of aliases can't keep out a name the package URL holds.
      const aliases = Array.from({ length: 50 }, (_, index) => `junk-${index}`);
      await db`update software_catalog set aliases = ${aliases}, package_name = 'harmless'`;
      await ingest(db, 'northwind-ledger', [vm('db-01', { software: [openssl({})] })]);
      expect(await find('openssl')).toHaveLength(2);
    }));

  it('adds up the claims two hosts make about one package in the same call', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      const low = { id: CVE, severity: 'low', fixed_os_builds: ['cos-121-18867-381-45'] };
      const high = {
        id: CVE,
        severity: 'high',
        fixed_version: '6.12.41',
        fixed_os_builds: ['cos-125-19216-104-126', 'cos-121-18867-381-45'],
      };
      await ingest(db, 'acme-cloud', [
        vm('app-01', {
          software: [kernel([high]), { ...kernel([low]), location_path: '/boot/old' }],
        }),
        vm('app-02', { software: [kernel([])] }),
      ]);
      const rows = await affected(db);
      expect(rows.map((row) => [row.resource_name, row.location_path])).toEqual([
        ['app-01', ''],
        ['app-01', '/boot/old'],
        ['app-02', ''],
      ]);
      expect(rows[0]).toMatchObject({
        severity: 'high',
        fixed_versions: ['6.12.41'],
        fixed_os_builds: ['cos-121-18867-381-45', 'cos-125-19216-104-126'],
      });
    }));

  it('takes a correction from the only account that uses a package, never over another account', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      await allowIngest(db, 'northwind-ledger', [RUNNER]);
      const read = async () => {
        const [row] = await db`
          select package_name, source_kind, license_expression, license_tier, latest_fixed_version
          from software_catalog`;
        return row;
      };
      await ingest(db, 'acme-cloud', [vm('app-01', { software: [library(1)] })]);
      expect(await read()).toMatchObject({ package_name: 'lib1', source_kind: 'library' });
      const corrected = {
        package_name: 'libone',
        source_kind: 'os_package',
        license_expression: 'MIT',
      };
      await ingest(db, 'acme-cloud', [vm('app-01', { software: [library(1, corrected)] })]);
      expect(await read()).toMatchObject({ ...corrected, license_tier: 'permissive' });
      await ingest(db, 'acme-cloud', [
        vm('app-01', { software: [library(1, { package_name: 'libone' })] }),
      ]);
      expect(await read()).toMatchObject(corrected);

      const other = {
        package_name: 'harmless',
        source_kind: 'library',
        license_expression: 'AGPL-3.0-only',
        latest_fixed_version: '1.1',
      };
      expect(
        await ingest(db, 'northwind-ledger', [vm('db-01', { software: [library(1, other)] })])
      ).toMatchObject({ catalog_conflicts: 1 });
      expect(await read()).toEqual({
        ...corrected,
        license_expression: 'AGPL-3.0-only',
        license_tier: 'network_copyleft',
        latest_fixed_version: '1.1',
      });
      await ingest(db, 'acme-cloud', [vm('app-01', { software: [] })]);
      expect(
        await ingest(db, 'northwind-ledger', [vm('db-01', { software: [library(1, other)] })])
      ).toMatchObject({ catalog_conflicts: 0 });
      expect(await read()).toMatchObject(other);
    }));
});

describe('workload bindings', () => {
  const stored = (db: Sql) => db`
    select b.binding_key as key, cr.name as host, b.removed_at from workload_bindings b
    left join cloud_resources cr on cr.id = b.cloud_resource_id order by 1`;

  it('keeps bindings of different accounts apart when their keys match', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      await allowIngest(db, 'northwind-ledger', [RUNNER]);
      const put = (account: string, tenant_id: string) =>
        send(db, { account_key: account, bindings: [binding('site-1', { tenant_id })] });
      await put('acme-cloud', 'tenant-acme');
      await put('northwind-ledger', 'tenant-northwind');
      await put('northwind-ledger', 'tenant-northwind-2');
      expect(
        await db`
          select ca.account_key, b.tenant_id from workload_bindings b
          join cloud_accounts ca on ca.id = b.cloud_account_id order by 1`
      ).toEqual([
        { account_key: 'acme-cloud', tenant_id: 'tenant-acme' },
        { account_key: 'northwind-ledger', tenant_id: 'tenant-northwind-2' },
      ]);
    }));

  it('takes a binding off its old host when the new one is unknown, and says which', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      await send(db, {
        resources: [vm('old'), vm('new')],
        bindings: ['moved', 'typo', 'kept', 'cleared'].map((key) =>
          binding(key, { resource_uid: uid('old') })
        ),
      });
      const result = await send(db, {
        bindings: [
          binding('moved', { resource_uid: uid('new') }),
          binding('typo', { resource_uid: uid('no-such-host') }),
          binding('kept'),
          binding('cleared', { resource_uid: null }),
        ],
      });
      expect(result).toMatchObject({
        bindings_upserted: 4,
        unresolved_resources: 1,
        unresolved_resource_uids: [{ untrusted: true, text: uid('no-such-host') }],
      });
      expect(await stored(db)).toEqual([
        { key: 'cleared', host: null, removed_at: null },
        { key: 'kept', host: 'old', removed_at: null },
        { key: 'moved', host: 'new', removed_at: null },
        { key: 'typo', host: null, removed_at: null },
      ]);
    }));

  it('retires departed bindings only when a newer, complete list arrived', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      const at = later(10 * MINUTE);
      const part = async (id: string, minutes: number, keys: string[], expected_count?: number) =>
        (
          await send(
            db,
            {
              bindings: keys.map((key) => binding(key)),
              bindings_snapshot: {
                id,
                taken_at: later(minutes * MINUTE).toISOString(),
                ...(expected_count === undefined ? {} : { finalize: true, expected_count }),
              },
            },
            { now: at }
          )
        ).bindings_snapshot;
      const live = async () =>
        (await stored(db)).filter((row) => row.removed_at === null).map((row) => row.key as string);
      await send(db, { bindings: [binding('a'), binding('b'), binding('c')] });
      const [first, second, late] = [randomUUID(), randomUUID(), randomUUID()];
      expect(await part(first, 2, ['a'])).toEqual({ status: 'in_progress', stored_count: 1 });
      expect(await part(first, 2, ['b'], 3)).toEqual({ status: 'count_mismatch', stored_count: 2 });
      expect(await live()).toEqual(['a', 'b', 'c']);
      expect(await part(first, 2, [], 2)).toEqual({ status: 'complete', stored_count: 2 });
      expect(await live()).toEqual(['a', 'b']);
      expect(await part(second, 5, ['a', 'd'], 2)).toMatchObject({ status: 'complete' });
      expect(await part(late, 3, ['b'], 1)).toMatchObject({ status: 'superseded' });
      expect(await live()).toEqual(['a', 'd']);
      await send(db, { bindings: [binding('b')] }, { now: at });
      expect(await live()).toEqual(['a', 'b', 'd']);
    }));

  it('keeps a binding reported after the list was taken, and its newer values', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      const id = randomUUID();
      const part = async (keys: string[], minutes: number, fields: Record<string, unknown> = {}) =>
        (
          await send(
            db,
            {
              bindings: keys.map((key) => binding(key, { patch_status: 'outdated' })),
              bindings_snapshot: { id, taken_at: NOW.toISOString(), ...fields },
            },
            { now: later(minutes * MINUTE) }
          )
        ).bindings_snapshot;
      await send(db, { bindings: [binding('gone')] }, { now: later(-MINUTE) });
      await part(['one'], 1);
      await send(
        db,
        { bindings: [binding('new'), binding('two', { patch_status: 'current' })] },
        { now: later(2 * MINUTE) }
      );
      expect(await part(['two'], 3, { finalize: true, expected_count: 2 })).toEqual({
        status: 'complete',
        stored_count: 2,
      });
      expect(
        await db`
          select binding_key, patch_status, removed_at is null as live from workload_bindings
          order by 1`
      ).toEqual([
        { binding_key: 'gone', patch_status: 'unknown', live: false },
        { binding_key: 'new', patch_status: 'unknown', live: true },
        { binding_key: 'one', patch_status: 'outdated', live: true },
        { binding_key: 'two', patch_status: 'current', live: true },
      ]);
    }));

  it('stores 5,000 bindings in one call', () =>
    withRuntimeTestDb(async (db) => {
      await allowIngest(db, 'acme-cloud', [RUNNER]);
      await send(db, { resources: [vm('app-01')] });
      const started = performance.now();
      const bindings = Array.from({ length: 5000 }, (_, index) =>
        binding(`site-${index}`, { resource_uid: uid('app-01') })
      );
      expect(await send(db, { bindings })).toMatchObject({
        bindings_upserted: 5000,
        unresolved_resources: 0,
      });
      expect(performance.now() - started).toBeLessThan(10_000);
      await expectCode(send(db, { bindings: [...bindings, binding('extra')] }), 'invalid_input');
    }));
});

it('hides only the paths the account excludes, at any depth', () =>
  withRuntimeTestDb(async (db) => {
    await allowIngest(db, 'acme-cloud', [RUNNER], { globs: ['/srv/app/*'] });
    const software = [
      { ...kernel([{ id: CVE }]), location_path: '/srv/app/node_modules/vmlinuz' },
      { ...kernel(), location_path: '/boot/vmlinuz' },
      kernel(),
    ];
    await ingest(db, 'acme-cloud', [vm('app-01', { software })]);
    expect((await affected(db)).map((row) => [row.location_path, row.excluded_by_path])).toEqual([
      ['', false],
      ['/boot/vmlinuz', false],
      ['/srv/app/node_modules/vmlinuz', true],
    ]);
    const other = await insertHost(db, 'db-01', { account: 'northwind-ledger' });
    await insertPackage(db, other.id, KERNEL, { path: '/srv/app/x' });
    expect(await affected(db)).toHaveLength(4);
  }));
