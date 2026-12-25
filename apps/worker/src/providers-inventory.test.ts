import { generateKeyPairSync, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { affectedResources, invoke } from '@panoptes/capabilities';
import type { Scope } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { collectProviders } from './providers.js';
import { type FakeGcp, type FakeVm, fakeGcp } from './providers/gcp-test-support.js';
import { configuredFeeds } from './providers/settings.js';

const project = 'acme-prod-123';
const env = {
  PANOPTES_PROVIDER_GCP_PROJECTS: `Prod=${project}`,
  PANOPTES_PROVIDER_GCP_TOKEN: 'ya29.fixture',
};
const MINUTE = 60_000;
const HOUR = 60 * MINUTE;
const T0 = new Date('2026-12-10T12:00:00.000Z');
const after = (ms: number) => new Date(T0.getTime() + ms);
const CVE = 'CVE-2026-90001';

/** Runs the worker's own cycle once against a project in the given state. */
async function cycle(db: Sql, now: Date, state: Omit<FakeGcp, 'project'>): Promise<URL[]> {
  const { fetch, requests } = fakeGcp({ project, ...state });
  await collectProviders(db, now, env, fetch);
  return requests;
}
const hosts = (db: Sql) => db`
  select cr.name, coalesce(cr.posture_attrs ->> 'panoptes_retired', 'false') = 'true' as retired
  from cloud_resources cr where cr.resource_kind = 'vm_instance' order by cr.name`;
const metadataOf = async (db: Sql, name: string) => {
  const [row] = await db`
    select m.*, cr.exposure, cr.crown_jewel from cloud_resource_metadata m
    join cloud_resources cr on cr.id = m.cloud_resource_id where cr.name = ${name}`;
  return row;
};
const account = async (db: Sql) => {
  const [row] = await db<
    {
      id: string;
      last_status: string;
      display_name: string;
      last_scanned_at: Date;
      collection_sections: Record<string, { status: string; error: string | null; items: number }>;
    }[]
  >`select * from cloud_accounts`;
  return row!;
};
const audits = (db: Sql) => db<{ outcome: string; status: string }[]>`
  select outcome, args ->> 'status' as status from audit_log
  where capability = 'providers.inventory' order by id`;
const uid = (name: string, zone = 'us-central1-a') =>
  `//compute.googleapis.com/projects/${project}/zones/${zone}/instances/${name}`;
const affected = async (db: Sql) =>
  (await db.begin((tx) => affectedResources(tx, CVE))).map((row) => row.resource_name);

/** Lets a token write the collected account, and returns a function that ingests as that token. */
async function agent(db: Sql) {
  const id = randomUUID();
  await db`update cloud_accounts set ingest_token_ids = ${[id]}::uuid[]`;
  const scopes: Scope[] = ['run'];
  const actor = { kind: 'token' as const, id, scopes, ownerAccountId: id, prefix: 'Ab3dE6gH' };
  return (now: Date, resources: Record<string, unknown>[]) =>
    invoke({ db, actor, now: () => now }, 'inventory.fleet_ingest', {
      account_key: project,
      resources: resources.map((resource) => ({
        resource_kind: 'vm_instance',
        cloud_project: project,
        ...resource,
      })),
    });
}
const vulnerable = {
  purl: 'pkg:deb/debian/openssl@3.0.11',
  ecosystem: 'deb',
  package_name: 'openssl',
  version: '3.0.11',
  source_layer: 'os_package',
  vulnerabilities: [{ id: CVE, severity: 'high' }],
};

describe('a GCP project over several worker cycles', () => {
  it(
    'lists a fleet across pages, survives a denied and a limited section, and follows changes',
    () =>
      withRuntimeTestDb(async (db) => {
        const vms: FakeVm[] = Array.from({ length: 1500 }, (_, index) => ({
          name: `app-${String(index).padStart(4, '0')}`,
          zone: ['us-central1-a', 'us-central1-b', 'us-east1-b'][index % 3]!,
          labels: { env: 'prod', owner: 'platform-eng' },
        }));
        const audit = [{ insertId: 'e-1', timestamp: '2026-12-10T11:40:00.000Z' }];
        const rest = {
          audit,
          clusters: Array.from({ length: 31 }, (_, index) => ({
            name: `cluster-${index}`,
            location: 'us-central1',
            currentMasterVersion: '1.35.8-gke.1',
            nodePools: [{ name: 'default', version: '1.35.8-gke.1' }],
          })),
          repositories: {
            us: Array.from({ length: 500 }, (_, index) => `images-${index}`),
          },
          services: { 'us-central1': ['api'] },
          sql: ['orders-db'],
        };
        const started = performance.now();
        const requests = await cycle(db, T0, {
          ...rest,
          vms,
          fail: { run: 403, sql: 429 },
        });
        expect(performance.now() - started).toBeLessThan(20_000);
        expect(
          requests.filter((url) => url.pathname.endsWith('/aggregated/instances'))
        ).toHaveLength(3);
        expect(
          await db`
        select resource_kind as kind, count(*)::int as n from cloud_resources group by 1 order by 1`
        ).toEqual([
          { kind: 'artifact_repository', n: 500 },
          { kind: 'gke_node_pool', n: 31 },
          { kind: 'iam_policy', n: 1 },
          { kind: 'k8s_cluster', n: 31 },
          { kind: 'vm_instance', n: 1500 },
        ]);
        expect(await db`select count(*)::int as n from events`).toEqual([{ n: 1 }]);
        expect(await db`select last_error from provider_feeds where provider = 'gcp'`).toEqual([
          { last_error: null },
        ]);
        expect(await account(db)).toMatchObject({
          last_status: 'partial',
          last_scanned_at: T0,
          collection_sections: {
            instances: { status: 'ok', error: null, items: 1500 },
            cloud_run: { status: 'error', error: 'not_permitted', items: 0 },
            cloud_sql: { status: 'error', error: 'rate_limited', items: 0 },
          },
        });
        expect(await audits(db)).toEqual([{ outcome: 'error', status: 'partial' }]);

        // The limited section asked for 20 minutes, so that is when the project is listed again.
        expect(await cycle(db, after(19 * MINUTE), { ...rest, vms: [] })).not.toContainEqual(
          expect.objectContaining({ hostname: 'compute.googleapis.com' })
        );
        const [first, second, ...others] = vms;
        const changed = [
          { ...second!, labels: { env: 'staging', 'trust-level': 'tl2' }, publicIp: '203.0.113.9' },
          ...others,
        ];
        await cycle(db, after(20 * MINUTE), { ...rest, vms: changed });
        expect((await hosts(db)).filter((row) => row.retired)).toEqual([
          { name: first!.name, retired: true },
        ]);
        expect(await metadataOf(db, second!.name)).toMatchObject({
          environment: 'staging',
          owner_team: null,
          trust_level: 'tl2',
          trust_level_source: 'label',
          exposure: 'public',
        });
        expect(await metadataOf(db, others[0]!.name)).toMatchObject({
          environment: 'production',
          owner_team: 'platform-eng',
          trust_level: null,
        });
        expect(await account(db)).toMatchObject({ last_status: 'ok' });
        expect(
          await db`
        select resource_kind as kind from cloud_resources
        where resource_kind in ('cloud_run_service', 'database_instance') order by 1`
        ).toEqual([{ kind: 'cloud_run_service' }, { kind: 'database_instance' }]);
        expect(await audits(db)).toEqual([
          { outcome: 'error', status: 'partial' },
          { outcome: 'ok', status: 'ok' },
        ]);
      }),
    60_000
  );

  it('retires only what a complete listing no longer returns, and brings it back when seen', () =>
    withRuntimeTestDb(async (db) => {
      const both = [{ name: 'app-01' }, { name: 'app-02', zone: 'us-east1-b' }];
      const live = async () =>
        (await hosts(db)).filter((row) => !row.retired).map((row) => row.name as string);
      await cycle(db, T0, { vms: both, buckets: ['acme-logs'] });
      for (const [hour, failure] of [
        [1, { fail: { instances: 403 } }],
        [2, { fail: { instances: 500 } }],
        [3, { failAfter: { instances: 0 } }],
        [4, { fail: { instances: 'disabled' } }],
      ] as const) {
        await cycle(db, after(hour * HOUR), { vms: [], buckets: ['acme-logs'], ...failure });
        expect(await live(), String(hour)).toEqual(['app-01', 'app-02']);
        expect(await account(db), String(hour)).toMatchObject({ last_status: 'partial' });
      }
      await cycle(db, after(5 * HOUR), { vms: [both[1]!] });
      expect(await live()).toEqual(['app-02']);
      const [bucket] = await db`
        select posture_attrs from cloud_resources where resource_kind = 'storage_bucket'`;
      expect(bucket).toMatchObject({
        posture_attrs: {
          panoptes_retired: true,
          panoptes_retired_at: after(5 * HOUR).toISOString(),
          public_access_prevention: false,
        },
      });
      await cycle(db, after(6 * HOUR), { vms: both });
      expect(await live()).toEqual(['app-01', 'app-02']);
      expect(await account(db)).toMatchObject({ last_status: 'ok' });
    }));

  it('leaves resources alone that it never listed itself, also once an agent reports on them', () =>
    withRuntimeTestDb(async (db) => {
      await cycle(db, T0, { vms: [{ name: 'app-01' }] });
      const ingest = await agent(db);
      await ingest(after(MINUTE), [{ resource_uid: 'rack-7/db-01', name: 'db-01' }]);
      const { id } = await account(db);
      for (const name of ['scanned-01', 'scanned-02']) {
        await db`insert into cloud_resources
          (cloud_account_id, provider, resource_kind, resource_uid, name)
          values (${id}, 'gcp', 'vm_instance', ${name}, ${name})`;
      }
      await ingest(after(2 * MINUTE), [
        { resource_uid: 'scanned-02', name: 'scanned-02', software: [vulnerable] },
      ]);
      await cycle(db, after(HOUR), {});
      expect(await hosts(db)).toEqual([
        { name: 'app-01', retired: true },
        { name: 'db-01', retired: false },
        { name: 'scanned-01', retired: false },
        { name: 'scanned-02', retired: false },
      ]);
      expect(await affected(db)).toEqual(['scanned-02']);
      await cycle(db, after(2 * HOUR), { vms: [{ name: 'app-01' }] });
      expect(await metadataOf(db, 'scanned-02')).toMatchObject({ managed_by: 'scanner' });
    }));

  it('says nothing was read when every API refuses, and stores no resources', () =>
    withRuntimeTestDb(async (db) => {
      const names = [
        'project',
        'tags',
        'iam',
        'buckets',
        'firewalls',
        'instances',
        'disks',
        'clusters',
        'repositories',
        'run',
        'sql',
      ] as const;
      const fail = Object.fromEntries(names.map((name) => [name, 403]));
      await cycle(db, T0, { vms: [{ name: 'app-01' }], fail });
      expect(await account(db)).toMatchObject({ last_status: 'error' });
      expect(await db`select count(*)::int as n from cloud_resources`).toEqual([{ n: 0 }]);
      expect(await audits(db)).toEqual([{ outcome: 'error', status: 'error' }]);
      await cycle(db, after(HOUR), { fail });
      expect(await audits(db)).toHaveLength(1);
    }));

  it('keeps reading the audit log every few minutes while the inventory waits its hour', () =>
    withRuntimeTestDb(async (db) => {
      const calls = async (minutes: number, state: Omit<FakeGcp, 'project'> = {}) => {
        const urls = await cycle(db, after(minutes * MINUTE), state);
        return [
          urls.filter((url) => url.hostname === 'logging.googleapis.com').length > 0,
          urls.some((url) => url.hostname === 'compute.googleapis.com'),
        ];
      };
      expect(await calls(0, { fail: { logging: 429 } })).toEqual([true, true]);
      expect(await db`select last_error from provider_feeds where provider = 'gcp'`).toEqual([
        { last_error: 'rate_limited' },
      ]);
      expect(await account(db)).toMatchObject({ last_status: 'ok' });
      expect(await calls(5)).toEqual([false, false]);
      expect(await calls(20)).toEqual([true, false]);
      expect(await calls(55)).toEqual([true, false]);
      expect(await calls(60)).toEqual([true, true]);
    }));

  it('takes owner and environment from the project when a VM has no label, and from no one else', () =>
    withRuntimeTestDb(async (db) => {
      const vms = [
        { name: 'plain' },
        { name: 'labelled', labels: { owner: 'edge-team', env: 'shared' } },
        { name: 'hiding', labels: { env: 'sandbox' } },
      ];
      const own = { labels: { team: 'data-team' }, tags: { environment: 'non-production' } };
      const read = async () =>
        Object.fromEntries(
          await Promise.all(
            vms.map(async ({ name }) => {
              const row = (await metadataOf(db, name))!;
              return [name, [row.owner_team, row.environment]] as const;
            })
          )
        );
      const described = {
        plain: ['data-team', 'development'],
        labelled: ['edge-team', 'shared'],
        hiding: ['data-team', 'development'],
      };
      await cycle(db, T0, { vms, ...own });
      expect(await read()).toEqual(described);
      for (const [hour, fail] of [
        [1, { tags: 403 }],
        [2, { project: 500 }],
      ] as const) {
        await cycle(db, after(hour * HOUR), { vms, ...own, fail });
        expect(await read(), String(hour)).toEqual(described);
        expect(await account(db)).toMatchObject({ last_status: 'ok' });
      }
      await db`update cloud_accounts set environment = 'staging'`;
      await cycle(db, after(3 * HOUR), { vms });
      expect(await read()).toEqual({
        plain: [null, 'staging'],
        labelled: ['edge-team', 'shared'],
        hiding: [null, 'staging'],
      });
    }));

  it('classifies by the project labels it last read while one of the two reads fails', () =>
    withRuntimeTestDb(async (db) => {
      await db`insert into resource_classification_rules ${db(
        rule({ name: 'lab', match_label_key: 'tier', match_label_value: 'lab', excluded: true })
      )}`;
      const own = {
        vms: [{ name: 'app-01' }],
        labels: { team: 'data', 'resource-group': 'ledger', 'trust-level': 'tl2' },
        tags: { tier: 'lab' },
      };
      const classified = {
        owner_team: 'data',
        resource_group: 'ledger',
        trust_level: 'tl2',
        trust_level_source: 'label',
        excluded: true,
      };
      await cycle(db, T0, own);
      expect(await metadataOf(db, 'app-01')).toMatchObject(classified);
      for (const [hour, fail] of [
        [1, { project: 500 }],
        [2, { tags: 403 }],
      ] as const) {
        await cycle(db, after(hour * HOUR), { ...own, fail });
        expect(await metadataOf(db, 'app-01'), String(hour)).toMatchObject(classified);
      }
      // The project's own labels can be read, so a removed one goes even while the tags are refused.
      await cycle(db, after(3 * HOUR), { ...own, labels: { team: 'data' }, fail: { tags: 403 } });
      expect(await metadataOf(db, 'app-01')).toMatchObject({
        owner_team: 'data',
        resource_group: null,
        trust_level: null,
        excluded: true,
      });
      await cycle(db, after(4 * HOUR), { ...own, tags: {} });
      expect(await metadataOf(db, 'app-01')).toMatchObject({ ...classified, excluded: false });
    }));

  it('clears what a VM, a rule or the account no longer says, even without the tag role', () =>
    withRuntimeTestDb(async (db) => {
      await db`insert into resource_classification_rules ${db(
        rule({
          name: 'ruled',
          match_name: 'ruled-*',
          owner_team: 'rule-team',
          environment: 'staging',
        })
      )}`;
      const fail = { tags: 403 } as const;
      const labels = { owner: 'old-team', env: 'staging', 'trust-level': 'tl4' };
      await cycle(db, T0, { fail, vms: [{ name: 'app-01', labels }, { name: 'ruled-01' }] });
      expect(await metadataOf(db, 'app-01')).toMatchObject({
        owner_team: 'old-team',
        environment: 'staging',
        trust_level: 'tl4',
      });
      expect(await metadataOf(db, 'ruled-01')).toMatchObject({
        owner_team: 'rule-team',
        environment: 'staging',
      });

      await db`update resource_classification_rules set enabled = false`;
      const bare = { fail, vms: [{ name: 'app-01' }, { name: 'ruled-01' }] };
      await cycle(db, after(HOUR), bare);
      const cleared = { owner_team: null, trust_level: null, trust_level_source: 'default' };
      for (const name of ['app-01', 'ruled-01']) {
        expect(await metadataOf(db, name)).toMatchObject({ ...cleared, environment: 'production' });
      }
      await db`update cloud_accounts set environment = 'sandbox'`;
      await cycle(db, after(2 * HOUR), bare);
      expect(await metadataOf(db, 'app-01')).toMatchObject({ environment: 'sandbox' });
    }));

  it('stores a project whose labels hold text PostgreSQL cannot', () =>
    withRuntimeTestDb(async (db) => {
      const labels = { note: 'a\0b', owner: 'edge\ud800-team' };
      await cycle(db, T0, { vms: [{ name: 'app-01', labels }], labels: { 'te\0am': 'x' } });
      expect(await account(db)).toMatchObject({ last_status: 'ok' });
      expect(await metadataOf(db, 'app-01')).toMatchObject({ owner_team: 'edge\ufffd-team' });
      expect(await db`select tags from cloud_resources where name = 'app-01'`).toEqual([
        { tags: { note: 'ab', owner: 'edge\ufffd-team' } },
      ]);
    }));

  it('applies classification rules, and only a rule can hide a VM', () =>
    withRuntimeTestDb(async (db) => {
      await db`insert into resource_classification_rules ${db([
        rule({
          name: 'lab',
          match_label_key: 'env',
          match_label_value: 'sandbox',
          environment: 'sandbox',
        }),
        rule({ name: 'edge', match_name: 'edge-*', trust_level: 'tl1', resource_group: 'edge' }),
        rule({ name: 'old', match_uid: '*/zones/us-east1-b/*', excluded: true }),
      ])}`;
      const vms = [
        { name: 'lab-01', labels: { env: 'sandbox' } },
        { name: 'edge-01', labels: { 'trust-level': 'tl4', 'goog-k8s-cluster-name': 'other' } },
        { name: 'old-01', zone: 'us-east1-b' },
        { name: 'gke-01', labels: { 'goog-k8s-cluster-name': 'cluster-1' } },
      ];
      await cycle(db, T0, { vms });
      expect(await metadataOf(db, 'lab-01')).toMatchObject({ environment: 'sandbox' });
      expect(await metadataOf(db, 'edge-01')).toMatchObject({
        trust_level: 'tl1',
        trust_level_source: 'rule',
        resource_group: 'edge',
      });
      expect(await metadataOf(db, 'old-01')).toMatchObject({ excluded: true });
      expect(await metadataOf(db, 'gke-01')).toMatchObject({
        resource_group: 'cluster-1',
        excluded: false,
      });
      await db`update resource_classification_rules set enabled = false`;
      await cycle(db, after(HOUR), { vms });
      expect(await metadataOf(db, 'lab-01')).toMatchObject({ environment: 'production' });
      expect(await metadataOf(db, 'edge-01')).toMatchObject({
        trust_level: 'tl4',
        trust_level_source: 'label',
      });
      expect(await metadataOf(db, 'old-01')).toMatchObject({ excluded: false });
    }));
});

function rule(fields: Record<string, unknown>) {
  return {
    priority: 100,
    match_name: null,
    match_uid: null,
    match_label_key: null,
    match_label_value: null,
    trust_level: null,
    owner_team: null,
    environment: null,
    resource_group: null,
    excluded: false,
    ...fields,
  };
}

describe('a VM an agent also reports on', () => {
  const label = (build: string) => ({ 'os-build-id': build });

  it('keeps what the host reported, and drops a label build once the label is gone', () =>
    withRuntimeTestDb(async (db) => {
      const poll = async (hour: number, labels: Record<string, string>) => {
        await cycle(db, after(hour * HOUR), { vms: [{ name: 'app-01', labels }] });
        return metadataOf(db, 'app-01');
      };
      expect(await poll(0, {})).toMatchObject({
        trust_level: null,
        trust_level_source: 'default',
        os_build_id: null,
        os_build_source: null,
        os_build_observed_at: null,
        software_snapshot_at: null,
      });
      expect(await poll(1, { 'trust-level': 'tl1', ...label('125-19216-104-43') })).toMatchObject({
        trust_level: 'tl1',
        trust_level_source: 'label',
        os_build_id: '125.19216.104.43',
        os_build_source: 'label',
        os_build_observed_at: after(HOUR),
      });
      expect(await poll(2, { 'trust-level': 'tl5' })).toMatchObject({
        trust_level: 'tl5',
        os_build_id: null,
        os_build_source: null,
        os_build_observed_at: null,
      });
      expect(await poll(3, {})).toMatchObject({ trust_level: null, trust_level_source: 'default' });

      const ingest = await agent(db);
      const reported = {
        os_build_id: '125.19216.104.47',
        os_build_source: 'agent',
        kernel_version: '6.12.40',
        patch_status: 'current',
        trust_level: 'tl3',
        active_image_refs: ['api:1'],
      };
      await ingest(after(3 * HOUR + MINUTE), [
        { resource_uid: uid('app-01'), name: 'app-01', exposure: 'public', ...reported },
      ]);
      expect(await poll(4, label('cos-125-19216-104-43'))).toMatchObject({
        ...reported,
        exposure: 'private',
        trust_level_source: 'ingest',
        os_build_observed_at: after(3 * HOUR + MINUTE),
      });
    }));

  it('never lowers a crown jewel or renames an account an administrator saved', () =>
    withRuntimeTestDb(async (db) => {
      const [admin] = await db<{ id: string }[]>`
        insert into accounts (role, email, display_name)
        values ('admin', 'ops@example.com', 'Ops') returning id`;
      const vms = [{ name: 'app-01' }];
      await cycle(db, T0, { vms });
      expect(await account(db)).toMatchObject({ display_name: 'GCP Prod' });
      await db`update cloud_resources set crown_jewel = true`;
      const actor = { kind: 'account' as const, id: admin!.id, scopes: ['admin' as const] };
      await invoke({ db, actor, now: () => after(MINUTE) }, 'cloudposture.account_upsert', {
        provider: 'gcp',
        account_key: project,
        display_name: 'Payments',
      });
      await cycle(db, after(HOUR), { vms });
      expect(await metadataOf(db, 'app-01')).toMatchObject({ crown_jewel: true });
      expect(await account(db)).toMatchObject({ display_name: 'Payments' });
    }));

  it('does not give a recreated VM the packages of the machine before it', () =>
    withRuntimeTestDb(async (db) => {
      const vm = (created: string) => ({ vms: [{ name: 'app-01', created }] });
      await cycle(db, T0, vm('2026-12-01T00:00:00Z'));
      const ingest = await agent(db);
      const report = (now: Date, software: unknown[]) =>
        ingest(now, [
          {
            resource_uid: uid('app-01'),
            name: 'app-01',
            os_build_id: '125.19216.104.47',
            os_build_source: 'agent',
            kernel_version: '6.12.40',
            patch_status: 'current',
            software,
          },
        ]);
      await report(after(MINUTE), [vulnerable]);
      await cycle(db, after(HOUR), vm('2026-12-01T00:00:00Z'));
      expect(await affected(db)).toEqual(['app-01']);

      const recreated = after(90 * MINUTE);
      await cycle(db, after(2 * HOUR), vm(recreated.toISOString()));
      expect(await affected(db)).toEqual([]);
      const empty = {
        software_snapshot_id: null,
        software_snapshot_at: null,
        os_build_id: null,
        os_build_source: null,
        kernel_version: null,
        patch_status: 'unknown',
      };
      expect(await metadataOf(db, 'app-01')).toMatchObject(empty);

      // This time the new machine reports before the collector sees that it is new.
      await report(after(3 * HOUR - MINUTE), [vulnerable]);
      await cycle(db, after(3 * HOUR), vm(after(3 * HOUR - 2 * MINUTE).toISOString()));
      expect(await affected(db)).toEqual(['app-01']);
      expect(await metadataOf(db, 'app-01')).toMatchObject({
        os_build_id: '125.19216.104.47',
        os_build_source: 'agent',
        kernel_version: '6.12.40',
        software_snapshot_at: after(3 * HOUR - MINUTE),
      });
    }));

  it('forgets the machine before one created while the cycle was running', () =>
    withRuntimeTestDb(async (db) => {
      const vm = (created: string) => ({ vms: [{ name: 'app-01', created }] });
      const report = {
        resource_uid: uid('app-01'),
        name: 'app-01',
        os_build_id: '125.19216.104.200',
        os_build_source: 'agent',
        kernel_version: '6.12.40',
        patch_status: 'current',
        software: [vulnerable],
      };
      const old = '2026-12-01T00:00:00Z';
      await cycle(db, T0, vm(old));
      const ingest = await agent(db);
      const forgotten = {
        os_build_id: null,
        kernel_version: null,
        patch_status: 'unknown',
        patch_status_at: null,
        software_snapshot_at: null,
        claims_at: null,
      };
      for (const [hour, created] of [
        [1, after(HOUR + 5000).toISOString()],
        [3, 'not a time'],
        [5, '9999-12-31T00:00:00Z'],
      ] as const) {
        await ingest(after(hour * HOUR - MINUTE), [report]);
        expect(await affected(db), created).toEqual(['app-01']);
        await cycle(db, after(hour * HOUR), vm(created));
        expect(await affected(db), created).toEqual([]);
        expect(await metadataOf(db, 'app-01'), created).toMatchObject(forgotten);
        // The next report is the new machine's and stays.
        await ingest(after(hour * HOUR + MINUTE), [report]);
        await cycle(db, after((hour + 1) * HOUR), vm(created));
        expect(await affected(db), created).toEqual(['app-01']);
        expect(await metadataOf(db, 'app-01')).toMatchObject({ patch_status: 'current' });
        await cycle(db, after((hour + 1.5) * HOUR + MINUTE), vm(old));
      }
    }));

  it('ignores a late report about the machine before a recreated one', () =>
    withRuntimeTestDb(async (db) => {
      await cycle(db, T0, { vms: [{ name: 'app-01', created: after(-MINUTE).toISOString() }] });
      const ingest = await agent(db);
      const result = await ingest(after(MINUTE), [
        {
          resource_uid: uid('app-01'),
          name: 'app-01',
          os_build_id: '125.19216.104.200',
          os_build_source: 'agent',
          patch_status: 'current',
          software: [vulnerable],
          software_snapshot: {
            id: randomUUID(),
            taken_at: after(-2 * MINUTE).toISOString(),
            finalize: true,
            expected_count: 1,
          },
        },
      ]);
      expect(result).toMatchObject({
        outdated_resources: 1,
        software_snapshots: [{ status: 'superseded', stored_count: 0 }],
      });
      expect(await affected(db)).toEqual([]);
      expect(await metadataOf(db, 'app-01')).toMatchObject({
        os_build_id: null,
        patch_status: 'unknown',
      });
    }));

  it('stops counting a deleted host as affected', () =>
    withRuntimeTestDb(async (db) => {
      const names = ['app-01', 'app-02'];
      await cycle(db, T0, { vms: names.map((name) => ({ name })) });
      const ingest = await agent(db);
      await ingest(
        after(MINUTE),
        names.map((name) => ({ resource_uid: uid(name), name, software: [vulnerable] }))
      );
      expect(await affected(db)).toEqual(names);
      await cycle(db, after(HOUR), { vms: [{ name: 'app-02' }] });
      expect(await affected(db)).toEqual(['app-02']);
    }));
});

it('stores an unchanged check once a day, and a changed one at once', () =>
  withRuntimeTestDb(async (db) => {
    const state = (version: string) => ({
      buckets: ['acme-logs'],
      clusters: [
        {
          name: 'edge',
          currentMasterVersion: '1.35.8-gke.1',
          nodePools: [{ name: 'default', version }],
        },
      ],
      sql: ['orders-db'],
    });
    const counts = async () =>
      (
        await db<{ check_id: string; status: string; n: number }[]>`
          select check_id, status, count(*)::int as n from posture_checks
          group by 1, 2 order by 1, 2`
      ).map((row) => [row.check_id, row.status, row.n]);
    const steady = [
      ['cspm.gcp.cloudsql_no_public_world', 'pass', 1],
      ['cspm.gcp.gcs_public_access_prevention', 'fail', 1],
      ['cspm.gcp.gke_node_pool_version_lag', 'pass', 1],
      ['cspm.gcp.iam_no_public_bindings', 'pass', 1],
    ];
    for (let hour = 0; hour < 6; hour += 1) {
      await cycle(db, after(hour * HOUR), state('1.35.8-gke.1'));
    }
    expect(await counts()).toEqual(steady);
    await cycle(db, after(6 * HOUR), state('1.34.1-gke.1'));
    await cycle(db, after(7 * HOUR), state('1.34.1-gke.1'));
    const lagging = [...steady.slice(0, 3), ['cspm.gcp.gke_node_pool_version_lag', 'warn', 1]];
    expect(await counts()).toEqual([...lagging, steady[3]]);
    await cycle(db, after(24 * HOUR), state('1.34.1-gke.1'));
    expect((await counts()).map((row) => row[2])).toEqual([2, 2, 1, 1, 2]);
  }));

it('asks for the scopes each API accepts, and sends the Cloud SQL one nowhere else', () =>
  withRuntimeTestDb(async (db) => {
    const directory = await mkdtemp(join(tmpdir(), 'panoptes-gcp-'));
    try {
      const saFile = join(directory, 'sa.json');
      const { privateKey } = generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'pem' },
        privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
      });
      await writeFile(
        saFile,
        JSON.stringify({
          client_email: 'reader@acme-prod-123.iam.gserviceaccount.com',
          private_key: privateKey,
        }),
        { mode: 0o600 }
      );
      const { fetch } = fakeGcp({
        project,
        vms: [{ name: 'app-01' }],
        clusters: [{ name: 'edge' }],
        repositories: { us: ['images'] },
        services: { 'us-central1': ['api'] },
        sql: ['orders-db'],
        buckets: ['acme-logs'],
        audit: [{ insertId: 'e-1', timestamp: '2026-12-10T11:40:00.000Z' }],
      });
      const administered = new Set<string>();
      const watched: typeof fetch = (input, init) => {
        if (new Headers(init?.headers).get('authorization')?.includes('sqlservice.admin')) {
          administered.add(new URL(input instanceof Request ? input.url : input).hostname);
        }
        return fetch(input, init);
      };
      await collectProviders(
        db,
        T0,
        { ...env, PANOPTES_PROVIDER_GCP_TOKEN: undefined, PANOPTES_PROVIDER_GCP_SA_FILE: saFile },
        watched
      );
      const { last_status, collection_sections } = await account(db);
      expect(last_status).toBe('ok');
      expect(Object.values(collection_sections).map((section) => section.status)).toEqual(
        Array.from({ length: 11 }, () => 'ok')
      );
      expect(await db`select count(*)::int as n from events`).toEqual([{ n: 1 }]);
      expect([...administered]).toEqual(['sqladmin.googleapis.com']);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }));

describe('a long project list', () => {
  const projects = (count: number) =>
    Array.from({ length: count }, (_, index) => `Team-${index}=acme-team-${index}`).join(',');
  const settings = (count: number, extra: Record<string, string> = {}) =>
    configuredFeeds({ ...env, PANOPTES_PROVIDER_GCP_PROJECTS: projects(count), ...extra }).filter(
      (feed) => feed.provider === 'gcp'
    );

  it('takes up to 500 projects beside the other providers, and refuses more', () => {
    expect(settings(250).filter((feed) => feed.configured)).toHaveLength(250);
    expect(settings(500).filter((feed) => feed.configured)).toHaveLength(500);
    expect(settings(501)).toEqual([
      expect.objectContaining({ configured: false, error: 'invalid_setting' }),
    ]);
    const others = {
      PANOPTES_PROVIDER_GITHUB_REPOS: Array.from({ length: 10 }, (_, i) => `acme/r-${i}`).join(),
      PANOPTES_PROVIDER_GITHUB_TOKEN: 'fixture-token',
    };
    expect(settings(500, others).filter((feed) => feed.configured)).toHaveLength(500);
  });

  it('accepts an inventory interval from 15 minutes to a day', () => {
    const minutes = (value: string) =>
      settings(1, { PANOPTES_PROVIDER_GCP_INVENTORY_MINUTES: value })[0];
    for (const value of ['', '15', '1440']) {
      expect(minutes(value), value).toMatchObject({ configured: true });
    }
    for (const value of ['0', '14', '1441', '60m', '-60', '1e3']) {
      expect(minutes(value), value).toMatchObject({ error: 'invalid_setting' });
    }
  });

  it(
    'reads 250 audit logs in five minutes and 250 inventories in half an hour',
    () =>
      withRuntimeTestDb(async (db) => {
        const long = { ...env, PANOPTES_PROVIDER_GCP_PROJECTS: projects(250) };
        const servers = new Map<string, typeof fetch>();
        const fetcher: typeof fetch = (input, init) => {
          const url = new URL(input instanceof Request ? input.url : input);
          const text = url.href + ((init?.body as string | undefined) ?? '');
          const name = /projects\/(acme-team-\d+)/.exec(decodeURIComponent(text))?.[1];
          const known = name ?? url.searchParams.get('project') ?? 'none';
          const server =
            servers.get(known) ?? fakeGcp({ project: known, vms: [{ name: 'app-01' }] }).fetch;
          servers.set(known, server);
          return server(input, init);
        };
        for (let minute = 0; minute < 5; minute += 1) {
          await collectProviders(db, after(minute * MINUTE), long, fetcher);
        }
        expect(
          await db`select count(*)::int as n from provider_feeds where last_ok_at is not null`
        ).toEqual([{ n: 250 }]);
        for (let minute = 5; minute < 25; minute += 1) {
          await collectProviders(db, after(minute * MINUTE), long, fetcher);
        }
        expect(
          await db`select last_status, count(*)::int as n from cloud_accounts group by 1`
        ).toEqual([{ last_status: 'ok', n: 250 }]);
        expect(
          await db`select count(*)::int as n from cloud_resources where resource_kind = 'vm_instance'`
        ).toEqual([{ n: 250 }]);
      }),
    120_000
  );
});

it('discards a listing whose claim another worker took over', () =>
  withRuntimeTestDb(async (db) => {
    const { fetch } = fakeGcp({ project, vms: [{ name: 'app-01' }] });
    let taken = false;
    const slow: typeof fetch = async (input, init) => {
      const url = new URL(input instanceof Request ? input.url : input);
      if (!taken && url.pathname.endsWith('/aggregated/instances')) {
        taken = true;
        await db`update provider_feeds set inventory_lease_id = gen_random_uuid()`;
      }
      return fetch(input, init);
    };
    await collectProviders(db, T0, env, slow);
    expect(taken).toBe(true);
    expect(await db`select count(*)::int as n from cloud_accounts`).toEqual([{ n: 0 }]);
    await collectProviders(db, after(2 * MINUTE), env, fetch);
    expect(await db`select count(*)::int as n from cloud_accounts`).toEqual([{ n: 0 }]);
    await collectProviders(db, after(3 * MINUTE), env, fetch);
    expect(await hosts(db)).toEqual([{ name: 'app-01', retired: false }]);
  }));
