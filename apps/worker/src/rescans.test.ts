import { type Sql, createDb, testDatabaseUrl, withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { collectProviders } from './providers.js';
import { type FakeGcp, fakeGcp, urlOf } from './providers/gcp-test-support.js';
import { runRescans } from './rescans.js';

const project = 'acme-prod-123';
const second = 'acme-edge-456';
const env = {
  PANOPTES_PROVIDER_GCP_PROJECTS: `Prod=${project}`,
  PANOPTES_PROVIDER_GCP_TOKEN: 'ya29.fixture',
};
const both = { ...env, PANOPTES_PROVIDER_GCP_PROJECTS: `Prod=${project},Edge=${second}` };
const T0 = new Date('2026-12-10T12:00:00.000Z');
const after = (minutes: number) => new Date(T0.getTime() + minutes * 60_000);
type State = Omit<FakeGcp, 'project'>;
const APP: State = { vms: [{ name: 'app-01' }] };

const ask = async (db: Sql, minutes: number, fields: Record<string, unknown> = {}) => {
  const [row] = await db<{ id: string }[]>`
    insert into rescan_requests ${db({
      trigger_source: 'manual',
      resource_group: 'edge',
      cloud_project: project,
      requested_by_kind: 'system',
      requested_at: after(minutes),
      ...fields,
    })} returning id`;
  return row!.id;
};
interface Stored {
  status: string;
  reason: string | null;
  started_at: Date | null;
  completed_at: Date | null;
}
const requests = (db: Sql) => db<Stored[]>`
  select status, reason, started_at, completed_at from rescan_requests order by requested_at, id`;
/** Runs the consumer once and returns how many listings it started. */
async function rescan(db: Sql, minutes: number, state: State = APP, settings = env) {
  const fakes = [project, second].map((name) => ({
    name,
    fake: fakeGcp({ project: name, ...state }),
  }));
  let listings = 0;
  const route: typeof fetch = (input, init) => {
    const url = urlOf(input);
    if (url.pathname.endsWith('/aggregated/instances')) listings += 1;
    const owner = fakes.find(({ name }) => url.toString().includes(name)) ?? fakes[0]!;
    return owner.fake.fetch(input, init);
  };
  await runRescans(db, after(minutes), settings, route);
  return listings;
}
const collect = (db: Sql, minutes: number, state: State = APP) =>
  collectProviders(db, after(minutes), env, fakeGcp({ project, ...state }).fetch);
/** Registers the feeds and lists every project once, as the worker does when it starts. */
const started = (db: Sql) => collect(db, 0);

it('lists the project out of turn once for every request made before it', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    expect(await rescan(db, 9)).toBe(0);
    await ask(db, 10);
    await ask(db, 10, { trigger_source: 'registry_push', event_ref: 'push-1' });
    await ask(db, 10, { cloud_project: null, target_resource_uids: await uids(db) });
    expect(await rescan(db, 11)).toBe(1);
    expect(await requests(db)).toEqual(
      Array.from({ length: 3 }, () => ({
        status: 'completed',
        reason: null,
        started_at: after(11),
        completed_at: after(11),
      }))
    );
    expect(await rescan(db, 12)).toBe(0);
    expect(
      await db`select inventory_next_at, inventory_lease_id from provider_feeds
      where provider = 'gcp'`
    ).toEqual([{ inventory_next_at: after(71), inventory_lease_id: null }]);
    expect(
      await db`select outcome, args from audit_log where capability = 'inventory.rescan'`
    ).toEqual(
      Array.from({ length: 3 }, () => ({
        outcome: 'ok',
        args: { status: 'completed', projects: 1 },
      }))
    );
  }));
const uids = async (db: Sql) =>
  (await db<{ resource_uid: string }[]>`select resource_uid from cloud_resources limit 1`).map(
    (row) => row.resource_uid
  );

it('names the resources of a request that are not in the inventory', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    const known = await uids(db);
    await ask(db, 10, { cloud_project: null, target_resource_uids: [...known, 'app-99'] });
    await ask(db, 10, { target_resource_uids: [...known, 'app-98'] });
    expect(await rescan(db, 11)).toBe(1);
    const ended = await requests(db);
    expect(ended.map(({ status, reason }) => `${status}: ${reason}`).sort()).toEqual([
      'completed: Not in the inventory: app-98.',
      'completed: Not in the inventory: app-99.',
    ]);
  }));

it('takes the regular listing as the answer when that comes first', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    await ask(db, 60);
    await collect(db, 60);
    expect(await rescan(db, 61)).toBe(0);
    expect(await requests(db)).toMatchObject([
      { status: 'completed', started_at: null, completed_at: after(61) },
    ]);
  }));

it('does not take a listing that began before the request as its answer', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    await ask(db, 1);
    expect(await rescan(db, 2)).toBe(0);
    expect(await requests(db)).toMatchObject([{ status: 'queued' }]);
    expect(await rescan(db, 5)).toBe(1);
    expect(await requests(db)).toMatchObject([{ status: 'completed' }]);
  }));

it('waits while another worker lists the project, and starts again when that one died', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    await ask(db, 10);
    // The state a worker leaves behind when it dies in the middle of a listing.
    await db`update provider_feeds
      set inventory_lease_id = gen_random_uuid(), inventory_next_at = ${after(13)}`;
    await db`update rescan_requests set status = 'running', started_at = ${after(10)}`;
    expect(await rescan(db, 11)).toBe(0);
    expect(await requests(db)).toMatchObject([{ status: 'running' }]);
    expect(await rescan(db, 13)).toBe(1);
    expect(await requests(db)).toEqual([
      { status: 'completed', reason: null, started_at: after(10), completed_at: after(13) },
    ]);
  }));

it('is picked up again after a crash in the middle of a listing', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    await ask(db, 10);
    const stop = new AbortController();
    const dies: typeof fetch = () => {
      stop.abort();
      return Promise.reject(new Error('gone'));
    };
    await runRescans(db, after(10), env, dies, stop.signal);
    expect(await requests(db)).toMatchObject([{ status: 'running', completed_at: null }]);
    expect(await rescan(db, 12)).toBe(0);
    expect(await rescan(db, 14)).toBe(1);
    expect(await requests(db)).toMatchObject([{ status: 'completed' }]);
  }));

it('lists once when two workers see the same requests', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    for (let n = 0; n < 5; n += 1) await ask(db, 10);
    const url = new URL(testDatabaseUrl());
    url.pathname = `/${db.options.database}`;
    const other = createDb(url.toString());
    try {
      const listings = await Promise.all([rescan(db, 11), rescan(other, 11)]);
      expect(listings.sort()).toEqual([0, 1]);
    } finally {
      await other.end({ timeout: 5 });
    }
    await rescan(db, 12);
    expect((await requests(db)).map((row) => row.status)).toEqual(
      Array.from({ length: 5 }, () => 'completed')
    );
  }));

it('never lists a project before the provider said it may', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    await ask(db, 10);
    const limited: State = { ...APP, fail: { instances: 429 } };
    expect(await rescan(db, 10, limited)).toBeGreaterThan(0);
    expect(await requests(db)).toMatchObject([{ status: 'completed' }]);
    const [first] = await requests(db);
    expect(first?.reason).toMatch(/^Not everything was read in acme-prod-123: .*rate_limited/);
    expect(await db`select inventory_retry_at from provider_feeds where provider = 'gcp'`).toEqual([
      { inventory_retry_at: after(30) },
    ]);
    await ask(db, 16);
    expect(await rescan(db, 17)).toBe(0);
    // A changed setting makes every project due at once. It must not skip the wait either.
    await db`update provider_feeds set inventory_next_at = null`;
    await collect(db, 18);
    expect(await db`select inventory_listed_at from provider_feeds where provider = 'gcp'`).toEqual(
      [{ inventory_listed_at: after(10) }]
    );
    expect(await rescan(db, 30)).toBe(1);
    expect((await requests(db))[1]).toMatchObject({ status: 'completed', reason: null });
    expect(await db`select inventory_retry_at from provider_feeds where provider = 'gcp'`).toEqual([
      { inventory_retry_at: null },
    ]);
  }));

it('names the section that failed before the APIs that are turned off', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    await ask(db, 10);
    const off = Object.fromEntries(
      ['buckets', 'firewalls', 'clusters', 'repositories', 'run'].map((name) => [name, 'disabled'])
    );
    await rescan(db, 10, { ...APP, fail: { ...off, sql: 500 } });
    const [row] = await requests(db);
    expect(row?.status).toBe('completed');
    expect(row?.reason).toMatch(/^Not everything was read in acme-prod-123: cloud_sql \(/);
  }));

it('fails a request when nothing in the project could be read', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    await ask(db, 10);
    const fail = Object.fromEntries(
      [
        'buckets',
        'firewalls',
        'instances',
        'disks',
        'clusters',
        'repositories',
        'run',
        'sql',
        'iam',
      ].map((section) => [section, 403])
    );
    await rescan(db, 10, { fail });
    const [row] = await requests(db);
    expect(row).toMatchObject({ status: 'failed', completed_at: after(10) });
    expect(row?.reason).toMatch(/^Nothing could be read in acme-prod-123: /);
  }));

it('says why it fails a request it has no project or collector for', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    await db`insert into cloud_accounts (provider, account_key, display_name)
      values ('aws', '123456789012_us-east-1', 'Acme Cloud')`;
    await ask(db, 10, { cloud_project: 'acme-unknown' });
    await ask(db, 11, { cloud_project: '123456789012_us-east-1' });
    await ask(db, 12, { cloud_project: null, resource_group: 'nowhere' });
    await ask(db, 13, { cloud_project: null, target_resource_uids: ['//example.com/none'] });
    expect(await rescan(db, 14)).toBe(0);
    expect((await requests(db)).map(({ status, reason }) => [status, reason])).toEqual([
      ['failed', 'No Google Cloud collector is configured for acme-unknown.'],
      ['failed', 'No Google Cloud collector is configured for 123456789012_us-east-1.'],
      ['failed', 'No stored resource matches the request. Send cloud_project to name the project.'],
      ['failed', 'No stored resource matches the request. Send cloud_project to name the project.'],
    ]);
  }));

it('fails a request whose collector is turned off while it waits', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    await ask(db, 1);
    await rescan(db, 2);
    await rescan(db, 6, APP, { ...env, PANOPTES_PROVIDER_GCP_PROJECTS: `Edge=${second}` });
    expect(await requests(db)).toMatchObject([
      { status: 'failed', reason: 'The collector was turned off before it listed the project.' },
    ]);
  }));

it('gives up on a project that can not be listed, and says how long it waited', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    await ask(db, 10);
    await db`update provider_feeds set inventory_retry_at = ${after(3 * 24 * 60)}`;
    await rescan(db, 10 + 24 * 60 - 1);
    expect(await requests(db)).toMatchObject([{ status: 'queued' }]);
    await rescan(db, 10 + 24 * 60);
    expect(await requests(db)).toMatchObject([
      {
        status: 'failed',
        reason: 'No listing of acme-prod-123 ended within 24 hours of the request.',
      },
    ]);
    await ask(db, 2000, { status: 'running', started_at: after(2000) });
    await rescan(db, 2059);
    expect((await requests(db))[1]).toMatchObject({ status: 'running' });
    await rescan(db, 2060);
    expect((await requests(db))[1]).toMatchObject({
      status: 'failed',
      reason: 'No listing of acme-prod-123 ended within an hour of the first try.',
    });
  }));

it('lists every project a resource group spans, and ends when all of them were', () =>
  withRuntimeTestDb(async (db) => {
    const fakes = [project, second].map((name) =>
      fakeGcp({ project: name, vms: [{ name: 'app-01', labels: { 'resource-group': 'edge' } }] })
    );
    const route: typeof fetch = (input, init) =>
      fakes[urlOf(input).toString().includes(second) ? 1 : 0]!.fetch(input, init);
    await collectProviders(db, T0, both, route);
    await ask(db, 10, { cloud_project: null });
    await db`update provider_feeds set inventory_retry_at = ${after(20)} where label = 'Edge'`;
    await runRescans(db, after(10), both, route);
    expect(await requests(db)).toMatchObject([{ status: 'running', started_at: after(10) }]);
    await runRescans(db, after(20), both, route);
    expect(await requests(db)).toMatchObject([{ status: 'completed', completed_at: after(20) }]);
    expect(
      await db`select label, inventory_listed_at from provider_feeds where provider = 'gcp' order by label`
    ).toEqual([
      { label: 'Edge', inventory_listed_at: after(20) },
      { label: 'Prod', inventory_listed_at: after(10) },
    ]);
  }));

it('leaves requests queued while rescans are off, and answers them once they are on', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    await db`insert into inventory_settings
      (default_trust_level, trust_level_keys, owner_keys, environment_keys, resource_group_keys,
       environment_values, rescans_enabled)
      values ('tl1', '{}', '{}', '{}', '{}', '{}', false)`;
    await ask(db, 10);
    expect(await rescan(db, 11)).toBe(0);
    expect(await requests(db)).toMatchObject([{ status: 'queued' }]);
    await db`update inventory_settings set rescans_enabled = true`;
    expect(await rescan(db, 12)).toBe(1);
    expect(await requests(db)).toMatchObject([{ status: 'completed' }]);
  }));
