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

it('enqueues deduplicated event-driven rescans only when auto_rescan_on_events is enabled and never re-enqueues after completion', () =>
  withRuntimeTestDb(async (db) => {
    await started(db);
    const [feed] = await db<{ source: string }[]>`
      select source from provider_feeds where provider = 'gcp' limit 1`;
    await db`
      insert into events (source, ingest_key, at, actor_kind, action, outcome)
      values (${feed!.source}, 'gcp-evt-1', ${after(6)}, 'system', 'cloud_config_changed', 'success')`;

    // Default (auto_rescan_on_events = false): creates zero requests.
    expect(await rescan(db, 10)).toBe(0);
    expect(await requests(db)).toHaveLength(0);

    // Enable auto_rescan_on_events: queues & completes exactly one rescan for the event.
    await db`
      insert into inventory_settings
        (default_trust_level, trust_level_keys, owner_keys, environment_keys, resource_group_keys,
         environment_values, rescans_enabled, auto_rescan_on_events)
      values ('tl1', '{}', '{}', '{}', '{}', '{}', true, true)
      on conflict (singleton) do update set rescans_enabled = true, auto_rescan_on_events = true`;
    expect(await rescan(db, 12)).toBe(1);
    expect(await requests(db)).toMatchObject([{ status: 'completed' }]);
    const [row] = await db<{ trigger_source: string; event_ref: string | null }[]>`
      select trigger_source, event_ref from rescan_requests`;
    expect(row?.trigger_source).toBe('gcp_api_event');
    expect(row?.event_ref).toMatch(/^auto:gcp_api_event:/);

    // Subsequent tick sees the completed event_ref and does NOT re-enqueue.
    expect(await rescan(db, 20)).toBe(0);
    expect(await requests(db)).toHaveLength(1);

    // Even while gcp-evt-1 is still within the 1-hour lookback, a new production GitHub deploy
    // is NOT starved by the completed gcp_api_event trigger (and staging/netlify deploys do not fire).
    await db`
      insert into deployed_commits (repo_name, environment, commit_sha, provider, deployed_at)
      values
        ('acme/web', 'staging', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'github', ${after(21)}),
        ('acme/docs', 'production', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', 'netlify', ${after(21)})`;
    expect(await rescan(db, 22)).toBe(0);
    expect(await requests(db)).toHaveLength(1);

    await db`
      insert into deployed_commits (repo_name, environment, commit_sha, provider, deployed_at)
      values ('acme/api', 'production', 'cccccccccccccccccccccccccccccccccccccccc', 'github', ${after(23)})`;
    expect(await rescan(db, 25)).toBe(1);
    const allReqs1 = await db<{ trigger_source: string; status: string }[]>`
      select trigger_source, status from rescan_requests order by requested_at asc`;
    expect(allReqs1).toEqual([
      { trigger_source: 'gcp_api_event', status: 'completed' },
      { trigger_source: 'github_deployment', status: 'completed' },
    ]);

    // A newer critical CVE with a lexicographically LOWER ID than an older CVE, and a KEV promotion
    // of an older non-critical CVE, each trigger an unseen cve_drop rescan cleanly.
    const [acct] = await db<{ id: string }[]>`
      select id from cloud_accounts where provider = 'gcp' and account_key = ${project} limit 1`;
    const [pkg] = await db<{ id: string }[]>`
      insert into software_catalog (purl, ecosystem, package_name, version)
      values ('pkg:deb/debian/openssl@3.0.1', 'deb', 'openssl', '3.0.1')
      returning id`;
    await db`
      insert into software_cves (software_id, cloud_account_id, vuln_id, severity, first_seen_at, last_seen_at)
      values
        (${pkg!.id}::uuid, ${acct!.id}::uuid, 'CVE-2026-99999', 'critical', ${after(26)}, ${after(26)}),
        (${pkg!.id}::uuid, ${acct!.id}::uuid, 'CVE-2026-10001', 'critical', ${after(29)}, ${after(29)}),
        (${pkg!.id}::uuid, ${acct!.id}::uuid, 'CVE-2025-44444', 'medium', ${after(-120)}, ${after(-120)})`;
    expect(await rescan(db, 31)).toBe(1);
    const cveRows1 = await db<{ trigger_source: string; event_ref: string | null }[]>`
      select trigger_source, event_ref from rescan_requests
      where trigger_source = 'cve_drop' order by requested_at asc`;
    expect(cveRows1).toHaveLength(1);
    expect(cveRows1[0]?.event_ref).toContain('CVE-2026-10001');

    // Promoting older CVE-2025-44444 to CISA KEV within the lookback triggers a fresh cve_drop rescan.
    await db`
      insert into intel_signals (cve, kev, kev_added_at)
      values ('CVE-2025-44444', true, ${after(35)})`;
    expect(await rescan(db, 37)).toBe(1);
    const cveRows2 = await db<{ event_ref: string | null }[]>`
      select event_ref from rescan_requests
      where trigger_source = 'cve_drop' order by requested_at asc`;
    expect(cveRows2).toHaveLength(2);
    expect(cveRows2[1]?.event_ref).toContain('CVE-2025-44444');
  }));
