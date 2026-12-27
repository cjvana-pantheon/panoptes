import { randomBytes } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { type Actor, invoke } from '@panoptes/capabilities';
import type { StoredTicketingPolicy } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import {
  MODEL_KEY_ENCRYPTION_KEY_ENV,
  alertSinkSecretAad,
  sealOpaqueSecret,
} from '@panoptes/models';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  FAKE_EMAIL,
  FAKE_SITE,
  FAKE_TOKEN,
  FakeJira,
  PERSON,
  SYNC_ACCOUNT,
} from './notifications/jira-fake.js';
import { chooseTransition } from './ticketing-live.js';
import { type TicketingOptions, runTicketingCycle } from './ticketing.js';

const NOW = new Date('2026-12-05T12:00:00.000Z');
const HOUR = 3_600_000;
const at = (hours: number) => new Date(NOW.getTime() + hours * HOUR);
const CVE = 'CVE-2026-90001';
const SEVERITY = 'customfield_10001';
const KEV = 'customfield_10002';
const MAPPING = {
  severity_field_id: SEVERITY,
  severity_options: Object.fromEntries(
    ['critical', 'high', 'medium', 'low', 'info'].map((level) => [
      level,
      { value: level[0]!.toUpperCase() + level.slice(1) },
    ])
  ),
  kev_field_id: KEV,
  kev_options: { yes: { value: 'Yes' }, no: { value: 'No' } },
};

const masterKey = randomBytes(32);
let folder = '';
let env: Record<string, string> = {};
beforeAll(async () => {
  folder = await mkdtemp(join(tmpdir(), 'ticketing sync '));
  const keyFile = join(folder, 'master.key');
  await writeFile(keyFile, `${masterKey.toString('hex')}\n`, { mode: 0o600 });
  env = {
    [MODEL_KEY_ENCRYPTION_KEY_ENV]: keyFile,
    PANOPTES_PUBLIC_URL: 'https://panoptes.example.com',
  };
});
afterAll(() => rm(folder, { recursive: true, force: true }));

interface Host {
  id: string;
  accountId: string;
  software: string;
}

/** A host with one vulnerable package, listed in full at `NOW`. */
async function addHost(
  db: Sql,
  name: string,
  options: {
    vuln?: string;
    group?: string;
    severity?: string;
    purl?: string;
    claimedAt?: Date;
  } = {}
): Promise<Host> {
  const uid = `//compute.example.com/projects/acme-prod/instances/${name}`;
  const [account] = await db<{ id: string }[]>`
    insert into cloud_accounts
      (provider, account_key, display_name, last_status, last_scanned_at, collection_sections)
    values ('gcp', 'acme-cloud', 'Acme Cloud', 'ok', ${NOW},
            ${db.json({ instances: { status: 'ok', error: null, items: 1 } })})
    on conflict (provider, account_key) do update set display_name = excluded.display_name
    returning id`;
  const [resource] = await db<{ id: string }[]>`
    insert into cloud_resources
      (cloud_account_id, provider, resource_kind, resource_uid, name, exposure)
    values (${account!.id}, 'gcp', 'vm_instance', ${uid}, ${name}, 'private') returning id`;
  await db`
    insert into cloud_resource_metadata
      (cloud_resource_id, cloud_project, owner_team, resource_group, environment,
       software_snapshot_at, claims_at)
    values (${resource!.id}, 'acme-prod', 'platform', ${options.group ?? 'edge'}, 'production',
            ${NOW}, ${NOW})`;
  const software = await addPackage(db, resource!.id, options.purl ?? 'openssl@3.0.1');
  const host = { id: resource!.id, accountId: account!.id, software };
  await claim(db, host, options.vuln ?? CVE, options.severity ?? 'high', options.claimedAt);
  return host;
}

async function addPackage(db: Sql, resourceId: string, name: string): Promise<string> {
  const [software] = await db<{ id: string }[]>`
    insert into software_catalog (purl, ecosystem, package_name, version)
    values (${`pkg:deb/debian/${name}`}, 'fixture', ${name.split('@')[0]!}, ${name.split('@')[1]!})
    on conflict (purl) do update set last_seen_at = excluded.last_seen_at returning id`;
  await db`
    insert into cloud_resource_software
      (cloud_resource_id, software_id, source_layer, location_path, first_seen_at, claims)
    values (${resourceId}, ${software!.id}, 'os_package', '', ${at(-96)}, '[]')`;
  return software!.id;
}

const claim = (
  db: Sql,
  host: Pick<Host, 'software' | 'accountId'>,
  vuln: string,
  severity = 'high',
  seen = at(-96)
) => db`
  insert into software_cves
    (software_id, cloud_account_id, vuln_id, severity, fixed_version, first_seen_at, last_seen_at)
  values (${host.software}, ${host.accountId}, ${vuln}, ${severity}, '3.0.9', ${seen}, ${NOW})
  on conflict do nothing`;

/** A newer complete package list for a host. */
const relist = (db: Sql, host: Host, time: Date) => db`
  update cloud_resource_metadata set software_snapshot_at = ${time}, claims_at = ${time}
  where cloud_resource_id = ${host.id}`;
async function patch(db: Sql, host: Host, time: Date): Promise<void> {
  await db`update cloud_resource_software set removed_at = ${time} where cloud_resource_id = ${host.id}`;
  await relist(db, host, time);
}
async function comeBack(db: Sql, host: Host, time: Date): Promise<void> {
  await db`update cloud_resource_software set removed_at = null where cloud_resource_id = ${host.id}`;
  await relist(db, host, time);
}
const rate = async (db: Sql, host: Host, severity: string, until = at(24 * 90)) => {
  const [rating] = await db<{ id: string }[]>`
    insert into cve_exploitability_ratings
      (cve_id, rating, lower_only_target_severity, rationale, review_by, baseline_exposure,
       baseline_kev, created_at)
    values (${CVE}, 'p2_not_exploitable', ${severity}, 'The feature is off.', ${until},
            'private', 'unknown', ${NOW}) returning id`;
  await db`
    insert into cve_exploitability_rating_exposures (rating_id, cloud_resource_id, exposure)
    values (${rating!.id}, ${host.id}, 'private')`;
};

interface Desk {
  jira: FakeJira;
  admin: Actor;
  sinkId: string;
  policy: () => Promise<StoredTicketingPolicy>;
  change: (settings: object) => Promise<unknown>;
  /** Runs what is due at `hours` past NOW. */
  cycle: (hours: number, signal?: AbortSignal, on?: Sql) => Promise<void>;
  /** The same, for one policy that must be due. Returns its run. */
  run: (hours: number) => Promise<Run>;
  approve: (hours: number) => Promise<void>;
  link: (key?: string) => Promise<Record<string, unknown>>;
}
interface Run {
  id: string;
  mode: string;
  status: string;
  summary: string;
  next: Date | null;
  actions: { action: string; outcome: string; issue_key: string | null; note: string | null }[];
  [column: string]: unknown;
}

async function desk(
  db: Sql,
  settings: Record<string, unknown> = {},
  options: { live?: boolean } = {}
): Promise<Desk> {
  const [account] = await db<{ id: string }[]>`
    insert into accounts (email, display_name, role)
    values ('admin@example.com', 'Admin', 'admin') returning id`;
  const admin: Actor = { kind: 'account', id: account!.id, scopes: ['admin', 'read'] };
  const [sink] = await db<{ id: string }[]>`
    insert into alert_sinks (kind, name, target_config)
    values ('jira', 'Acme Jira',
            ${db.json({ site_url: FAKE_SITE, project_key: 'SEC', email: FAKE_EMAIL })})
    returning id`;
  const sealed = sealOpaqueSecret(alertSinkSecretAad(sink!.id), FAKE_TOKEN, masterKey);
  await db`
    insert into alert_sink_secrets
      (sink_id, key_version, iv, ciphertext, auth_tag, secret_masked, secret_fingerprint)
    values (${sink!.id}, ${sealed.keyVersion}, ${sealed.iv}, ${sealed.ciphertext},
            ${sealed.authTag}, ${sealed.secretMasked}, ${sealed.secretFingerprint})`;
  const jira = new FakeJira();
  const transport: TicketingOptions['transport'] = {
    fetcher: jira.fetcher,
    resolve: () => Promise.resolve(['93.184.216.34']),
    sleep: () => Promise.resolve(),
  };
  const call = (name: string, input: object, now = NOW) =>
    invoke({ db, actor: admin, now: () => now }, `ticketing.${name}`, input);
  const change = (changes: object) =>
    call('policy_upsert', { name: 'Northwind Ledger', ...changes });
  await change({
    project_key: 'SEC',
    alert_sink_id: sink!.id,
    enabled: true,
    field_mapping: MAPPING,
    allow_lower_only_writeback: true,
    ...settings,
  });
  const policy = async () => {
    const [row] = await db`select * from ticketing_sync_policies order by created_at, id limit 1`;
    return row as unknown as StoredTicketingPolicy;
  };
  const cycle = (hours: number, signal?: AbortSignal, on = db) =>
    runTicketingCycle(on, at(hours), signal, { env, transport });
  const run = async (hours: number): Promise<Run> => {
    const [before] = await db<{ count: number }[]>`
      select count(*)::int as count from ticketing_sync_runs`;
    await cycle(hours);
    const rows = await db`select * from ticketing_sync_runs order by started_at desc, id desc`;
    expect(rows).toHaveLength(before!.count + 1);
    const actions = await db`
      select action, outcome, issue_key, note from ticketing_sync_run_actions
      where run_id = ${rows[0]!.id as string} order by position`;
    return {
      ...rows[0],
      next: (await policy()).next_run_at,
      actions: [...actions],
    } as unknown as Run;
  };
  const approve = async (hours: number) => {
    const preview = await run(hours);
    expect(preview).toMatchObject({ mode: 'preview', field_check: 'ok' });
    await call(
      'policy_mode_set',
      { policy_id: (await policy()).id, mode: 'live', preview_run_id: preview.id },
      at(hours + 0.1)
    );
  };
  if (options.live !== false) await approve(0);
  return {
    jira,
    admin,
    sinkId: sink!.id,
    policy,
    change,
    cycle,
    run,
    approve,
    link: async (key = 'SEC-100') => {
      const [row] = await db`select * from ticketing_sync_links where external_issue_key = ${key}`;
      return row!;
    },
  };
}

const outcomes = ({ actions }: Run) => actions.map(({ action, outcome }) => `${action} ${outcome}`);
const itemStates = async (db: Sql) =>
  (
    await db<{ state: string; state_reason: string }[]>`
      select state, state_reason from ticketing_sync_items
      where superseded_at is null order by resource_name, vuln_id`
  ).map((item) => `${item.state}: ${item.state_reason}`);
/** Everything the sync stores about tickets, without the time it last looked. */
async function stored(db: Sql) {
  const links = await db<{ row: Record<string, unknown> }[]>`
    select to_jsonb(l) - 'last_synced_at' as row from ticketing_sync_links l order by id`;
  const items = await db<{ state: string; listed_at: Date | null }[]>`
    select * from ticketing_sync_items order by id`;
  return { links: links.map(({ row }) => row), items: [...items] };
}
/** Fails when two tickets stand for the same group, whoever made them. */
function expectNoDuplicates(jira: FakeJira): void {
  const markers = jira.issues.flatMap(({ fields }) =>
    (fields.labels as string[]).filter((label) => label.startsWith('panoptes-'))
  );
  expect(markers).toHaveLength(jira.issues.length);
  expect(new Set(markers).size).toBe(markers.length);
  for (const { attachments } of jira.issues) {
    expect(new Set(attachments.map(({ filename }) => filename)).size).toBe(attachments.length);
  }
}

describe('a policy that is not live', () => {
  it('does nothing while it is disabled', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'app-01');
      const { cycle, jira } = await desk(db, { enabled: false }, { live: false });
      await cycle(0);
      await cycle(24);
      expect(jira.requests).toEqual([]);
      expect(await db`select 1 from ticketing_sync_runs`).toHaveLength(0);
    }));

  it('shows in preview what live mode then does, and writes nothing', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'app-01');
      await addHost(db, 'db-01', { group: 'data' });
      const { run, approve, jira } = await desk(db, {}, { live: false });
      const preview = await run(0);
      expect(preview).toMatchObject({
        mode: 'preview',
        status: 'ok',
        field_check: 'ok',
        finding_count: 2,
        created_count: 2,
        plan_run_id: null,
      });
      expect(outcomes(preview)).toEqual(['create planned', 'create planned']);
      expect(preview.summary).toContain('A live run would create 2 tickets');
      expect(new Set(jira.requests.map(({ method }) => method))).toEqual(new Set(['GET']));
      expect(await stored(db)).toEqual({ links: [], items: [] });

      // An unchanged plan is stored once.
      const again = await run(2);
      expect(again).toMatchObject({ plan_run_id: preview.id, actions: [] });
      expect(again.plan_hash).toBe(preview.plan_hash);

      const planned = await db<{ group_label: string; detail: Record<string, unknown> }[]>`
        select group_label, detail from ticketing_sync_run_actions order by position`;
      await approve(4);
      expect(jira.writes).toEqual([]);
      const live = await run(5);
      expect(live).toMatchObject({ mode: 'live', status: 'ok', created_count: 2 });
      expect(jira.issues.map(({ fields }) => fields.summary)).toEqual(
        planned.map(({ group_label: label }) => label)
      );
      expect(jira.issues.map(({ key }) => jira.text(key))).toEqual(
        planned.map(({ detail }) => String(detail.description).replaceAll('\n', ''))
      );
      expect(jira.issues.map(({ fields }) => fields.labels)).toEqual(
        planned.map(({ detail }) => detail.labels)
      );
    }));

  it('counts what waits for a later run in a preview too', () =>
    withRuntimeTestDb(async (db) => {
      for (const group of ['a', 'b', 'c']) await addHost(db, `app-${group}`, { group });
      const { run } = await desk(db, { max_creates_per_run: 2 }, { live: false });
      const preview = await run(0);
      expect(preview).toMatchObject({ status: 'ok', created_count: 2, deferred_count: 1 });
      expect(preview.summary).toContain('A live run would create 2 tickets');
      expect(preview.summary).toContain('1 more ticket waits for later runs.');
    }));

  it('waits for Retry-After before checking a rate-limited preview again', () =>
    withRuntimeTestDb(async (db) => {
      const { run, cycle, jira } = await desk(db, { sync_interval_minutes: 15 }, { live: false });
      jira.fail(/createmeta/, { status: 429, headers: { 'Retry-After': '3600' } });
      const limited = await run(0);
      expect(limited).toMatchObject({ status: 'partial', field_check: 'not_checked' });
      expect(limited.next!.getTime()).toBeGreaterThanOrEqual(at(1).getTime());
      await cycle(0.75);
      expect(jira.requests).toHaveLength(1);
      // A shorter Retry-After must not increase the normal polling frequency.
      jira.fail(/createmeta/, { status: 429, headers: { 'Retry-After': '60' } });
      expect((await run(1.1)).next!.getTime()).toBeGreaterThanOrEqual(at(1.35).getTime());
      expect(await run(1.4)).toMatchObject({ status: 'ok', field_check: 'ok' });
      expect(jira.writes).toEqual([]);
    }));

  it('runs the other due policies before reporting an unexpected error', () =>
    withRuntimeTestDb(async (db) => {
      const { sinkId, jira } = await desk(db, {}, { live: false });
      // A null next_run_at puts Northwind Ledger first.
      await db`
        insert into ticketing_sync_policies (name, alert_sink_id, project_key, enabled, next_run_at)
        values ('Acme Cloud', ${sinkId}, 'SEC', true, ${NOW})`;
      const error = new Error('Synthetic retry failure');
      jira.fail(/createmeta/, { status: 429, headers: { 'Retry-After': '1' } });
      await expect(
        runTicketingCycle(db, NOW, undefined, {
          env,
          transport: {
            fetcher: jira.fetcher,
            resolve: () => Promise.resolve(['93.184.216.34']),
            sleep: () => Promise.reject(error),
          },
        })
      ).rejects.toBe(error);
      expect(
        await db`
        select p.name, p.lease_id, r.status from ticketing_sync_policies p
        left join ticketing_sync_runs r on r.policy_id = p.id order by p.name`
      ).toEqual([
        { name: 'Acme Cloud', lease_id: null, status: 'ok' },
        { name: 'Northwind Ledger', lease_id: null, status: 'error' },
      ]);
      expect(jira.writes).toEqual([]);
    }));

  it('counts two new tickets with the same label as two', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'web-1');
      const twin = await addHost(db, 'web-2');
      await db`update cloud_resources set name = 'web-1' where id = ${twin.id}`;
      await db`update cloud_resource_metadata set resource_group = null`;
      const { run } = await desk(db, {}, { live: false });
      const preview = await run(0);
      expect(preview).toMatchObject({ created_count: 2, updated_count: 0 });
      expect(preview.summary).toContain('A live run would create 2 tickets');
    }));

  it('goes back to preview when the site of its sink is not the approved one', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'app-01');
      const { run, jira, policy } = await desk(db);
      await db`
        update alert_sinks
        set target_config = target_config || '{"site_url":"https://other.atlassian.net"}'`;
      expect(await run(1)).toMatchObject({ mode: 'preview', created_count: 1 });
      expect(await policy()).toMatchObject({ mode: 'preview', approved_config_hash: null });
      expect(jira.writes).toEqual([]);
      expect(
        await db`select args->'demoted' as demoted from audit_log where capability = 'ticketing.sync'`
      ).toEqual([{ demoted: true }]);
    }));

  it('says why it could not check the fields, and what they lack', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'app-01');
      const { run, jira, sinkId } = await desk(db, {}, { live: false });
      jira.fields.find(({ fieldId }) => fieldId === SEVERITY)!.allowedValues!.splice(0, 1);
      jira.fields.push({
        fieldId: 'customfield_10009',
        name: 'Cost center',
        required: true,
        schema: { type: 'string' },
      });
      const lacking = await run(0);
      expect(lacking).toMatchObject({ status: 'partial', field_check: 'failed' });
      expect(lacking.field_problems).toEqual([
        `${SEVERITY} (severity) has no option named Critical for critical.`,
        'Jira requires Cost center (customfield_10009), which this policy does not always fill.',
      ]);
      jira.fail(/createmeta/, { status: 401 }, 9);
      expect(await run(2)).toMatchObject({ status: 'partial', field_check: 'not_checked' });
      await db`update alert_sinks set target_config = '{"deleted":true}' where id = ${sinkId}`;
      const gone = await run(4);
      expect(gone).toMatchObject({ field_check: 'not_checked', finding_count: 1 });
      expect(gone.summary).toContain('its sink was deleted');
    }));
});

describe('running twice', () => {
  it('changes nothing the second time, in Jira or in the desk', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      await addHost(db, 'app-02');
      await addHost(db, 'db-01', { group: 'data', severity: 'critical', purl: 'zlib@1.2.0' });
      const { run, jira } = await desk(db);
      const first = await run(1);
      expect(first).toMatchObject({ status: 'ok', created_count: 2, tracked_count: 0 });
      expect(jira.issues.map(({ fields }) => fields[SEVERITY])).toEqual([
        { id: '201', value: 'Critical' },
        { id: '202', value: 'High' },
      ]);
      expect(jira.issues.map(({ attachments }) => attachments.length)).toEqual([1, 1]);
      const before = await stored(db);
      const writes = jira.writes.length;
      // Lists came in again with the same content.
      await relist(db, host, at(1.5));
      const second = await run(3);
      expect(second).toMatchObject({ status: 'ok', tracked_count: 3, actions: [] });
      const third = await run(5);
      expect(third).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.writes).toHaveLength(writes);
      const after = await stored(db);
      expect(after.links).toEqual(before.links);
      expect(after.items.map(({ state, listed_at: listed }) => [state, listed])).toEqual(
        before.items.map(({ state, listed_at: listed }) => [state, listed])
      );
      expect(await db`select 1 from audit_log where capability = 'ticketing.sync'`).toHaveLength(1);
    }));

  it('lets one of two workers have a policy at a time', () =>
    withRuntimeTestDb(async (db) => {
      for (const group of ['a', 'b', 'c']) await addHost(db, `app-${group}`, { group });
      const { cycle, jira } = await desk(db);
      await Promise.all([1, 2, 3, 4].map(() => cycle(1)));
      expect(jira.issues).toHaveLength(3);
      expectNoDuplicates(jira);
      expect(await db`select 1 from ticketing_sync_runs where mode = 'live'`).toHaveLength(1);
    }));

  it('creates no more than the cap in one run, worst first, and the rest later', () =>
    withRuntimeTestDb(async (db) => {
      for (const group of ['a', 'b']) await addHost(db, `app-${group}`, { group });
      await addHost(db, 'db-01', { group: 'data', severity: 'critical', purl: 'zlib@1.2.0' });
      const { run, jira } = await desk(db, { max_creates_per_run: 2 });
      expect(await run(1)).toMatchObject({
        status: 'partial',
        created_count: 2,
        deferred_count: 1,
      });
      expect((jira.issues[0]!.fields[SEVERITY] as { value: string }).value).toBe('Critical');
      expect(await run(3)).toMatchObject({ status: 'ok', created_count: 1, deferred_count: 0 });
      expect(jira.issues).toHaveLength(3);
      expectNoDuplicates(jira);
    }));

  it.each([
    ['is rate limited', { status: 429, headers: { 'Retry-After': '600' } }, 1],
    ['cannot be reached', 'dropped' as const, 3],
  ])('still creates the most urgent ticket first after Jira %s', (_when, fault, times) =>
    withRuntimeTestDb(async (db) => {
      for (const group of ['a', 'b']) await addHost(db, `app-${group}`, { group });
      await addHost(db, 'db-01', { group: 'data', severity: 'critical', purl: 'zlib@1.2.0' });
      const { run, jira } = await desk(db, { max_creates_per_run: 1 });
      jira.fail(/^POST \/issue$/, fault, times);
      expect(await run(1)).toMatchObject({ created_count: 0 });
      expect(await run(3)).toMatchObject({ created_count: 1 });
      expect((jira.issues[0]!.fields[SEVERITY] as { value: string }).value).toBe('Critical');
    })
  );
});

describe('a create whose answer was lost', () => {
  it('is found by its marker once Jira lists it, and never sent twice', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'app-01');
      await addHost(db, 'db-01', { group: 'data' });
      const { run, jira, link } = await desk(db);
      jira.indexing = false;
      jira.fail(/^POST \/issue$/, 'lost');
      const lost = await run(1);
      expect(outcomes(lost)).toEqual(['create unknown', 'create deferred']);
      expect(lost).toMatchObject({ status: 'partial', unresolved_create_count: 1 });
      expect(jira.issues).toHaveLength(1);

      // Search does not show it yet. The other ticket is created, and this one is not.
      const waiting = await run(3);
      expect(outcomes(waiting)).toEqual(['attention blocked', 'create done', 'attach done']);
      expect(waiting.unresolved_create_count).toBe(1);
      expect(jira.issues).toHaveLength(2);

      jira.index();
      const found = await run(5);
      expect(outcomes(found)).toContain('adopt done');
      expect(found).toMatchObject({ status: 'ok', created_count: 0, unresolved_create_count: 0 });
      expect(await link('SEC-100')).toMatchObject({ state: 'open', synced_severity: 'high' });
      expect(await run(7)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issues).toHaveLength(2);
      expectNoDuplicates(jira);
    }));

  it('waits for an administrator when Jira never shows one, and creates it once after a no', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'app-01');
      const { run, jira, admin } = await desk(db);
      jira.fail(/^POST \/issue$/, { status: 502 });
      await run(1);
      for (const hours of [3, 5, 24 * 20]) {
        expect(outcomes(await run(hours))).toEqual(['attention blocked']);
      }
      expect(jira.issues).toHaveLength(0);
      const [link] = await db<{ id: string }[]>`select id from ticketing_sync_links`;
      const resolve = (issue_key: string | null, hours: number) =>
        invoke({ db, actor: admin, now: () => at(hours) }, 'ticketing.link_resolve', {
          link_id: link!.id,
          issue_key,
        });

      // A key whose ticket has no marker is not taken on trust.
      const { key } = jira.add({ fields: { labels: ['panoptes'], summary: 'Other' } });
      await resolve(key, 24 * 20 + 1);
      const refused = await run(24 * 20 + 2);
      expect(refused.actions[0]!.note).toContain(`${key} does not have the label panoptes-`);
      expect(jira.writes).toHaveLength(1);

      await resolve(null, 24 * 20 + 3);
      expect(outcomes(await run(24 * 20 + 4))).toEqual(['create done', 'attach done']);
      expect(jira.issues).toHaveLength(2);
      expect(await run(24 * 20 + 6)).toMatchObject({ actions: [] });
      expect(jira.issues).toHaveLength(2);
    }));

  it('uses the ticket this account made when a person cloned it', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'app-01');
      const { run, jira, link } = await desk(db);
      jira.fail(/^POST \/issue$/, 'lost');
      await run(1);
      jira.add({ fields: { ...jira.issue('SEC-100').fields } });
      await run(3);
      expect(await link('SEC-100')).toMatchObject({ state: 'open' });

      const [first] = await db<{ id: string }[]>`select id from ticketing_sync_links`;
      await db`
        update ticketing_sync_links
        set state = 'create_unknown', external_issue_key = null, external_issue_id = null
        where id = ${first!.id}`;
      jira.add({ creator: SYNC_ACCOUNT, fields: { ...jira.issue('SEC-100').fields } });
      const unsure = await run(5);
      expect(unsure.actions[0]).toMatchObject({ action: 'attention', outcome: 'blocked' });
      expect(unsure.actions[0]!.note).toContain('More than one ticket has the label');
    }));

  it('finds its tickets again after a restore from a backup that had none of them', () =>
    withRuntimeTestDb(async (db, owner) => {
      await addHost(db, 'app-01');
      await addHost(db, 'db-01', { group: 'data' });
      const { run, jira } = await desk(db);
      await run(1);
      jira.move('SEC-101', 'Rejected');
      await owner`delete from ticketing_sync_links`;
      const after = await run(3);
      expect(outcomes(after)).toEqual(['adopt done', 'adopt done']);
      expect(jira.issues).toHaveLength(2);
      const states = await db`
        select external_issue_key as key, state from ticketing_sync_links order by 1`;
      expect([...states]).toEqual([
        { key: 'SEC-100', state: 'open' },
        { key: 'SEC-101', state: 'closed_manual' },
      ]);
      await run(5);
      expect(await run(7)).toMatchObject({ status: 'ok', actions: [] });
      expectNoDuplicates(jira);
    }));
});

describe('a desk restored from a backup', () => {
  /** Keeps the tickets as they are now. What it returns puts them back as scripts/restore.mjs does. */
  const backUp = async (owner: Sql) => {
    await owner`create table kept_links as select * from ticketing_sync_links`;
    await owner`create table kept_items as select * from ticketing_sync_items`;
    return async () => {
      await owner`delete from ticketing_sync_links`;
      await owner`insert into ticketing_sync_links select * from kept_links`;
      await owner`insert into ticketing_sync_items select * from kept_items`;
      await owner`update ticketing_sync_links set last_synced_at = null`;
      await owner`
        update ticketing_sync_policies set mode = 'preview', approved_config_hash = null,
          approved_by = null, approved_at = null, next_run_at = null`;
    };
  };

  it('knows a ticket it closed after the backup, and opens it again', () =>
    withRuntimeTestDb(async (db, owner) => {
      const host = await addHost(db, 'app-01');
      const { run, approve, jira, link } = await desk(db);
      await run(1);
      const restore = await backUp(owner);
      await patch(db, host, at(2));
      expect(await run(3)).toMatchObject({ closed_count: 1 });
      await restore();
      await comeBack(db, host, at(4));
      await approve(5);
      expect(await run(6)).toMatchObject({ reopened_count: 1, created_count: 0 });
      expect(jira.issue('SEC-100').status).toBe('To Do');
      expect(await link()).toMatchObject({ state: 'open' });
      expect(await run(8)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issues).toHaveLength(1);
    }));

  it('takes back the second ticket of a finding that came back after the backup', () =>
    withRuntimeTestDb(async (db, owner) => {
      const host = await addHost(db, 'app-01');
      const { run, approve, jira } = await desk(db);
      await run(1);
      const restore = await backUp(owner);
      await patch(db, host, at(2));
      await run(3);
      const late = 24 * 10;
      await comeBack(db, host, at(late));
      expect(await run(late + 1)).toMatchObject({ created_count: 1 });
      await restore();
      await approve(late + 2);
      const found = await run(late + 3);
      expect(outcomes(found)).toContain('adopt done');
      expect(found).toMatchObject({ created_count: 0, reopened_count: 0 });
      await patch(db, host, at(late + 4));
      expect(await run(late + 5)).toMatchObject({ closed_count: 1 });
      expect(jira.issues.map(({ status }) => status)).toEqual(['Done', 'Done']);
      expectNoDuplicates(jira);
    }));

  it('leaves a ticket closed that a person closed after the backup', () =>
    withRuntimeTestDb(async (db, owner) => {
      await addHost(db, 'app-01');
      const { run, approve, jira, link } = await desk(db);
      await run(1);
      const restore = await backUp(owner);
      jira.move('SEC-100', 'Rejected');
      await run(3);
      await restore();
      await approve(4);
      expect(await run(5)).toMatchObject({ status: 'ok', actions: [] });
      expect(await link()).toMatchObject({ state: 'closed_manual' });
      expect(jira.issue('SEC-100').status).toBe('Rejected');
    }));

  it('takes the day of its last close from Jira, so the ticket that followed it is found', () =>
    withRuntimeTestDb(async (db, owner) => {
      const host = await addHost(db, 'app-01');
      const { run, approve, jira } = await desk(db);
      const runAt = (hours: number) => {
        jira.now = at(hours);
        return run(hours);
      };
      await runAt(1);
      await patch(db, host, at(2));
      await runAt(3);
      const restore = await backUp(owner);
      await comeBack(db, host, at(48));
      await runAt(49);
      await patch(db, host, at(96));
      await runAt(97);
      const late = 24 * 20;
      await comeBack(db, host, at(late));
      expect(await runAt(late + 1)).toMatchObject({ created_count: 1 });
      await restore();
      await approve(late + 2);
      expect(await runAt(late + 3)).toMatchObject({ created_count: 0, reopened_count: 0 });
      await runAt(late + 5);
      expect(await runAt(late + 7)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issues.map(({ status }) => status)).toEqual(['Done', 'To Do']);
      expectNoDuplicates(jira);
    }));

  it.each([
    ['is worked on', 'In Progress', 'open'],
    ['was rejected', 'Rejected', 'closed_manual'],
  ])('knows that it opened a ticket again after the backup, which now %s', (_what, status, state) =>
    withRuntimeTestDb(async (db, owner) => {
      const host = await addHost(db, 'app-01');
      const { run, approve, jira, link } = await desk(db);
      const runAt = (hours: number) => {
        jira.now = at(hours);
        return run(hours);
      };
      await runAt(1);
      await patch(db, host, at(2));
      await runAt(3);
      const restore = await backUp(owner);
      await comeBack(db, host, at(48));
      expect(await runAt(49)).toMatchObject({ reopened_count: 1 });
      jira.move('SEC-100', status);
      await runAt(51);
      await restore();
      const late = 24 * 20;
      await approve(late);
      await runAt(late + 1);
      expect(await link()).toMatchObject({ state });
      expect(jira.issue('SEC-100').status).toBe(status);
    })
  );

  it('keeps a ticket it closed as its own when a person moved it to another closed status', () =>
    withRuntimeTestDb(async (db, owner) => {
      const host = await addHost(db, 'app-01');
      const { run, approve, jira, link } = await desk(db);
      const runAt = (hours: number) => {
        jira.now = at(hours);
        return run(hours);
      };
      await runAt(1);
      await patch(db, host, at(2));
      await runAt(3);
      const { closed_at } = await link();
      const restore = await backUp(owner);
      jira.now = at(30);
      jira.move('SEC-100', 'Rejected');
      await restore();
      await approve(31);
      expect(await runAt(32)).toMatchObject({ status: 'ok', actions: [] });
      expect(await link()).toMatchObject({ state: 'closed_by_automation', closed_at });
    }));

  it('opens a new ticket when the one it had closed was deleted', () =>
    withRuntimeTestDb(async (db, owner) => {
      const host = await addHost(db, 'app-01');
      const { run, approve, jira, link } = await desk(db);
      await run(1);
      await patch(db, host, at(2));
      await run(3);
      const restore = await backUp(owner);
      jira.hide('SEC-100');
      await restore();
      await approve(4);
      expect(await run(5)).toMatchObject({ status: 'ok', actions: [] });
      expect(await link()).toMatchObject({ state: 'closed_by_automation' });
      await comeBack(db, host, at(24 * 20));
      expect(await run(24 * 20 + 1)).toMatchObject({ status: 'ok', created_count: 1 });
    }));

  it.each([
    [
      'a person shortened its text',
      (jira: FakeJira) => {
        const content = [{ type: 'paragraph', content: [{ type: 'text', text: 'Accepted.' }] }];
        jira.edit('SEC-100', 'description', { type: 'doc', version: 1, content });
      },
      1,
    ],
    ['its text had no room for every finding', () => undefined, 300],
  ])('leaves accepted findings on the ticket it finds when %s', (_when, change, findings) =>
    withRuntimeTestDb(async (db, owner) => {
      const host = await addHost(db, 'app-01');
      for (let index = 1; index < findings; index += 1) {
        await claim(db, host, `CVE-2026-9${1_000 + index}`);
      }
      const { run, jira } = await desk(db);
      await run(1);
      change(jira);
      jira.move('SEC-100', 'Rejected');
      await run(3);
      await owner`delete from ticketing_sync_links`;
      expect(outcomes(await run(5))).toEqual(['adopt done']);
      expect(await run(7)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issues).toHaveLength(1);
    })
  );

  it('gives a finding its own ticket when the closed one it finds never listed it', () =>
    withRuntimeTestDb(async (db, owner) => {
      await addHost(db, 'app-01');
      const { run, jira } = await desk(db, { grouping_mode: 'per_owner_remediation_unit' });
      await run(1);
      jira.move('SEC-100', 'Rejected');
      await run(3);
      await owner`delete from ticketing_sync_links`;
      await addHost(db, 'app-02');
      expect(outcomes(await run(5))).toEqual(['adopt done']);
      expect(await run(7)).toMatchObject({ status: 'ok', created_count: 1 });
      expect(jira.text('SEC-101')).toContain('app-02');
      expect(jira.text('SEC-101')).not.toContain('app-01');
      expect(await run(9)).toMatchObject({ status: 'ok', actions: [] });
      expectNoDuplicates(jira);
    }));
});

describe('a sink that changes under its tickets', () => {
  it('takes a move by its own account for a person who shares it, also after an approval', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      await addHost(db, 'db-01', { group: 'data' });
      const { run, change, approve, jira } = await desk(db);
      await run(1);
      await patch(db, host, at(2));
      jira.now = at(3);
      expect(await run(3)).toMatchObject({ closed_count: 1 });
      await change({ min_severity: 'low' });
      jira.now = at(4);
      jira.move('SEC-100', 'Rejected', SYNC_ACCOUNT);
      jira.move('SEC-101', 'In Progress', SYNC_ACCOUNT);
      await approve(5);
      expect(await run(6)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issues.map(({ status }) => status)).toEqual(['Rejected', 'In Progress']);
    }));

  it('goes on with the real ticket after a while on a copy of the site', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, approve, jira, link } = await desk(db);
      await run(1);
      const answer = jira.issue('SEC-100');
      const pointTo = (site_url: string) =>
        db`update alert_sinks set target_config = target_config || ${db.json({ site_url })}`;
      await pointTo('https://acme-sandbox-101.atlassian.net');
      jira.issues[0] = structuredClone(answer);
      await approve(3);
      await patch(db, host, at(4));
      expect(await run(5)).toMatchObject({ closed_count: 1 });
      await pointTo(FAKE_SITE);
      jira.issues[0] = answer;
      await approve(7);
      expect(await run(8)).toMatchObject({ closed_count: 1 });
      expect(answer.status).toBe('Done');
      expect(await link()).toMatchObject({ state: 'closed_by_automation', site_url: FAKE_SITE });
      expect(await run(10)).toMatchObject({ status: 'ok', actions: [] });
    }));

  it('needs a new approval for another login, and still knows what the old one did', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const other = await addHost(db, 'db-01', {
        group: 'data',
        vuln: 'CVE-2026-90007',
        purl: 'zlib@1.2.1',
      });
      const { run, approve, jira, link } = await desk(db);
      await run(1);
      await patch(db, other, at(2));
      expect(await run(3)).toMatchObject({ closed_count: 1 });
      const email = 'next@example.com';
      await db`update alert_sinks set target_config = target_config || ${db.json({ email })}`;
      Object.assign(jira, { email, account: 'account-next' });
      expect(await run(5)).toMatchObject({ mode: 'preview' });
      await approve(7);
      await rate(db, host, 'low');
      await comeBack(db, other, at(8));
      const result = await run(9);
      expect(result).toMatchObject({ status: 'ok', reopened_count: 1 });
      expect(outcomes(result)).toContain('set_severity done');
      expect(await link('SEC-101')).toMatchObject({
        synced_severity: 'low',
        manual_override_fields: [],
      });

      // What the old account does from now on is the person whose account it is.
      const edited = { type: 'doc', version: 1, content: [] };
      jira.now = at(30);
      jira.edit('SEC-100', 'description', edited, SYNC_ACCOUNT);
      await claim(db, other, 'CVE-2026-90008');
      expect(outcomes(await run(31))).toEqual(['comment done', 'attach done']);
      expect(jira.issue('SEC-100').fields.description).toBe(edited);
      expectNoDuplicates(jira);
    }));

  it('follows its tickets to a renamed site, and only the ones that have their label there', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      await addHost(db, 'db-01', { group: 'data' });
      const { run, approve, jira, link } = await desk(db);
      await run(1);
      const site_url = 'https://northwind.atlassian.net';
      await db`update alert_sinks set target_config = target_config || ${db.json({ site_url })}`;
      jira.issue('SEC-100').fields.labels = ['panoptes'];
      await approve(3);
      expect(outcomes(await run(5))).toEqual(['attention blocked']);
      expect(await link('SEC-101')).toMatchObject({ site_url, state: 'open' });
      expect(await link('SEC-100')).toMatchObject({ site_url: FAKE_SITE });
      await patch(db, host, at(6));
      expect(await run(7)).toMatchObject({ closed_count: 1, created_count: 0 });
      expect(jira.issues.map(({ status }) => status)).toEqual(['To Do', 'Done']);
    }));
});

describe('severity and known-exploited fields', () => {
  it('lowers a ticket once and keeps its finding, then never raises it again', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira, link } = await desk(db);
      await run(1);
      await rate(db, host, 'low', at(6));
      const lowered = await run(3);
      expect(outcomes(lowered)).toContain('set_severity done');
      expect(jira.issue('SEC-100').fields[SEVERITY]).toMatchObject({ value: 'Low' });
      expect(await link()).toMatchObject({ state: 'open', synced_severity: 'low' });
      expect(await itemStates(db)).toEqual(['filtered_by_policy: not_exploitable']);
      expect(await run(5)).toMatchObject({ actions: [] });

      // The rating has run out, so the finding is high again. The ticket is not raised, and every run
      // says so until a person answers.
      for (const hours of [7, 9]) {
        const asked = await run(hours);
        expect(outcomes(asked)).toContain('attention blocked');
        expect(outcomes(asked)).not.toContain('set_severity done');
        expect((await link()).last_error).toContain('a high finding on it, and Jira shows low');
        expect(jira.issue('SEC-100').fields[SEVERITY]).toMatchObject({ value: 'Low' });
      }
      expect(await itemStates(db)).toEqual(['open: affected']);
      jira.edit('SEC-100', SEVERITY, { id: '203', value: 'Medium' });
      expect(await run(11)).toMatchObject({ status: 'ok', actions: [] });
      expect(await link()).toMatchObject({ manual_override_fields: [SEVERITY], last_error: null });
      expect(await run(13)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issues).toHaveLength(1);
    }));

  it('asks for a person when a finding got worse, until Jira shows it', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'app-01', { severity: 'medium' });
      const { run, jira } = await desk(db);
      await run(1);
      await db`update software_cves set severity = 'critical'`;
      const worse = await run(3);
      expect(worse).toMatchObject({ status: 'partial', created_count: 0 });
      expect(outcomes(worse)).toContain('attention blocked');
      expect(jira.text('SEC-100')).toContain('(Medium, now Critical)');
      expect(jira.issue('SEC-100').fields[SEVERITY]).toMatchObject({ value: 'Medium' });
      jira.edit('SEC-100', SEVERITY, { id: '201', value: 'Critical' });
      expect(await run(5)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issues).toHaveLength(1);
    }));

  it('does not lower a ticket because the scanner changed its mind', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'app-01');
      const { run, jira } = await desk(db);
      await run(1);
      await db`update software_cves set severity = 'low'`;
      expect(outcomes(await run(3))).toEqual(['update_description done']);
      expect(jira.issue('SEC-100').fields[SEVERITY]).toMatchObject({ value: 'High' });
      expect(await run(5)).toMatchObject({ status: 'ok', actions: [] });
    }));

  it('stops at a severity it does not know, and at one a person set', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const other = await addHost(db, 'db-01', { group: 'data' });
      const { run, jira, link } = await desk(db);
      await run(1);
      jira.edit('SEC-100', SEVERITY, { id: '206', value: 'Accepted' });
      jira.edit('SEC-101', SEVERITY, { id: '201', value: 'Critical' });
      await rate(db, host, 'low');
      await db`
        insert into cve_exploitability_rating_exposures (rating_id, cloud_resource_id, exposure)
        select id, ${other.id}, 'private' from cve_exploitability_ratings`;
      const result = await run(3);
      expect(jira.issue('SEC-100').fields[SEVERITY]).toMatchObject({ value: 'Accepted' });
      expect(jira.issue('SEC-101').fields[SEVERITY]).toMatchObject({ value: 'Critical' });
      expect(result.status).toBe('partial');
      expect(await link('SEC-100')).toMatchObject({
        synced_severity: null,
        last_error:
          'The severity in Jira is Accepted, which no level is mapped to, so it is left alone.',
      });
      expect(await link('SEC-101')).toMatchObject({ manual_override_fields: [SEVERITY] });
      const later = await run(5);
      expect(outcomes(later)).not.toContain('set_severity done');
      expect(jira.issue('SEC-101').fields[SEVERITY]).toMatchObject({ value: 'Critical' });
    }));

  it('stops when the value turns unknown between the plan and the write', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira } = await desk(db);
      await run(1);
      await rate(db, host, 'low');
      jira.onRequest = ({ method, path }) => {
        if (method === 'GET' && path === '/issue/10100') {
          jira.issue('SEC-100').fields[SEVERITY] = { id: '299', value: 'Urgent' };
        }
      };
      const result = await run(3);
      expect(outcomes(result)).toContain('set_severity blocked');
      expect(jira.issue('SEC-100').fields[SEVERITY]).toMatchObject({ value: 'Urgent' });
    }));

  it('never raises a severity that dropped between the plan and the write', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira } = await desk(db);
      await run(1);
      await rate(db, host, 'medium');
      // Not in the changelog, so only the live value can stop the write.
      jira.onRequest = ({ method, path }) => {
        if (method === 'GET' && path === '/issue/10100') {
          jira.issue('SEC-100').fields[SEVERITY] = { id: '204', value: 'Low' };
          jira.onRequest = undefined;
        }
      };
      const result = await run(3);
      expect(outcomes(result)).not.toContain('set_severity done');
      expect(jira.issue('SEC-100').fields[SEVERITY]).toMatchObject({ value: 'Low' });
    }));

  it('sets known exploited from No to Yes, unless a person answered it', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'app-01');
      await addHost(db, 'db-01', { group: 'data' });
      const catalog = (kev: boolean, vuln: string, hours: number) => db`
        insert into intel_signals (cve, kev, updated_at) values (${vuln}, ${kev}, ${at(hours)})
        on conflict (cve) do update set kev = excluded.kev, updated_at = excluded.updated_at`;
      await catalog(true, 'CVE-2026-99999', 0);
      const { run, jira, link } = await desk(db);
      await run(1);
      expect(jira.issue('SEC-100').fields[KEV]).toMatchObject({ value: 'No' });
      jira.edit('SEC-101', KEV, { id: '302', value: 'No' });
      await catalog(true, CVE, 2);
      const raised = await run(3);
      expect(outcomes(raised)).toContain('set_kev done');
      expect(jira.issue('SEC-100').fields[KEV]).toMatchObject({ value: 'Yes' });
      expect(jira.issue('SEC-101').fields[KEV]).toMatchObject({ value: 'No' });
      expect(await link('SEC-101')).toMatchObject({ manual_override_fields: [KEV] });
      expect(await run(5)).toMatchObject({ status: 'ok', actions: [] });
    }));

  it('never writes assignee, priority or status as a field', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      await db`insert into intel_signals (cve, kev, updated_at)
        values ('CVE-2026-99999', true, ${NOW})`;
      const { run, jira } = await desk(db);
      await run(1);
      await rate(db, host, 'low');
      await run(3);
      await patch(db, host, at(4));
      await run(5);
      const written = jira.requests.flatMap(({ body: { fields } }) =>
        typeof fields === 'object' && !Array.isArray(fields) ? Object.keys(fields!) : []
      );
      expect(new Set(written)).toEqual(
        new Set(['project', 'issuetype', 'summary', 'description', 'labels', SEVERITY, KEV])
      );
    }));
});

describe('closing and opening again', () => {
  it('knows a finding that was fixed and came back, also when a filter hid it at first', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira } = await desk(db);
      await run(1);
      jira.move('SEC-100', 'Rejected');
      await run(3);
      await patch(db, host, at(4));
      await run(5);
      await db`update software_cves set severity = 'low'`;
      await comeBack(db, host, at(6));
      expect(await run(7)).toMatchObject({ created_count: 0 });
      expect(await itemStates(db)).toEqual(['filtered_by_policy: below_min_severity']);
      await db`update software_cves set severity = 'high'`;
      expect(await run(9)).toMatchObject({ created_count: 1 });
      expect(await run(11)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issue('SEC-100').status).toBe('Rejected');
      expectNoDuplicates(jira);
    }));

  it('closes on proof, with a comment after the move, and opens it again in the window', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira, link } = await desk(db);
      await run(1);
      await patch(db, host, at(2));
      const closed = await run(3);
      expect(closed).toMatchObject({ status: 'ok', closed_count: 1 });
      expect(jira.issue('SEC-100').status).toBe('Done');
      expect(await link()).toMatchObject({ state: 'closed_by_automation', pending_action: null });
      const moves = jira.writes.filter((write) => /transitions|comment/.test(write));
      expect(moves).toEqual(['POST /issue/10100/transitions', 'POST /issue/10100/comment']);
      expect(await run(5)).toMatchObject({ actions: [] });

      await comeBack(db, host, at(6));
      const opened = await run(7);
      expect(opened).toMatchObject({ status: 'ok', reopened_count: 1, created_count: 0 });
      expect(jira.issue('SEC-100').status).toBe('To Do');
      expect(await itemStates(db)).toEqual(['open: affected']);
      expect(await run(9)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issues).toHaveLength(1);

      // Past the window it is a new ticket, on another part.
      await patch(db, host, at(10));
      await run(11);
      await comeBack(db, host, at(24 * 10));
      const late = await run(24 * 10 + 1);
      expect(late).toMatchObject({ created_count: 1, reopened_count: 0 });
      expect(jira.issue('SEC-100').status).toBe('Done');
      expect(await run(24 * 10 + 3)).toMatchObject({ status: 'ok', actions: [] });
      expectNoDuplicates(jira);
    }));

  it('never closes because of data that is missing, withdrawn, partial or filtered', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira, change, approve } = await desk(db);
      await run(1);
      const stays = async (hours: number, state: string) => {
        const result = await run(hours);
        expect(result, state).toMatchObject({ closed_count: 0, created_count: 0 });
        expect(await itemStates(db)).toEqual([state]);
        expect(jira.issue('SEC-100').status).toBe('To Do');
        expect(jira.issues).toHaveLength(1);
      };
      // Silent for a month.
      await stays(24 * 30, 'open: affected');
      // Gone from a list that was cut short, so no complete one is newer.
      await db`update cloud_resource_software set removed_at = ${at(24 * 30 + 1)}`;
      await stays(24 * 30 + 2, 'open: not_confirmed');
      await db`update cloud_resource_metadata set software_snapshot_at = null`;
      await stays(24 * 30 + 4, 'open: not_confirmed');
      await db`update cloud_resource_software set removed_at = null`;
      await relist(db, host, at(24 * 30 + 5));
      // The scanner takes its claim back for the version that is still installed.
      await db`update software_cves set withdrawn_at = ${at(24 * 30 + 5)}`;
      await stays(24 * 30 + 6, 'withdrawn_claim: claim_withdrawn');
      await db`update software_cves set withdrawn_at = null`;
      // A filter now leaves it out.
      await change({ min_severity: 'critical' });
      await approve(24 * 30 + 8);
      await stays(24 * 30 + 9, 'filtered_by_policy: below_min_severity');
      await change({ min_severity: 'medium' });
      await approve(24 * 30 + 11);
      await stays(24 * 30 + 12, 'open: affected');
    }));

  it('leaves a ticket that a person closed or opened as they left it', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      await addHost(db, 'db-01', { group: 'data' });
      const { run, jira, link } = await desk(db);
      await run(1);
      jira.move('SEC-100', 'Rejected');
      expect(await run(3)).toMatchObject({ status: 'ok', actions: [] });
      expect(await link()).toMatchObject({ state: 'closed_manual' });
      expect(jira.issue('SEC-100').status).toBe('Rejected');
      // They opened it again, so it is tracked again.
      jira.move('SEC-100', 'In Progress');
      await run(5);
      expect(await link()).toMatchObject({ state: 'open', closed_at: null });

      // Closed here, then closed for another reason by a person: the finding gets a new ticket.
      await patch(db, host, at(6));
      await run(7);
      jira.move('SEC-101', 'To Do');
      jira.move('SEC-101', 'Rejected');
      await comeBack(db, host, at(8));
      const blocked = await run(9);
      expect(outcomes(blocked)).toEqual(['reopen blocked']);
      expect(jira.issue('SEC-101').status).toBe('Rejected');
      expect(await run(11)).toMatchObject({ status: 'ok', created_count: 1 });
      expect(await run(13)).toMatchObject({ status: 'ok', actions: [] });
      expectNoDuplicates(jira);
    }));

  it('gives a new finding its own ticket when the old one was closed before it was told', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira } = await desk(db);
      await run(1);
      await claim(db, host, 'CVE-2026-90002');
      // The description can't be written, and then a person closes the ticket.
      jira.fail(/^PUT/, { status: 400, body: '{"errorMessages":["Screen is locked."]}' });
      const failed = await run(3);
      expect(outcomes(failed)).toContain('update_description failed');
      jira.move('SEC-100', 'Done');
      const next = await run(5);
      expect(next).toMatchObject({ created_count: 1 });
      expect(jira.text('SEC-101')).toContain('CVE-2026-90002');
      expect(jira.text('SEC-101')).not.toContain(CVE);
    }));

  it('opens a ticket again when its host moves to a milestone the fix does not cover', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'node-01', { purl: 'linux-kernel@6.1.1' });
      await db`update software_cves
        set fixed_version = null, fixed_os_builds = ${['125.19216.104.126']}`;
      const boot = (milestone: string, build: string, hours: number) => db`
        update cloud_resource_metadata set os_name = ${`Container-Optimized OS ${milestone}`},
          os_build_id = ${build}, os_build_source = 'agent', os_build_observed_at = ${at(hours)}`;
      await boot('125', '125.19216.104.100', 0);
      const { run, jira } = await desk(db);
      await run(1);
      await boot('125', '125.19216.104.126', 2);
      expect(await run(3)).toMatchObject({ closed_count: 1 });
      expect(await itemStates(db)).toEqual(['resolved: os_build_fixed']);
      await boot('117', '117.18613.10.1', 4);
      expect(await run(5)).toMatchObject({ reopened_count: 1, created_count: 0 });
      expect(await itemStates(db)).toEqual(['open: affected']);
      expect(jira.issue('SEC-100').status).toBe('To Do');
    }));

  it('reports a move Jira refuses, and does not count the ticket as closed', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira, link } = await desk(db);
      await run(1);
      jira.transitions = [{ id: '31', name: 'Done', to: 'Done', requires: 'resolution' }];
      await patch(db, host, at(2));
      const refused = await run(3);
      expect(refused).toMatchObject({ status: 'partial', closed_count: 0 });
      expect(outcomes(refused)).toContain('close failed');
      expect(await link()).toMatchObject({ state: 'open', pending_action: null });
      expect((await link()).last_error).toContain('This field is required.');
      jira.transitions = [{ id: '31', name: 'Done', to: 'Done' }];
      expect(await run(5)).toMatchObject({ status: 'ok', closed_count: 1 });
    }));

  it('says which transitions Jira offers when none fits, and never picks one that is not done', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira, link } = await desk(db);
      jira.transitions = [
        { id: '1', name: 'Done', to: 'In Progress' },
        { id: '2', name: 'Reject', to: 'Rejected' },
      ];
      await run(1);
      await patch(db, host, at(2));
      const blocked = await run(3);
      expect(outcomes(blocked)).toContain('close blocked');
      expect((await link()).last_error).toContain(
        'It offers: Done (to In Progress), Reject (to Rejected).'
      );
      expect(jira.issue('SEC-100').status).toBe('To Do');
      expect(await itemStates(db)).toEqual(['resolved: package_removed']);
      jira.transitions.push({ id: '3', name: 'Finish', to: 'Done' });
      expect(await run(5)).toMatchObject({ status: 'ok', closed_count: 1 });
      expect((await link()).last_error).toBeNull();
    }));

  it('takes the first transition the policy names, whatever order Jira lists them in', () => {
    const offered = [
      { id: '1', name: 'Reject', to: 'Closed', done: true },
      { id: '2', name: 'Done', to: 'Done', done: true },
      { id: '3', name: 'Closed', to: 'Backlog', done: false },
    ];
    expect(chooseTransition(offered, ['done', 'Closed'], true)?.id).toBe('2');
    expect(chooseTransition(offered, ['Closed', 'Done'], true)?.id).toBe('1');
    expect(chooseTransition(offered, ['Closed'], false)?.id).toBe('3');
    expect(chooseTransition(offered, ['Reopen'], false)).toBeUndefined();
  });
});

describe('a ticket as people use it', () => {
  it('keeps a description a person edited, and says what is new in one comment', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira } = await desk(db);
      await run(1);
      const edited = { type: 'doc', version: 1, content: [] };
      jira.edit('SEC-100', 'description', edited);
      await claim(db, host, 'CVE-2026-90002');
      const result = await run(3);
      expect(outcomes(result)).toEqual(['comment done', 'attach done']);
      const issue = jira.issue('SEC-100');
      expect(issue.fields.description).toBe(edited);
      expect(issue.comments).toHaveLength(1);
      expect(JSON.stringify(issue.comments[0]!.body)).toContain('CVE-2026-90002');
      expect(JSON.stringify(issue.comments[0]!.body)).not.toContain(CVE);
      expect(await run(5)).toMatchObject({ status: 'ok', actions: [] });
      expect(issue.comments).toHaveLength(1);
      expect(issue.attachments).toHaveLength(2);
    }));

  it('keeps a description a person edits while the run writes another field', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira } = await desk(db);
      await run(1);
      await rate(db, host, 'low');
      const edited = { type: 'doc', version: 1, content: [] };
      jira.onRequest = ({ method }) => {
        if (method !== 'PUT') return;
        jira.onRequest = undefined;
        jira.edit('SEC-100', 'description', edited);
      };
      expect(outcomes(await run(3))).toEqual(['set_severity done', 'attach done']);
      expect(jira.issue('SEC-100').fields.description).toBe(edited);
      expect(await run(5)).toMatchObject({ status: 'ok', actions: [] });
    }));

  it('tracks one package once when two lists spell its name differently', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01', { purl: 'PyYAML@5.1' });
      const software = await addPackage(db, host.id, 'pyyaml@5.1');
      await claim(db, { software, accountId: host.accountId }, CVE);
      const { run, jira } = await desk(db);
      expect(await run(1)).toMatchObject({ status: 'ok', created_count: 1 });
      expect(await run(3)).toMatchObject({ status: 'ok', actions: [] });
      expect(await itemStates(db)).toEqual(['open: affected']);
      expect(jira.issues).toHaveLength(1);
    }));

  it('does not repeat a comment or an attachment whose answer was lost', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira } = await desk(db);
      jira.fail(/attachments/, 'lost');
      expect(outcomes(await run(1))).toEqual(['create done', 'attach unknown']);
      expect(await run(3)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issue('SEC-100').attachments).toHaveLength(1);
      jira.edit('SEC-100', 'description', null);
      await claim(db, host, 'CVE-2026-90002');
      jira.fail(/^POST .*comment/, 'lost');
      expect(outcomes(await run(5))).toContain('comment unknown');
      await run(7);
      expect(jira.issue('SEC-100').comments).toHaveLength(1);
      expect(await run(9)).toMatchObject({ status: 'ok', actions: [] });
      expectNoDuplicates(jira);
    }));

  it('rewrites its own description when findings join, change owner or are fixed', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const other = await addHost(db, 'app-02');
      const { run, jira } = await desk(db);
      await run(1);
      await db`update cloud_resource_metadata set owner_team = 'payments'
        where cloud_resource_id = ${host.id}`;
      await patch(db, other, at(2));
      expect(outcomes(await run(3))).toEqual(['update_description done', 'attach done']);
      expect(jira.text('SEC-100')).toContain('Owner: payments, platform');
      expect(jira.text('SEC-100')).toContain('fixed: the package is gone');
      expect(jira.issue('SEC-100').comments).toEqual([]);
      expect(jira.issues).toHaveLength(1);
    }));

  it('follows a moved ticket, and asks about one that is gone without making another', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'app-01');
      const { run, jira, link } = await desk(db);
      await run(1);
      jira.rename('SEC-100', 'OPS-7');
      expect(await run(3)).toMatchObject({ status: 'ok', actions: [] });
      expect(await link('OPS-7')).toMatchObject({ state: 'open' });

      jira.hide('OPS-7');
      // Left out of the list, and the read that would settle it fails: that shows nothing.
      jira.fail(/^GET .*\/issue\/10100/, { status: 503 }, 99);
      expect(await run(5)).toMatchObject({ status: 'partial' });
      expect(await link('OPS-7')).toMatchObject({ state: 'open' });
      jira.recover();
      expect(outcomes(await run(7))).toEqual(['attention blocked']);
      expect(await link('OPS-7')).toMatchObject({ state: 'missing' });
      expect(outcomes(await run(9))).toEqual(['attention blocked']);
      expect(jira.issues).toHaveLength(1);
      jira.show('OPS-7');
      expect(await run(11)).toMatchObject({ status: 'ok', actions: [] });
      expect(await link('OPS-7')).toMatchObject({ state: 'open' });
    }));
});

describe('when Jira or the worker fails', () => {
  it('stops on a refused sign-in, says so, and goes on once it works', () =>
    withRuntimeTestDb(async (db) => {
      for (const group of ['a', 'b']) await addHost(db, `app-${group}`, { group });
      const { run, jira } = await desk(db);
      jira.fail(/myself/, { status: 401, body: '{"errorMessages":["Token expired."]}' }, 99);
      const denied = await run(1);
      expect(denied).toMatchObject({ status: 'error', plan_hash: null });
      expect(denied.summary).toContain('Ended early: Jira answered 401: Token expired.');
      expect(denied.next).toEqual(expect.any(Date));
      expect(jira.writes).toEqual([]);
      jira.recover();

      // The token runs out between the two creates.
      let creates = 0;
      jira.onRequest = ({ method, path }) => {
        if (method === 'POST' && path === '/issue') {
          creates += 1;
          if (creates === 2) jira.fail(/./, { status: 401 }, 99);
        }
      };
      const half = await run(3);
      expect(half).toMatchObject({ status: 'error', created_count: 1 });
      expect(outcomes(half)).toEqual(['create done', 'attach done', 'create failed']);
      jira.onRequest = undefined;
      jira.recover();
      expect(await run(5)).toMatchObject({ status: 'ok', created_count: 1 });
      expect(await run(7)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issues).toHaveLength(2);
      expectNoDuplicates(jira);
    }));

  it('goes on with the other tickets when Jira forbids one thing', () =>
    withRuntimeTestDb(async (db) => {
      for (const group of ['a', 'b']) await addHost(db, `app-${group}`, { group });
      const { run, jira } = await desk(db);
      const body = '{"errorMessages":["Attachments are turned off."]}';
      jira.fail(/attachments/, { status: 403, body }, 99);
      const first = await run(1);
      expect(first).toMatchObject({ status: 'partial', created_count: 2 });
      expect(outcomes(first)).toEqual([
        'create done',
        'attach failed',
        'create done',
        'attach failed',
      ]);
      jira.recover();
      expect(outcomes(await run(3))).toEqual(['attach done', 'attach done']);
      expect(await run(5)).toMatchObject({ status: 'ok', actions: [] });
      expectNoDuplicates(jira);
    }));

  it('gets to the other tickets when Jira always refuses the first ones', () =>
    withRuntimeTestDb(async (db) => {
      for (const group of ['a1', 'a2', 'a3', 'b1', 'b2']) {
        await addHost(db, `app-${group}`, { group });
      }
      const { run, jira } = await desk(db);
      jira.onRequest = ({ method, path, body }) => {
        const { summary } = (body.fields ?? {}) as { summary?: string };
        if (method === 'POST' && path === '/issue' && /\ba\d\b/.test(summary!)) {
          jira.fail(/^POST \/issue$/, { status: 400, body: '{"errors":{"summary":"No."}}' });
        }
      };
      expect(await run(1)).toMatchObject({ created_count: 0, deferred_count: 2 });
      const second = await run(3);
      expect(second).toMatchObject({ status: 'partial', created_count: 2 });
      expect(outcomes(second).slice(0, 4)).toEqual([
        'create done',
        'attach done',
        'create done',
        'attach done',
      ]);
      jira.onRequest = undefined;
      expect(await run(5)).toMatchObject({ status: 'ok', created_count: 3 });
      expectNoDuplicates(jira);
    }));

  it('tries a create again when no address of the site took the connection', () =>
    withRuntimeTestDb(async (db) => {
      await addHost(db, 'app-01');
      const { run, jira } = await desk(db);
      jira.fail(/^POST \/issue$/, 'dropped twice', 99);
      const down = await run(1);
      expect(outcomes(down)).toEqual(['create failed']);
      expect(down).toMatchObject({ unresolved_create_count: 0 });
      jira.recover();
      expect(await run(3)).toMatchObject({ status: 'ok', created_count: 1 });
      expectNoDuplicates(jira);
    }));

  it('waits as long as Jira says on 429 and leaves the rest for then', () =>
    withRuntimeTestDb(async (db) => {
      for (const group of ['a', 'b', 'c']) await addHost(db, `app-${group}`, { group });
      const { run, jira } = await desk(db);
      let creates = 0;
      jira.onRequest = ({ method, path }) => {
        if (method === 'POST' && path === '/issue') {
          creates += 1;
          if (creates === 2) {
            jira.fail(/./, { status: 429, headers: { 'Retry-After': '1800' } }, 99);
          }
        }
      };
      const limited = await run(1);
      expect(limited).toMatchObject({ status: 'error', created_count: 1, deferred_count: 1 });
      expect(outcomes(limited)).toEqual([
        'create done',
        'attach done',
        'create failed',
        'create deferred',
      ]);
      const wait = limited.next!.getTime() - at(1).getTime();
      expect(wait).toBeGreaterThanOrEqual(1_800_000);
      expect(wait).toBeLessThan(1_860_000);
      jira.onRequest = undefined;
      jira.recover();
      expect(await run(1.6)).toMatchObject({ status: 'ok', created_count: 2 });
      expect(await run(3)).toMatchObject({ status: 'ok', actions: [] });
      expectNoDuplicates(jira);
    }));

  it('closes nothing and creates nothing while reads fail', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira, link } = await desk(db);
      await run(1);
      await patch(db, host, at(2));
      await addHost(db, 'db-01', { group: 'data' });
      const writes = jira.writes.length;
      for (const [hours, match] of [
        [3, /bulkfetch/],
        [5, /createmeta/],
        [7, /./],
      ] as const) {
        jira.fail(match, { status: 503 }, 99);
        expect(await run(hours)).toMatchObject({ status: 'error', closed_count: 0 });
        jira.recover();
      }
      expect(jira.writes).toHaveLength(writes);
      expect(await link()).toMatchObject({ state: 'open' });
      // Only the search that guards creates fails: the close goes through, the create waits.
      jira.fail(/search/, { status: 500 }, 99);
      expect(outcomes(await run(9))).toEqual(
        expect.arrayContaining(['close done', 'create failed'])
      );
      expect(jira.issues).toHaveLength(1);
      jira.recover();
      expect(await run(11)).toMatchObject({ status: 'ok', created_count: 1 });
      expectNoDuplicates(jira);
    }));

  it('settles a move whose answer was lost, whether it happened or not', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira, link } = await desk(db);
      await run(1);
      await patch(db, host, at(2));
      // Lost before Jira acted, and the check afterwards fails too.
      jira.fail(/^POST .*transitions/, { status: 502 });
      const unsure = await run(3);
      expect(outcomes(unsure)).toContain('close unknown');
      expect(await link()).toMatchObject({ state: 'open', pending_action: 'close' });
      expect(await run(5)).toMatchObject({ status: 'ok', closed_count: 1 });

      await comeBack(db, host, at(6));
      jira.onRequest = ({ method, path }) => {
        if (method === 'POST' && path.endsWith('/transitions'))
          jira.fail(/^GET/, { status: 500 }, 9);
      };
      jira.fail(/^POST .*transitions/, 'lost');
      await run(7);
      expect(jira.issue('SEC-100').status).toBe('To Do');
      expect(await link()).toMatchObject({ pending_action: 'reopen' });
      jira.onRequest = undefined;
      jira.recover();
      await run(9);
      expect(await link()).toMatchObject({ state: 'open', pending_action: null });
      expect(await itemStates(db)).toEqual(['open: affected']);
      expect(await run(11)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issues).toHaveLength(1);
    }));

  it('knows its own lost close from a person closing it', () =>
    withRuntimeTestDb(async (db) => {
      const host = await addHost(db, 'app-01');
      const { run, jira, link } = await desk(db);
      await run(1);
      await patch(db, host, at(2));
      jira.onRequest = ({ method, path }) => {
        if (method === 'POST' && path.endsWith('/transitions'))
          jira.fail(/^GET/, { status: 500 }, 9);
      };
      jira.fail(/^POST .*transitions/, 'lost');
      await run(3);
      jira.onRequest = undefined;
      jira.recover();
      expect(jira.issue('SEC-100').status).toBe('Done');
      await run(5);
      expect(await link()).toMatchObject({ state: 'closed_by_automation', pending_action: null });

      // The same, but a person closed it while the sync's own move never arrived.
      const other = await addHost(db, 'db-01', { group: 'data' });
      await run(7);
      await patch(db, other, at(8));
      jira.onRequest = ({ method, path }) => {
        if (method === 'POST' && path.endsWith('/transitions'))
          jira.fail(/^GET/, { status: 500 }, 9);
      };
      jira.fail(/^POST .*transitions/, { status: 502 });
      await run(9);
      jira.onRequest = undefined;
      jira.recover();
      jira.move('SEC-101', 'Rejected', PERSON);
      await run(11);
      expect(await link('SEC-101')).toMatchObject({ state: 'closed_manual', pending_action: null });
      expect(jira.issue('SEC-101').status).toBe('Rejected');
    }));
});

describe('a crash or a change halfway', () => {
  /** What the run after `run(1)` sends: a description, a close, its comment, and two new tickets. */
  const SENT = ['PUT', 'transitions', 'comment', 'create', 'attach', 'create', 'attach'];

  // Another worker holds the policy from the nth write on, so this one can store nothing more, the
  // same as if it had died there.
  it.each(
    SENT.flatMap((what, index) => [true, false].map((acted) => ({ what, write: index + 1, acted })))
  )('goes on after dying at write $write, $what (Jira acted: $acted)', ({ what, write, acted }) =>
    withRuntimeTestDb(async (db, owner) => {
      const fixed = await addHost(db, 'app-01');
      const { run, jira, cycle, admin } = await desk(db);
      await run(1);
      await patch(db, fixed, at(2));
      await addHost(db, 'db-01', { group: 'data' });
      await addHost(db, 'web-01', { group: 'web' });
      let writes = 0;
      jira.onRequest = async ({ method, path }) => {
        if (method === 'GET' || /search|bulkfetch/.test(path)) return;
        writes += 1;
        if (writes !== write) return;
        jira.fail(/./, acted ? 'lost' : 'dropped');
        await owner`
          update ticketing_sync_policies set lease_id = gen_random_uuid(),
            lease_expires_at = ${at(4)}, next_run_at = ${at(4)}`;
      };
      await cycle(3);
      expect(writes).toBe(write);
      jira.onRequest = undefined;
      jira.recover();
      for (const hours of [5, 7, 9]) await cycle(hours);
      if (what === 'create' && !acted) {
        // Nothing shows whether Jira got it, so it waits for an answer instead of trying again.
        expect(outcomes(await run(11))).toEqual(['attention blocked']);
        expect(jira.issues).toHaveLength(2);
        const [link] = await db<{ id: string }[]>`
          select id from ticketing_sync_links where state = 'create_unknown'`;
        await invoke({ db, actor: admin, now: () => at(12) }, 'ticketing.link_resolve', {
          link_id: link!.id,
          issue_key: null,
        });
        await run(13);
      }
      expect(await run(15)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issues).toHaveLength(3);
      expectNoDuplicates(jira);
      const closed = jira.issue('SEC-100');
      expect(closed.status).toBe('Done');
      expect(
        closed.changes.filter(({ items }) => items.some((i) => i.field === 'status'))
      ).toHaveLength(1);
      expect(closed.comments.length).toBeLessThanOrEqual(1);
      expect(await db`select state from ticketing_sync_links order by 1`).toEqual([
        { state: 'closed_by_automation' },
        { state: 'open' },
        { state: 'open' },
      ]);
    })
  );

  it.each(['site', 'email', 'deletion', 'token', 'token with email'])(
    'stops before another write after a Jira connection change (%s)',
    (change) =>
      withRuntimeTestDb(async (db) => {
        await addHost(db, 'web-01');
        await addHost(db, 'db-01', { group: 'data' });
        const { admin, sinkId, jira, approve, run, policy } = await desk(db, {}, { live: false });
        const context = { db, actor: admin, env, now: () => at(1) };
        const updateSink = (target: object, secret?: string) =>
          invoke(context, 'sinks.upsert', {
            id: sinkId,
            name: 'Acme Jira',
            kind: 'jira',
            target_config: { site_url: FAKE_SITE, project_key: 'SEC', ...target },
            secret,
          });
        if (change === 'token') await updateSink({}, `${FAKE_EMAIL}:${FAKE_TOKEN}`);
        await approve(0);
        jira.onRequest = async ({ method, path }) => {
          if (method !== 'POST' || path !== '/issue') return;
          if (change === 'deletion') await invoke(context, 'sinks.delete', { id: sinkId });
          else if (change === 'site') {
            await updateSink({ site_url: 'https://northwind.atlassian.net', email: FAKE_EMAIL });
          } else if (change === 'email') await updateSink({ email: 'other@example.com' });
          else
            await updateSink(
              change === 'token' ? {} : { email: FAKE_EMAIL },
              'synthetic-replacement'
            );
        };
        expect(await run(1)).toMatchObject({ status: 'error', created_count: 1 });
        expect(jira.writes).toEqual(['POST /issue']);
        expect(await policy()).toMatchObject({ lease_id: null });
        jira.onRequest = undefined;
        if (change === 'token with email') {
          // The approved account is unchanged. The new token is unknown to the fake.
          expect(await run(2)).toMatchObject({ mode: 'live', status: 'error' });
        } else {
          expect(await run(2)).toMatchObject({ mode: 'preview' });
          expect(await policy()).toMatchObject({ mode: 'preview', approved_config_hash: null });
        }
        expect(jira.writes).toEqual(['POST /issue']);
      })
  );

  it('sends nothing more once an administrator turns the policy off or takes live away', () =>
    withRuntimeTestDb(async (db) => {
      for (const group of ['a', 'b', 'c']) await addHost(db, `app-${group}`, { group });
      const { run, jira, change, policy } = await desk(db);
      jira.onRequest = async ({ method, path }) => {
        if (method === 'POST' && path === '/issue') await change({ enabled: false });
      };
      const stopped = await run(1);
      expect(stopped).toMatchObject({ status: 'error', created_count: 1 });
      expect(jira.writes).toEqual(['POST /issue']);
      expect(await db`select state from ticketing_sync_links`).toEqual([{ state: 'open' }]);
      expect(await policy()).toMatchObject({ enabled: false, lease_id: null });

      jira.onRequest = undefined;
      await change({ enabled: true });
      expect(await run(3)).toMatchObject({ status: 'ok', created_count: 2 });
      expect(await run(5)).toMatchObject({ status: 'ok', actions: [] });
      expect(jira.issues).toHaveLength(3);
      expectNoDuplicates(jira);
    }));

  it('stops between requests when the worker shuts down', () =>
    withRuntimeTestDb(async (db) => {
      for (const group of ['a', 'b']) await addHost(db, `app-${group}`, { group });
      const { run, jira, cycle } = await desk(db);
      const stop = new AbortController();
      jira.onRequest = ({ method, path }) => {
        if (method === 'POST' && path === '/issue') stop.abort();
      };
      await cycle(1, stop.signal);
      expect(jira.issues).toHaveLength(1);
      expect(await db`select state from ticketing_sync_links`).toEqual([{ state: 'open' }]);
      jira.onRequest = undefined;
      expect(await run(2)).toMatchObject({ status: 'ok', created_count: 1 });
      expect(await run(4)).toMatchObject({ status: 'ok', actions: [] });
      expectNoDuplicates(jira);
    }));
});
