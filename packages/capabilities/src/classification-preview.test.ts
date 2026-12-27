import { randomUUID } from 'node:crypto';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { inventoryClassificationRulePreview } from './classification-preview.js';
import type { Actor } from './define.js';
import { fleetAdminCapabilities } from './fleet-admin.js';
import { inventoryFleetIngest } from './fleet-ingest.js';
import { invokeWith } from './invoke.js';
import {
  allowIngest,
  ctxFor,
  expectCode,
  insertAccount,
  insertHost,
  tokenActor,
} from './test-support.js';

const ALL = [
  ...fleetAdminCapabilities,
  inventoryFleetIngest,
  inventoryClassificationRulePreview,
] as const;
interface Preview {
  checked_resources: number;
  matched_resources: number;
  decided_resources: number;
  newly_excluded_resources: number;
  decided_by_earlier_rule: { name: string; resources: number }[];
  items: { name: { text: string } }[];
}
const reader = tokenActor(randomUUID(), ['read']);
const preview = (db: Sql, input: unknown) =>
  invokeWith(
    ALL,
    ctxFor(db, reader),
    'inventory.classification_rule_preview',
    input
  ) as Promise<Preview>;
const names = (found: Preview) => found.items.map((item) => item.name.text).sort();
async function admin(db: Sql): Promise<Actor> {
  const id = await insertAccount(db, { role: 'admin' });
  return { kind: 'account', id, scopes: ['admin', 'run', 'read'] };
}

it('counts what a rule would match and decide, and leaves retired resources out', () =>
  withRuntimeTestDb(async (db) => {
    const actor = await admin(db);
    const save = (input: object) =>
      invokeWith(ALL, ctxFor(db, actor), 'inventory.classification_rule_upsert', input);
    await insertHost(db, 'edge-01');
    await insertHost(db, 'edge-02', { excluded: true });
    await insertHost(db, 'edge-03', { project: 'acme-lab' });
    await insertHost(db, 'edge-04', { retired: true });
    await insertHost(db, 'db-01');
    await save({ name: 'lab', priority: 10, match_project: 'acme-lab', environment: 'sandbox' });
    await save({ name: 'late', priority: 200, match_name: 'edge-*', trust_level: 'tl3' });
    await save({
      name: 'off',
      priority: 1,
      enabled: false,
      match_name: 'edge-01',
      excluded: true,
    });

    const found = await preview(db, { match_name: 'EDGE-*' });
    expect(found).toMatchObject({
      checked_resources: 4,
      matched_resources: 3,
      decided_resources: 2,
      newly_excluded_resources: 1,
      decided_by_earlier_rule: [{ name: 'lab', resources: 1 }],
    });
    expect(names(found)).toEqual(['edge-01', 'edge-02']);
    expect(await preview(db, { match_name: 'edge-*', priority: 5 })).toMatchObject({
      decided_resources: 3,
      decided_by_earlier_rule: [],
    });
    expect(await preview(db, { match_name: 'web-*' })).toMatchObject({
      checked_resources: 4,
      matched_resources: 0,
      items: [],
    });
  }));

it('breaks a tie by name, and does not count the stored rule against its own edit', () =>
  withRuntimeTestDb(async (db) => {
    const actor = await admin(db);
    await insertHost(db, 'edge-01');
    await invokeWith(ALL, ctxFor(db, actor), 'inventory.classification_rule_upsert', {
      name: 'middle',
      match_name: 'edge-*',
      trust_level: 'tl2',
    });
    const decided = async (name?: string) =>
      (await preview(db, { match_name: 'edge-*', ...(name === undefined ? {} : { name }) }))
        .decided_resources;
    expect([await decided('middle'), await decided('a'), await decided('z')]).toEqual([1, 1, 0]);
    expect(await decided()).toBe(0);
  }));

it('reads labels as the collector does: project labels only for what it lists itself', () =>
  withRuntimeTestDb(async (db) => {
    const own = await insertHost(db, 'own-label');
    await insertHost(db, 'project-label');
    const sent = await insertHost(db, 'ingested');
    const plain = await insertHost(db, 'odd-label');
    await db`update cloud_accounts set collected_labels =
      ${db.json({ labels: { tier: 'gold' }, tags: { tier: 'silver' } })}`;
    await db`update cloud_resources set tags = ${db.json({ tier: 'bronze' })} where id = ${own.id}`;
    await db`update cloud_resources set tags = ${db.json({ tier: { deep: 1 }, other: null })}
      where id = ${plain.id}`;
    await db`update cloud_resource_metadata set managed_by = 'ingest'
      where cloud_resource_id = ${sent.id}`;
    const matching = async (match_label_value: string) =>
      names(await preview(db, { match_label_key: 'tier', match_label_value }));
    expect(await matching('silver')).toEqual(['odd-label', 'project-label']);
    expect(await matching('bronze')).toEqual(['own-label']);
    expect(await matching('gold')).toEqual([]);
  }));

it('agrees with what the saved rule then does to an ingested host, and saves nothing itself', () =>
  withRuntimeTestDb(async (db) => {
    const actor = await admin(db);
    const runner = randomUUID();
    await insertHost(db, 'seed');
    await allowIngest(db, 'acme-cloud', [runner]);
    const report = (name: string) => ({
      resource_kind: 'vm_instance',
      resource_uid: `//compute.example.com/instances/${name}`,
      name,
      cloud_project: 'acme-prod',
    });
    const send = () =>
      invokeWith(ALL, ctxFor(db, tokenActor(runner, ['run'])), 'inventory.fleet_ingest', {
        account_key: 'acme-cloud',
        resources: [report('edge-01'), report('edge-02')],
      });
    const decided = async () =>
      (
        await db<{ name: string }[]>`
          select cr.name from cloud_resources cr
          join cloud_resource_metadata m on m.cloud_resource_id = cr.id
          where m.trust_level_source = 'rule' order by cr.name`
      ).map((row) => row.name);
    await send();
    await db`update cloud_resources set tags = ${db.json({ tier: 'gold' })}
      where name = 'edge-01'`;
    const rule = { name: 'gold', match_label_key: 'tier', match_label_value: 'g*' };
    const before = await db`select * from cloud_resource_metadata order by cloud_resource_id`;
    expect(names(await preview(db, rule))).toEqual(['edge-01']);
    expect(await db`select * from cloud_resource_metadata order by cloud_resource_id`).toEqual(
      before
    );
    expect(await db`select * from resource_classification_rules`).toHaveLength(0);
    await invokeWith(ALL, ctxFor(db, actor), 'inventory.classification_rule_upsert', {
      ...rule,
      trust_level: 'tl1',
    });
    await send();
    expect(await decided()).toEqual(['edge-01']);
  }));

it('refuses patterns that say nothing', () =>
  withRuntimeTestDb(async (db) => {
    for (const input of [
      {},
      { match_name: '*' },
      { match_label_key: 'tier' },
      { match_label_value: 'gold' },
      { match_name: 'a*', priority: 0 },
    ]) {
      await expectCode(preview(db, input), 'invalid_input');
    }
  }));

it('reads every page of a large inventory', () =>
  withRuntimeTestDb(async (db) => {
    const { accountId } = await insertHost(db, 'edge-first');
    await db`insert into cloud_resources
      (cloud_account_id, provider, resource_kind, resource_uid, name, exposure)
      select ${accountId}, 'gcp', 'vm_instance', 'uid-' || n, 'bulk-' || n, 'private'
      from generate_series(1, 5000) n`;
    const found = await preview(db, { match_name: 'bulk-*' });
    expect(found).toMatchObject({ checked_resources: 5001, matched_resources: 5000 });
    expect(found.items).toHaveLength(25);
  }));
