import { randomUUID } from 'node:crypto';
import { DEFAULT_INVENTORY_SETTINGS } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { type Actor, exposedOverMcp } from './define.js';
import { fleetAdminCapabilities } from './fleet-admin.js';
import { affectedResources, inventoryCoverage } from './fleet-inventory.js';
import { invokeWith } from './invoke.js';
import { cloudPostureAccountUpsert } from './scanners-v2.js';
import {
  NOW,
  ctxFor,
  expectCode,
  insertAccount,
  insertClaim,
  insertHost,
  insertPackage,
  insertToken,
  tokenActor,
} from './test-support.js';

const ALL = [...fleetAdminCapabilities, cloudPostureAccountUpsert] as const;
const CVE = 'CVE-2026-90001';

async function adminOf(db: Sql): Promise<{ id: string; actor: Actor }> {
  const id = await insertAccount(db, { role: 'admin' });
  return { id, actor: { kind: 'account', id, scopes: ['admin', 'run', 'read'] } };
}
const call = (db: Sql, actor: Actor, name: string, input: unknown = {}) =>
  invokeWith(ALL, ctxFor(db, actor), `inventory.${name}`, input) as Promise<never>;

const writes = [
  ['ingest_access_set', { account_key: 'acme-cloud', ingest_token_ids: [] }],
  ['settings_set', { default_trust_level: 'tl5' }],
  ['classification_rule_upsert', { name: 'r', match_name: 'a*', excluded: true }],
] as const;

it('takes changes only from an active administrator who is signed in, and never over MCP', () =>
  withRuntimeTestDb(async (db) => {
    const { id, actor } = await adminOf(db);
    expect(fleetAdminCapabilities.filter((entry) => exposedOverMcp(entry))).toEqual([]);
    const outsiders: Actor[] = [
      tokenActor(randomUUID(), ['admin']),
      { kind: 'account', id: await insertAccount(db, { role: 'member' }), scopes: ['admin'] },
      { kind: 'system' },
    ];
    for (const [name, input] of writes) {
      for (const outsider of outsiders) {
        await expectCode(call(db, outsider, name, input), 'forbidden');
      }
    }
    await db`update accounts set disabled_at = now() where id = ${id}`;
    for (const [name, input] of writes) {
      await expectCode(call(db, actor, name, input), 'forbidden');
    }
  }));

it('sets the tokens and path globs of a registered account, which saving the account keeps', () =>
  withRuntimeTestDb(async (db) => {
    const { id, actor } = await adminOf(db);
    const set = (input: Record<string, unknown>) =>
      call(db, actor, 'ingest_access_set', { account_key: 'acme-cloud', ...input });
    await expectCode(set({ ingest_token_ids: [] }), 'not_found');
    const save = (display_name: string) =>
      invokeWith(ALL, ctxFor(db, actor), 'cloudposture.account_upsert', {
        provider: 'gcp',
        account_key: 'acme-cloud',
        display_name,
      });
    expect(await save('Acme')).toMatchObject({ ingest_token_ids: [], exclude_path_globs: [] });

    const token = await insertToken(db, { owner: id, scopes: ['run'] });
    const revoked = await insertToken(db, { owner: id, scopes: ['run'], revokedAt: NOW });
    await expectCode(set({ ingest_token_ids: [randomUUID()] }), 'invalid_input');
    await expectCode(set({ ingest_token_ids: [token.id, revoked.id] }), 'invalid_input');
    expect(await set({ ingest_token_ids: [token.id.toUpperCase(), token.id] })).toMatchObject({
      ingest_token_ids: [token.id],
      exclude_path_globs: [],
    });
    for (const glob of ['*', '**', '?*', ' * ', '']) {
      await expectCode(set({ exclude_path_globs: [glob] }), 'invalid_input');
    }
    const both = { ingest_token_ids: [token.id], exclude_path_globs: ['/srv/app/*'] };
    expect(await set({ exclude_path_globs: ['/srv/app/*', '/srv/app/*'] })).toMatchObject(both);
    expect(await save('Acme Cloud')).toMatchObject(both);

    // A token revoked after it was listed must not stop the list from being saved again.
    await db`update api_tokens set revoked_at = now()`;
    expect(await set({ ingest_token_ids: [token.id] })).toMatchObject(both);
    expect(await set({ ingest_token_ids: [] })).toMatchObject({ ingest_token_ids: [] });
  }));

it('shows a package again as soon as its path is no longer excluded', () =>
  withRuntimeTestDb(async (db) => {
    const { actor } = await adminOf(db);
    const host = await insertHost(db, 'app-01');
    const software = await insertPackage(db, host.id, 'pkg:npm/widget@1.0.0', {
      path: '/srv/app/a',
      excludedByPath: true,
    });
    await insertPackage(db, host.id, 'pkg:npm/widget@1.0.0', {
      path: '/srv/other/a',
      excludedByPath: true,
    });
    const elsewhere = await insertHost(db, 'db-01', { account: 'northwind-ledger' });
    await insertPackage(db, elsewhere.id, 'pkg:npm/widget@1.0.0', {
      path: '/srv/app/a',
      excludedByPath: true,
    });
    await insertClaim(db, software, host.accountId, CVE);
    await call(db, actor, 'ingest_access_set', {
      account_key: 'acme-cloud',
      exclude_path_globs: ['/srv/other/*'],
    });
    const rows = await db.begin((tx) => affectedResources(tx, CVE));
    expect(rows.map((row) => [row.resource_name, row.location_path, row.excluded_by_path])).toEqual(
      [
        ['app-01', '/srv/app/a', false],
        ['app-01', '/srv/other/a', true],
        ['db-01', '/srv/app/a', true],
      ]
    );
    expect((await db.begin((tx) => inventoryCoverage(tx, NOW))).excluded_resources).toBe(2);
  }));

it('starts from the built-in settings and changes only what is sent', () =>
  withRuntimeTestDb(async (db) => {
    const { actor } = await adminOf(db);
    const reader = tokenActor(randomUUID(), ['read']);
    expect(await call(db, reader, 'settings_get')).toEqual(DEFAULT_INVENTORY_SETTINGS);
    await db`insert into provider_feeds
      (source, provider, label, configured, created_at, next_attempt_at, inventory_next_at)
      values ('provider-gcp-0123456789abcdef', 'gcp', 'Prod', true, now(), now(), now())`;

    const changed = {
      default_trust_level: 'tl3',
      owner_keys: ['cost-owner'],
      environment_values: { Live: 'production', constructor: 'development' },
    };
    const expected = {
      ...DEFAULT_INVENTORY_SETTINGS,
      ...changed,
      environment_values: { live: 'production', constructor: 'development' },
    };
    expect(await call(db, actor, 'settings_set', changed)).toEqual(expected);
    expect(await db`select inventory_next_at from provider_feeds`).toEqual([
      { inventory_next_at: null },
    ]);
    expect(await call(db, actor, 'settings_set', {})).toEqual(expected);
    expect(await call(db, reader, 'settings_get')).toEqual(expected);
    for (const input of [
      { environment_values: { sandbox: 'sandbox' } },
      { default_trust_level: null },
      { owner_keys: [' '] },
    ]) {
      await expectCode(call(db, actor, 'settings_set', input), 'invalid_input');
    }
  }));

it('turns the worker steps off and on without listing every project again', () =>
  withRuntimeTestDb(async (db) => {
    const { actor } = await adminOf(db);
    await db`insert into provider_feeds
      (source, provider, label, configured, created_at, next_attempt_at, inventory_next_at)
      values ('provider-gcp-0123456789abcdef', 'gcp', 'Prod', true, now(), now(), ${NOW})`;
    expect(await call(db, actor, 'settings_set', { cve_reviews_enabled: false })).toEqual({
      ...DEFAULT_INVENTORY_SETTINGS,
      cve_reviews_enabled: false,
    });
    expect(await call(db, actor, 'settings_set', { rescans_enabled: false })).toMatchObject({
      cve_reviews_enabled: false,
      rescans_enabled: false,
    });
    await call(db, actor, 'settings_set', { cve_reviews_enabled: true, rescans_enabled: true });
    expect(await call(db, actor, 'settings_get')).toEqual(DEFAULT_INVENTORY_SETTINGS);
    expect(await db`select inventory_next_at from provider_feeds`).toEqual([
      { inventory_next_at: NOW },
    ]);
  }));

it('creates, changes and turns off a rule, and refuses one that says nothing', () =>
  withRuntimeTestDb(async (db) => {
    const { id, actor } = await adminOf(db);
    const save = (input: Record<string, unknown>) =>
      call(db, actor, 'classification_rule_upsert', input);
    const list = async () =>
      (
        (await call(db, tokenActor(randomUUID(), ['read']), 'classification_rules_list')) as {
          items: { name: string; enabled: boolean }[];
        }
      ).items;
    const first = await save({
      name: 'edge',
      priority: 20,
      match_name: 'edge-*',
      match_label_key: 'tier',
      match_label_value: 'gold',
      trust_level: 'tl1',
      owner_team: 'platform-eng',
      note: 'Serves customers.',
    });
    expect(first).toMatchObject({
      name: 'edge',
      priority: 20,
      enabled: true,
      excluded: false,
      environment: null,
      note: { untrusted: true, text: 'Serves customers.' },
      updated_by: id,
    });
    await save({ name: 'lab', priority: 10, match_project: 'acme-lab', environment: 'sandbox' });
    expect((await list()).map((rule) => rule.name)).toEqual(['lab', 'edge']);

    expect(await save({ name: 'edge', enabled: false, owner_team: null })).toEqual({
      ...(first as object),
      enabled: false,
      owner_team: null,
    });
    expect((await list()).map((rule) => rule.enabled)).toEqual([true, false]);

    for (const input of [
      { name: 'a', trust_level: 'tl1' },
      { name: 'a', match_name: 'x*' },
      { name: 'a', match_name: '*', excluded: true },
      { name: 'a', match_uid: '?*?', trust_level: 'tl1' },
      { name: 'a', match_label_key: 'env', trust_level: 'tl1' },
      { name: 'a', match_name: 'x*', match_label_value: 'y', trust_level: 'tl1' },
      { name: 'two words', match_name: 'x*', trust_level: 'tl1' },
      { name: 'edge', match_name: null, match_label_key: null, match_label_value: null },
      { name: 'edge', trust_level: null },
      { name: 'a', match_name: 'x*', trust_level: 'tl1', priority: 0 },
    ]) {
      await expectCode(save(input), 'invalid_input');
    }
    expect(await list()).toHaveLength(2);
  }));
