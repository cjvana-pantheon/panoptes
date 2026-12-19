import { randomUUID } from 'node:crypto';
import { expect, it } from 'vitest';
import {
  viewDetailSchema,
  viewsRecords,
  viewSummarySchema,
  type SavedDefinition,
} from '@panoptes/core/views';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { pageSchema, type Actor } from './define.js';
import { invokeWith } from './invoke.js';
import { auditRows, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';
import { viewsCapabilities } from './views.js';

const search: SavedDefinition = {
  kind: 'search',
  window: { type: 'relative', minutes: 1440 },
  actorKind: 'user',
  actorId: 'fixture-user',
  action: 'read',
  address: '192.0.2.0/24',
  source: 'demo',
};
const hunt: SavedDefinition = {
  kind: 'hunt',
  window: { type: 'fixed', since: '2026-01-01T12:00:00Z', until: '2026-02-01T12:00:00Z' },
  actorKind: '',
  action: 'export',
  source: '',
  outcome: 'denied',
  bucket: 'day',
  groups: ['actor_id', 'country'],
  limit: 24,
};
function commands(db: Sql, actor: Actor) {
  return (verb: string, input: object) =>
    invokeWith(viewsCapabilities, ctxFor(db, actor), 'views.' + verb, input);
}
async function user(db: Sql, role: 'admin' | 'member' = 'admin') {
  const id = await insertAccount(db, { role });
  const call = commands(db, {
    id,
    kind: 'account',
    scopes: role === 'admin' ? ['admin'] : ['read', 'triage'],
  });
  return {
    id,
    call,
    save: async (name: string, definition: SavedDefinition = search) =>
      viewDetailSchema.parse(await call('save', { brief: { name, definition } })),
  };
}
const ref = ({ id, revision }: { id: string; revision: number }) => ({ id, revision });

it('round trips only typed drafts, searches names literally and pages equal timestamps', () =>
  withRuntimeTestDb(async (db) => {
    const me = await user(db);
    const first = await me.save('  Review A  ');
    expect(first).toMatchObject({
      name: { untrusted: true, text: 'Review A' },
      mine: true,
      shared: false,
      revision: 1,
    });
    expect(JSON.parse(first.definition.text)).toEqual(search);
    expect(await me.call('get', ref(first))).toEqual(first);
    await expectCode(me.save('REVIEW a'), 'conflict');
    const other = await me.save('Review A', hunt);
    expect(JSON.parse(other.definition.text)).toEqual(hunt);
    await me.save('Review B');
    await me.save('Review C%');
    const list = pageSchema(viewSummarySchema);
    const a = list.parse(await me.call('list', { kind: 'search', limit: 2 }));
    const b = list.parse(
      await me.call('list', { kind: 'search', limit: 2, cursor: a.next_cursor })
    );
    expect(a.items).toHaveLength(2);
    expect(b.items).toHaveLength(1);
    expect(b.next_cursor).toBeNull();
    expect(new Set([...a.items, ...b.items].map((v) => v.id)).size).toEqual(3);
    expect(JSON.stringify(a)).not.toContain('fixture-user');
    expect(await me.call('list', { kind: 'search', brief: { query: 'c%' } })).toMatchObject({
      items: [{ name: { text: 'Review C%' } }],
    });
    await expectCode(me.call('list', { kind: 'hunt', cursor: 'invalid' }), 'invalid_input');
    const [raw] = await db`select * from saved_event_views where id=${first.id}`;
    const safe = viewsRecords.saved_event_views.fromRow(raw);
    expect(viewsRecords.saved_event_views.schema.parse(safe)).toMatchObject({
      name: { untrusted: true },
      definition: { untrusted: true },
    });
    expect(JSON.stringify(await auditRows(db))).not.toMatch(/Review A|fixture-user|192\.0\.2/i);
    expect(await db`select * from events`).toHaveLength(0);
    expect(await db`select * from hunts`).toHaveLength(0);
  }));

it('admits signed-in active accounts only and keeps private views private even from other administrators', () =>
  withRuntimeTestDb(async (db) => {
    const owner = await user(db, 'member'),
      other = await user(db);
    const created = await owner.save('Private');
    const key = ref(created);
    expect(await other.call('list', { kind: 'search' })).toEqual({ items: [], next_cursor: null });
    await expectCode(other.call('get', key), 'not_found');
    await expectCode(other.call('delete', key), 'not_found');
    await expectCode(owner.call('share', { ...key, shared: true }), 'forbidden');
    for (const actor of [
      tokenActor(randomUUID(), ['admin'], { ownerAccountId: owner.id }),
      { kind: 'system' } as const,
    ]) {
      await expectCode(commands(db, actor)('list', { kind: 'search' }), 'forbidden');
      await expectCode(commands(db, actor)('get', key), 'forbidden');
      await expectCode(commands(db, actor)('delete', key), 'forbidden');
    }
    await expectCode(
      commands(db, { kind: 'account', id: owner.id, scopes: ['read'] })('delete', key),
      'forbidden'
    );
    await db`update accounts set disabled_at=now() where id=${owner.id}`;
    await expectCode(owner.call('get', key), 'forbidden');
    await expectCode(owner.call('delete', key), 'forbidden');
  }));

it('offers read-only team access and withdraws it on explicit revocation, demotion or disablement', () =>
  withRuntimeTestDb(async (db) => {
    const owner = await user(db),
      member = await user(db, 'member'),
      admin = await user(db);
    const view = await owner.save('Team review');
    const grant = async (revision: number) =>
      ref(
        viewDetailSchema.parse(await owner.call('share', { id: view.id, revision, shared: true }))
      );
    const shared = await grant(1);
    expect(await member.call('list', { kind: 'search' })).toMatchObject({
      items: [{ mine: false, shared: true }],
    });
    expect(await member.call('get', shared)).toMatchObject({ mine: false, shared: true });
    for (const operator of [admin, member]) {
      await expectCode(
        operator.call('rename', { ...shared, brief: { name: 'Invalid' } }),
        'forbidden'
      );
      await expectCode(operator.call('share', { ...shared, shared: false }), 'forbidden');
      await expectCode(operator.call('delete', shared), 'forbidden');
    }
    await owner.call('share', { ...shared, shared: false });
    await expectCode(member.call('get', shared), 'not_found');
    await grant(3);
    await db`update accounts set role='member' where id=${owner.id}`;
    await expectCode(member.call('get', { id: view.id, revision: 5 }), 'not_found');
    await expectCode(grant(5), 'forbidden');
    await db`update accounts set role='admin' where id=${owner.id}`;
    expect(await member.call('list', { kind: 'search' })).toMatchObject({ items: [] });
    await grant(5);
    await db`update accounts set disabled_at=now() where id=${owner.id}`;
    await db`update accounts set disabled_at=null where id=${owner.id}`;
    expect(await member.call('list', { kind: 'search' })).toMatchObject({ items: [] });
    expect(await owner.call('get', { id: view.id, revision: 7 })).toMatchObject({ shared: false });
  }));

it('serializes concurrent changes, checks revisions and audits writes without storing names or filters', () =>
  withRuntimeTestDb(async (db) => {
    const me = await user(db);
    const key = ref(await me.save('Private note'));
    const results = await Promise.allSettled(
      ['First candidate', 'Second candidate'].map((name) =>
        me.call('rename', { ...key, brief: { name } })
      )
    );
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    await expectCode(me.call('get', key), 'conflict');
    await expectCode(me.call('delete', key), 'conflict');
    await expectCode(me.call('share', { ...key, shared: true }), 'conflict');
    const fresh = { ...key, revision: 2 };
    expect(await me.call('get', fresh)).toMatchObject({ revision: 2, shared: false });
    expect(await me.call('delete', fresh)).toEqual({ deleted: true });
    await expectCode(me.call('get', fresh), 'not_found');
    const log = await auditRows(db);
    expect(log.filter((r) => r.outcome === 'ok').map((r) => r.capability)).toEqual([
      'views.save',
      'views.rename',
      'views.delete',
    ]);
    expect(JSON.stringify(log)).not.toMatch(/candidate|Private note|fixture-user|192\.0\.2/);
  }));

it('rejects extra clauses, malformed filters and invalid time windows before storage', () =>
  withRuntimeTestDb(async (db) => {
    const operator = await user(db);
    const save = (definition: unknown, name = 'Review') =>
      operator.call('save', { brief: { name, definition } });
    for (const extra of [
      { source: 'bad source' },
      { address: 'invalid' },
      { actorId: 'a'.repeat(301) },
      { query: 'arbitrary expression' },
      { shared: true },
      { owner_account_id: randomUUID() },
      { window: { type: 'relative', minutes: 0 } },
      { window: { type: 'relative', minutes: 132481 } },
      { window: { type: 'fixed', since: '2026-01-01T12:00:00Z', until: '2026-01-01T11:00:00Z' } },
    ])
      await expectCode(save({ ...search, ...extra }), 'invalid_input');
    for (const extra of [
      { groups: ['action', 'action'] },
      { groups: ['actor_id', 'actor_kind', 'source', 'country', 'action'] },
      { limit: 501 },
      { limit: 0 },
      { bucket: 'month' },
      { outcome: 'custom' },
      { window: { type: 'fixed', since: '2026-01-01T12:00:00Z', until: '2026-07-01T12:00:00Z' } },
    ])
      await expectCode(save({ ...hunt, ...extra }), 'invalid_input');
    await expectCode(save(search, '  '), 'invalid_input');
    await expectCode(save(search, 'A'.repeat(81)), 'invalid_input');
    expect(await db`select 1 from saved_event_views`).toHaveLength(0);
  }));

it('preserves the owner and definition at the application role boundary', () =>
  withRuntimeTestDb(async (db) => {
    const me = await user(db);
    await me.save('ACL');
    await expect(
      db`update saved_event_views set owner_account_id=gen_random_uuid()`
    ).rejects.toMatchObject({ code: '42501' });
    await expect(db`update saved_event_views set definition='{}'`).rejects.toMatchObject({
      code: '42501',
    });
  }));
