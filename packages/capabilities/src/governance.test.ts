import { randomUUID } from 'node:crypto';
import type { IdentityInput } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, it, expect } from 'vitest';
import { type Actor, exposedOverMcp } from './define.js';
import { invokeWith } from './invoke.js';
import {
  NOW,
  SYSTEM,
  auditRows,
  ctxFor,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';
import {
  governanceCapabilities,
  governanceScopeGet,
  governanceGrants,
  governanceData,
  governanceHistory,
} from './governance.js';
import { classifyName } from './governance-data.js';
import { identitiesCapabilities, identitiesGet } from './identities.js';

const day = 86_400_000;
const identity = randomUUID(),
  other = randomUUID(),
  api = randomUUID(),
  group = randomUUID();
const rights = (ids: string[], version = 0, review_days = 30) => ({
  identity_ids: ids,
  review_days,
  version,
});
const review = (row: { id: string; revision: string }, decision = 'keep') => ({
  id: row.id,
  revision: row.revision,
  decision,
  reason: '  Support rotation  ',
});
function first<T>(rows: T[]): T {
  const row = rows[0];
  if (!row) throw new Error('Expected a review subject');
  return row;
}
async function setup(app: Sql, owner: Sql) {
  const accountId = await insertAccount(owner);
  const admin: Actor = { kind: 'account', id: accountId, scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read'],
  };
  const machine = tokenActor(randomUUID(), ['admin']);
  let clock = NOW;
  const call = (name: string, input: object = {}, actor: Actor = admin) =>
    invokeWith(governanceCapabilities, ctxFor(app, actor, clock), 'governance.' + name, input);
  const grants = async (params: object = {}, actor?: Actor) =>
    governanceGrants.output.parse(await call('grants', params, actor));
  const data = async (params: object = {}) =>
    governanceData.output.parse(await call('data', params));
  const scope = async (actor?: Actor) =>
    governanceScopeGet.output.parse(await call('scope_get', {}, actor));
  const history = async (kind: 'grant' | 'data', id: string, params: object = {}) =>
    governanceHistory.output.parse(await call('history', { kind, id, ...params }));
  return {
    call,
    scope,
    grants,
    data,
    history,
    accountId,
    member,
    machine,
    advance: (days: number) => {
      clock = new Date(NOW.getTime() + day * days);
    },
  };
}
async function people(owner: Sql) {
  await owner`insert into identities(id,kind,external_id,display_name,role,plan,org_ids,attrs) values
   (${identity},'user','upstream-a','excluded-label','maintainer','team',array[${group}]::uuid[],'{"extra":"excluded-extra"}'),
   (${other},'user','upstream-b','excluded-label','external','external','{}','{}'),
   (${api},'api_key','upstream-c',null,null,null,'{}',${owner.json({ audience: 'build', scopes: ['review', 'read', 'read'], expires_at: new Date(NOW.getTime() + 5 * day).toISOString() })})`;
}
async function asset(owner: Sql) {
  await owner`insert into assets(kind,key,name,attrs) values
  ('database_object','forms','forms','{"columns":[{"name":"notes","type":"text","example":"excluded-field"},"postal_code"],"comment":"excluded-comment"}'),
  ('package','other','excluded-package','{"columns":["phone"]}')`;
}

describe('operator scope', () => {
  it('starts with no implicit access and projects neither names nor unrelated memberships', () =>
    withRuntimeTestDb(async (app, owner) => {
      await people(owner);
      const { grants, scope, call, member } = await setup(app, owner);
      expect(await scope()).toMatchObject({ ...rights([], 0, 90), selected: 0 });
      expect((await grants()).total).toBe(0);
      await call('scope_set', rights([identity, api]));
      const result = await grants();
      expect(result).toMatchObject({ total: 2, due: 2, invalid: 0, excluded: 0 });
      expect(first((await grants({ q: 'MAINTAINER' })).items)).toMatchObject({
        group_count: 1,
        role: { untrusted: true, text: 'maintainer' },
        plan: { text: 'team' },
      });
      expect(first((await grants({ kind: 'api_key' })).items).scopes.map((v) => v.text)).toEqual([
        'read',
        'review',
      ]);
      expect(JSON.stringify(result)).not.toMatch(/upstream|excluded-label|excluded-extra|external/);
      expect(JSON.stringify(result)).not.toContain(other);
      expect(JSON.stringify(result)).not.toContain(group);
      expect((await scope(member)).identity_ids).toEqual([]);
      expect((await grants({}, member)).policy).toMatchObject({ identity_ids: [], selected: 2 });
      expect((await grants({}, member)).items).toEqual(result.items);
    }));

  it('checks selected IDs, refuses stale versions and accepts an empty scope', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { scope, call } = await setup(app, owner);
      await people(owner);
      for (const input of [
        rights([identity, identity]),
        rights([randomUUID()]),
        rights([], 0, 0),
        rights([], 0, 366),
        rights(Array.from({ length: 251 }, () => randomUUID())),
      ]) {
        await expectCode(call('scope_set', input), 'invalid_input');
      }
      await call('scope_set', rights([identity]));
      await expectCode(call('scope_set', rights([api])), 'conflict');
      await call('scope_set', rights([], 1));
      expect(await scope()).toMatchObject({ ...rights([], 2), selected: 0 });
    }));

  it('requires an active signed-in administrator on every write and exposes no writes over MCP', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { call, accountId, member, machine } = await setup(app, owner);
      const writes = governanceCapabilities.filter((c) => c.write);
      expect(writes).toHaveLength(3);
      for (const operation of writes) {
        expect(exposedOverMcp(operation)).toBe(false);
        for (const actor of [member, machine, SYSTEM])
          await expectCode(call(operation.name.split('.')[1] ?? '', {}, actor), 'forbidden');
      }
      await owner`update accounts set role='member' where id=${accountId}`;
      await expectCode(call('scope_set', rights([])), 'forbidden');
      await owner`update accounts set role='admin',disabled_at=now() where id=${accountId}`;
      await expectCode(call('scope_set', rights([])), 'forbidden');
    }));

  it('serializes two decisions and preserves immutable evidence without changing rights', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { call, grants, history, accountId } = await setup(app, owner);
      await people(owner);
      await call('scope_set', rights([identity]));
      const item = first((await grants()).items);
      await expectCode(call('attest', { ...review(item), reason: '   ' }), 'invalid_input');
      const results = await Promise.allSettled([
        call('attest', review(item)),
        call('attest', review(item)),
      ]);
      expect(results.map((result) => result.status).sort()).toEqual(['fulfilled', 'rejected']);
      const approved = first((await grants({ status: 'kept' })).items);
      expect(approved.due_at).toEqual(new Date(NOW.getTime() + 30 * day));
      await call('attest', review(approved, 'remove_requested'));
      expect(await grants()).toMatchObject({ removals: 1, due: 0 });
      const latest = await history('grant', item.id, { limit: 1 });
      expect(first(latest.items)).toMatchObject({
        reviewer_id: accountId,
        decision: 'remove_requested',
        reason: { text: 'Support rotation', untrusted: true },
      });
      expect(
        first((await history('grant', item.id, { cursor: latest.next_cursor })).items).decision
      ).toBe('keep');
      expect(await owner`select role from identities where id=${identity}`).toMatchObject([
        { role: 'maintainer' },
      ]);
      expect(await owner`select id from response_actions`).toHaveLength(0);
      await expect(app`delete from governance_reviews`).rejects.toMatchObject({ code: '42501' });
      expect(
        (await auditRows(owner)).filter(
          (r) => r.capability === 'governance.attest' && r.outcome === 'ok'
        )
      ).toHaveLength(2);
    }));

  it('keeps a reviewed role on omission and reopens the review when an import explicitly clears it', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { call, grants, history } = await setup(app, owner);
      const subject = { kind: 'user', external_id: 'demo-reviewer' };
      const writer = tokenActor(randomUUID(), ['run']);
      const reader = tokenActor(randomUUID(), ['read']);
      const upsert = (fields: Partial<IdentityInput>, actor: Actor = writer) =>
        invokeWith(identitiesCapabilities, ctxFor(app, actor), 'identities.upsert', {
          identities: [{ ...subject, ...fields }],
        });
      const read = async () =>
        identitiesGet.output.parse(
          await invokeWith(identitiesCapabilities, ctxFor(app, reader), 'identities.get', subject)
        ).context;

      expect(await upsert({ role: null })).toMatchObject({ inserted: 1 });
      expect(await read()).toMatchObject({ role: null });
      expect(await upsert({ role: 'maintainer', team_admin: true })).toMatchObject({ updated: 1 });
      const initial = await read();
      if (!initial) throw new Error('Expected the imported identity');
      await call('scope_set', rights([initial.id]));
      await call('attest', review(first((await grants()).items)));
      const approved = first((await grants({ status: 'kept' })).items);

      await upsert({ display_name: 'Updated name' });
      await expectCode(upsert({ role: '' }), 'invalid_input');
      await expectCode(upsert({ role: null }, reader), 'forbidden');
      expect(first((await grants()).items)).toMatchObject({
        role: { text: 'maintainer' },
        revision: approved.revision,
        status: 'kept',
      });

      expect(await upsert({ role: null })).toMatchObject({ inserted: 0, updated: 1 });
      expect((await auditRows(owner)).at(-1)).toMatchObject({
        actor_kind: 'token',
        capability: 'identities.upsert',
        outcome: 'ok',
      });
      expect(await read()).toMatchObject({
        id: initial.id,
        role: null,
        display_name: { text: 'Updated name' },
        team_admin: true,
      });
      const changed = first((await grants({ status: 'changed' })).items);
      expect(changed).toMatchObject({ id: approved.id, role: null, due_at: null });
      expect(changed.revision).not.toBe(approved.revision);
      await expectCode(call('attest', review(approved)), 'conflict');
      expect((await history('grant', approved.id)).items).toHaveLength(1);
      await call('attest', review(changed));
      await upsert({ role: null });
      expect(first((await grants()).items)).toMatchObject({ role: null, status: 'kept' });
      await upsert({ role: 'editor' });
      expect(first((await grants()).items)).toMatchObject({
        role: { text: 'editor' },
        status: 'changed',
      });
    }));

  it('limits review validity by both the original deadline and the current interval', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { call, grants, advance } = await setup(app, owner);
      await people(owner);
      await call('scope_set', rights([identity, api]));
      const eligible = await grants();
      for (const item of eligible.items) await call('attest', review(item));
      expect(first((await grants({ kind: 'api_key' })).items).due_at).toEqual(
        new Date(NOW.getTime() + 5 * day)
      );
      await call('scope_set', rights([identity, api], 1, 120));
      expect(first((await grants({ kind: 'user' })).items).due_at).toEqual(
        new Date(NOW.getTime() + 30 * day)
      );
      advance(5);
      expect(await grants()).toMatchObject({ total: 1, excluded: 1, due: 0 });
      await call('scope_set', rights([identity, api], 2, 5));
      expect(first((await grants({ status: 'due' })).items).status).toBe('expired');
    }));

  it('reopens changed membership and hides evidence when a record leaves the scope', () =>
    withRuntimeTestDb(async (app, owner) => {
      await people(owner);
      const { call, grants, history } = await setup(app, owner);
      await call('scope_set', rights([identity]));
      const item = first((await grants()).items);
      await call('attest', review(item));
      await owner`update identities set org_ids=array[${randomUUID()}]::uuid[] where id=${identity}`;
      const changed = first((await grants({ status: 'changed' })).items);
      expect(changed.group_count).toBe(1);
      await call('scope_set', rights([], 1));
      await expectCode(call('attest', review(changed)), 'conflict');
      await expectCode(history('grant', item.id), 'not_found');
    }));

  it('distinguishes permission changes from scope ordering and recent activity', () =>
    withRuntimeTestDb(async (app, owner) => {
      await people(owner);
      const { call, grants } = await setup(app, owner);
      await call('scope_set', rights([api]));
      await call('attest', review(first((await grants()).items)));
      await owner`update identities set attrs=attrs||${owner.json({ scopes: ['read', 'review'], last_active_at: NOW.toISOString() })} where id=${api}`;
      const kept = first((await grants()).items);
      expect(kept.status).toBe('kept');
      await owner`update identities set attrs=attrs||'{"scopes":["publish"]}'::jsonb where id=${api}`;
      await expectCode(call('attest', review(kept)), 'conflict');
      expect(first((await grants()).items).status).toBe('changed');
      await owner`update identities set attrs=attrs||'{"expires_at":"unavailable"}'::jsonb where id=${api}`;
      expect(await grants()).toMatchObject({ total: 0, invalid: 1 });
      await owner`update identities set attrs=attrs||'{"active":false}'::jsonb where id=${api}`;
      expect(await grants()).toMatchObject({ total: 0, invalid: 0, excluded: 1 });
    }));

  it('surfaces explicit empty_scope_warning and scope_warnings when 0 active identities match', () =>
    withRuntimeTestDb(async (app, owner) => {
      await people(owner);
      const { call, scope, grants } = await setup(app, owner);

      // Empty scope (0 selected) -> warning on both scope_get and grants.
      const initialScope = await scope();
      expect(initialScope).toMatchObject({
        selected: 0,
        active_subjects: 0,
        empty_scope_warning: true,
      });
      expect(initialScope.scope_warnings.length).toBeGreaterThan(0);

      const initialGrants = await grants();
      expect(initialGrants).toMatchObject({
        total: 0,
        empty_scope_warning: true,
      });
      expect(initialGrants.scope_warnings).toEqual(initialScope.scope_warnings);

      // Select an identity whose metadata becomes inactive -> 1 selected, 0 active -> warning still active!
      await owner`update identities set attrs=attrs||'{"active":false}'::jsonb where id=${identity}`;
      const inactiveScope = governanceScopeGet.output.parse(
        await call('scope_set', rights([identity]))
      );
      expect(inactiveScope).toMatchObject({
        selected: 1,
        active_subjects: 0,
        empty_scope_warning: true,
      });
      expect(inactiveScope.scope_warnings[0]).toContain('0 active in-scope subjects');
      const inactiveGrants = await grants();
      expect(inactiveGrants).toMatchObject({
        total: 0,
        excluded: 1,
        empty_scope_warning: true,
      });
      expect(inactiveGrants.scope_warnings).toEqual(inactiveScope.scope_warnings);

      // Add an active identity -> active_subjects >= 1 -> warnings clear!
      const activeScope = governanceScopeGet.output.parse(
        await call('scope_set', rights([identity, api], 1))
      );
      expect(activeScope).toMatchObject({
        selected: 2,
        active_subjects: 1,
        empty_scope_warning: false,
        scope_warnings: [],
      });
      const activeGrants = await grants();
      expect(activeGrants).toMatchObject({
        total: 1,
        excluded: 1,
        empty_scope_warning: false,
        scope_warnings: [],
      });

      // Clearing scope back to empty re-enables the empty-scope warning.
      const cleared = governanceScopeGet.output.parse(await call('scope_set', rights([], 2)));
      expect(cleared.empty_scope_warning).toBe(true);
      expect(cleared.scope_warnings.length).toBeGreaterThan(0);
    }));
});

describe('declared metadata', () => {
  it.each([
    ['session_token', 'credential', 'session_token_count'],
    ['password_digest', 'credential_derived', 'other_digest'],
    ['billing_email', 'payment', 'billing_month'],
    ['clientIp', 'network', 'clientIpEnabled'],
    ['workEmail', 'contact', 'workEmailEnabled'],
    ['unit_cost_cents', 'business_figures', 'resolution_rate'],
    ['notes', 'user_content', 'notes_count'],
    ['object_key', 'file_reference', 'object_key_size'],
  ])('suggests a class for %s and rejects a near miss', (field, expected, nearMiss) => {
    expect(classifyName('forms', field, null).suggested).toBe(expected);
    expect(classifyName('forms', field, 'boolean').suggested).toBe('unclassified');
    expect(classifyName('forms', nearMiss, null).suggested).toBe('unclassified');
  });

  it('keeps table suggestions separate from field rules and honors declared types', () => {
    expect(classifyName('team_members', null, null).suggested).toBe('membership');
    expect(classifyName('public.shared_links', null, null).suggested).toBe('sharing');
    expect(classifyName('public.shared_links', 'created_at', null).suggested).toBe('unclassified');
    expect(classifyName('forms', 'email', 'int').suggested).toBe('unclassified');
    expect(classifyName('forms', 'subtotal', 'decimal(10, 2)').suggested).toBe('business_figures');
  });

  it('omits unrelated attributes and assets, detects changes between pages and filters by class', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { data, call } = await setup(app, owner);
      expect((await data()).total).toBe(0);
      await asset(owner);
      const all = await data();
      expect(all.total).toBe(3);
      expect(JSON.stringify(all)).not.toContain('excluded-');
      expect((await data({ data_class: 'contact' })).matching).toBe(1);
      expect((await data({ q: 'FoRmS' })).matching).toBe(3);
      expect(first((await data({ q: 'notes' })).items).type?.text).toBe('text');
      const firstPage = await data({ limit: 1 });
      const next = await data({ cursor: firstPage.next_cursor });
      expect([...firstPage.items, ...next.items]).toEqual(all.items);
      await owner`update assets set last_seen_at=last_seen_at+interval '1 day'`;
      await expectCode(call('data', { cursor: firstPage.next_cursor }), 'conflict');
      await expectCode(call('data', { cursor: 'invalid' }), 'invalid_input');
    }));

  it('validates manual decisions, keeps evidence and restores automatic classification', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { call, data, history } = await setup(app, owner);
      await asset(owner);
      const entry = first((await data({ q: 'notes' })).items);
      expect(entry.suggested).toBe('user_content');
      await expectCode(call('classify', review(entry)), 'invalid_input');
      await call('classify', review(entry, 'contact'));
      await expectCode(call('classify', review(entry, 'payment')), 'conflict');
      const manual = first((await data({ status: 'marked' })).items);
      expect(manual.data_class).toBe('contact');
      await call('classify', review(manual, 'automatic'));
      const automatic = first((await data({ q: 'notes' })).items);
      expect(automatic.data_class).toBe('user_content');
      expect((await history('data', entry.id)).items.map((i) => i.decision)).toEqual([
        'automatic',
        'contact',
      ]);
      await owner`update assets set retired_at=now()`;
      await expectCode(history('data', entry.id), 'not_found');
      await expectCode(call('classify', review(automatic, 'contact')), 'conflict');
    }));

  it('reopens a changed table or field without invalidating reordered metadata', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { call, data } = await setup(app, owner);
      await asset(owner);
      const table = first((await data()).items);
      const text = first((await data({ q: 'notes' })).items);
      await call('classify', review(table, 'business_figures'));
      await call('classify', review(text, 'contact'));
      await owner`update assets set attrs='{"columns":["postal_code",{"name":"notes","type":"text"}]}' where key='forms'`;
      expect((await data({ status: 'marked' })).matching).toBe(2);
      await owner`update assets set attrs='{"columns":["postal_code",{"name":"notes","type":"boolean"}]}' where key='forms'`;
      expect((await data({ status: 'changed' })).matching).toBe(2);
      expect(first((await data({ q: 'notes' })).items).data_class).toBe('unclassified');
    }));

  it('reports malformed, missing, duplicate, clipped and budget-limited column lists', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { data } = await setup(app, owner);
      await owner`insert into assets(kind,key,name,attrs) values
    ('database_object','a','malformed','{"columns":false}'),
    ('database_object','b','duplicate','{"columns":["email",null,"email"]}'),
    ('database_object','c','large',jsonb_build_object('columns',(select jsonb_agg('col_'||n) from generate_series(1,210)n)))`;
      expect(await data()).toMatchObject({
        total: 204,
        invalid: 3,
        names_only: 1,
        clipped: 1,
        partial: false,
      });
      await owner`insert into assets(kind,key,name,attrs)
       select 'database_object','set-'||n,'table-'||n,
         jsonb_build_object('columns',(select jsonb_agg('field_'||i) from generate_series(1,200)i))
       from generate_series(1,55)n`;
      expect(await data({ q: 'no matches' })).toMatchObject({
        partial: true,
        total: 9998,
        matching: 0,
      });
    }));
});
