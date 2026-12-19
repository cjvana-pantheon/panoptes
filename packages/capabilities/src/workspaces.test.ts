import { randomUUID } from 'node:crypto';
import { describe, it, expect } from 'vitest';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import {
  invoke,
  workspaceList,
  workspacePackages,
  servicesRegister,
  servicesArchive,
  workspaceComponents,
  overviewGet,
  intakePreview,
  intakeApply,
  accountsCreate,
  accountsCreateSigninLink,
  peopleCapabilities,
  scopesForRole,
  type Ctx,
} from './index.js';
import {
  ctxFor,
  insertAccount,
  insertToken,
  expectCode,
  tokenActor,
  SYSTEM,
  NOW,
} from './test-support.js';

const [list, update] = peopleCapabilities;
const actor = (db: Sql, id: string, role: 'member' | 'admin' = 'admin') =>
  ctxFor(db, { kind: 'account', id, scopes: scopesForRole(role) });
const load = async (ctx: Ctx, options: object = {}) =>
  workspaceList.output.parse(await invoke(ctx, workspaceList.name, options));
const overview = async (ctx: Ctx) =>
  overviewGet.output.parse(await invoke(ctx, overviewGet.name, {}));
const parts = async (ctx: Ctx, params: object) =>
  workspaceComponents.output.parse(await invoke(ctx, workspaceComponents.name, params));
const team = async (ctx: Ctx, params: object = {}) =>
  list.output.parse(await invoke(ctx, list.name, params));
const source = { repository: 'example/store', workspace: 'apps/cart' };
async function submit(ctx: Ctx, report: unknown, params: object = {}) {
  const doc = {
    ...source,
    branch: 'main',
    commit_sha: 'a'.repeat(40),
    report: JSON.stringify(report),
    ...params,
  };
  const preview = intakePreview.output.parse(await invoke(ctx, intakePreview.name, doc));
  return intakeApply.output.parse(
    await invoke(ctx, intakeApply.name, { ...doc, digest: preview.digest })
  );
}
const bill = (...names: string[]) => ({
  bomFormat: 'CycloneDX',
  specVersion: '1.6',
  version: 1,
  components: names.map((name) => ({ type: 'library', name, version: '2.3.4' })),
});
const issues = (has: boolean) => ({
  format: 'issues-v1',
  tool: 'Quality',
  issues: has ? [{ rule: 'form-label', path: 'src/cart.ts', line: 12, severity: 'high' }] : [],
});

describe('workspace inventory and overview', () => {
  it('starts empty, tracks the entire fourteen-day window, and keeps an omitted finding open', async () => {
    await withRuntimeTestDb(async (db) => {
      const id = await insertAccount(db);
      const ctx = actor(db, id);
      const blank = await overview(ctx);
      expect(blank.metrics.open).toBe(0);
      expect(blank.trend).toHaveLength(14);
      expect(blank.trend.at(-1)?.day).toBe(NOW.toISOString().slice(0, 10));
      expect((await load(ctx)).items).toEqual([]);
      await submit(ctx, issues(true));
      await submit(ctx, issues(false), { commit_sha: 'b'.repeat(40) });
      const result = await load(ctx, { filter: 'unassigned', search: 'CART' });
      expect(result.items[0]).toMatchObject({
        active: 1,
        unassigned: 1,
        urgent: 1,
        reports: 2,
        branches: 1,
        components: 0,
      });
      expect((await load(ctx, { search: 'unrelated' })).items).toEqual([]);
      const summary = await overview(ctx);
      expect(summary.metrics).toMatchObject({
        reports: 2,
        open: 1,
        urgent: 1,
        cases: 0,
        unassigned: 1,
        mine: 0,
        workspaces: 1,
        repos: 1,
      });
      expect(summary.tickets[0]).toMatchObject({
        kind: 'finding',
        severity: 'high',
        mine: false,
        unassigned: true,
      });
      expect(summary.streams[0]).toMatchObject({ open: 0, count: 0 });
      const [ticket] = summary.tickets;
      if (!ticket) throw new Error('missing finding');
      await db`update findings set owner_account_id=${id} where id=${ticket.id}`;
      expect((await overview(ctx)).metrics.mine).toBe(1);
      expect((await load(ctx)).items[0]?.owners[0]?.text).toBe('Person');
      const future = ctxFor(db, ctx.actor, new Date('2040-01-01T12:00:00Z'));
      expect((await load(future, { filter: 'stale' })).items).toHaveLength(1);
      expect((await load(future, { filter: 'late' })).items).toHaveLength(1);
    });
  });
  it('uses the latest bill for each channel and branch, exact name matches and scoped paging', async () => {
    await withRuntimeTestDb(async (db) => {
      const ctx = ctxFor(db, SYSTEM);
      await submit(ctx, bill('legacy'));
      await submit(ctx, bill('ui', 'ui-utils'), { commit_sha: 'b'.repeat(40) });
      await submit(ctx, bill('ui'), { branch: 'next' });
      await submit(ctx, bill('ui'), { workspace: 'apps/products' });
      await submit(ctx, bill('ui-utils'), { workspace: '.' });
      expect((await load(ctx, { component: 'legacy' })).items).toHaveLength(0);
      const page = await load(ctx, { limit: 1, component: 'UI' });
      expect(page.items).toHaveLength(1);
      expect(page.next_cursor).toBeTruthy();
      const more = await load(ctx, { cursor: page.next_cursor, component: 'ui' });
      expect(more.items).toHaveLength(2);
      expect(new Set([...page.items, ...more.items].map((x) => x.workspace.text)).size).toBe(3);
      const inventory = await parts(ctx, { ...source, limit: 1 });
      expect(inventory.next_cursor).toBeTruthy();
      const next = await parts(ctx, { ...source, cursor: inventory.next_cursor });
      expect(next.next_cursor).toBeNull();
      const shared = [...inventory.items, ...next.items].find((r) => r.streams === 2);
      expect(shared?.workspaces).toBe(2);
      const selected = await load(ctx, { component: shared?.name.text, exact: true });
      expect(selected.items).toHaveLength(2);
      expect(selected.items.find((r) => r.workspace.text === 'apps/cart')).toMatchObject({
        components: 2,
        branches: 2,
        reports: 3,
      });
      expect((await parts(ctx, { ...source, search: 'utils' })).items).toHaveLength(1);
      await expectCode(invoke(ctx, workspaceList.name, { cursor: 'incomplete' }), 'invalid_input');
      await expectCode(
        invoke(ctx, workspaceComponents.name, { ...source, workspace: '../x' }),
        'invalid_input'
      );
    });
  });
});
describe('human team access', () => {
  it('enforces admin and human gates, self protection, suspension, restore and role changes', async () => {
    await withRuntimeTestDb(async (db) => {
      const admin = await insertAccount(db);
      const ctx = actor(db, admin);
      const input = { email: 'New@example.test', display_name: 'Example', role: 'member' };
      const member = accountsCreate.output.parse(await invoke(ctx, accountsCreate.name, input));
      expect(member.email).toBe('new@example.test');
      await expectCode(invoke(ctx, accountsCreate.name, input), 'conflict');
      await expectCode(
        invoke(ctx, accountsCreate.name, { ...input, display_name: '  ' }),
        'invalid_input'
      );
      const other = actor(db, member.id, 'member');
      const token = ctxFor(db, tokenActor(randomUUID(), ['admin']));
      for (const caller of [other, token]) {
        for (const name of [
          list.name,
          update.name,
          accountsCreate.name,
          accountsCreateSigninLink.name,
        ])
          await expectCode(invoke(caller, name, {}), 'forbidden');
      }
      expect((await team(ctx, { search: 'EXAMPLE.TEST' })).items).toHaveLength(1);
      const action = { id: member.id, was_role: 'member', was_active: true, operation: 'suspend' };
      await expectCode(
        invoke(ctx, update.name, { ...action, id: admin, was_role: 'admin' }),
        'forbidden'
      );
      const issue = () => invoke(ctx, accountsCreateSigninLink.name, { account_id: member.id });
      await issue();
      await issue();
      const [active] =
        await db`select count(*)::int as n from signin_links where account_id=${member.id} and used_at is null`;
      expect(active?.n).toBe(1);
      const grant = await insertToken(db, { owner: member.id, scopes: ['investigate'] });
      await db`insert into investigator_preferences(account_id,paired_id,enabled) values(${member.id},${grant.id},true)`;
      await db`insert into sessions(account_id,token_hash,expires_at) values(${member.id},${randomUUID()},${new Date(NOW.getTime() + 100000)})`;
      expect((await team(ctx, { search: member.email })).items[0]).toMatchObject({
        keys: 1,
        sessions: 1,
      });
      await invoke(ctx, update.name, action);
      await expectCode(issue(), 'conflict');
      await expectCode(invoke(ctx, update.name, action), 'conflict');
      expect((await team(ctx, { search: member.email })).items[0]).toMatchObject({
        keys: 0,
        sessions: 0,
        disabled_at: NOW,
      });
      expect(await db`select * from signin_links where used_at is null`).toHaveLength(0);
      expect(
        await db`select * from investigator_preferences where enabled or paired_id is not null`
      ).toHaveLength(0);
      await invoke(ctx, update.name, { ...action, operation: 'restore', was_active: false });
      await issue();
      await invoke(ctx, update.name, { ...action, operation: 'admin' });
      await expectCode(invoke(ctx, update.name, action), 'conflict');
      await invoke(ctx, update.name, { ...action, operation: 'revoke', was_role: 'admin' });
      await invoke(ctx, update.name, { ...action, operation: 'member', was_role: 'admin' });
      expect((await team(ctx, { search: member.email })).items[0]).toMatchObject({
        role: 'member',
        disabled_at: null,
      });
    });
  });
  it('serializes mutually conflicting demotions and keeps an active admin', async () => {
    await withRuntimeTestDb(async (db) => {
      const a = await insertAccount(db),
        b = await insertAccount(db);
      const change = (id: string, target: string) =>
        invoke(actor(db, id), update.name, {
          id: target,
          was_role: 'admin',
          was_active: true,
          operation: 'member',
        });
      const results = await Promise.allSettled([change(a, b), change(b, a)]);
      expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
      const rows = await db`select id from accounts where role='admin' and disabled_at is null`;
      expect(rows).toHaveLength(1);
      const stale = actor(db, rows[0]?.id === a ? b : a);
      await expectCode(
        invoke(stale, accountsCreateSigninLink.name, { account_id: a }),
        'forbidden'
      );
      await expectCode(
        invoke(stale, accountsCreate.name, {
          email: 'blocked@example.test',
          display_name: 'Blocked',
          role: 'member',
        }),
        'forbidden'
      );
    });
  });
});

const index = async (ctx: Ctx, params: object = {}) =>
  workspacePackages.output.parse(await invoke(ctx, workspacePackages.name, params));
describe('inventory map', () => {
  it('links current matching receipts to service owners across branches and avoids stale ownership', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await insertAccount(db);
      const reader = await insertAccount(db, { role: 'member' });
      const ctx = actor(db, admin),
        signedIn = actor(db, reader, 'member');
      const expected = 'library / shared@2.3.4';
      expect((await index(signedIn)).items).toEqual([]);
      await submit(ctx, bill('shared', 'other', 'shared-legacy'));
      const newest = await submit(ctx, bill('shared'), { branch: 'release', channel: 'Bundled' });
      await submit(ctx, issues(true));
      await submit(ctx, bill('shared', 'other'), { workspace: 'apps/other' });
      const settings = {
        name: 'Orders',
        owner_account_id: reader,
        criticality: 'critical',
        sensitivity: 'internal',
        initial_workspace: source,
      };
      const service = servicesRegister.output.parse(
        await invoke(ctx, servicesRegister.name, settings)
      );
      const get = () => load(signedIn, { exact: true, component: expected });
      const map = await get();
      expect(map.items).toHaveLength(2);
      expect(map.items.find((r) => r.workspace.text === source.workspace)).toMatchObject({
        format: 'issues',
        service: {
          name: { untrusted: true, text: 'Orders' },
          criticality: 'critical',
          owner: { text: 'Person' },
          active: true,
        },
        inventory: {
          id: newest.id,
          channel: { untrusted: true, text: 'Bundled' },
          branch: { text: 'release' },
          streams: 2,
          stale: 0,
        },
      });
      expect(map.items.find((r) => r.workspace.text === 'apps/other')?.service).toBeNull();
      expect((await load(signedIn, { component: 'shared' })).items.every((r) => !r.inventory)).toBe(
        true
      );
      const matches = await index(signedIn, { filter: 'shared', search: 'SHARED' });
      expect(matches.items).toHaveLength(1);
      expect(matches.items[0]).toMatchObject({
        name: { text: expected, untrusted: true },
        services: 1,
        workspaces: 2,
        streams: 3,
        missing_owner: 1,
        stale: 0,
      });
      expect((await index(signedIn, { filter: 'unowned', search: 'legacy' })).items).toHaveLength(
        0
      );
      expect((await index(signedIn, { filter: 'stale' })).items).toHaveLength(0);
      const future = ctxFor(db, signedIn.actor, new Date('2040-01-01T12:00:00Z'));
      expect((await index(future, { filter: 'stale', search: 'shared@' })).items[0]?.stale).toBe(3);
      await db`update accounts set disabled_at=now() where id=${reader}`;
      expect(
        (await index(ctx, { filter: 'unowned', search: 'legacy' })).items[0]?.missing_owner
      ).toBe(1);
      expect((await load(ctx, { search: 'cart' })).items[0]?.service?.active).toBe(false);
      await invoke(ctx, servicesArchive.name, service);
      expect((await index(ctx, { filter: 'shared', search: 'shared@' })).items[0]).toMatchObject({
        services: 0,
        missing_owner: 2,
      });
      await submit(ctx, bill(), {
        branch: 'release',
        channel: 'Bundled',
        commit_sha: 'b'.repeat(40),
      });
      expect(
        (await load(ctx, { exact: true, component: expected, search: 'cart' })).items[0]?.inventory
          ?.streams
      ).toBe(1);
      await submit(ctx, bill('shared-legacy'), { commit_sha: 'c'.repeat(40) });
      expect(
        (await load(ctx, { exact: true, component: expected, search: 'cart' })).items
      ).toHaveLength(0);
      expect((await index(ctx, { filter: 'shared' })).items).toEqual([]);
    }));
  it('paginates by distinct workspace count and permits read scope only outside CI grants', () =>
    withRuntimeTestDb(async (db) => {
      const ctx = ctxFor(db, SYSTEM);
      const token = tokenActor(randomUUID(), ['read']);
      if (token.kind !== 'token') throw Error('expected token');
      const viewer = ctxFor(db, token);
      await submit(ctx, bill('a', 'b', 'c', 'd'));
      await submit(ctx, bill('d'), { workspace: 'packages/copy' });
      const a = await index(viewer, { limit: 1 });
      expect(a.items[0]?.name.text).toBe('library / d@2.3.4');
      const b = await index(viewer, { limit: 1, cursor: a.next_cursor });
      const c = await index(viewer, { cursor: b.next_cursor });
      expect(c.items).toHaveLength(2);
      expect(new Set([...a.items, ...b.items, ...c.items].map((i) => i.name.text)).size).toBe(4);
      expect((await index(viewer, { search: '%' })).items).toEqual([]);
      await expectCode(
        invoke(viewer, workspacePackages.name, { cursor: 'unknown' }),
        'invalid_input'
      );
      const ci = ctxFor(db, { ...token, ci: { purpose: 'report', ...source, branch: 'main' } });
      await expectCode(invoke(ci, workspacePackages.name, {}), 'forbidden');
    }));
  it('pages a full 4,000-component inventory and preserves unversioned labels', () =>
    withRuntimeTestDb(async (db) => {
      const ctx = ctxFor(db, SYSTEM);
      const components = Array.from({ length: 4000 }, (_, i) => ({
        type: 'library',
        name: 'component-' + i,
      }));
      await submit(ctx, { ...bill(), components });
      const first = await index(ctx, { limit: 200 });
      expect(first.items).toHaveLength(200);
      expect(first.next_cursor).toBeTruthy();
      expect((await index(ctx, { search: 'component-3999' })).items[0]?.name.text).toBe(
        'library / component-3999'
      );
    }));
});
