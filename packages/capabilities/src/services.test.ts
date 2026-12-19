import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { servicesRecords, serviceReference } from '@panoptes/core/services';
import { describe, it, expect } from 'vitest';
import { type Actor, exposedOverMcp } from './define.js';
import { invokeWith } from './invoke.js';
import { intakeApply, intakeCapabilities, intakePreview } from './intake.js';
import {
  auditRows,
  ctxFor,
  expectCode,
  insertAccount,
  SYSTEM,
  tokenActor,
} from './test-support.js';
import {
  servicesCapabilities,
  servicesList,
  servicesOwners,
  servicesWorkspaces,
} from './services.js';

const scope = { repository: 'demo/store', workspace: 'apps/site' };
const docs = { repository: 'demo/store', workspace: 'apps/docs' };
const metadata = { name: 'Storefront', criticality: 'high', sensitivity: 'internal' };
const issues = (values: string[]) => ({
  format: 'issues-v1',
  tool: 'Quality',
  issues: values.map((severity, index) => ({
    rule: 'label-' + String(index),
    path: 'src/forms.ts',
    line: index + 1,
    severity,
  })),
});
function first<T>(rows: readonly T[]) {
  const item = rows[0];
  if (!item) throw new Error('Expected an item');
  return item;
}
async function setup(app: Sql, owner: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read'],
  };
  await owner`update accounts set display_name='Release lead' where id=${member.id}`;
  const defaults = { ...metadata, owner_account_id: member.id };
  let now = new Date();
  const call = (method: string, input: object = {}, who: Actor = admin) =>
    invokeWith(servicesCapabilities, ctxFor(app, who, now), 'services.' + method, input);
  const save = async (method: string, input: object) =>
    serviceReference.parse(await call(method, input));
  const create = (attrs: object = {}) => save('register', { ...defaults, ...attrs });
  const list = async (input: object = {}, who?: Actor) =>
    servicesList.output.parse(await call('list', input, who));
  const workspaces = async (input: object = {}, who?: Actor) =>
    servicesWorkspaces.output.parse(await call('workspaces', input, who));
  const owners = async (input: object = {}) =>
    servicesOwners.output.parse(await call('owners', input));
  const importReport = async (
    source: object = scope,
    content: object = issues(['high']),
    options: object = {}
  ) => {
    const ctx = ctxFor(app, admin, now);
    const input = {
      branch: 'main',
      commit_sha: 'a'.repeat(40),
      report: JSON.stringify(content),
      ...source,
      ...options,
    };
    const preview = intakePreview.output.parse(
      await invokeWith(intakeCapabilities, ctx, intakePreview.name, input)
    );
    return intakeApply.output.parse(
      await invokeWith(intakeCapabilities, ctx, intakeApply.name, {
        ...input,
        digest: preview.digest,
      })
    );
  };
  return {
    admin,
    member,
    defaults,
    call,
    save,
    create,
    list,
    workspaces,
    owners,
    importReport,
    advance: (days: number) => {
      now = new Date(now.getTime() + days * 86400000);
    },
  };
}

describe('service lifecycle', () => {
  it('starts empty and registers an owner, leaving assignment and context gaps explicit', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { create, member, list, workspaces, save, defaults, admin } = await setup(app, owner);
      expect(await list()).toEqual({
        registered: 0,
        workspaces: 0,
        available: 0,
        attention: 0,
        items: [],
        next_cursor: null,
      });
      expect((await workspaces()).items).toHaveLength(0);
      const initial = await create({ name: '  Payments    web ', criticality: 'unassessed' });
      const current = first((await list({ filter: 'attention' }, member)).items);
      expect(current).toMatchObject({
        ...initial,
        name: { text: 'Payments web', untrusted: true },
        owner: { id: member.id, name: { text: 'Release lead' } },
        owner_active: true,
        criticality: 'unassessed',
        sensitivity: 'internal',
        workspace_count: 0,
        needs_review: true,
      });
      expect(JSON.stringify(current)).not.toContain('@');
      const edit = await save('edit', {
        ...initial,
        ...defaults,
        owner_account_id: admin.id,
        sensitivity: 'restricted',
      });
      expect(edit.revision).not.toBe(initial.revision);
      expect(first((await list()).items)).toMatchObject({
        ...edit,
        sensitivity: 'restricted',
        owner: { id: admin.id },
      });
      await expectCode(save('edit', { ...defaults, ...initial }), 'conflict');
      expect(
        (await auditRows(owner)).filter(
          (r) => r.capability.startsWith('services.') && r.outcome === 'ok'
        )
      ).toHaveLength(2);
    }));

  it('validates names, business labels, active owners and exact known scopes before committing', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { create, list, importReport } = await setup(app, owner);
      await importReport();
      const disabled = await insertAccount(owner, { disabled: true });
      for (const bad of [
        { name: ' ' },
        { name: 'a'.repeat(81) },
        { criticality: 'invalid' },
        { sensitivity: 'other' },
        { owner_account_id: randomUUID() },
        { owner_account_id: disabled },
        { initial_workspace: { ...scope, repository: 'DEMO/store' } },
        { initial_workspace: { ...scope, workspace: 'apps' } },
        { initial_workspace: { ...scope, workspace: '../apps/site' } },
      ]) {
        await expectCode(create(bad), 'invalid_input');
      }
      expect((await list()).registered).toBe(0);
      await create({ initial_workspace: scope });
      await expectCode(create({ name: 'STOREFRONT' }), 'invalid_input');
      await expectCode(create({ name: 'Second', initial_workspace: scope }), 'conflict');
      expect(await list()).toMatchObject({ registered: 1, available: 0 });
    }));

  it('admits members for catalog reads and reserves writes and the owner directory for an active signed-in admin', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { member, admin, call, create, list, workspaces, owners } = await setup(app, owner);
      await create();
      const restricted = servicesCapabilities.filter(
        (c) => c.write || c.name === 'services.owners'
      );
      expect(restricted).toHaveLength(6);
      for (const op of restricted) {
        expect(exposedOverMcp(op)).toBe(false);
        for (const who of [member, SYSTEM, tokenActor(randomUUID(), ['admin'])])
          await expectCode(call(op.name.slice('services.'.length), {}, who), 'forbidden');
      }
      expect((await list({}, member)).registered).toBe(1);
      expect((await workspaces({}, member)).items).toEqual([]);
      await owner`update accounts set role='member' where id=${admin.id}`;
      await expectCode(owners(), 'forbidden');
      await expectCode(create({ name: 'Second' }), 'forbidden');
      await owner`update accounts set role='admin',disabled_at=now() where id=${admin.id}`;
      await expectCode(create({ name: 'Third' }), 'forbidden');
    }));

  it('requires a current local account and allows repairing an inactive owner', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { member, admin, create, save, importReport, list, owners, defaults } = await setup(
        app,
        owner
      );
      await importReport();
      const service = await create({ initial_workspace: scope });
      await importReport(docs);
      await owner`update accounts set disabled_at=now() where id=${member.id}`;
      expect((await owners()).items.map((r) => r.id)).toEqual([admin.id]);
      expect(first((await list({ filter: 'attention' })).items).owner_active).toBe(false);
      expect((await list({ filter: 'assignable' })).items).toHaveLength(0);
      await expectCode(save('membership', { ...service, action: 'add', ...docs }), 'conflict');
      await expectCode(save('edit', { ...service, ...defaults }), 'invalid_input');
      await save('edit', { ...service, ...defaults, owner_account_id: admin.id });
      expect(first((await list()).items)).toMatchObject({
        owner_active: true,
        owner: { id: admin.id },
      });
    }));

  it('serializes competing claims and removes exactly the indicated workspace, preserving both histories', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { create, save, list, workspaces, importReport } = await setup(app, owner);
      await importReport();
      const a = await create(),
        b = await create({ name: 'Checkout' });
      const results = await Promise.allSettled(
        [a, b].map((service) => save('membership', { ...service, action: 'add', ...scope }))
      );
      expect(results.map((r) => r.status).sort()).toEqual(['fulfilled', 'rejected']);
      const { id, revision } = first((await list()).items.filter((x) => x.workspace_count === 1));
      await expectCode(save('membership', { id, revision, action: 'remove', ...docs }), 'conflict');
      const next = await save('membership', { id, revision, action: 'remove', ...scope });
      expect(next.revision).not.toBe(revision);
      expect((await workspaces()).items).toHaveLength(1);
      await expectCode(save('membership', { id, revision, action: 'add', ...scope }), 'conflict');
      await save('membership', { ...next, action: 'add', ...scope });
      const rows = await owner`select * from service_workspaces order by removed_at nulls last`;
      expect(rows).toHaveLength(2);
      const removed = servicesRecords.service_workspaces.fromRow(first(rows));
      expect(removed.removed_at).toBeInstanceOf(Date);
      expect(removed.workspace.text).toBe(scope.workspace);
      expect(await owner`select id from findings`).toHaveLength(1);
      await expect(app`delete from service_workspaces`).rejects.toMatchObject({ code: '42501' });
      await expect(app`delete from services`).rejects.toMatchObject({ code: '42501' });
      await expect(
        owner`update service_workspaces set workspace='other' where removed_at is null`
      ).rejects.toMatchObject({ code: '23503' });
    }));

  it('archives, releases scopes, and restores without reclaiming transferred workspaces', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { create, save, list, workspaces, defaults, importReport } = await setup(app, owner);
      await importReport();
      await importReport(docs);
      const one = await create({ initial_workspace: scope });
      const two = await save('membership', { ...one, ...docs, action: 'add' });
      await expectCode(save('archive', one), 'conflict');
      const archived = await save('archive', two);
      expect(await list()).toMatchObject({ registered: 0, available: 2 });
      expect(first((await list({ filter: 'archived' })).items)).toMatchObject({
        ...archived,
        workspace_count: 0,
      });
      await expectCode(save('edit', { ...archived, ...defaults }), 'conflict');
      await expectCode(save('membership', { ...archived, ...docs, action: 'add' }), 'conflict');
      const next = await create({ name: 'New owner', initial_workspace: docs });
      await save('restore', { ...archived, ...defaults });
      expect(await list()).toMatchObject({ registered: 2, available: 1 });
      expect((await workspaces({ service_id: next.id })).items).toHaveLength(1);
      expect((await workspaces({ service_id: one.id })).items).toEqual([]);
      expect(
        servicesRecords.services.fromRow(
          first(await owner`select * from services where id=${one.id}`)
        ).name.text
      ).toBe(metadata.name);
    }));
});

describe('service coverage', () => {
  it('counts unique active tickets across all receipts without confusing similarly named workspaces or replacing assignments', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { create, save, importReport, list, workspaces, advance, member, admin, defaults } =
        await setup(app, owner);
      await importReport(scope, issues(['high', 'low', 'critical']));
      const latest = await importReport(scope, issues(['high', 'low', 'critical']), {
        branch: 'release',
      });
      await importReport(docs, issues(['medium']));
      await importReport({ ...scope, repository: 'other/store' });
      const one = await create({ initial_workspace: scope });
      expect(await list()).toMatchObject({
        registered: 1,
        workspaces: 3,
        available: 2,
        attention: 1,
      });
      expect(first((await list()).items)).toMatchObject({
        active: 3,
        urgent: 2,
        overdue: 0,
        unassigned: 3,
        last_report_id: latest.id,
      });
      await importReport(scope, issues([]), { commit_sha: 'b'.repeat(40) });
      expect(first((await list()).items)).toMatchObject({ active: 3, coverage_gaps: 1 });
      const next = await save('membership', { ...one, ...docs, action: 'add' });
      expect(first((await list()).items)).toMatchObject({ active: 4, workspace_count: 2 });
      await owner`update findings set owner_account_id=${member.id}`;
      await owner`update findings set status='fixed',resolved_at=now() where severity='low'`;
      await owner`update findings set status='triaged' where severity='medium'`;
      await owner`update findings set status='awaiting_promotion' where severity='critical'`;
      advance(8);
      expect(first((await list({ filter: 'overdue' })).items)).toMatchObject({
        active: 3,
        urgent: 2,
        overdue: 1,
        unassigned: 0,
      });
      expect(first((await list({ filter: 'urgent' })).items).id).toBe(one.id);
      const linked = await workspaces({ service_id: one.id, q: 'apps/site' });
      expect(first(linked.items)).toMatchObject({
        repository: { text: scope.repository },
        workspace: { text: scope.workspace },
        active: 2,
        urgent: 2,
        overdue: 1,
        evidence: 'empty',
      });
      await save('edit', { ...defaults, ...next, owner_account_id: admin.id, criticality: 'low' });
      expect(await owner`select distinct owner_account_id from findings`).toEqual([
        { owner_account_id: member.id },
      ]);
      await owner`update accounts set disabled_at=now() where id=${member.id}`;
      expect(first((await list()).items)).toMatchObject({
        owner_active: true,
        unassigned: 3,
        urgent: 2,
      });
    }));
  it('shows explicit empty, skipped, absent and stale issue evidence independently of a newer component receipt', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { create, importReport, list, workspaces, advance, member } = await setup(app, owner);
      const bill = { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components: [] };
      await importReport(scope, bill);
      const service = await create({ initial_workspace: scope });
      const row = async () => first((await workspaces({ service_id: service.id })).items);
      expect(await row()).toMatchObject({ evidence: 'missing', issues_at: null, active: 0 });
      await importReport(scope, issues([]));
      expect((await row()).evidence).toBe('empty');
      await importReport(scope, {
        version: '2.1.0',
        runs: [{ tool: { driver: { name: 'Quality' } }, results: [{ kind: 'pass' }] }],
      });
      expect((await row()).evidence).toBe('partial');
      const issueReceipt = await importReport(scope, issues(['medium']), { branch: 'work' });
      await owner`update findings set owner_account_id=${member.id}`;
      expect(await row()).toMatchObject({ evidence: 'recent', report_id: issueReceipt.id });
      expect((await list()).attention).toBe(0);
      const latest = await importReport(scope, bill, { branch: 'latest' });
      expect(await row()).toMatchObject({ report_id: latest.id, format: 'cyclonedx', active: 1 });
      advance(8);
      expect((await row()).evidence).toBe('stale');
      expect(first((await list({ filter: 'attention' })).items)).toMatchObject({
        coverage_gaps: 1,
        unassigned: 0,
        urgent: 0,
      });
    }));
  it('searches literal names and paths and pages all three lists without leaking inactive directory entries', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { create, owners, list, workspaces, call, importReport } = await setup(app, owner);
      await importReport();
      await importReport(docs);
      await importReport({ ...scope, workspace: '.' });
      const page = await workspaces({ limit: 1 });
      const rest = await workspaces({ cursor: page.next_cursor });
      expect([...page.items, ...rest.items].map((w) => w.workspace.text)).toEqual([
        '.',
        'apps/docs',
        'apps/site',
      ]);
      await create({ initial_workspace: scope });
      await create({ name: 'Orders' });
      const a = await list({ limit: 1 });
      expect(first(a.items).name.text).toBe('Orders');
      expect(first((await list({ cursor: a.next_cursor })).items).name.text).toBe(metadata.name);
      expect((await list({ q: 'release lead' })).items).toHaveLength(2);
      for (const q of ['FRONT', 'demo/store', 'apps/site'])
        expect((await list({ q })).items.map((x) => x.name.text)).toEqual([metadata.name]);
      expect((await list({ q: '%' })).items).toHaveLength(0);
      const people = await owners({ limit: 1 });
      const more = await owners({ cursor: people.next_cursor });
      expect(first(more.items).name.text).toBe('Release lead');
      expect(first((await owners({ q: 'lead' })).items).id).toBe(first(more.items).id);
      for (const method of ['list', 'workspaces', 'owners']) {
        await expectCode(call(method, { cursor: 'invalid' }), 'invalid_input');
        await expectCode(call(method, { limit: 0 }), 'invalid_input');
        await expectCode(call(method, { q: 'x'.repeat(421) }), 'invalid_input');
      }
    }));
});
