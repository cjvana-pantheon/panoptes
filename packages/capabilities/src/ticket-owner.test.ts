import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { it, expect } from 'vitest';
import { invoke, intakeApply, intakePreview, scopesForRole, type Actor } from './index.js';
import { ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

async function tickets(db: Sql) {
  const user = async (role: 'admin' | 'member') => ({
    kind: 'account' as const,
    id: await insertAccount(db, { role }),
    scopes: scopesForRole(role),
  });
  const admin = await user('admin');
  const member = await user('member');
  const call = (name: string, input: object = {}, actor: Actor = admin) =>
    invoke(ctxFor(db, actor), name, input);

  const scope = { repository: 'demo/shop', workspace: 'apps/shop' };
  const report = {
    ...scope,
    branch: 'main',
    commit_sha: 'a'.repeat(40),
    report: JSON.stringify({
      format: 'issues-v1',
      tool: 'Quality',
      issues: [{ rule: 'form-label', path: 'src/form.ts', line: 8, severity: 'high' }],
    }),
  };
  const { digest } = intakePreview.output.parse(await call(intakePreview.name, report));
  await call(intakeApply.name, { ...report, digest });
  const [issue] = await db<{ id: string }[]>`select id from findings`;
  const [incident] = await db<{ id: string }[]>`insert into cases(title,written_by_kind,severity)
    values('Handoff','system','high') returning id`;
  if (!incident || !issue) throw new Error('Missing fixture');
  const items = [
    { id: incident.id, kind: 'case', field: 'assignee_account_id', write: 'cases.update' },
    { id: issue.id, kind: 'finding', field: 'owner_account_id', write: 'findings.assign' },
  ] as const;
  const suspend = (active: boolean) =>
    call('people.update', {
      id: member.id,
      was_role: 'member',
      was_active: active,
      operation: active ? 'suspend' : 'restore',
    });
  return { admin, member, items, call, scope, suspend };
}

it('uses the same receipt and active owner filters when preparing an export', () =>
  withRuntimeTestDb(async (db) => {
    const { call, member, scope, items, suspend } = await tickets(db);
    const [, finding] = items;
    await call('findings.assign', { id: finding.id, owner_account_id: member.id });
    const prepare = (q: string, queue = 'all') =>
      call('workflow.tickets', { prepare_export: true, queue, q });
    for (const q of [scope.repository, scope.workspace]) {
      expect(await prepare(q)).toMatchObject({ export_size: 1, items: [{ id: finding.id }] });
    }
    const name = 'Original operator';
    await db`update accounts set display_name=${name} where id=${member.id}`;
    expect(await prepare(name)).toMatchObject({ export_size: 1 });
    await suspend(true);
    expect(await prepare(name)).toMatchObject({ export_size: 0, items: [] });
    expect(await prepare(scope.repository, 'unassigned')).toMatchObject({
      export_size: 1,
      items: [{ owner_name: null, owner_inactive: true }],
    });
  }));

it('rejects stale releases and stale takeovers while preserving deliberate changes on each ticket kind', () =>
  withRuntimeTestDb(async (db) => {
    const { admin, member, items, call } = await tickets(db);
    const reader = tokenActor(randomUUID(), ['read']);
    for (const { id, kind, field, write } of items) {
      const assign = { id, [field]: admin.id, expected_owner: null };
      await expectCode(call(write, assign, reader), 'forbidden');
      await call(write, assign);
      const observed = { id: admin.id, inactive: false };
      await expectCode(call(write, { ...assign, [field]: member.id }, member), 'conflict');
      await call(write, { id, [field]: member.id, expected_owner: observed }, member);
      await expectCode(call(write, { id, [field]: null, expected_owner: observed }), 'conflict');
      expect(await call(kind + 's.get', { id })).toMatchObject({
        [field]: member.id,
        owner_inactive: false,
      });
      await call(
        write,
        { id, [field]: null, expected_owner: { id: member.id, inactive: false } },
        member
      );
      expect(await call(kind + 's.get', { id })).toMatchObject({
        [field]: null,
        owner_inactive: false,
      });
      await expectCode(
        call(write, { id, [field]: null, expected_owner: { id: admin.id } }),
        'invalid_input'
      );
    }
    await expectCode(
      call('cases.update', { id: items[0].id, severity: 'medium', expected_owner: null }),
      'invalid_input'
    );
  }));

it('shows and searches owner names only while the recorded account is active', () =>
  withRuntimeTestDb(async (db) => {
    const { admin, member, items, call, scope, suspend } = await tickets(db);
    const reader = tokenActor(randomUUID(), ['read'], { ownerAccountId: admin.id });
    const triage = tokenActor(randomUUID(), ['triage'], { ownerAccountId: admin.id });
    const empty = { owner_account_id: null, owner_inactive: false, owner_name: null };
    const active = {
      owner_account_id: member.id,
      owner_inactive: false,
      owner_name: { untrusted: true, text: 'Person' },
    };
    const inactive = { owner_account_id: member.id, owner_inactive: true, owner_name: null };
    const search = { queue: 'all', q: 'eRsOn' };
    await expectCode(call('workflow.tickets', search, triage), 'forbidden');
    expect(await call('workflow.tickets', { queue: 'unassigned' }, member)).toMatchObject({
      items: [empty, empty],
    });
    for (const { id, field, write } of items) await call(write, { id, [field]: member.id });
    expect(await call('workflow.tickets', search, reader)).toMatchObject({
      items: [active, active],
    });
    await suspend(true);
    for (const queue of ['all', 'unassigned']) {
      expect.soft(await call('workflow.tickets', { queue })).toMatchObject({
        items: [inactive, inactive],
      });
      expect.soft(await call('workflow.tickets', { ...search, queue }, reader)).toMatchObject({
        items: [],
      });
    }
    for (const q of ['Handoff', scope.workspace]) {
      expect
        .soft(await call('workflow.tickets', { queue: 'unassigned', q }, reader))
        .toMatchObject({
          items: [inactive],
        });
    }
    await suspend(false);
    expect(await call('workflow.tickets', search, member)).toMatchObject({
      items: [active, active],
    });
  }));

it('counts retained assignments as available while suspended and never undoes an intervening claim', () =>
  withRuntimeTestDb(async (db) => {
    const { admin, member, items, call, scope, suspend } = await tickets(db);
    await call('services.register', {
      name: 'Store',
      owner_account_id: admin.id,
      criticality: 'high',
      sensitivity: 'internal',
      initial_workspace: scope,
    });
    for (const { id, field, write } of items) await call(write, { id, [field]: member.id });
    const available = () => call('workflow.tickets', { queue: 'unassigned' });
    expect(await available()).toMatchObject({ items: [] });
    await suspend(true);
    expect(await available()).toMatchObject({
      items: [
        { owner_account_id: member.id, owner_inactive: true },
        { owner_account_id: member.id, owner_inactive: true },
      ],
    });
    expect(await call('cases.search')).toMatchObject({
      items: [{ assignee_account_id: member.id, assignee_name: null, owner_inactive: true }],
    });
    for (const { id, kind, field, write } of items) {
      expect(await call(kind + 's.get', { id })).toMatchObject({
        [field]: member.id,
        owner_inactive: true,
      });
      await expectCode(call('workflow.claim', { id, kind }), 'conflict');
      await expectCode(
        call('workflow.claim', { id, kind, inactive_owner_id: admin.id }),
        'conflict'
      );
      await expectCode(
        call(write, { id, [field]: admin.id, expected_owner: { id: member.id, inactive: false } }),
        'conflict'
      );
    }
    expect(await call('overview.get')).toMatchObject({
      metrics: { open: 2, unassigned: 2, mine: 0 },
      tickets: [{ unassigned: true }, { unassigned: true }],
    });
    expect(await call('workspaces.list', { filter: 'unassigned' })).toMatchObject({
      items: [{ active: 1, unassigned: 1, owners: [] }],
    });
    expect(await call('services.list', { filter: 'attention' })).toMatchObject({
      items: [{ owner_active: true, active: 1, unassigned: 1 }],
    });

    const claim = (kind: string, id: string) =>
      call('workflow.claim', { id, kind, inactive_owner_id: member.id });
    await claim('finding', items[1].id);
    await suspend(false);
    await expectCode(claim('case', items[0].id), 'conflict');
    await expectCode(
      call('cases.update', {
        id: items[0].id,
        assignee_account_id: admin.id,
        expected_owner: { id: member.id, inactive: true },
      }),
      'conflict'
    );
    expect(await available()).toMatchObject({ items: [] });
    expect(await call('workflow.tickets', {}, member)).toMatchObject({
      items: [{ kind: 'case', owner_inactive: false }],
    });
    expect(await call('workflow.tickets')).toMatchObject({
      items: [{ kind: 'finding', owner_account_id: admin.id }],
    });
    expect(await call('overview.get')).toMatchObject({
      metrics: { open: 2, unassigned: 0, mine: 1 },
    });
    expect(await call('workspaces.list', { filter: 'unassigned' })).toMatchObject({ items: [] });
    expect(await call('services.list')).toMatchObject({ items: [{ unassigned: 0 }] });
  }));

it('orders account restoration with a simultaneous transfer or queue claim', () =>
  withRuntimeTestDb(async (db) => {
    const { admin, member, call, items, suspend } = await tickets(db);
    for (const { id, kind, field, write } of items) {
      for (const method of ['claim', 'assign']) {
        await call(write, { id, [field]: member.id });
        await suspend(true);
        const action =
          method === 'claim'
            ? call('workflow.claim', { id, kind, inactive_owner_id: member.id })
            : call(write, {
                id,
                [field]: admin.id,
                expected_owner: { id: member.id, inactive: true },
              });
        const [transfer, restore] = await Promise.allSettled([action, suspend(false)]);
        expect(restore.status).toBe('fulfilled');
        if (transfer.status === 'rejected')
          expect(transfer.reason).toMatchObject({ code: 'conflict' });
        expect(await call(kind + 's.get', { id })).toMatchObject({
          [field]: transfer.status === 'fulfilled' ? admin.id : member.id,
          owner_inactive: false,
        });
      }
    }
  }));

it('only one of two concurrent operators can claim a retained assignment', () =>
  withRuntimeTestDb(async (db) => {
    const { admin, member, call, items, suspend } = await tickets(db);
    const colleague = { ...member, id: await insertAccount(db, { role: 'member' }) };
    const unrelated = await insertAccount(db, { role: 'member' });
    await call('people.update', {
      id: unrelated,
      was_role: 'member',
      was_active: true,
      operation: 'suspend',
    });
    for (const { id, field, write } of items) await call(write, { id, [field]: member.id });
    await suspend(true);
    for (const { id, kind, field } of items) {
      const claim = { kind, id, inactive_owner_id: member.id };
      await expectCode(
        call('workflow.claim', { ...claim, inactive_owner_id: unrelated }),
        'conflict'
      );
      const actors = [admin, colleague];
      const result = await Promise.allSettled(
        actors.map((actor) => call('workflow.claim', claim, actor))
      );
      expect(result.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
      expect(result.find((r) => r.status === 'rejected')).toMatchObject({
        reason: { code: 'conflict' },
      });
      const winner = actors[result.findIndex((r) => r.status === 'fulfilled')];
      expect(await call(kind + 's.get', { id })).toMatchObject({
        [field]: winner?.id,
        owner_inactive: false,
      });
    }
  }));
