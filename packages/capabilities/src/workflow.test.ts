import { randomUUID } from 'node:crypto';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { it, expect } from 'vitest';
import { z } from 'zod';
import { assetsCapabilities } from './assets.js';
import type { Actor } from './define.js';
import { findingsCapabilities } from './findings.js';
import { refinedCapabilities } from './refined.js';
import { invokeWith } from './invoke.js';
import { processWorkflow, workflowCapabilities } from './workflow.js';
import { NOW, SYSTEM, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

const catalog = [
  ...assetsCapabilities,
  ...findingsCapabilities,
  ...refinedCapabilities,
  ...workflowCapabilities,
];
const objectId = z.object({ id: z.guid() });
const paged = z.object({ items: z.array(objectId), next_cursor: z.string().nullable() });
const preview = z.object({ stamp: z.string(), count: z.int() });
const defaults = z.object({
  revision: z.guid(),
  require_review: z.boolean(),
  critical: z.int(),
  high: z.int(),
  medium: z.int(),
  low: z.int(),
});
const day = (offset: number) => new Date(NOW.getTime() + 86400000 * offset);
const initial = {
  source: 'scanner',
  asset_key: 'repo:sample',
  rule_id: 'lint.item',
  title: 'Imported <b>entry</b>',
  severity: 'high',
  ref: 'main',
  anchor: 'first',
  location: { path: 'ui/start.ts' },
  evidence: { kind: 'sample' },
};

async function fixture(db: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(db), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(db, { role: 'member' }),
    scopes: ['triage', 'read'],
  };
  const call = (name: string, args: object = {}, actor: Actor = admin, at = NOW) =>
    invokeWith(catalog, ctxFor(db, actor, at), name, args);
  const asset = { kind: 'repo', key: 'repo:sample', name: 'Example' };
  await call('assets.upsert', asset);
  const finding = objectId.parse(await call('findings.file', initial)).id;
  return { call, admin, member, asset, finding };
}

it('only manages declared assets, preserves hierarchy and updates report identity across branches', () =>
  withRuntimeTestDb(async (db) => {
    const { call, admin, member, asset, finding } = await fixture(db);
    await expectCode(call('assets.upsert', asset, member), 'forbidden');
    await expectCode(call('assets.upsert', { ...asset, kind: 'site' }), 'conflict');
    const child = {
      kind: 'package',
      name: 'Example package',
      key: 'package:sample',
      parent_key: asset.key,
    };
    await call('assets.upsert', child);
    await expectCode(
      call('assets.upsert', { ...child, key: 'sub', parent_key: child.key }),
      'invalid_input'
    );
    expect(await call('assets.list', { parent_key: asset.key })).toMatchObject({
      items: [{ name: { text: child.name, untrusted: true } }],
    });
    await expectCode(call('findings.file', { ...initial, asset_key: 'missing' }), 'not_found');
    expect(
      await call('findings.file', { ...initial, ref: 'release' }, admin, day(1))
    ).toMatchObject({ created: false, id: finding, first_seen_at: NOW, last_seen_at: day(1) });
    expect(await call('findings.get', { id: finding })).toMatchObject({
      title: { text: initial.title, untrusted: true },
      seen_on: { untrusted: true },
      evidence: { untrusted: true },
    });
    const dates = z
      .object({ seen_on: z.object({ text: z.string() }) })
      .parse(await call('findings.get', { id: finding }));
    expect(dates.seen_on.text).toContain('release');
    await call('findings.triage', { id: finding, status: 'fixed', reason: 'Updated' });
    expect(
      await call('findings.file', { ...initial, severity: 'critical' }, admin, day(-1))
    ).toMatchObject({ id: finding, status: 'fixed', last_seen_at: day(1) });
    expect(await call('findings.get', { id: finding })).toMatchObject({ severity: 'high' });
    expect(await call('findings.file', initial, admin, day(2))).toMatchObject({
      id: finding,
      status: 'open',
    });
    await db`update assets set retired_at=now() where key=${asset.key}`;
    await expectCode(call('assets.upsert', asset), 'conflict');
    await expectCode(call('findings.file', initial), 'not_found');
  }));

it('uses the exact same selection for group review, member list and atomic changes', () =>
  withRuntimeTestDb(async (db) => {
    const { member, call, admin, finding } = await fixture(db);
    const recent = objectId.parse(
      await call(
        'findings.file',
        { ...initial, title: 'Recent entry', anchor: 'later' },
        admin,
        day(29)
      )
    );
    const filters = {
      q: 'ENTRY',
      source: 'scanner',
      severity: 'high',
      repo: 'sample',
      overdue: true,
    };
    const read = async () =>
      z
        .object({
          items: z.array(z.object({ key: z.string(), revision: z.string(), count: z.int() })),
        })
        .parse(await call('findings.groups', filters, member, day(31))).items[0];
    const group = await read();
    expect(group?.count).toBe(1);
    expect(
      await call('findings.search', { ...filters, group: group?.key }, member, day(31))
    ).toMatchObject({ items: [{ id: finding, overdue: true }] });
    const input = {
      filters,
      key: group?.key,
      revision: group?.revision,
      change: { action: 'assign' },
    };
    await call('findings.group_action', input, member, day(31));
    await expectCode(call('findings.group_action', input, member, day(31)), 'conflict');
    await call(
      'findings.group_action',
      {
        ...input,
        revision: (await read())?.revision,
        change: { action: 'comment', body: 'Review' },
      },
      member,
      day(31)
    );
    await call(
      'findings.group_action',
      {
        ...input,
        revision: (await read())?.revision,
        change: { action: 'status', status: 'triaged', reason: 'Reviewed' },
      },
      member,
      day(31)
    );
    expect(await call('findings.get', { id: finding })).toMatchObject({
      owner_account_id: member.id,
      status: 'triaged',
      comments_total: 2,
    });
    expect(await call('findings.get', recent)).toMatchObject({
      owner_account_id: null,
      status: 'open',
      comments_total: 0,
    });
    await expectCode(
      call('findings.group_action', {
        ...input,
        change: { action: 'status', status: 'accepted_risk', reason: 'Invalid' },
      }),
      'invalid_input'
    );
    await expectCode(
      call('findings.assign', { id: finding, owner_account_id: randomUUID() }),
      'invalid_input'
    );
    await expectCode(call('findings.comment', { id: finding, body: ' ' }), 'invalid_input');
  }));

it('applies deadline policy revisions to active tickets and preserves resolved targets', () =>
  withRuntimeTestDb(async (db) => {
    const { member, call, admin, finding } = await fixture(db);
    const policy = defaults.parse(await call('workflow.due_get'));
    expect(policy).toMatchObject({ critical: 7, high: 30, medium: 90, low: 180 });
    await expectCode(call('workflow.due_set', policy, member), 'forbidden');
    await expectCode(call('workflow.due_set', { ...policy, critical: 0 }), 'invalid_input');
    const next = defaults.parse(await call('workflow.due_set', { ...policy, high: 5 }));
    await expectCode(call('workflow.due_set', policy), 'conflict');
    expect(await call('findings.get', { id: finding }, admin, day(5))).toMatchObject({
      overdue: false,
      due_at: day(5),
    });
    expect(await call('findings.get', { id: finding }, admin, day(6))).toMatchObject({
      overdue: true,
    });
    await call('findings.triage', { id: finding, status: 'fixed', reason: 'Done' }, admin, day(7));
    await call('workflow.due_set', { ...next, high: 20 });
    expect(
      (await db`select target_at,due_at from workflow_tickets where id=${finding}`)[0]
    ).toEqual({ target_at: day(5), due_at: null });
  }));

it('handles competing claims, dated and undated work, cursor ties and caller visibility', () =>
  withRuntimeTestDb(async (db) => {
    const { member, call, admin, finding } = await fixture(db);
    const claim = { kind: 'finding', id: finding };
    const settled = await Promise.allSettled(
      [member, admin].map((user) => call('workflow.claim', claim, user))
    );
    expect(settled.filter((s) => s.status === 'fulfilled')).toHaveLength(1);
    await expectCode(call('workflow.claim', claim), 'conflict');
    await call('findings.assign', { id: finding, owner_account_id: member.id });
    const second = objectId.parse(await call('findings.file', { ...initial, anchor: 'second' }));
    await call('workflow.claim', { kind: 'finding', ...second }, member);
    const info = objectId.parse(
      await call('findings.file', { ...initial, anchor: 'third', severity: 'info' })
    );
    await call('workflow.claim', { kind: 'finding', ...info }, member);
    const first = paged.parse(await call('workflow.tickets', { limit: 1 }, member));
    const rest = paged.parse(
      await call('workflow.tickets', { limit: 2, cursor: first.next_cursor }, member)
    );
    expect([...first.items, ...rest.items].map((i) => i.id)).toEqual([
      ...[finding, second.id].sort(),
      info.id,
    ]);
    expect(await call('workflow.tickets', { due: 'none' }, member)).toMatchObject({
      items: [info],
    });
    expect(await call('workflow.tickets', {}, admin)).toMatchObject({ items: [] });
    expect(paged.parse(await call('workflow.tickets', { queue: 'all' }, admin)).items).toHaveLength(
      3
    );
    expect(
      paged.parse(await call('workflow.tickets', { queue: 'all', due: 'overdue' }, member, day(31)))
        .items
    ).toHaveLength(2);
    expect(
      paged.parse(await call('workflow.tickets', { queue: 'unassigned' }, admin)).items
    ).toHaveLength(0);
    await expectCode(call('workflow.tickets', { cursor: 'invalid' }), 'invalid_input');
  }));

it('bounds export preparation while keeping regular ticket pages and permissions unchanged', () =>
  withRuntimeTestDb(async (db) => {
    const { call, admin, member, finding } = await fixture(db);
    const prepare = (input: object, actor: Actor = member) =>
      call('workflow.tickets', { prepare_export: true, limit: 1, ...input }, actor);
    expect(await prepare({})).toEqual({ items: [], next_cursor: null, export_size: 0 });
    await expectCode(prepare({}, SYSTEM), 'forbidden');
    await expectCode(prepare({}, tokenActor(randomUUID(), ['triage'])), 'forbidden');
    await expectCode(prepare({ prepare_export: 'yes' }), 'invalid_input');
    await expectCode(prepare({ cursor: 'invalid' }), 'invalid_input');
    await db`insert into cases(title,severity,written_by_kind,opened_at,updated_at,last_alert_at)
      select 'Work '||n,case when n=1 then 'info' else 'low' end,'system',${NOW},${NOW},${NOW}
      from generate_series(1,10000) n`;
    const across = { queue: 'all' };
    expect(await prepare(across, admin)).toEqual({
      export_size: 'over_limit',
      items: [],
      next_cursor: null,
    });
    const cases = { ...across, kind: 'case' };
    const first = await prepare(cases);
    expect(first).toMatchObject({ export_size: 10000, items: [{ kind: 'case' }] });
    const { next_cursor: cursor } = paged.parse(first);
    expect(cursor).toBeTruthy();
    await expectCode(prepare({ ...cases, cursor }), 'invalid_input');
    for (const input of [across, { ...cases, cursor }, { ...cases, prepare_export: false }]) {
      const ordinary = await call('workflow.tickets', { ...input, limit: 1 }, member);
      expect(ordinary).not.toHaveProperty('export_size');
      expect(paged.parse(ordinary).items).toHaveLength(1);
    }
    expect(await prepare({ ...cases, due: 'none' })).toMatchObject({ export_size: 1 });
    expect(await prepare({ ...cases, severity: 'low' })).toMatchObject({ export_size: 9999 });
    expect(await prepare({ ...cases, q: 'WORK 999' })).toMatchObject({ export_size: 11 });
    expect(await prepare({ ...cases, q: '%' })).toMatchObject({ export_size: 0 });
    await call('findings.assign', { id: finding, owner_account_id: member.id });
    expect(await prepare({ queue: 'unassigned' })).toMatchObject({ export_size: 10000 });
    expect(await prepare({})).toMatchObject({ export_size: 1, items: [{ id: finding }] });
    for (const [due, offset] of [
      ['week', 25],
      ['overdue', 31],
    ] as const) {
      expect(
        await call('workflow.tickets', { prepare_export: true, due }, member, day(offset))
      ).toMatchObject({ export_size: 1, items: [{ id: finding }] });
    }
  }));

it('requires human review, enforces independent approval, rejects stale requests and expires on time', () =>
  withRuntimeTestDb(async (db) => {
    const { member, call, admin, finding } = await fixture(db);
    const policy = defaults.parse(await call('workflow.due_get'));
    const enabled = { ...policy, require_review: true };
    await expectCode(call('workflow.due_set', enabled), 'invalid_input');
    await insertAccount(db);
    await call('workflow.due_set', enabled);
    const ask = { finding_id: finding, reason: 'Awaiting maintenance', days: 2 };
    await expectCode(call('workflow.exceptions_request', { ...ask, days: 91 }), 'invalid_input');
    await expectCode(
      call('findings.triage', { id: finding, status: 'accepted_risk', reason: 'No deadline' }),
      'invalid_input'
    );
    const own = objectId.parse(await call('workflow.exceptions_request', ask));
    const decision = { ...own, decision: 'approve', note: 'Reviewed' };
    await expectCode(call('workflow.exceptions_decide', decision), 'forbidden');
    expect(await call('workflow.exceptions_list', {}, member)).toMatchObject({ items: [] });
    await call('workflow.exceptions_decide', { ...decision, decision: 'decline' });
    const next = objectId.parse(await call('workflow.exceptions_request', ask, member));
    await expectCode(call('workflow.exceptions_request', ask, member), 'conflict');
    for (const user of [member, SYSTEM, tokenActor(randomUUID(), ['admin'])])
      await expectCode(
        call('workflow.exceptions_decide', { ...decision, ...next }, user),
        'forbidden'
      );
    await call('workflow.exceptions_decide', { ...decision, ...next });
    await expectCode(call('workflow.exceptions_decide', { ...decision, ...next }), 'conflict');
    expect(await call('findings.get', { id: finding })).toMatchObject({
      status: 'accepted_risk',
      due_at: null,
      expires_at: day(2),
    });
    await processWorkflow(db, day(2));
    expect(await call('findings.get', { id: finding })).toMatchObject({
      status: 'open',
      due_at: day(30),
    });
    const stale = objectId.parse(await call('workflow.exceptions_request', ask, member, day(3)));
    await expectCode(
      call('workflow.exceptions_decide', { ...decision, ...stale }, admin, day(10)),
      'conflict'
    );
    await processWorkflow(db, day(10));
    expect(await call('workflow.exceptions_list', { state: 'pending' })).toMatchObject({
      items: [],
    });
  }));

it('previews exactly scoped rules, records each occurrence once, and withdraws pending proposals on retirement', () =>
  withRuntimeTestDb(async (db) => {
    const { admin, member, call, finding } = await fixture(db);
    const rule = {
      kind: 'finding',
      name: 'UI review',
      filters: {
        repo: 'sample',
        path_prefix: 'ui/',
        asset_kind: 'repo',
        rule_id: initial.rule_id,
        source: 'scanner',
      },
      actions: {
        label: 'Follow up',
        owner_account_id: member.id,
        notify: true,
        due_days: 3,
        exception: { days: 2, reason: 'Pending release' },
      },
    };
    await call('findings.file', { ...initial, anchor: 'other', severity: 'critical' });
    await expectCode(call('workflow.rules_preview', rule, member), 'forbidden');
    await expectCode(call('workflow.rules_preview', { ...rule, filters: {} }), 'invalid_input');
    await expectCode(
      call('workflow.rules_preview', { ...rule, actions: { approve: true } }),
      'invalid_input'
    );
    const { stamp, count } = preview.parse(await call('workflow.rules_preview', rule));
    expect(count).toBe(1);
    expect(await db`select id from workflow_rules`).toHaveLength(0);
    await expectCode(call('workflow.rules_save', { ...rule, stamp, name: 'Changed' }), 'conflict');
    await expectCode(call('workflow.rules_save', { ...rule, stamp }, admin, day(1)), 'conflict');
    const created = objectId.parse(await call('workflow.rules_save', { ...rule, stamp }));
    await Promise.all([processWorkflow(db, NOW), processWorkflow(db, NOW)]);
    expect(await call('findings.get', { id: finding })).toMatchObject({
      status: 'open',
      request_state: 'pending',
      owner_account_id: member.id,
      due_at: day(3),
      labels: [{ text: 'Follow up' }],
    });
    await call('findings.file', { ...initial, severity: 'medium' });
    await processWorkflow(db, day(1));
    expect(await call('workflow.rules_list')).toMatchObject({
      rules: [{ id: created.id, applications: 2 }],
    });
    await call('workflow.rules_remove', created);
    expect(await call('workflow.exceptions_list', { state: 'pending' })).toMatchObject({
      items: [],
    });
    expect(
      paged.parse(await call('workflow.applications', { rule_id: created.id })).items
    ).toHaveLength(2);
    expect(await db`select id from response_actions`).toHaveLength(0);
  }));

it('opens and assigns one case for an existing alert and requests a checklist once', () =>
  withRuntimeTestDb(async (db) => {
    const { admin, call } = await fixture(db);
    await db`with d as (
    insert into detections(key,title,severity,definition,created_by)
      values('sample_item','Report review','low','{}','system') returning id)
    insert into alerts(detection_id,severity,first_event_at,last_event_at) select id,'low',now(),now() from d`;
    const draft = {
      name: 'Follow up',
      kind: 'alert',
      filters: { rule_id: 'sample_item' },
      actions: {
        playbook: 'case_review',
        open_case: true,
        owner_account_id: admin.id,
        due_days: 2,
      },
    };
    const { stamp } = preview.parse(await call('workflow.rules_preview', draft));
    await call('workflow.rules_save', { ...draft, stamp });
    await processWorkflow(db, NOW);
    await processWorkflow(db, NOW);
    expect(await call('workflow.tickets', { kind: 'case', due: 'week' })).toMatchObject({
      items: [{ title: { text: 'Report review' }, due_at: day(2) }],
    });
    expect(await call('workflow.applications')).toMatchObject({
      items: [{ kind: 'alert', playbook: 'case_review' }],
    });
    expect(await db`select id from analysis_items where kind='case'`).toHaveLength(1);
    expect(await db`select id from response_actions`).toHaveLength(0);
  }));

it('restores the previous queue on severity change and never undoes a manual resolution', () =>
  withRuntimeTestDb(async (db) => {
    const { call, admin, member, finding } = await fixture(db);
    const request = { finding_id: finding, reason: 'Short review', days: 5 };
    const approve = async (when: Date) => {
      const key = objectId.parse(await call('workflow.exceptions_request', request, member, when));
      await call(
        'workflow.exceptions_decide',
        { ...key, decision: 'approve', note: 'Time limited' },
        admin,
        when
      );
    };
    await call('findings.triage', {
      id: finding,
      status: 'awaiting_promotion',
      reason: 'Submitted',
    });
    await approve(NOW);
    await call('findings.file', { ...initial, severity: 'critical' }, admin, day(1));
    expect(await call('findings.get', { id: finding })).toMatchObject({
      severity: 'critical',
      status: 'awaiting_promotion',
      request_state: null,
      resolved_at: null,
      expires_at: null,
      suppressed_reason: null,
      due_at: day(7),
    });
    await expectCode(call('workflow.exceptions_request', request, member, day(1)), 'invalid_input');
    await call('findings.file', initial, admin, day(2));
    await approve(day(2));
    await call(
      'findings.triage',
      { id: finding, status: 'fixed', reason: 'Shipped' },
      member,
      day(3)
    );
    await processWorkflow(db, day(8));
    expect(await call('findings.get', { id: finding })).toMatchObject({
      status: 'fixed',
      resolved_at: day(3),
      request_state: null,
    });
    expect(
      paged.parse(await call('workflow.exceptions_list', { state: 'superseded' }, member, day(8)))
        .items
    ).toHaveLength(2);
  }));

it('limits one group change to 500 and keeps paging stable across tied severities and timestamps', () =>
  withRuntimeTestDb(async (db) => {
    const { call, member } = await fixture(db);
    await db`insert into findings(asset_id,fingerprint,source,rule_id,title,severity,first_seen_at,last_seen_at)
  select asset_id, 'entry-' || v,source,rule_id,title,severity,first_seen_at,last_seen_at
  from findings cross join generate_series(1,500) v`;
    const first = paged.parse(await call('findings.search', { limit: 200 }, member));
    const second = paged.parse(
      await call('findings.search', { limit: 200, cursor: first.next_cursor }, member)
    );
    const third = paged.parse(
      await call('findings.search', { limit: 200, cursor: second.next_cursor }, member)
    );
    expect(
      new Set([...first.items, ...second.items, ...third.items].map(({ id }) => id)).size
    ).toBe(501);
    expect(third.next_cursor).toBeNull();
    const groups = z
      .object({
        items: z.array(
          z.object({
            key: z.string(),
            revision: z.string(),
            count: z.int(),
            can_apply: z.boolean(),
          })
        ),
      })
      .parse(await call('findings.groups', {}, member));
    const group = groups.items[0];
    expect(group).toMatchObject({ count: 501, can_apply: false });
    await expectCode(
      call(
        'findings.group_action',
        {
          key: group?.key,
          revision: group?.revision,
          filters: {},
          change: { action: 'assign' },
        },
        member
      ),
      'invalid_input'
    );
    expect(await db`select id from findings where owner_account_id is not null`).toHaveLength(0);
  }));

it('checks preview ownership and timing and respects active owners and the shortest matching override', () =>
  withRuntimeTestDb(async (db) => {
    const { call, admin, member, finding } = await fixture(db);
    const colleague: Actor = { kind: 'account', id: await insertAccount(db), scopes: ['admin'] };
    await call('workflow.claim', { kind: 'finding', id: finding }, member);
    for (const [index, days] of [10, 4, 6].entries()) {
      const draft = {
        name: 'Rule ' + index,
        kind: 'finding',
        filters: { repo: 'sample' },
        actions: { owner_account_id: admin.id, due_days: days, label: 'Review' },
      };
      const { stamp } = preview.parse(await call('workflow.rules_preview', draft));
      await expectCode(call('workflow.rules_save', { ...draft, stamp }, colleague), 'conflict');
      await expectCode(
        call('workflow.rules_save', { ...draft, stamp }, admin, new Date(NOW.getTime() + 600000)),
        'conflict'
      );
      await call('workflow.rules_save', { ...draft, stamp });
      await expectCode(call('workflow.rules_save', { ...draft, stamp }), 'conflict');
    }
    await processWorkflow(db, NOW);
    expect(await call('findings.get', { id: finding })).toMatchObject({
      owner_account_id: member.id,
      due_at: day(4),
      labels: [{ text: 'Review' }],
    });
    expect(
      await db`select id from workflow_applications where outcome->>'assigned'='false'`
    ).toHaveLength(3);
    await db`update accounts set disabled_at=now() where id=${admin.id}`;
    await expectCode(
      call(
        'workflow.rules_preview',
        {
          name: 'Invalid owner',
          kind: 'finding',
          filters: {},
          actions: { owner_account_id: admin.id },
        },
        colleague
      ),
      'invalid_input'
    );
  }));

it('unifies critical and overdue work without changing ordinary tickets or their receipt origin', () =>
  withRuntimeTestDb(async (db) => {
    const { call, finding } = await fixture(db);
    const reader = tokenActor(randomUUID(), ['read']);
    const urgent = { queue: 'all', priority_only: true, prepare_export: true };
    await expectCode(
      call('workflow.tickets', urgent, tokenActor(randomUUID(), ['triage'])),
      'forbidden'
    );
    expect(await call('workflow.tickets', urgent, reader, day(30))).toMatchObject({
      export_size: 0,
      items: [],
    });
    const critical = objectId.parse(
      await call('findings.file', {
        ...initial,
        anchor: 'second',
        severity: 'critical',
        location: { path: 'src/example.ts', branch: 'main', commit: 'b'.repeat(40) },
      })
    ).id;
    await db`insert into cases(title,written_by_kind,severity,opened_at) values ('Northwind Ledger','system','critical',${day(30)})`;
    await db`insert into cases(title,written_by_kind,severity,opened_at) values ('Other','system','medium',${day(30)})`;
    expect(
      await call('workflow.tickets', { ...urgent, queue: 'mine' }, reader, day(31))
    ).toMatchObject({ export_size: 0 });
    const first = await call('workflow.tickets', { ...urgent, limit: 1 }, reader, day(31));
    expect(first).toMatchObject({
      export_size: 3,
      items: [
        {
          id: critical,
          overdue: true,
          repository: null,
          review: {
            asset_key: { untrusted: true, text: 'repo:sample' },
            source: { text: 'scanner' },
            rule_id: { text: initial.rule_id },
            path: { text: 'src/example.ts' },
            branch: { text: 'main' },
            commit: 'b'.repeat(40),
            observed_at: NOW,
          },
        },
      ],
    });
    const cursor = z.object({ next_cursor: z.string() }).parse(first).next_cursor;
    expect(
      await call('workflow.tickets', { queue: 'all', priority_only: true, cursor }, reader, day(31))
    ).toMatchObject({
      items: [
        { id: finding, review: { branch: null, commit: null } },
        { kind: 'case', overdue: false, review: null },
      ],
      next_cursor: null,
    });
    const ordinary = await call('workflow.tickets', { queue: 'all' }, reader, day(31));
    expect(JSON.stringify(ordinary)).not.toContain('"review"');
    await db`update findings set location='{"path":{},"branch":123,"commit":"bogus"}' where id=${critical}`;
    expect(
      await call(
        'workflow.tickets',
        { ...urgent, kind: 'finding', severity: 'critical' },
        reader,
        day(31)
      )
    ).toMatchObject({
      export_size: 1,
      items: [{ review: { path: null, branch: null, commit: null } }],
    });
    await call('findings.triage', { id: critical, status: 'fixed', reason: 'Updated' });
    expect(
      await call('workflow.tickets', { ...urgent, due: 'overdue' }, reader, day(31))
    ).toMatchObject({ export_size: 1, items: [{ id: finding }] });
  }));

it('surfaces asset/revision context on all finding tickets, preserves distinct CI receipt provenance, groups shared duplicates, and exposes 7d vs 72h clock policy', () =>
  withRuntimeTestDb(async (db) => {
    const { call, admin } = await fixture(db);
    const reader = tokenActor(randomUUID(), ['read']);

    await call('assets.upsert', {
      kind: 'repo',
      key: 'repo:acme/payments',
      name: 'acme/payments',
    });
    await call('assets.upsert', {
      kind: 'pull_request',
      key: 'pull:acme/payments#42',
      name: 'PR #42',
      parent_key: 'repo:acme/payments',
    });
    await call('assets.upsert', {
      kind: 'repo',
      key: 'repo:acme/docs',
      name: 'acme/docs',
    });

    const f1 = objectId.parse(
      await call('findings.file', {
        source: 'scanner',
        asset_key: 'repo:acme/payments',
        rule_id: 'osv:GHSA-9999-test',
        title: 'Vulnerable lodash in web workspace',
        severity: 'critical',
        ref: 'main',
        anchor: 'apps/web/pnpm-lock.yaml:lodash',
        location: {
          path: 'apps/web/pnpm-lock.yaml',
          branch: 'main',
          commit: 'c'.repeat(40),
        },
        evidence: { package: 'lodash' },
      })
    ).id;
    const f2 = objectId.parse(
      await call('findings.file', {
        source: 'scanner',
        asset_key: 'repo:acme/payments',
        rule_id: 'osv:GHSA-9999-test',
        title: 'Vulnerable lodash in api workspace',
        severity: 'critical',
        ref: 'main',
        anchor: 'apps/api/pnpm-lock.yaml:lodash',
        location: {
          path: 'apps/api/pnpm-lock.yaml',
          branch: 'main',
          commit: 'c'.repeat(40),
        },
        evidence: { package: 'lodash' },
      })
    ).id;
    const f3 = objectId.parse(
      await call('findings.file', {
        source: 'scanner',
        asset_key: 'pull:acme/payments#42',
        rule_id: 'osv:GHSA-9999-test',
        title: 'Vulnerable lodash in PR #42',
        severity: 'critical',
        ref: 'feat/checkout',
        anchor: 'apps/web/pnpm-lock.yaml:lodash:pr',
        location: {
          path: 'apps/web/pnpm-lock.yaml',
          branch: 'feat/checkout',
          commit: 'd'.repeat(40),
        },
        evidence: { package: 'lodash' },
      })
    ).id;
    const fOther = objectId.parse(
      await call('findings.file', {
        source: 'scanner',
        asset_key: 'repo:acme/docs',
        rule_id: 'osv:GHSA-9999-test',
        title: 'Vulnerable lodash in docs repo',
        severity: 'critical',
        ref: 'main',
        anchor: 'pnpm-lock.yaml:lodash',
        location: {
          path: 'pnpm-lock.yaml',
          branch: 'release-v2',
          commit: 'e'.repeat(40),
        },
        evidence: { package: 'lodash' },
      })
    ).id;

    // Attach a real CI intake receipt ONLY to fOther so we prove receipt provenance stays distinct.
    const [docsAsset] = await db<{ id: string }[]>`
      select id from assets where key = 'repo:acme/docs'`;
    const [report] = await db<{ id: string }[]>`
      insert into intake_reports
        (actor_kind, actor_id, channel, format, digest, repository, workspace, branch, commit_sha, count, skipped, duplicates, created_at)
      values
        ('account', ${admin.id}, 'ci', 'sarif', ${'1'.repeat(64)}, 'acme/docs', 'site', 'release-v2', ${'e'.repeat(40)}, 1, 0, 0, ${NOW})
      returning id`;
    await db`
      insert into intake_entries (report_id, ordinal, name, asset_id, finding_id, severity, path)
      values (${report!.id}, 1, 'osv:GHSA-9999-test', ${docsAsset!.id}, ${fOther}, 'critical', 'pnpm-lock.yaml')`;

    // Non-priority list MUST surface asset/source/rule/revision & duplicate counts WITHOUT faking receipt fields.
    const ordinary = z
      .object({
        items: z.array(
          z.object({
            id: z.guid(),
            repository: z.object({ text: z.string() }).nullable(),
            workspace: z.object({ text: z.string() }).nullable(),
            asset_key: z.object({ text: z.string() }).nullable(),
            asset_kind: z.string().nullable(),
            source: z.string().nullable(),
            rule_id: z.object({ text: z.string() }).nullable(),
            source_path: z.object({ text: z.string() }).nullable(),
            source_branch: z.object({ text: z.string() }).nullable(),
            source_commit: z.string().nullable(),
            duplicate_group_key: z.object({ text: z.string() }).nullable(),
            duplicate_count: z.int(),
          })
        ),
        clock_policy: z.object({
          work_queue_deadline: z.object({
            source: z.literal('workflow_policy'),
            critical_days: z.int(),
            critical_hours: z.int(),
          }),
          framework_remediation_sla: z.object({
            source: z.literal('compliance_sla_rules'),
            critical_hours: z.int(),
          }),
          explanation: z.string(),
        }),
      })
      .parse(
        await call('workflow.tickets', { queue: 'all', severity: 'critical' }, reader, day(4))
      );

    expect(JSON.stringify(ordinary)).not.toContain('"review"');
    expect(ordinary.clock_policy.work_queue_deadline).toMatchObject({
      source: 'workflow_policy',
      critical_days: 7,
      critical_hours: 168,
    });
    expect(ordinary.clock_policy.framework_remediation_sla).toMatchObject({
      source: 'compliance_sla_rules',
      critical_hours: 72,
    });
    expect(ordinary.clock_policy.explanation).toContain('7 days / 168 hours');
    expect(ordinary.clock_policy.explanation).toContain('72 hours');

    const byId = new Map(ordinary.items.map((item) => [item.id, item]));
    const row1 = byId.get(f1)!;
    const row2 = byId.get(f2)!;
    const row3 = byId.get(f3)!;
    const rowOther = byId.get(fOther)!;

    // Scanner findings without CI intake receipt keep repository/workspace null while surfacing asset context.
    expect(row1.repository).toBeNull();
    expect(row1.workspace).toBeNull();
    expect(row1.asset_key?.text).toBe('repo:acme/payments');
    expect(row1.asset_kind).toBe('repo');
    expect(row1.source).toBe('scanner');
    expect(row1.rule_id?.text).toBe('osv:GHSA-9999-test');
    expect(row1.source_path?.text).toBe('apps/web/pnpm-lock.yaml');
    expect(row1.source_branch?.text).toBe('main');
    expect(row1.source_commit).toBe('c'.repeat(40));

    // Shared-remediation grouping correlates repo + child PR findings while preserving all 3 rows.
    expect(row1.duplicate_count).toBe(3);
    expect(row2.duplicate_count).toBe(3);
    expect(row3.duplicate_count).toBe(3);
    expect(row1.duplicate_group_key?.text).toBe(row2.duplicate_group_key?.text);
    expect(row1.duplicate_group_key?.text).toBe(row3.duplicate_group_key?.text);
    expect(row2.source_path?.text).toBe('apps/api/pnpm-lock.yaml');
    expect(row3.asset_key?.text).toBe('pull:acme/payments#42');

    // Separate repo stays in its own duplicate group and exposes its real CI intake receipt.
    expect(rowOther.duplicate_count).toBe(1);
    expect(rowOther.duplicate_group_key?.text).not.toBe(row1.duplicate_group_key?.text);
    expect(rowOther.repository?.text).toBe('acme/docs');
    expect(rowOther.workspace?.text).toBe('site');
    expect(rowOther.asset_key?.text).toBe('repo:acme/docs');

    // Literal search q matches asset_key, rule_id, source_path, and source_branch.
    const byAsset = paged.parse(
      await call('workflow.tickets', { queue: 'all', q: 'acme/payments' }, reader, day(4))
    );
    expect(byAsset.items.map((i) => i.id).sort()).toEqual([f1, f2, f3].sort());

    const byRule = paged.parse(
      await call('workflow.tickets', { queue: 'all', q: 'GHSA-9999-test' }, reader, day(4))
    );
    expect(byRule.items).toHaveLength(4);

    const byPath = paged.parse(
      await call('workflow.tickets', { queue: 'all', q: 'apps/api/pnpm-lock.yaml' }, reader, day(4))
    );
    expect(byPath.items.map((i) => i.id)).toEqual([f2]);

    const byBranch = paged.parse(
      await call('workflow.tickets', { queue: 'all', q: 'release-v2' }, reader, day(4))
    );
    expect(byBranch.items.map((i) => i.id)).toEqual([fOther]);

    // workflow.due_get also exposes live clock_policy reflecting workflow_policy edits.
    const policy = z
      .object({
        revision: z.guid(),
        clock_policy: z.object({
          work_queue_deadline: z.object({ critical_days: z.int(), critical_hours: z.int() }),
          framework_remediation_sla: z.object({ critical_hours: z.int() }),
        }),
      })
      .parse(await call('workflow.due_get', {}, admin, day(4)));
    expect(policy.clock_policy.work_queue_deadline).toEqual({
      critical_days: 7,
      critical_hours: 168,
    });
    expect(policy.clock_policy.framework_remediation_sla.critical_hours).toBe(72);

    await call(
      'workflow.due_set',
      {
        revision: policy.revision,
        require_review: false,
        critical: 5,
        high: 14,
        medium: 30,
        low: 90,
      },
      admin,
      day(4)
    );
    const updatedPolicy = z
      .object({
        clock_policy: z.object({
          work_queue_deadline: z.object({ critical_days: z.int(), critical_hours: z.int() }),
        }),
      })
      .parse(await call('workflow.due_get', {}, admin, day(4)));
    expect(updatedPolicy.clock_policy.work_queue_deadline).toEqual({
      critical_days: 5,
      critical_hours: 120,
    });

    // Admin self-approval bypass on workflow.exceptions_decide (require_review = false) succeeds both
    // WITH and WITHOUT optional exception-review evidence while recording honest audit provenance.
    const fHighBypass = objectId.parse(
      await call('findings.file', {
        source: 'scanner',
        asset_key: 'repo:acme/docs',
        rule_id: 'osv:GHSA-9999-bypass',
        title: 'High finding for admin self-approval bypass check',
        severity: 'high',
      })
    ).id;
    const req1 = z
      .object({ id: z.guid() })
      .parse(
        await call(
          'workflow.exceptions_request',
          { finding_id: fHighBypass, reason: 'Urgent production freeze', days: 14 },
          admin,
          day(4)
        )
      );
    const bypassNoEvidence = z
      .object({
        state: z.string(),
        admin_bypass_used: z.boolean(),
        exception_review_recorded: z.boolean(),
        review_evidence: z.unknown().nullable(),
      })
      .parse(
        await call(
          'workflow.exceptions_decide',
          { id: req1.id, decision: 'approve', note: 'Approved during freeze' },
          admin,
          day(4)
        )
      );
    expect(bypassNoEvidence).toEqual({
      state: 'approved',
      admin_bypass_used: true,
      exception_review_recorded: false,
      review_evidence: null,
    });

    // Reopen fHighBypass and test admin self-approval bypass WITH structured exception-review evidence.
    await call(
      'findings.triage',
      { id: fHighBypass, status: 'open', reason: 'Reopening for reviewed exception' },
      admin,
      day(4)
    );
    const req2 = z
      .object({ id: z.guid() })
      .parse(
        await call(
          'workflow.exceptions_request',
          { finding_id: fHighBypass, reason: 'Compensating control active', days: 30 },
          admin,
          day(4)
        )
      );
    const bypassWithEvidence = z
      .object({
        state: z.string(),
        admin_bypass_used: z.boolean(),
        exception_review_recorded: z.boolean(),
        review_evidence: z
          .object({
            reference: z.string().nullable(),
            evidence: z.string().nullable(),
            reviewer_note: z.string().nullable(),
          })
          .nullable(),
      })
      .parse(
        await call(
          'workflow.exceptions_decide',
          {
            id: req2.id,
            decision: 'approve',
            note: 'Approved with compensating control record',
            review_reference: 'CAB-2026-88',
            review_evidence: 'WAF rule and isolated VLAN confirmed.',
            reviewer_note: 'Review again in 30 days.',
          },
          admin,
          day(4)
        )
      );
    expect(bypassWithEvidence).toEqual({
      state: 'approved',
      admin_bypass_used: true,
      exception_review_recorded: true,
      review_evidence: {
        reference: 'CAB-2026-88',
        evidence: 'WAF rule and isolated VLAN confirmed.',
        reviewer_note: 'Review again in 30 days.',
      },
    });
  }));
