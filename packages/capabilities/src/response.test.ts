import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { expect, it } from 'vitest';
import { type Ctx, exposedOverMcp } from './define.js';
import { invokeWith } from './invoke.js';
import {
  responseCapabilities,
  responseList,
  responsePropose,
  expireResponses,
} from './response.js';
import { NOW, ctxFor, expectCode, insertAccount, SYSTEM, tokenActor } from './test-support.js';

const input = {
  source: 'manual-staging',
  action: 'review_access',
  target_id: 'acct-86',
  reason: 'Check owner confirmation.',
};
const evidence = { outcome: 'done', note: 'Recorded in the change log.' };
const later = (minutes: number) => new Date(NOW.getTime() + minutes * 60_000);
const act = (ctx: Ctx, name: string, args: object = {}) =>
  invokeWith(responseCapabilities, ctx, 'response.' + name, args);
const propose = async (ctx: Ctx, args: object = input) =>
  responsePropose.output.parse(await act(ctx, 'propose', args));
const list = async (ctx: Ctx, args: object = {}) =>
  responseList.output.parse(await act(ctx, 'list', args));

async function admin(db: Sql) {
  return ctxFor(db, { kind: 'account', id: await insertAccount(db), scopes: ['admin'] });
}
async function review(ctx: Ctx, args: object = input) {
  const { id } = await propose(ctx, args);
  const row = (await list(ctx, { id })).items[0];
  if (!row) throw new Error('No proposal returned');
  return { id, digest: row.digest };
}

it('limits every mutation to active signed-in administrators', () =>
  withRuntimeTestDb(async (db) => {
    const operator = await admin(db);
    const member = await insertAccount(db, { role: 'member' });
    const disabled = await insertAccount(db, { disabled: true });
    const pending = await review(operator);
    const others = [
      SYSTEM,
      tokenActor(randomUUID(), ['respond', 'admin']),
      { kind: 'account' as const, id: member, scopes: ['admin' as const] },
      { kind: 'account' as const, id: disabled, scopes: ['admin' as const] },
    ];
    for (const actor of others) {
      const ctx = ctxFor(db, actor);
      for (const [name, args] of [
        ['propose', input],
        ['approve', pending],
        ['reject', pending],
        ['record', { ...pending, ...evidence }],
      ] as const)
        await expectCode(act(ctx, name, args), 'forbidden');
    }
    const reader = ctxFor(db, { kind: 'account', id: member, scopes: ['read'] });
    expect((await list(reader)).items[0]?.reason).toEqual({ untrusted: true, text: input.reason });
    expect(
      responseCapabilities.filter((cap) => exposedOverMcp(cap)).map((cap) => cap.name)
    ).toEqual(['response.catalog', 'response.list']);
    expect(await db`select state from response_actions`).toMatchObject([{ state: 'proposed' }]);
    expect(await db`select count(*)::int as n from audit_log where outcome='denied'`).toEqual([
      { n: 16 },
    ]);
  }));

it('binds each approval to one immutable proposal and a typed production source', () =>
  withRuntimeTestDb(async (db) => {
    const ctx = await admin(db);
    const source = 'manual-production';
    const a = await review(ctx, { ...input, source });
    const b = await review(ctx, { ...input, source, target_id: 'acct-80' });
    await expectCode(act(ctx, 'approve', a), 'invalid_input');
    await expectCode(act(ctx, 'approve', { ...a, confirmation: input.source }), 'invalid_input');
    await expectCode(act(ctx, 'approve', { ...a, id: b.id, confirmation: source }), 'conflict');
    await expect(
      db`update response_actions set reason='Different' where id=${a.id}`
    ).rejects.toThrow('immutable');
    const attempts = await Promise.allSettled([
      act(ctx, 'approve', { ...a, confirmation: source }),
      act(ctx, 'approve', { ...a, confirmation: source }),
    ]);
    expect(attempts.filter((v) => v.status === 'fulfilled')).toHaveLength(1);
    await expectCode(act(ctx, 'reject', a), 'conflict');
    await act(ctx, 'reject', b);
    await expectCode(act(ctx, 'approve', { ...b, confirmation: source }), 'conflict');
    expect((await list(ctx, { state: 'rejected' })).items[0]?.id).toBe(b.id);
  }));

it('records evidence once, by the signer, while the approval is current', () =>
  withRuntimeTestDb(async (db) => {
    const ctx = await admin(db);
    const other = await admin(db);
    const request = await review(ctx);
    const data = { ...request, ...evidence };
    await expectCode(act(ctx, 'record', data), 'conflict');
    await act(ctx, 'approve', request);
    await expectCode(act(other, 'record', data), 'forbidden');
    await expectCode(act(ctx, 'record', { ...data, note: '  ' }), 'invalid_input');
    await expectCode(act(ctxFor(db, ctx.actor, later(10)), 'record', data), 'conflict');
    const results = await Promise.allSettled([act(ctx, 'record', data), act(ctx, 'record', data)]);
    expect(results.filter((row) => row.status === 'fulfilled')).toHaveLength(1);
    const final = (await list(ctx, { state: 'done' })).items[0];
    expect(final?.outcome_note).toEqual({ untrusted: true, text: evidence.note });
    expect(final?.finished_at).toEqual(NOW);
    await expect(
      db`update response_actions set state='approved' where id=${request.id}`
    ).rejects.toThrow('invalid handoff');
    expect(await db`select capability from audit_log where outcome='ok' order by id`).toMatchObject(
      [
        { capability: 'response.propose' },
        { capability: 'response.approve' },
        { capability: 'response.record' },
      ]
    );
  }));

it('requires a matching signed approval audit before accepting an operator record', () =>
  withRuntimeTestDb(async (db) => {
    const ctx = await admin(db);
    const request = await review(ctx);
    if (ctx.actor.kind !== 'account') throw Error('Missing test account');
    await db`update response_actions set state='approved',approved_at=${NOW},approved_digest=digest,approved_by_account_id=${ctx.actor.id} where id=${request.id}`;
    await expectCode(act(ctx, 'record', { ...request, ...evidence }), 'conflict');
  }));

it('deduplicates concurrent proposals, supports pagination, and expires with or without a worker', () =>
  withRuntimeTestDb(async (db) => {
    const ctx = await admin(db);
    const duplicate = await Promise.all([propose(ctx), propose(ctx)]);
    expect(duplicate[0]?.id).toBe(duplicate[1]?.id);
    expect(duplicate.filter((r) => r.created)).toHaveLength(1);
    const other = await review(ctx, { ...input, action: 'confirm_resolution' });
    await act(ctx, 'approve', other);
    const first = await list(ctx, { limit: 1 });
    const second = await list(ctx, { cursor: first.next_cursor });
    expect(first.items[0]?.id).not.toEqual(second.items[0]?.id);
    expect(second.next_cursor).toBeNull();
    await expectCode(list(ctx, { cursor: 'unknown' }), 'invalid_input');
    const time = ctxFor(db, ctx.actor, later(10));
    expect((await list(time, { state: 'expired' })).items[0]?.id).toBe(other.id);
    await db.begin((tx) => expireResponses(tx, later(10)));
    expect(
      await db`select count(*)::int as n from response_actions where state='expired'`
    ).toMatchObject([{ n: 1 }]);
    const late = ctxFor(db, ctx.actor, later(1440));
    expect((await list(late, { state: 'expired' })).items).toHaveLength(2);
    expect((await propose(late)).created).toBe(true);
    await db.begin((tx) => expireResponses(tx, later(1440)));
    expect(
      await db`select count(*)::int as n from audit_log where capability='response.expire'`
    ).toMatchObject([{ n: 2 }]);
  }));

it('tracks case links and validates explicit tasks and non-sensitive identifiers', () =>
  withRuntimeTestDb(async (db) => {
    const ctx = await admin(db);
    const caseId = randomUUID();
    await db`insert into cases(id,title,written_by_kind,severity) values(${caseId},'Test issue','account','high')`;
    for (const invalid of [
      { source: 'custom-workspace' },
      { action: 'unsupported' },
      { reason: ' ' },
      { reason: 'a'.repeat(2001) },
      { target_id: 'not an identifier' },
      { target_id: 'https://example.invalid' },
      { auto_approve: true },
      { case_id: 'missing' },
    ])
      await expectCode(propose(ctx, { ...input, ...invalid }), 'invalid_input');
    await expectCode(propose(ctx, { ...input, case_id: randomUUID() }), 'not_found');
    await expectCode(propose(ctx, { ...input, alert_id: randomUUID() }), 'not_found');
    const item = await propose(ctx, { ...input, case_id: caseId.toUpperCase() });
    expect((await list(ctx, { case_id: caseId })).items[0]?.id).toBe(item.id);
    expect((await list(ctx, { case_id: randomUUID() })).items).toHaveLength(0);
  }));

it('associates a handoff with its alert case and rejects inconsistent references', () =>
  withRuntimeTestDb(async (db) => {
    const ctx = await admin(db);
    const caseId = randomUUID();
    const alertId = randomUUID();
    const ruleId = randomUUID();
    await db`insert into cases(id,title,written_by_kind,severity) values(${caseId},'Sample review','system','medium')`;
    await db`insert into detections(id,key,title,severity,definition,created_by)
      values(${ruleId},'sample_review','Sample review','medium','{}','system')`;
    await db`insert into alerts(id,detection_id,case_id,severity,first_event_at,last_event_at)
      values(${alertId},${ruleId},${caseId},'medium',${NOW},${NOW})`;
    const detail = { ...input, alert_id: alertId.toUpperCase() };
    await expectCode(propose(ctx, { ...detail, case_id: randomUUID() }), 'invalid_input');
    const decision = await review(ctx, detail);
    const linked = await list(ctx, { case_id: caseId });
    expect(linked.items).toMatchObject([
      { id: decision.id, case_id: caseId, alert_id: alertId, valid: true },
    ]);
    await act(ctx, 'approve', decision);
    await act(ctx, 'record', { ...decision, ...evidence });
    expect((await list(ctx, { id: decision.id })).items[0]).toMatchObject({
      case_id: caseId,
      alert_id: alertId,
      state: 'done',
      valid: false,
    });
  }));

it('accepts all five observations as terminal records and never reopens the handoff', () =>
  withRuntimeTestDb(async (db) => {
    const ctx = await admin(db);
    for (const outcome of ['done', 'failed', 'refused', 'no_change', 'not_found']) {
      const decision = await review(ctx);
      await act(ctx, 'approve', decision);
      await act(ctx, 'record', { ...decision, note: 'Observed in the sample record.', outcome });
      const result = await list(ctx, { state: outcome });
      expect(result.items).toMatchObject([{ id: decision.id, state: outcome, valid: false }]);
      await expectCode(act(ctx, 'record', { ...decision, ...evidence }), 'conflict');
    }
    expect((await list(ctx)).items).toHaveLength(5);
  }));
