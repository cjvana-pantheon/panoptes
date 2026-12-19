import { randomUUID } from 'node:crypto';
import { assignmentSchema } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { type Capability, type Ctx, invoke, registry } from './index.js';
import { invokeWith } from './invoke.js';
import { ctxFor, expectCode, insertAccount, insertToken, NOW, tokenActor } from './test-support.js';

// The investigation count and page use the same tables, so a table lock cannot
// isolate the second query. Pause after the first awaited statement instead.
// Postgres.js builds lazy SQL fragments with the same tag. Only an awaited query
// calls then(). No SQL, results or isolation options are replaced.
async function duringRead(ctx: Ctx, name: string, input: object, commit: () => Promise<void>) {
  const operation = registry.find((entry) => entry.name === name);
  if (!operation) throw new Error('missing operation');
  let committed = false;
  const gated: Capability<unknown, unknown> = {
    ...operation,
    handler(handlerCtx, args) {
      const db = new Proxy(handlerCtx.db, {
        apply(target, receiver, params) {
          const result: unknown = Reflect.apply(target, receiver, params);
          if (!committed && result instanceof Promise) {
            const query: Promise<unknown> = result;
            const run = query.then.bind(query);
            query.then = (ok, fail) =>
              run(async (rows) => {
                await commit();
                committed = true;
                return rows;
              }).then(ok, fail);
          }
          return result;
        },
      });
      return operation.handler({ ...handlerCtx, db }, args);
    },
  };
  const result = await invokeWith([gated], ctx, name, input);
  expect(committed).toBe(true);
  return result;
}

async function seedCase(db: Sql) {
  const id = randomUUID();
  const owner = await insertAccount(db, { role: 'member' });
  await db`insert into cases(id,title,severity,written_by_kind,opened_at,updated_at,last_alert_at)
    values (${id},'Review exports','medium','system',${NOW},${NOW},${NOW})`;
  await db`insert into analysis_items(kind,subject_id,created_at) values ('case',${id},${NOW})`;
  const member = ctxFor(db, { kind: 'account', id: owner, scopes: ['read', 'triage', 'run'] });
  return { id, owner, member };
}

it('keeps the case and linked alerts together while another member closes them', () =>
  withRuntimeTestDb(async (db) => {
    const { id, member } = await seedCase(db);
    await db`with rule as (
      insert into detections(key,title,severity,definition,created_by)
      values ('desk_review','Export review','medium','{}','system') returning id
    ) insert into alerts(detection_id,case_id,severity,first_event_at,last_event_at)
      select rule.id,${id},'medium',${NOW},${NOW} from rule`;
    const reader = ctxFor(db, tokenActor(randomUUID(), ['read']));
    const loaded = await duringRead(reader, 'cases.get', { id }, async () => {
      await invoke(member, 'cases.update', { id, status: 'closed' });
    });
    expect(loaded).toMatchObject({
      status: 'open',
      alerts: [{ state: 'new' }],
      analysis: [{ queue_status: 'queued' }],
    });
    expect(await invoke(reader, 'cases.get', { id })).toMatchObject({
      status: 'closed',
      alerts: [{ state: 'closed' }],
      analysis: [{ queue_status: null }],
    });
  }));

it.each([false, true])('retains a completed hunt through expiry (include sample = %s)', (sample) =>
  withRuntimeTestDb(async (db) => {
    const id = randomUUID();
    const match = randomUUID();
    await db`insert into hunts(id,state,started_by_kind,since,until,document,finished_at)
      values (${id},'done','system',now()-interval '94 days',now()-interval '92 days',
        '{"title":"Export review"}',now()-interval '91 days')`;
    await db`with sample as (
      insert into events(at,source,actor_kind,action,outcome,ingest_key)
      values (now()-interval '93 days','example','system','export','success','test')
      returning id, at
    ) insert into hunt_matches(id,hunt_id,severity,first_at,last_at,event_count,sample_event_ids)
      select ${match},${id},'medium',at,at,1,array[id] from sample`;
    const reader = ctxFor(db, tokenActor(randomUUID(), ['read']));
    const input = sample ? { id, match_id: match } : { id };
    const loaded = await duringRead(reader, 'hunts.get', input, async () => {
      expect(await db`select public.prune_hunts_batch() as removed`).toEqual([{ removed: 1 }]);
    });
    expect(loaded).toMatchObject({
      id,
      state: 'done',
      matches: [{ id: match, events: 1 }],
      samples: sample ? [{ action: 'export' }] : [],
    });
    await expectCode(invoke(reader, 'hunts.get', input), 'not_found');
  })
);

it.each(['failure', 'retry'])(
  'keeps retry totals and rows together during a manual retry or third failure (%s)',
  (step) =>
    withRuntimeTestDb(async (db) => {
      const { id, owner, member } = await seedCase(db);
      const paired = await insertToken(db, { owner, scopes: ['investigate'] });
      const runner = tokenActor(paired.id, ['investigate'], { ownerAccountId: owner });
      await db`insert into investigator_preferences(account_id,paired_id,enabled)
      values (${owner},${paired.id},true)`;
      const attempt = async (n: number) => {
        const when = new Date(NOW.getTime() + n * 6 * 60_000);
        const ctx = ctxFor(db, runner, when);
        const task = assignmentSchema.parse(
          await invoke(ctx, 'investigator.take', { revision: 1 })
        );
        return async () => {
          expect(
            await invoke(ctx, 'investigator.finish', { id: task.id, failure: 'timeout' })
          ).toEqual({ outcome: 'failed' });
        };
      };
      for (const n of [0, 1]) {
        const fail = await attempt(n);
        await fail();
      }
      const failThird = await attempt(2);
      const at = new Date(NOW.getTime() + 12 * 60_000);
      const reader = ctxFor(db, member.actor, at);
      if (step === 'retry') await failThird();
      const retry = async () => {
        expect(await invoke(reader, 'investigator.request', { case_id: id })).toEqual({
          queued: true,
        });
      };
      const loaded = await duringRead(
        reader,
        'investigator.list',
        {},
        step === 'failure' ? failThird : retry
      );
      const failed = { outcome: 'failed', manual_retry_required: false };
      const exhausted = {
        queued: 0,
        manual_retry_required: 1,
        items: [{ outcome: 'failed', manual_retry_required: true }, failed, failed],
      };
      expect(loaded).toMatchObject(
        step === 'retry'
          ? exhausted
          : {
              queued: 0,
              manual_retry_required: 0,
              items: [{ outcome: 'running', manual_retry_required: false }, failed, failed],
            }
      );
      const refreshed = await invoke(reader, 'investigator.list', {});
      expect(refreshed).toMatchObject(
        step === 'failure'
          ? exhausted
          : {
              queued: 1,
              manual_retry_required: 0,
              items: [failed, failed, failed],
            }
      );
    })
);

it('requires read access for all three incident operations', () =>
  withRuntimeTestDb(async (db) => {
    const actor = ctxFor(db, tokenActor(randomUUID(), ['triage']));
    for (const name of ['cases.get', 'hunts.get', 'investigator.list']) {
      await expectCode(
        invoke(actor, name, name === 'investigator.list' ? {} : { id: randomUUID() }),
        'forbidden'
      );
    }
  }));
