import { randomUUID } from 'node:crypto';
import { invoke } from '@panoptes/capabilities';
import { assignmentSchema } from '@panoptes/core';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { expect, it } from 'vitest';
import { z } from 'zod';
import {
  call,
  defaultUsage,
  demoBrief,
  demoDraft,
  human,
  pairFixture,
  seedCase,
} from '../e2e/investigator-fixture.js';

const minute = (n: number) => new Date(Date.UTC(2026, 9, 1, 12, n));
async function fixture(db: Sql) {
  const [row] = await db`insert into accounts(email,display_name,role)
    values(${randomUUID() + '@example.test'},'Reviewer','member') returning id`;
  const id = z.guid().parse(row?.id);
  const member = human(id);
  const { actor, revision } = await pairFixture(db, id, minute(0));
  const case_id = await seedCase(db, 'Review activity', minute(0));
  return {
    member,
    actor,
    revision,
    case_id,
    take: (n: number, version = revision) =>
      call(db, actor, 'take', { revision: version }, minute(n)),
    list: (n: number, waiting = false) => call(db, member, 'list', { waiting }, minute(n)),
    request: (n: number) => call(db, member, 'request', { case_id }, minute(n)),
    detail: (n: number) =>
      invoke({ db, actor: member, now: () => minute(n) }, 'cases.get', { id: case_id }),
  };
}

it('separates failed attempts, evidence changes, cooldown and manual retries while retaining personal limits', () =>
  withRuntimeTestDb(async (db) => {
    const { actor, member, revision, case_id, take, list, request, detail } = await fixture(db);
    const first = assignmentSchema.parse(await take(0));
    await db`update cases set severity='medium' where id=${case_id}`;
    expect(await call(db, actor, 'finish', { id: first.id, brief: demoBrief }, minute(0))).toEqual({
      outcome: 'stale',
    });
    expect(await detail(0)).toMatchObject({
      analysis: [{ queue_status: 'queued', last_failure: null }],
    });
    for (const n of [1, 6, 11]) {
      const task = assignmentSchema.parse(await take(n));
      expect(
        await call(db, actor, 'finish', { id: task.id, failure: 'timeout' }, minute(n))
      ).toEqual({ outcome: 'failed' });
      expect(await take(n + 4)).toBeNull();
      if (n < 11) {
        expect(await list(n)).toMatchObject({ queued: 1, manual_retry_required: 0 });
        expect(await detail(n)).toMatchObject({
          analysis: [{ queue_status: 'delayed', last_failure: 'timeout' }],
        });
      }
    }
    expect(await take(17)).toBeNull();
    expect(await list(17)).toMatchObject({
      queued: 0,
      manual_retry_required: 1,
      items: [
        { outcome: 'failed', manual_retry_required: true, lease_expired: false },
        { outcome: 'failed', manual_retry_required: false },
        { outcome: 'failed', manual_retry_required: false },
        { outcome: 'stale', manual_retry_required: false, lease_expired: false },
      ],
    });
    expect(await list(17, true)).toMatchObject({ queued: 0, manual_retry_required: 1, items: [] });
    expect(await detail(17)).toMatchObject({
      analysis: [{ queue_status: 'manual_retry_required', last_failure: 'timeout' }],
    });
    await call(db, member, 'configure', { ...defaultUsage, revision, enabled: false }, minute(17));
    expect(await request(17)).toEqual({ queued: true });
    expect(await request(17)).toEqual({ queued: false });
    expect(await list(17)).toMatchObject({ queued: 1, manual_retry_required: 0 });
    expect(await detail(17)).toMatchObject({
      analysis: [
        { state: 'done', queue_status: null },
        { state: 'queued', queue_status: 'queued', last_failure: null },
      ],
    });
    expect(await take(18, revision + 1)).toBeNull();
    expect(await call(db, member, 'limits', {}, minute(18))).toMatchObject({
      attempts: 4,
      enabled: false,
    });
    await call(db, member, 'configure', { ...defaultUsage, revision: revision + 1 }, minute(18));
    expect(await take(18, revision + 2)).toBeTruthy();
    expect(await call(db, member, 'limits', {}, minute(18))).toMatchObject({ attempts: 5 });
  }));

it('keeps a third live reservation out of manual retry until it expires and excludes closed cases', () =>
  withRuntimeTestDb(async (db) => {
    const { actor, revision, case_id, take, list, request, detail } = await fixture(db);
    for (const n of [0, 5, 10]) {
      expect(await take(n)).toBeTruthy();
      expect(await request(n + 4)).toEqual({ queued: false });
      expect(await list(n + 4)).toMatchObject({ queued: 0, manual_retry_required: 0 });
    }
    expect(await list(15)).toMatchObject({
      queued: 0,
      manual_retry_required: 1,
      items: [
        { outcome: 'stale', manual_retry_required: true, lease_expired: true },
        { outcome: 'failed', manual_retry_required: false, failure: 'interrupted' },
        { outcome: 'failed', manual_retry_required: false, failure: 'interrupted' },
      ],
    });
    expect(await take(15)).toBeNull();
    expect(await detail(15)).toMatchObject({
      analysis: [{ state: 'claimed', queue_status: 'manual_retry_required', last_failure: null }],
    });
    await db`update cases set status='closed',closed_at=${minute(15)} where id=${case_id}`;
    expect(await list(15)).toMatchObject({ queued: 0, manual_retry_required: 0 });
    await expect(request(15)).rejects.toMatchObject({ code: 'conflict' });
    await db`update cases set status='open',closed_at=null where id=${case_id}`;
    expect(await request(16)).toEqual({ queued: true });
    expect(await list(16)).toMatchObject({ queued: 1, manual_retry_required: 0 });
    expect(await db`select id from investigator_runs where outcome='running'`).toHaveLength(0);
    await demoDraft(db, actor, revision, minute(17));
  }));

async function waitForLocks(owner: Sql, count: number) {
  await expect
    .poll(
      async () => {
        const [row] = await owner<{ waiting: number }[]>`
          select count(*)::int as waiting from pg_stat_activity
          where datname=current_database() and cardinality(pg_blocking_pids(pid))>0`;
        return row?.waiting;
      },
      { timeout: 5000 }
    )
    .toBe(count);
}

// Queue independent sessions behind one case lock. No sleeps or timing guesses.
async function race(
  db: Sql,
  owner: Sql,
  case_id: string,
  first: () => Promise<unknown>,
  second: () => Promise<unknown>
) {
  const { results } = await db.begin(async (tx) => {
    await tx`select id from cases where id=${case_id} for update`;
    const pending = first();
    await waitForLocks(owner, 1);
    const results = Promise.allSettled([pending, second()]);
    await waitForLocks(owner, 2);
    return { results };
  });
  return results;
}

it('serializes a new request before concurrent review and reports a normal conflict without a note', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { actor, member, revision, case_id, request } = await fixture(db);
    const draft = await demoDraft(db, actor, revision, minute(0));
    const results = await race(
      db,
      owner,
      case_id,
      () => request(1),
      () => call(db, member, 'review', { id: draft.id, decision: 'accepted' }, minute(1))
    );
    expect(results).toMatchObject([
      { status: 'fulfilled', value: { queued: true } },
      { status: 'rejected', reason: { code: 'conflict' } },
    ]);
    expect(await db`select outcome from investigator_runs where id=${draft.id}`).toEqual([
      { outcome: 'stale' },
    ]);
    expect(await db`select id from case_notes where case_id=${case_id}`).toHaveLength(0);
  }));

it.each(['request', 'finish'])('serializes a final reservation at expiry with %s first', (first) =>
  withRuntimeTestDb(async (db, owner) => {
    const { actor, member, case_id, take, list, request } = await fixture(db);
    await take(0);
    await take(5);
    const { id } = assignmentSchema.parse(await take(10));
    const finish = () => call(db, actor, 'finish', { id, brief: demoBrief }, minute(14));
    const retry = () => request(15);
    const retryFirst = first === 'request';
    const [retryResult, finishResult] = retryFirst
      ? await race(db, owner, case_id, retry, finish)
      : (await race(db, owner, case_id, finish, retry)).toReversed();
    expect(retryResult).toMatchObject({ status: 'fulfilled', value: { queued: true } });
    expect(finishResult).toMatchObject(
      retryFirst
        ? { status: 'rejected', reason: { code: 'conflict' } }
        : { status: 'fulfilled', value: { outcome: 'draft' } }
    );
    expect(await db`select outcome,failure from investigator_runs where id=${id}`).toEqual([
      retryFirst
        ? { outcome: 'failed', failure: 'interrupted' }
        : { outcome: 'stale', failure: null },
    ]);
    expect(await db`select state from analysis_items order by created_at`).toEqual([
      { state: 'done' },
      { state: 'queued' },
    ]);
    expect(
      await db`select outcome,error_code from audit_log where capability='investigator.finish'`
    ).toEqual([
      retryFirst
        ? { outcome: 'error', error_code: 'conflict' }
        : { outcome: 'ok', error_code: null },
    ]);
    expect(await list(15, true)).toMatchObject({ queued: 1, manual_retry_required: 0, items: [] });
    expect(await call(db, member, 'limits', {}, minute(15))).toMatchObject({ attempts: 3 });
  })
);

it.each(['case', 'item'])('rejects a lease that expired while waiting for the %s lock', (lock) =>
  withRuntimeTestDb(async (db, owner) => {
    const { actor, case_id, take } = await fixture(db);
    const { id } = assignmentSchema.parse(await take(0));
    let clock = minute(4);
    const { result } = await db.begin(async (tx) => {
      if (lock === 'case') await tx`select id from cases where id=${case_id} for update`;
      else await tx`select id from analysis_items where subject_id=${case_id} for update`;
      const result = invoke({ db, actor, now: () => clock }, 'investigator.finish', {
        id,
        brief: demoBrief,
      });
      await waitForLocks(owner, 1);
      clock = new Date(clock.getTime() + 1);
      return { result };
    });
    await expect(result).rejects.toMatchObject({ code: 'conflict' });
    expect(await db`select outcome from investigator_runs where id=${id}`).toEqual([
      { outcome: 'running' },
    ]);
    expect(await take(5)).toBeTruthy();
  })
);

it('skips a locked case during reclaim and can reserve it after release', () =>
  withRuntimeTestDb(async (db) => {
    const { actor, member, revision, case_id, take } = await fixture(db);
    const { id } = assignmentSchema.parse(await take(0));
    const other = await seedCase(db, 'Other activity', minute(1));
    await db.begin(async (tx) => {
      await tx`select id from cases where id=${case_id} for update`;
      const next = () =>
        invoke({ db, actor, now: () => minute(5), timeoutMs: 2000 }, 'investigator.take', {
          revision,
        });
      const task = assignmentSchema.parse(await next());
      expect(await db`select case_id from investigator_runs where id=${task.id}`).toEqual([
        { case_id: other },
      ]);
      expect(await next()).toBeNull();
    });
    expect(await call(db, member, 'limits', {}, minute(5))).toMatchObject({ attempts: 2 });
    const task = assignmentSchema.parse(await take(6));
    expect(await db`select case_id from investigator_runs where id=${task.id}`).toEqual([
      { case_id },
    ]);
    expect(await db`select outcome,failure from investigator_runs where id=${id}`).toEqual([
      { outcome: 'failed', failure: 'interrupted' },
    ]);
  }));
