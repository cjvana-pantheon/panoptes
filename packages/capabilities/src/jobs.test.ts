import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { invokeWith } from './invoke.js';
import { enqueueJob, jobsCapabilities, jobsList } from './jobs.js';
import { ctxFor, expectCode, NOW, SYSTEM, tokenActor } from './test-support.js';

const viewer = tokenActor(randomUUID(), ['read']);
const runner = tokenActor(randomUUID(), ['run']);
const task = { kind: 'detections.evaluate', dedupe_key: 'evaluation' };

describe('activity queue boundaries', () => {
  it('exposes only read access and accepts only registered, domain-validated work', () =>
    withRuntimeTestDb(async (db) => {
      const system = { db, actor: SYSTEM, now: NOW };
      expect(jobsCapabilities.map((c) => c.name)).toEqual(['jobs.list']);
      await expectCode(
        invokeWith(jobsCapabilities, ctxFor(db, runner), 'jobs.list', {}),
        'forbidden'
      );
      await expectCode(enqueueJob({ ...system, actor: viewer }, task), 'forbidden');
      await expectCode(enqueueJob({ ...system, actor: runner }, task), 'forbidden');
      for (const input of [
        { kind: 'unknown' },
        { ...task, payload: { value: 3 } },
        { ...task, priority: 101 },
        { kind: 'hunts.run', payload: { hunt: 'missing' } },
        { kind: 'behavior.analyze', payload: { window: '100d' } },
        { kind: 'behavior.analyze', payload: { extra: true } },
        {
          kind: 'detections.rerun',
          payload: {
            detection: '_',
            since: new Date(NOW.getTime() - 60_000).toISOString(),
            until: NOW.toISOString(),
          },
        },
        {
          kind: 'detections.rerun',
          payload: { detection: 'test', since: NOW.toISOString(), until: NOW.toISOString() },
        },
      ])
        await expectCode(enqueueJob(system, input), 'invalid_input');
      await expectCode(
        enqueueJob({ ...system, actor: runner }, { kind: 'behavior.analyze', payload: {} }),
        'forbidden'
      );
      expect(await db`select id from jobs`).toHaveLength(0);
      const behavioral = await enqueueJob(system, {
        kind: 'behavior.analyze',
        dedupe_key: 'behavior.analyze',
      });
      expect(behavioral).toMatchObject({
        kind: 'behavior.analyze',
        state: 'queued',
        deduplicated: false,
      });
      const rerun = await enqueueJob(
        { ...system, actor: runner },
        {
          kind: 'detections.rerun',
          payload: {
            detection: 'role_then_export',
            since: new Date(NOW.getTime() - 60_000).toISOString(),
            until: NOW.toISOString(),
          },
        }
      );
      expect(rerun.state).toBe('queued');
    }));

  it('serializes equivalent producers, detects conflicting work and frees the key after a terminal state', () =>
    withRuntimeTestDb(async (db) => {
      const call = { db, actor: SYSTEM, now: NOW };
      const receipts = await Promise.all(Array.from({ length: 5 }, () => enqueueJob(call, task)));
      expect(new Set(receipts.map((r) => r.id)).size).toBe(1);
      expect(receipts.filter((r) => !r.deduplicated)).toHaveLength(1);
      await expectCode(enqueueJob(call, { ...task, kind: 'baselines.refresh' }), 'conflict');
      await db`update jobs set state='done',finished_at=${NOW}`;
      expect((await enqueueJob(call, task)).deduplicated).toBe(false);
    }));

  it('pages identical timestamps, scopes filters, excludes private fields and measures wait only after due', () =>
    withRuntimeTestDb(async (db) => {
      const ctx = ctxFor(db, viewer);
      const list = async (input: unknown) =>
        jobsList.output.parse(await invokeWith(jobsCapabilities, ctx, 'jobs.list', input));
      expect((await list({})).items).toEqual([]);
      const due = new Date(NOW.getTime() - 90_000);
      const later = new Date(NOW.getTime() + 60_000);
      await db`insert into jobs(kind,state,created_at,run_after,payload)
        values ('detections.evaluate','queued',${NOW},${due},'{}'),
          ('hunts.run','queued',${NOW},${later},'{"not_visible":true}'),
          ('baselines.refresh','failed',${NOW},${NOW},'{}')`;
      const first = await list({ limit: 2 });
      expect(first.items).toHaveLength(2);
      expect(first.next_cursor).toBeTruthy();
      const last = await list({ limit: 2, cursor: first.next_cursor });
      expect(new Set([...first.items, ...last.items].map((item) => item.id)).size).toBe(3);
      expect(last.next_cursor).toBeNull();
      expect(first.oldest_queued_seconds).toEqual([{ kind: 'detections.evaluate', seconds: 90 }]);
      expect(JSON.stringify([first, last])).not.toMatch(
        /payload|not_visible|claimed_by|dedupe_key|stamp/
      );
      expect((await list({ state: 'failed' })).items).toHaveLength(1);
      expect((await list({ kind: 'hunts.run' })).items).toHaveLength(1);
      for (const input of [{ state: 'invalid' }, { cursor: 'invalid' }, { kind: 'unknown' }])
        await expectCode(list(input), 'invalid_input');
    }));
});
