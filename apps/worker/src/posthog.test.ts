import { randomUUID } from 'node:crypto';
import type { InternalUsage } from '@panoptes/analytics/posthog';
import { enqueueJob } from '@panoptes/capabilities';
import { withRuntimeTestDb } from '@panoptes/db';
import { expect, it, vi } from 'vitest';
import { runNext } from './loop.js';
import { measuredActivity, summaryCycle } from './main.js';

const base = new Date('2026-07-01T11:30:00Z');
const at = (seconds: number) => new Date(base.getTime() + seconds * 1000);

it('reports only category, outcome and timing for an ordinary activity job', () =>
  withRuntimeTestDb(async (db) => {
    const job = vi.fn<InternalUsage['job']>();
    const { id } = await enqueueJob(
      { db, actor: { kind: 'system' }, now: base },
      { kind: 'baselines.refresh' }
    );
    const loop = {
      db,
      signal: new AbortController().signal,
      now: () => base,
      handler: measuredActivity({ job }),
    };
    expect(await runNext(loop)).toBe(true);
    expect(await runNext(loop)).toBe(false);
    expect(await db`select state from jobs where id=${id}`).toEqual([{ state: 'done' }]);
    expect(job.mock.calls).toEqual([['baselines.refresh', 'completed', expect.any(Number)]]);
    expect(job.mock.calls[0]?.[2]).toBeGreaterThanOrEqual(0);
  }));

it('keeps results and original handler errors intact through interruptions and receiver failures', () =>
  withRuntimeTestDb(async (db) => {
    const job = vi.fn<InternalUsage['job']>(() => {
      throw new Error('receiver unavailable');
    });
    const controller = new AbortController();
    const context = {
      db,
      signal: controller.signal,
      now: () => base,
      heartbeat: () => Promise.resolve(),
      finishInTransaction: () => Promise.resolve(base),
    };
    const input = { kind: 'hunts.run', payload: { hunt: randomUUID() } } as const;
    const out = { details: 'private-result' };
    const original = new Error('private-error');
    const accepted = measuredActivity({ job }, () => Promise.resolve(out));
    const failed = measuredActivity({ job }, () => Promise.reject(original));
    expect(await accepted(input, context)).toBe(out);
    await expect(failed(input, context)).rejects.toBe(original);
    controller.abort();
    await expect(failed(input, context)).rejects.toBe(original);
    expect(job.mock.calls.map(([category, outcome]) => [category, outcome])).toEqual([
      ['hunts.run', 'completed'],
      ['hunts.run', 'failed'],
      ['hunts.run', 'interrupted'],
    ]);
    for (const call of job.mock.calls) {
      expect(call).toHaveLength(3);
      expect(call[2]).toBeGreaterThanOrEqual(0);
    }
  }));

it('takes separate, bounded queue and activity counts no more often than every fifteen minutes', () =>
  withRuntimeTestDb(async (db) => {
    const summary = vi.fn<InternalUsage['summary']>();
    const cycle = summaryCycle({ summary });
    await cycle(db, base);
    expect(summary.mock.calls).toEqual([[{ queued: 0, claimed: 0, activity_15m: 0 }]]);
    await db`insert into jobs(kind,state) values ('baselines.refresh','queued'),('hunts.run','claimed'),('hunts.run','done'),('detections.evaluate','failed')`;
    await db`insert into events(ingest_key,source,at,action,outcome,actor_kind)
      values ('old','fixture',${at(0)},'export','success','system'),
        ('sample','fixture',${at(1)},'export','success','system'),
        ('current','fixture',${at(900)},'export','success','system'),
        ('later','fixture',${at(901)},'export','success','system')`;
    await cycle(db, at(899));
    expect(summary).toHaveBeenCalledTimes(1);
    await cycle(db, at(900));
    expect(summary).toHaveBeenLastCalledWith({ queued: 1, claimed: 1, activity_15m: 2 });
    await db`insert into jobs(kind) select 'baselines.refresh' from generate_series(1,1001)`;
    await db`insert into events(ingest_key,source,at,action,outcome,actor_kind)
      select 'row_'||n,'fixture',${at(1000)},'export','success','system' from generate_series(1,1001) as n`;
    await cycle(db, at(1800));
    expect(summary).toHaveBeenLastCalledWith({ queued: 1000, claimed: 1, activity_15m: 1000 });
    summary.mockImplementationOnce(() => {
      throw new Error('offline');
    });
    await expect(cycle(db, at(2700))).resolves.toBeUndefined();
    await cycle(db, at(2701));
    expect(summary).toHaveBeenCalledTimes(4);
    await cycle(db, at(3600));
    expect(summary).toHaveBeenLastCalledWith({ queued: 1000, claimed: 1, activity_15m: 0 });
  }));
