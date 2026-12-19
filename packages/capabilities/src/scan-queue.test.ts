import { randomUUID } from 'node:crypto';
import { type Job, jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import type { Actor } from './define.js';
import {
  SCAN_ERROR_MAX_CHARACTERS,
  SCAN_LEASE_EXPIRED,
  claimScanJob,
  completeScanJob,
  enqueueScanJob,
  failScanJob,
  heartbeatScanJob,
  reclaimScanJobs,
  scanErrorText,
} from './scan-queue.js';
import {
  NOW,
  SYSTEM,
  clientsOn,
  endClients,
  expectCode,
  releasedTogether,
  tokenActor,
} from './test-support.js';

const SECOND = 1000;
const at = (ms: number) => new Date(NOW.getTime() + ms);
const call = (db: Sql, now: Date = NOW, actor: Actor = SYSTEM) => ({ db, actor, now });
const sync = (branch = 'main', extra: Record<string, unknown> = {}) => ({
  kind: 'inventory.sync',
  payload: { repo: 'lantern/shop', branch },
  ...extra,
});
async function stored(db: Sql, id: string): Promise<Job> {
  const [row] = await db`select * from scan_jobs where id = ${id}`;
  return jobFromRow(row);
}
const claim = (db: Sql, worker: string, now: Date = NOW, kinds = ['inventory.sync']) =>
  claimScanJob(call(db, now), { kinds, worker });

describe('scanner queue', () => {
  it('queues a job with its defaults and returns the live job for a repeated dedupe key', () =>
    withRuntimeTestDb(async (db) => {
      const first = await enqueueScanJob(call(db), sync('main', { dedupe_key: 'sync:shop:main' }));
      expect(first).toMatchObject({ kind: 'inventory.sync', state: 'queued', deduplicated: false });
      expect(await stored(db, first.id)).toMatchObject({
        priority: 0,
        attempts: 0,
        max_attempts: 3,
        lease_seconds: 300,
        run_after: NOW,
        created_at: NOW,
        claimed_by: null,
      });
      const again = await enqueueScanJob(call(db), sync('main', { dedupe_key: 'sync:shop:main' }));
      expect(again).toEqual({ ...first, deduplicated: true });
      // A finished job no longer holds its key.
      const held = await claim(db, 'w1');
      await completeScanJob(call(db), { id: held!.id, worker: 'w1', result: { items: 2 } });
      const next = await enqueueScanJob(call(db), sync('main', { dedupe_key: 'sync:shop:main' }));
      expect(next.id).not.toBe(first.id);
      expect(next.deduplicated).toBe(false);
      // The activity queue is a separate table.
      expect(await db`select count(*)::int as n from jobs`).toEqual([{ n: 0 }]);
    }));

  it('admits only the scanner and administrators, and only known kinds and bounded settings', () =>
    withRuntimeTestDb(async (db) => {
      const member = tokenActor(randomUUID(), ['read', 'triage', 'run']);
      await expectCode(enqueueScanJob(call(db, NOW, member), sync()), 'forbidden');
      for (const bad of [
        { kind: 'detections.evaluate' },
        { kind: 'unknown.scan' },
        sync('main', { priority: 101 }),
        sync('main', { max_attempts: 0 }),
        sync('main', { lease_seconds: 9 }),
        sync('main', { lease_seconds: 86_401 }),
        sync('main', { dedupe_key: 'not a key' }),
        sync('main', { extra: true }),
      ])
        await expectCode(enqueueScanJob(call(db), bad), 'invalid_input');
      // Queue operations other than admission belong to the scanner process alone.
      const admin = tokenActor(randomUUID(), ['admin']);
      const job = await enqueueScanJob(call(db, NOW, admin), sync());
      await expectCode(
        claimScanJob(call(db, NOW, admin), { kinds: ['inventory.sync'], worker: 'w1' }),
        'forbidden'
      );
      await expectCode(
        completeScanJob(call(db, NOW, admin), { id: job.id, worker: 'w1' }),
        'forbidden'
      );
      expect(await db`select count(*)::int as n from scan_jobs`).toEqual([{ n: 1 }]);
    }));

  it('hands one job to exactly one of twenty concurrent claims', () =>
    withRuntimeTestDb(async (db) => {
      const job = await enqueueScanJob(call(db), sync());
      const clients = clientsOn(db, 20);
      try {
        const settled = await releasedTogether(db, 'scan_jobs', 20, () =>
          clients.map((client, i) => claim(client, 'worker-' + i))
        );
        expect(settled.every((outcome) => outcome.ok)).toBe(true);
        const claimed = settled.flatMap((outcome) =>
          outcome.ok && outcome.value !== null ? [outcome.value as Job] : []
        );
        expect(claimed).toHaveLength(1);
        expect(claimed[0]).toMatchObject({ id: job.id, attempts: 1 });
      } finally {
        await endClients(clients);
      }
    }));

  it('takes the highest priority, then the longest due, of the kinds asked, and skips a locked job', () =>
    withRuntimeTestDb(async (db) => {
      const old = await enqueueScanJob(call(db), sync('a', { run_after: at(-2 * 3600 * SECOND) }));
      const urgent = await enqueueScanJob(
        call(db),
        sync('b', { priority: 5, run_after: at(-3600 * SECOND) })
      );
      const notYet = await enqueueScanJob(
        call(db),
        sync('c', { priority: 50, run_after: at(3600 * SECOND) })
      );
      const other = await enqueueScanJob(call(db), {
        kind: 'dependabot.check',
        payload: { repo: 'lantern/shop' },
        priority: 100,
      });
      // Priority comes before age.
      expect(await claim(db, 'w1', at(SECOND))).toMatchObject({
        id: urgent.id,
        state: 'claimed',
        attempts: 1,
        claimed_by: 'system/w1',
        claimed_at: at(SECOND),
        heartbeat_at: at(SECOND),
      });
      const locked = await enqueueScanJob(call(db), sync('d', { priority: 10 }));
      await db.begin(async (tx) => {
        await tx`select id from scan_jobs where id = ${locked.id} for update`;
        // The locked job is passed over at once; nothing waits on it.
        expect((await claim(db, 'w1'))?.id).toBe(old.id);
      });
      expect((await claim(db, 'w1'))?.id).toBe(locked.id);
      expect(await claim(db, 'w1')).toBeNull();
      expect((await claim(db, 'w1', at(3600 * SECOND)))?.id).toBe(notYet.id);
      expect((await claim(db, 'w2', NOW, ['inventory.sync', 'dependabot.check']))?.id).toBe(
        other.id
      );
    }));

  it('renews, completes and refuses a worker that does not hold the claim', () =>
    withRuntimeTestDb(async (db) => {
      const job = await enqueueScanJob(call(db), sync());
      await claim(db, 'w1');
      await expectCode(heartbeatScanJob(call(db), { id: job.id, worker: 'w2' }), 'conflict');
      await expectCode(completeScanJob(call(db), { id: job.id, worker: 'w2' }), 'conflict');
      await expectCode(
        failScanJob(call(db), { id: randomUUID(), worker: 'w1', error: 'x' }),
        'not_found'
      );
      expect(
        await heartbeatScanJob(call(db, at(5 * SECOND)), { id: job.id, worker: 'w1' })
      ).toMatchObject({ heartbeat_at: at(5 * SECOND), state: 'claimed' });
      const done = await completeScanJob(call(db, at(9 * SECOND)), {
        id: job.id,
        worker: 'w1',
        result: { items: 3, branch: 'main' },
      });
      expect(done).toMatchObject({ state: 'done', finished_at: at(9 * SECOND) });
      // A result can quote repository text: it is read back as untrusted.
      expect(done.result).toMatchObject({ untrusted: true });
      await expectCode(heartbeatScanJob(call(db), { id: job.id, worker: 'w1' }), 'conflict');
    }));

  it('drops the error of an earlier attempt when a later attempt completes', () =>
    withRuntimeTestDb(async (db) => {
      const job = await enqueueScanJob(call(db), sync());
      await claim(db, 'w');
      const failed = await failScanJob(call(db), { id: job.id, worker: 'w', error: 'first try' });
      expect(failed.error?.text).toBe('first try');
      const later = at(60 * SECOND);
      await claim(db, 'w', later);
      const done = await completeScanJob(call(db, later), { id: job.id, worker: 'w' });
      // A finished job that still showed "first try" would read as a job that went wrong.
      expect(done).toMatchObject({ state: 'done', attempts: 2, error: null });
      expect((await stored(db, job.id)).error).toBeNull();
    }));

  it('backs off 30 seconds doubling to one hour, then ends failed with a bounded error text', () =>
    withRuntimeTestDb(async (db) => {
      const job = await enqueueScanJob(call(db), sync('main', { max_attempts: 3 }));
      let now = NOW;
      for (const [attempt, wait] of [
        [1, 30],
        [2, 60],
      ] as const) {
        await claim(db, 'w', now);
        const failed = await failScanJob(call(db, now), {
          id: job.id,
          worker: 'w',
          error: 'attempt ' + attempt,
        });
        expect(failed).toMatchObject({
          state: 'queued',
          attempts: attempt,
          claimed_by: null,
          run_after: new Date(now.getTime() + wait * SECOND),
        });
        expect(await claim(db, 'w', now)).toBeNull();
        now = new Date(now.getTime() + wait * SECOND);
      }
      await claim(db, 'w', now);
      const pair = String.fromCodePoint(0x1f600);
      const long =
        'e'.repeat(SCAN_ERROR_MAX_CHARACTERS - 1) + pair + String.fromCharCode(0) + 'tail';
      const ended = await failScanJob(call(db, now), { id: job.id, worker: 'w', error: long });
      expect(ended).toMatchObject({ state: 'failed', attempts: 3, finished_at: now });
      const text = (await stored(db, job.id)).error?.text ?? '';
      expect(text).toBe('e'.repeat(SCAN_ERROR_MAX_CHARACTERS - 1));
      expect(scanErrorText(String.fromCharCode(0) + 'x')).not.toContain(String.fromCharCode(0));
      expect(await claim(db, 'w', at(86_400 * SECOND))).toBeNull();
    }));

  it('reclaims a job whose lease ran out, and fails one with no attempts left', () =>
    withRuntimeTestDb(async (db) => {
      const job = await enqueueScanJob(
        call(db),
        sync('main', { lease_seconds: 10, max_attempts: 2 })
      );
      await claim(db, 'w1');
      expect(await reclaimScanJobs(db, at(10 * SECOND))).toBe(0);
      expect(await reclaimScanJobs(db, at(11 * SECOND))).toBe(1);
      expect(await stored(db, job.id)).toMatchObject({
        state: 'queued',
        attempts: 1,
        claimed_by: null,
        run_after: at(11 * SECOND),
      });
      expect((await stored(db, job.id)).error?.text).toBe(SCAN_LEASE_EXPIRED);
      // The worker that lost the lease can no longer finish it.
      await expectCode(completeScanJob(call(db), { id: job.id, worker: 'w1' }), 'conflict');
      const second = await claim(db, 'w2', at(12 * SECOND));
      expect(second).toMatchObject({ id: job.id, attempts: 2 });
      expect(await reclaimScanJobs(db, at(60 * SECOND))).toBe(1);
      expect(await stored(db, job.id)).toMatchObject({
        state: 'failed',
        finished_at: at(60 * SECOND),
      });
    }));

  it('refuses heartbeat, complete and fail after lease expiry and never regresses heartbeat_at', () =>
    withRuntimeTestDb(async (db) => {
      const job = await enqueueScanJob(call(db), sync('main', { lease_seconds: 10 }));
      await claim(db, 'w1', NOW);
      // Forward heartbeat advances heartbeat_at; stale clock cannot move it backwards.
      expect(
        await heartbeatScanJob(call(db, at(5 * SECOND)), { id: job.id, worker: 'w1' })
      ).toMatchObject({ heartbeat_at: at(5 * SECOND) });
      expect(
        await heartbeatScanJob(call(db, at(3 * SECOND)), { id: job.id, worker: 'w1' })
      ).toMatchObject({ heartbeat_at: at(5 * SECOND) });

      // Once heartbeat_at + lease_seconds <= now, mutations fail with conflict even before reclaim.
      const expired = at(15 * SECOND);
      await expectCode(
        heartbeatScanJob(call(db, expired), { id: job.id, worker: 'w1' }),
        'conflict'
      );
      await expectCode(
        completeScanJob(call(db, expired), { id: job.id, worker: 'w1' }),
        'conflict'
      );
      await expectCode(
        failScanJob(call(db, expired), { id: job.id, worker: 'w1', error: 'too late' }),
        'conflict'
      );
      expect((await stored(db, job.id)).state).toBe('claimed');
    }));
});
