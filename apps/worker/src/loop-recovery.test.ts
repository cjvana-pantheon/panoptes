import { spawnSync } from 'node:child_process';
import { mkdtemp, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { enqueueJob, ensureDetectionRows, invoke, refreshBaselines } from '@panoptes/capabilities';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { expect, it, vi } from 'vitest';
import { z } from 'zod';
import { runActivity } from './behaviour.js';
import { runNext } from './loop.js';
import { QUEUE_ERROR, recoverJobs } from './loop-queue.js';

it('starts the packaged worker through a directory alias and stays passive on import', async () => {
  const root = await mkdtemp(join(tmpdir(), 'desk-worker-'));
  const real = join(root, 'worker');
  const alias = join(root, 'linked-worker');
  const entry = join(alias, 'main.mjs');
  const run = (args: string[]) =>
    spawnSync(process.execPath, args, {
      encoding: 'utf8',
      env: { NODE_ENV: 'test' },
      timeout: 10_000,
    });
  try {
    await build({
      entryPoints: [join(import.meta.dirname, 'main.ts')],
      outfile: join(real, 'main.mjs'),
      platform: 'node',
      target: 'node24',
      format: 'esm',
      bundle: true,
      banner: {
        js: "import {createRequire as __panoptesCreateRequire} from 'node:module'; const require=__panoptesCreateRequire(import.meta.url);",
      },
    });
    await symlink(real, alias, 'junction');
    const launched = run([entry]);
    expect(launched.status).toBe(1);
    expect(launched.stderr).toContain('Set PANOPTES_APP_DATABASE_URL');
    const loaded = run([
      '--input-type=module',
      '--eval',
      'import ' + JSON.stringify(pathToFileURL(entry).href),
    ]);
    expect(loaded.status).toBe(0);
    expect(loaded.stderr).toBe('');
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

const now = new Date('2026-05-20T15:00:00.000Z');
const actor = { kind: 'system' as const };
const signal = () => new AbortController().signal;

async function review(db: Sql, at = now) {
  await ensureDetectionRows(db);
  return z.object({ id: z.guid(), job_id: z.guid() }).parse(
    await invoke({ db, actor, now: () => at }, 'hunts.start', {
      key: 'role_then_export',
      since: new Date(at.getTime() - 60_000).toISOString(),
      until: at.toISOString(),
    })
  );
}

it('cancels a blocked refresh, keeps the existing profile and releases the consumer for more work', () =>
  withRuntimeTestDb(async (db, owner) => {
    await db`insert into events(source,actor_kind,actor_id,action,outcome,at,ingest_key) values
      ('fixture','user','one','read','success',${now},'observation')`;
    await refreshBaselines(db, now);
    const { id } = await enqueueJob({ db, actor, now }, { kind: 'baselines.refresh' });
    const later = new Date(now.getTime() + 1000);
    let attempt: Promise<boolean> | undefined;
    try {
      await owner.begin(async (tx) => {
        await tx`select * from baselines for update`;
        attempt = runNext({ db, now: () => later, signal: signal(), limitMs: 150 });
        await vi.waitFor(
          async () => {
            const [job] = await tx`select state,error from jobs where id=${id}`;
            expect(job).toEqual({ state: 'queued', error: QUEUE_ERROR.timed_out });
          },
          { timeout: 3000 }
        );
      });
    } finally {
      await attempt;
    }
    expect(await db`select computed_at from baselines`).toEqual([{ computed_at: now }]);
    const retry = new Date(later.getTime() + 30000);
    expect(await runNext({ db, now: () => retry, signal: signal() })).toBe(true);
    expect(await db`select computed_at from baselines`).toEqual([{ computed_at: retry }]);
    expect(await db`select state,attempts,error from jobs where id=${id}`).toEqual([
      { state: 'done', attempts: 2, error: null },
    ]);
  }));

it('rolls back all analysis rows after lease expiry and publishes them with a fresh claim', () =>
  withRuntimeTestDb(async (db) => {
    await db`insert into events(source,actor_kind,actor_id,at,action,outcome,ip,user_agent,ingest_key)
      select 'northwind-ledger','api_key',actor,${now}::timestamptz-g*interval '1 minute',
        'export','success','192.0.2.10'::inet,'curl/8.0',actor||'-'||g
      from (values ('poller-1'), ('poller-2')) as actors(actor), generate_series(1,300) g`;
    const { id } = await enqueueJob(
      { db, actor, now },
      { kind: 'behavior.analyze', lease_seconds: 10 }
    );
    const expired = new Date(now.getTime() + 10_000);
    let clock = now;
    await runNext({
      db,
      signal: signal(),
      now: () => clock,
      handler(job, ctx) {
        // Analyze the original window, but reach the lease deadline before acknowledging it.
        clock = expired;
        return runActivity(job, { ...ctx, now: () => now });
      },
    });
    expect(await db`select id from behavioral_profiles`).toHaveLength(0);
    expect(await db`select id from behavioral_campaigns`).toHaveLength(0);
    expect(await db`select id from behavioral_insights`).toHaveLength(0);
    expect(await recoverJobs(db, expired)).toBe(1);
    const retry = new Date(expired.getTime() + 30_000);
    expect(await runNext({ db, signal: signal(), now: () => retry })).toBe(true);
    expect(await db`select attempts,state,result from jobs where id=${id}`).toEqual([
      {
        attempts: 2,
        state: 'done',
        result: { profiles: 2, insights: 2, campaigns: 1, cross_layer_enriched: 0 },
      },
    ]);
    expect(await db`select id from behavioral_profiles`).toHaveLength(2);
    expect(await db`select id from behavioral_campaigns`).toHaveLength(1);
    expect(await db`select id from behavioral_insights`).toHaveLength(2);
  }));

it('releases a cancelled analysis even while another run holds the analysis lock', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { id } = await enqueueJob({ db, actor, now }, { kind: 'behavior.analyze' });
    let pending: Promise<boolean> | undefined;
    try {
      await owner.begin(async (tx) => {
        await tx`select pg_advisory_xact_lock(hashtextextended('behavioral-analysis', 0))`;
        pending = runNext({ db, now: () => now, signal: signal(), limitMs: 150 });
        await vi.waitFor(
          async () => {
            expect(await tx`select state,error from jobs where id=${id}`).toEqual([
              { state: 'queued', error: QUEUE_ERROR.timed_out },
            ]);
          },
          { timeout: 3000 }
        );
      });
    } finally {
      await pending;
    }
  }));

it('stops renewal on abort and escalates if a handler ignores cancellation', () =>
  withRuntimeTestDb(async (db) => {
    const { id } = await enqueueJob(
      { db, actor, now },
      { kind: 'baselines.refresh', lease_seconds: 10 }
    );
    const stalled = vi.fn();
    const release = Promise.withResolvers<void>();
    let rejected = false;
    let clock = now;
    const pending = runNext({
      db,
      signal: signal(),
      now: () => clock,
      limitMs: 100,
      drainMs: 50,
      onStall: stalled,
      handler: async (_, ctx) => {
        await new Promise<void>((resolve) =>
          ctx.signal.addEventListener('abort', () => resolve(), { once: true })
        );
        clock = new Date(now.getTime() + 5000);
        await ctx.heartbeat().catch(() => {
          rejected = true;
        });
        await release.promise;
      },
    });
    try {
      await vi.waitFor(() => expect(stalled).toHaveBeenCalledTimes(1), { timeout: 3000 });
      expect(rejected).toBe(true);
      expect(await db`select heartbeat_at from jobs where id=${id}`).toEqual([
        { heartbeat_at: now },
      ]);
      clock = new Date(now.getTime() + 10000);
      expect(await recoverJobs(db, clock)).toBe(1);
    } finally {
      release.resolve();
      await pending;
    }
    expect(await db`select state,error from jobs where id=${id}`).toEqual([
      { state: 'queued', error: QUEUE_ERROR.expired },
    ]);
  }));

it('cancels a pending renewal on shutdown and releases the job for retry', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { id } = await enqueueJob({ db, actor, now }, { kind: 'baselines.refresh' });
    const shutdown = new AbortController();
    const stalled = vi.fn();
    let cancelled = false;
    let cancelledWhileLocked = false;
    await runNext({
      db,
      now: () => now,
      signal: shutdown.signal,
      onStall: stalled,
      handler: async (_, ctx) => {
        await owner.begin(async (tx) => {
          await tx`select id from jobs where id=${id} for update`;
          const beat = ctx.heartbeat().catch(() => {
            cancelled = true;
          });
          shutdown.abort();
          await vi.waitFor(() => expect(cancelled).toBe(true), { timeout: 3000 });
          await beat;
          cancelledWhileLocked = true;
        });
      },
    });
    expect(cancelledWhileLocked).toBe(true);
    expect(stalled).not.toHaveBeenCalled();
    expect(await db`select state,error from jobs where id=${id}`).toEqual([
      { state: 'queued', error: QUEUE_ERROR.interrupted },
    ]);
  }));

it('abandons a lost lease without changing the result of the replacement worker', () =>
  withRuntimeTestDb(async (db) => {
    const { id } = await enqueueJob({ db, actor, now }, { kind: 'baselines.refresh' });
    const stalled = vi.fn();
    let lost = false;
    await runNext({
      db,
      now: () => now,
      signal: signal(),
      onStall: stalled,
      handler: async (_, ctx) => {
        await db`update jobs set claimed_by='replacement' where id=${id}`;
        await ctx.heartbeat().catch(() => {
          lost = ctx.signal.aborted;
        });
        return { events: 2 };
      },
    });
    expect(lost).toBe(true);
    expect(stalled).not.toHaveBeenCalled();
    expect(await db`select state,claimed_by,error,result from jobs where id=${id}`).toEqual([
      { state: 'claimed', claimed_by: 'replacement', error: null, result: null },
    ]);
  }));

it('commits a saved query and its job before shutdown can interrupt acknowledgement', () =>
  withRuntimeTestDb(async (db) => {
    const request = await review(db);
    const stop = new AbortController();
    let completed = false;
    const published = new Date(now.getTime() + 1200);
    let clock = now;
    await runNext({
      db,
      now: () => clock,
      signal: stop.signal,
      handler: async (job, ctx) => {
        const result = await runActivity(job, {
          ...ctx,
          heartbeat: async () => {
            await ctx.heartbeat();
            clock = published;
          },
        });
        completed = true;
        stop.abort();
        return result;
      },
    });
    expect(completed).toBe(true);
    expect(await db`select state,finished_at from hunts where id=${request.id}`).toEqual([
      { state: 'done', finished_at: published },
    ]);
    const [job] =
      await db`select state,finished_at,error,result from jobs where id=${request.job_id}`;
    expect(job).toMatchObject({
      state: 'done',
      finished_at: published,
      error: null,
      result: { matches: 0, events_read: 0 },
    });
    expect(await recoverJobs(db, new Date(now.getTime() + 3600000))).toBe(0);
  }));

it('rolls back the job acknowledgement when saving the results fails', () =>
  withRuntimeTestDb(async (db, owner) => {
    const request = await review(db);
    await db`insert into events(source,actor_kind,actor_id,at,action,outcome,ingest_key)
      values ('fixture','user','operator',${new Date(now.getTime() - 30000)},'role_change','success','role'),
             ('fixture','user','operator',${new Date(now.getTime() - 10000)},'export','success','export')`;
    await owner`alter table hunts add constraint interrupted check (state <> 'done')`;
    const failedAt = new Date(now.getTime() + 1200);
    let clock = now;
    await runNext({
      db,
      now: () => clock,
      signal: signal(),
      handler: (job, ctx) =>
        runActivity(job, {
          ...ctx,
          heartbeat: async () => {
            await ctx.heartbeat();
            clock = failedAt;
          },
        }),
    });
    expect(await db`select state,finished_at from hunts where id=${request.id}`).toEqual([
      { state: 'failed', finished_at: failedAt },
    ]);
    expect(
      await db`select state,finished_at,error,result from jobs where id=${request.job_id}`
    ).toEqual([
      { state: 'failed', finished_at: failedAt, error: QUEUE_ERROR.failed, result: null },
    ]);
    expect(await db`select id from hunt_matches where hunt_id=${request.id}`).toHaveLength(0);
  }));

it('keeps a failed saved review for 90 days from the validation failure', () =>
  withRuntimeTestDb(async (db, owner) => {
    const [row] = await db`select now() - interval '2160 hours' as cutoff`;
    const cutoff = z.date().parse(row?.cutoff).getTime();
    const startedAt = new Date(cutoff - 60_000);
    const failedAt = new Date(cutoff + 60_000);
    const request = await review(db, startedAt);
    // Simulate a stored document that can no longer be compiled.
    await owner`update hunts set document='{}' where id=${request.id}`;
    let clock = startedAt;
    await runNext({
      db,
      now: () => clock,
      signal: signal(),
      handler: (job, ctx) =>
        runActivity(job, {
          ...ctx,
          now: () => {
            const at = clock;
            clock = failedAt;
            return at;
          },
        }),
    });
    expect(await db`select state,finished_at from jobs where id=${request.job_id}`).toEqual([
      { state: 'failed', finished_at: failedAt },
    ]);
    expect(await db`select public.prune_hunts_batch() as removed`).toEqual([{ removed: 0 }]);
    expect(
      await invoke({ db, actor, now: () => failedAt }, 'hunts.get', { id: request.id })
    ).toMatchObject({
      state: 'failed',
      finished_at: failedAt,
      result: { error: 'not_compilable' },
    });
  }));
