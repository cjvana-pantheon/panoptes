// The job loop against a real database as the runtime role: what a job ends as, what the loop
// claims, how it stops, survives and gives up a lost claim, and what it logs and stores.

import type { Job } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  JOB_INTERRUPTED,
  JOB_TIMED_OUT,
  type JobHandler,
  type LogLine,
  type LoopOptions,
  runLoop,
} from './loop.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const PAYLOAD_MARKER = 'PAYLOADMARKERzq';
const RESULT_MARKER = 'RESULTMARKERzq';
const ERROR_MARKER = 'ERRORMARKERzq';

interface Clock {
  now: Date;
}

// The queue admits only the scanner's own kinds; the loop runs whatever kind has a handler, so
// these tests place their jobs directly.
async function enqueue(
  db: Sql,
  clock: Clock,
  kind: string,
  options: { max_attempts?: number; lease_seconds?: number } = {}
): Promise<string> {
  const [row] = await db<{ id: string }[]>`
    insert into scan_jobs (kind, payload, max_attempts, lease_seconds, created_at, run_after)
    values (${kind}, ${db.json({ note: PAYLOAD_MARKER })}, ${options.max_attempts ?? 3},
            ${options.lease_seconds ?? 300}, ${clock.now}, ${clock.now})
    returning id`;
  if (row === undefined) throw new Error('the job was not queued');
  return row.id;
}

const selftest: JobHandler = () => Promise.resolve({ ok: true, node: process.version });

const rowSchema = z.object({
  state: z.string(),
  attempts: z.number(),
  result: z.unknown(),
  error: z.string().nullable(),
  claimed_by: z.string().nullable(),
});

async function jobRow(owner: Sql, id: string) {
  const rows =
    await owner`select state, attempts, result, error, claimed_by from scan_jobs where id = ${id}`;
  return rowSchema.parse(rows[0]);
}

/** Reads until `done` holds, every 20 ms, for at most 10 s. */
async function waitFor<T>(read: () => Promise<T>, done: (value: T) => boolean): Promise<T> {
  const deadline = Date.now() + 10_000;
  for (;;) {
    const value = await read();
    if (done(value)) return value;
    if (Date.now() > deadline) throw new Error('waited 10 s for a condition that never held');
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
}

interface Running {
  logs: LogLine[];
  loop: Promise<void>;
  stop: () => Promise<void>;
}

/** Starts a loop on `db` with `handlers`, polling every 20 ms. */
function start(
  db: Sql,
  clock: Clock,
  handlers: Record<string, JobHandler>,
  overrides: Partial<LoopOptions> = {}
): Running {
  const logs: LogLine[] = [];
  const controller = new AbortController();
  const loop = runLoop({
    db,
    worker: 'test-scanner',
    pollMs: 20,
    signal: controller.signal,
    handlers: new Map(Object.entries(handlers)),
    now: () => clock.now,
    log: (line) => logs.push(line),
    ...overrides,
  });
  return {
    logs,
    loop,
    stop: async () => {
      controller.abort('SIGTERM');
      await loop;
    },
  };
}

async function count(owner: Sql, table: 'audit_log' | 'jobs'): Promise<number> {
  const rows = await owner`select count(*)::int as n from ${owner(table)}`;
  return z.object({ n: z.number() }).parse(rows[0]).n;
}

describe('runLoop', () => {
  it('runs a job to done with its result, logs fixed fields, and audits nothing', () =>
    withRuntimeTestDb(async (app, owner) => {
      const clock = { now: NOW };
      const id = await enqueue(app, clock, 'selftest');
      const run = start(app, clock, { selftest });
      const row = await waitFor(
        () => jobRow(owner, id),
        (r) => r.state === 'done'
      );
      await run.stop();
      expect(row.result).toEqual({ ok: true, node: process.version });
      expect(await count(owner, 'audit_log')).toBe(0);
      // The activity queue is never touched.
      expect(await count(owner, 'jobs')).toBe(0);
      expect(run.logs.map((line) => line.message)).toEqual([
        'scanner started',
        'job',
        'scanner stopped',
      ]);
      expect(run.logs[0]).toEqual({ message: 'scanner started', handlers: 'selftest' });
      expect(run.logs).toContainEqual(
        expect.objectContaining({ message: 'job', job_id: id, outcome: 'done', attempt: 1 })
      );
    }));

  it('fails a throwing job after max_attempts with its message, and logs no payload, result or text', () =>
    withRuntimeTestDb(async (app, owner) => {
      const clock = { now: NOW };
      const failing = await enqueue(app, clock, 'throws', { max_attempts: 2 });
      const fine = await enqueue(app, clock, 'returns');
      const run = start(app, clock, {
        throws: () => Promise.reject(new Error(`${ERROR_MARKER} went wrong`)),
        returns: () => Promise.resolve({ note: RESULT_MARKER }),
      });
      await waitFor(
        () => jobRow(owner, failing),
        (r) => r.state === 'queued' && r.attempts === 1
      );
      // Let the already-due `fine` job finish before jumping the simulated clock forward by 1 h,
      // otherwise jumping past its 300 s lease while it is mid-flight invalidates its claim.
      await waitFor(
        () => jobRow(owner, fine),
        (r) => r.state === 'done'
      );
      // The retry waits out its backoff on the loop's clock.
      clock.now = new Date(NOW.getTime() + 3_600_000);
      const row = await waitFor(
        () => jobRow(owner, failing),
        (r) => r.state === 'failed'
      );
      await run.stop();
      expect(row).toMatchObject({ attempts: 2, error: `${ERROR_MARKER} went wrong` });
      expect(
        run.logs.filter((line) => line.job_id === failing).map((line) => line.outcome)
      ).toEqual(['retry', 'failed']);
      const logged = JSON.stringify(run.logs);
      for (const marker of [PAYLOAD_MARKER, RESULT_MARKER, ERROR_MARKER]) {
        expect(logged).not.toContain(marker);
      }
      expect(await count(owner, 'audit_log')).toBe(0);
    }));

  it('keeps a credential the process holds out of a stored error and a stored result', () =>
    withRuntimeTestDb(async (app, owner) => {
      const clock = { now: NOW };
      // Built from parts so no credential-shaped literal sits in the tree.
      const secret = ['fixture', 'credential', 'value', '0123456789'].join('-');
      const failing = await enqueue(app, clock, 'leaks', { max_attempts: 1 });
      const fine = await enqueue(app, clock, 'returns');
      const guarded = await enqueue(app, clock, 'guarded', { max_attempts: 1 });
      const redact = (text: string) => text.replaceAll(secret, '[redacted]');
      const run = start(
        app,
        clock,
        {
          leaks: () => Promise.reject(new Error(`fatal: could not read ${secret} from remote`)),
          returns: () =>
            Promise.resolve({ [secret]: [`stderr said ${secret}`], nested: { a: secret } }),
        },
        { redact }
      );
      const rows = await waitFor(
        () => Promise.all([failing, fine].map((id) => jobRow(owner, id))),
        (found) => found.every((r) => r.state === 'done' || r.state === 'failed')
      );
      await run.stop();
      expect(rows[0]?.error).toBe('fatal: could not read [redacted] from remote');
      expect(rows[1]?.result).toEqual({
        '[redacted]': ['stderr said [redacted]'],
        nested: { a: '[redacted]' },
      });
      expect(JSON.stringify([rows, run.logs])).not.toContain(secret);
      // A guard that cannot run keeps nothing rather than what it guards.
      const broken = start(
        app,
        clock,
        { guarded: () => Promise.reject(new Error(`again ${secret}`)) },
        {
          redact: () => {
            throw new Error('the credential file is unreadable');
          },
        }
      );
      const kept = await waitFor(
        () => jobRow(owner, guarded),
        (r) => r.state === 'failed'
      );
      await broken.stop();
      expect(kept.error).toBe('[withheld]');
    }));

  it('leaves a job of a kind with no handler queued, and claims nothing with no handlers at all', () =>
    withRuntimeTestDb(async (app, owner) => {
      const clock = { now: NOW };
      const orphan = await enqueue(app, clock, 'nobody.handles.this');
      const known = await enqueue(app, clock, 'selftest');
      const idle = start(app, clock, {});
      await new Promise((resolve) => setTimeout(resolve, 150));
      await idle.stop();
      expect((await jobRow(owner, known)).state).toBe('queued');
      const run = start(app, clock, { selftest });
      await waitFor(
        () => jobRow(owner, known),
        (r) => r.state === 'done'
      );
      await run.stop();
      expect(await jobRow(owner, orphan)).toMatchObject({ state: 'queued', attempts: 0 });
    }));

  it('stops claiming when aborted, finishes the running job, then resolves', () =>
    withRuntimeTestDb(async (app, owner) => {
      const clock = { now: NOW };
      const first = await enqueue(app, clock, 'slow');
      let release: () => void = () => undefined;
      let entered: () => void = () => undefined;
      const inside = new Promise<void>((resolve) => {
        entered = resolve;
      });
      const run = start(app, clock, {
        slow: () =>
          new Promise((resolve) => {
            entered();
            release = () => resolve({ ok: true });
          }),
      });
      await inside;
      const second = await enqueue(app, clock, 'slow');
      const stopped = run.stop();
      let resolved = false;
      void stopped.then(() => {
        resolved = true;
      });
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(resolved).toBe(false);
      release();
      await stopped;
      expect((await jobRow(owner, first)).state).toBe('done');
      expect(await jobRow(owner, second)).toMatchObject({ state: 'queued', attempts: 0 });
    }));

  it('puts a job back for the next scanner when it is still running after the stop grace', () =>
    withRuntimeTestDb(async (app, owner) => {
      const clock = { now: NOW };
      const id = await enqueue(app, clock, 'hangs');
      let aborted = false;
      let entered: () => void = () => undefined;
      const inside = new Promise<void>((resolve) => {
        entered = resolve;
      });
      const run = start(
        app,
        clock,
        {
          hangs: (_job: Job, ctx) =>
            new Promise(() => {
              entered();
              ctx.signal.addEventListener('abort', () => {
                aborted = true;
              });
            }),
        },
        { stopGraceMs: 100 }
      );
      await inside;
      await run.stop();
      expect(aborted).toBe(true);
      expect(await jobRow(owner, id)).toMatchObject({
        state: 'queued',
        attempts: 1,
        claimed_by: null,
        error: JOB_INTERRUPTED,
      });
      // The next scanner runs it once its short backoff has passed.
      clock.now = new Date(NOW.getTime() + 31_000);
      const next = start(app, clock, { hangs: selftest });
      const row = await waitFor(
        () => jobRow(owner, id),
        (r) => r.state === 'done'
      );
      await next.stop();
      expect(row.attempts).toBe(2);
    }));

  it('runs a job once when two loops poll the same queue', () =>
    withRuntimeTestDb(async (app, owner) => {
      const clock = { now: NOW };
      const id = await enqueue(app, clock, 'counted');
      let calls = 0;
      const handler: JobHandler = async () => {
        calls += 1;
        await new Promise((resolve) => setTimeout(resolve, 100));
        return { ok: true };
      };
      const one = start(app, clock, { counted: handler });
      const two = start(app, clock, { counted: handler });
      await waitFor(
        () => jobRow(owner, id),
        (r) => r.state === 'done'
      );
      await new Promise((resolve) => setTimeout(resolve, 100));
      await Promise.all([one.stop(), two.stop()]);
      expect(calls).toBe(1);
    }));

  it('picks up a job a stopped scanner left claimed once its lease has run out', () =>
    withRuntimeTestDb(async (app, owner) => {
      const clock = { now: NOW };
      const id = await enqueue(app, clock, 'selftest', { lease_seconds: 10 });
      // A scanner that was killed mid-job: the row stays claimed with its last heartbeat.
      await owner`update scan_jobs set state = 'claimed', attempts = 1,
        claimed_by = 'system/gone-scanner.0', claimed_at = ${NOW}, heartbeat_at = ${NOW}
        where id = ${id}`;
      const early = start(app, clock, { selftest });
      await new Promise((resolve) => setTimeout(resolve, 150));
      await early.stop();
      expect(await jobRow(owner, id)).toMatchObject({ state: 'claimed', attempts: 1 });
      clock.now = new Date(NOW.getTime() + 11_000);
      const run = start(app, clock, { selftest });
      const row = await waitFor(
        () => jobRow(owner, id),
        (r) => r.state === 'done'
      );
      await run.stop();
      expect(row).toMatchObject({ attempts: 2, result: { ok: true, node: process.version } });
      expect(run.logs).toContainEqual({ message: 'jobs reclaimed', count: 1 });
    }));

  it('fails a job that runs past maxRunMs with the timeout text, and aborts its signal', () =>
    withRuntimeTestDb(async (app, owner) => {
      const clock = { now: NOW };
      const id = await enqueue(app, clock, 'hangs', { max_attempts: 1 });
      let aborted = false;
      const run = start(
        app,
        clock,
        {
          hangs: (_job: Job, ctx) =>
            new Promise(() => {
              ctx.signal.addEventListener('abort', () => {
                aborted = true;
              });
            }),
        },
        { maxRunMs: 200 }
      );
      const row = await waitFor(
        () => jobRow(owner, id),
        (r) => r.state === 'failed'
      );
      await run.stop();
      expect(row.error).toBe(JOB_TIMED_OUT);
      expect(aborted).toBe(true);
    }));

  it('gives up a job whose claim was taken: aborts the handler and neither completes nor fails it', () =>
    withRuntimeTestDb(async (app, owner) => {
      const clock = { now: NOW };
      const id = await enqueue(app, clock, 'taken');
      let aborted = false;
      let heartbeatRefused = false;
      const run = start(app, clock, {
        taken: async (job, ctx) => {
          await owner`update scan_jobs set claimed_by = 'system/someone-else' where id = ${job.id}`;
          try {
            await ctx.heartbeat();
          } catch {
            heartbeatRefused = true;
          }
          aborted = ctx.signal.aborted;
          return { ok: true };
        },
      });
      await waitFor(
        () => Promise.resolve(run.logs.some((line) => line.outcome === 'claim_lost')),
        (lost) => lost
      );
      await run.stop();
      expect({ heartbeatRefused, aborted }).toEqual({ heartbeatRefused: true, aborted: true });
      expect(await jobRow(owner, id)).toMatchObject({
        state: 'claimed',
        claimed_by: 'system/someone-else',
        result: null,
        error: null,
      });
      expect(run.logs.map((line) => line.outcome)).not.toContain('done');
    }));

  it('stores a result that is not an object wrapped, and fails one with no JSON form', () =>
    withRuntimeTestDb(async (app, owner) => {
      const clock = { now: NOW };
      const number = await enqueue(app, clock, 'number');
      const list = await enqueue(app, clock, 'list');
      const unstorable = await enqueue(app, clock, 'bigint', { max_attempts: 1 });
      const run = start(app, clock, {
        number: () => Promise.resolve(42),
        list: () => Promise.resolve([1, 'two']),
        bigint: () => Promise.resolve({ n: BigInt(1) }),
      });
      const done = await waitFor(
        () => Promise.all([number, list, unstorable].map((id) => jobRow(owner, id))),
        (rows) => rows.every((r) => r.state === 'done' || r.state === 'failed')
      );
      await run.stop();
      expect(done.map((r) => [r.state, r.result])).toEqual([
        ['done', { value: 42 }],
        ['done', { value: [1, 'two'] }],
        ['failed', null],
      ]);
    }));

  it('keeps polling through database errors, waiting longer each time, and runs the job after', () =>
    withRuntimeTestDb(async (app, owner) => {
      const clock = { now: NOW };
      const id = await enqueue(app, clock, 'selftest');
      await owner`revoke update on scan_jobs from panoptes_app`;
      const run = start(app, clock, { selftest }, { maxBackoffMs: 200 });
      await waitFor(
        () => Promise.resolve(run.logs.filter((line) => line.where === 'claim').length),
        (n) => n >= 3
      );
      await owner`grant update on scan_jobs to panoptes_app`;
      await waitFor(
        () => jobRow(owner, id),
        (r) => r.state === 'done'
      );
      await run.stop();
      expect(run.logs.find((line) => line.where === 'claim')).toEqual({
        message: 'loop error',
        where: 'claim',
        error_class: 'PostgresError',
        sqlstate: '42501',
      });
    }));

  it('redacts error secrets BEFORE truncation, sanitizes NUL/surrogates/depth/size in storedResult, and stops claiming when a timed-out handler stalls', () =>
    withRuntimeTestDb(async (app, owner) => {
      const clock = { now: NOW };
      const secret = ['fixture', 'boundary', 'secret', '9876543210'].join('-');
      const redact = (text: string) => text.replaceAll(secret, '[redacted]');
      // Secret straddles char 2,000 (JOB_ERROR_MESSAGE_MAX): must be redacted BEFORE slicing!
      const straddleMsg = 'a'.repeat(1_990) + secret + ' trailing';
      const straddleId = await enqueue(app, clock, 'straddle', { max_attempts: 1 });
      const dirtyId = await enqueue(app, clock, 'dirty');
      const hugeId = await enqueue(app, clock, 'huge');

      let deep: Record<string, unknown> = { leaf: 'ok' };
      for (let i = 0; i < 40; i += 1) deep = { nested: deep };

      const run = start(
        app,
        clock,
        {
          straddle: () => Promise.reject(new Error(straddleMsg)),
          dirty: () =>
            Promise.resolve({
              bad: 'hello\u0000world\uD800end',
              deep,
            }),
          huge: () =>
            Promise.resolve({
              ok: true,
              count: 7,
              blob: 'x'.repeat(120_000),
            }),
        },
        { redact }
      );
      const rows = await waitFor(
        () => Promise.all([straddleId, dirtyId, hugeId].map((id) => jobRow(owner, id))),
        (found) => found.every((r) => r.state === 'done' || r.state === 'failed')
      );
      await run.stop();

      expect(rows[0]?.state).toBe('failed');
      expect(rows[0]?.error).not.toContain('fixture-boundary');
      expect(rows[0]?.error).not.toContain(secret);
      expect(rows[0]?.error).toContain('[redacted]');

      // NUL and lone surrogate were sanitized so completeScanJob succeeded on attempt 1.
      expect(rows[1]?.state).toBe('done');
      expect(rows[1]?.attempts).toBe(1);
      expect(JSON.stringify(rows[1]?.result)).not.toContain('\u0000');

      // Oversized result (>100 KB) was summarized cleanly on attempt 1 instead of failing 3x.
      expect(rows[2]?.state).toBe('done');
      expect(rows[2]?.attempts).toBe(1);
      expect(rows[2]?.result).toMatchObject({ truncated: true, ok: true, count: 7 });

      // A timed-out handler that ignores ctx.signal triggers onStall and NEVER claims job 2.
      const stuckId = await enqueue(app, clock, 'stuck', { max_attempts: 1 });
      const enteredStuck = Promise.withResolvers<void>();
      let stalledCalls = 0;
      let afterStuckRuns = 0;
      const stalledRun = start(
        app,
        clock,
        {
          stuck: () => {
            enteredStuck.resolve();
            return new Promise(() => undefined);
          },
          after_stuck: () => {
            afterStuckRuns += 1;
            return Promise.resolve({ ok: true });
          },
        },
        {
          maxRunMs: 100,
          drainMs: 50,
          onStall: () => {
            stalledCalls += 1;
          },
        }
      );
      await enteredStuck.promise;
      const waitingId = await enqueue(app, clock, 'after_stuck');
      await stalledRun.loop;
      expect(stalledCalls).toBe(1);
      expect(afterStuckRuns).toBe(0);
      expect((await jobRow(owner, stuckId)).state).toBe('failed');
      expect((await jobRow(owner, waitingId)).state).toBe('queued');
      expect(stalledRun.logs).toContainEqual(expect.objectContaining({ message: 'job stalled' }));
    }));
});
