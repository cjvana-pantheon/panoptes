import { setTimeout as wait } from 'node:timers/promises';
import { activityJob } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import { type ActivityHandler, countResult, runActivity } from './behaviour.js';
import { safeErrorTag } from './error-tag.js';
import { claimNext, finish, recoverJobs, renew } from './loop-queue.js';

export interface LoopOptions {
  db: Sql;
  signal: AbortSignal;
  note?: (message: string) => void;
  now?: () => Date;
  handler?: ActivityHandler;
  limitMs?: number;
  drainMs?: number;
  onStall?: () => void;
}

/** Runs at most one admitted job. No claim credentials are logged or exposed to the API. */
export async function runNext(options: LoopOptions): Promise<boolean> {
  const { db, signal } = options;
  if (signal.aborted) return false;
  const now = options.now ?? (() => new Date());
  const job = await claimNext(db, now(), signal);
  if (!job) return false;
  const checked = activityJob.safeParse({
    kind: job.kind,
    payload: JSON.parse(job.payload.text) as unknown,
  });
  if (!checked.success) {
    await recoverJobs(db, now(), { job, reason: 'invalid' });
    return true;
  }

  const timeout = AbortSignal.timeout(options.limitMs ?? 1_800_000);
  const lost = new AbortController();
  const stop = AbortSignal.any([signal, timeout, lost.signal]);
  const leaseAbortMs = Math.max(500, Math.floor(job.lease_seconds * 1_000 * 0.9));
  let lastRenewedMono = performance.now();
  let inFlight: Promise<void> | undefined;
  const heartbeat = (): Promise<void> => {
    if (stop.aborted) return Promise.reject(new Error('job stopped'));
    if (!inFlight) {
      inFlight = renew(db, job, now(), stop)
        .then((held) => {
          if (!held) {
            if (!stop.aborted) lost.abort();
            throw new Error('lease no longer held');
          }
          lastRenewedMono = performance.now();
        })
        .catch((error: unknown) => {
          // Only abort the job on definitive lease loss (held === false above) or when transient
          // DB failures persist until lease expiry is imminent, so a single pool hiccup does not
          // strand the lease.
          if (
            !stop.aborted &&
            !lost.signal.aborted &&
            performance.now() - lastRenewedMono >= leaseAbortMs
          ) {
            lost.abort();
          }
          if (!stop.aborted && !lost.signal.aborted) {
            options.note?.(`Activity lease renewal retry (${safeErrorTag(error)}).`);
          }
          throw error instanceof Error && error.message === 'lease no longer held'
            ? error
            : new Error('lease renewal failed');
        })
        .finally(() => {
          inFlight = undefined;
        });
    }
    return inFlight;
  };
  const timer = setInterval(
    () => {
      void heartbeat().catch(() => undefined);
    },
    Math.max(1000, job.lease_seconds * 300)
  );
  timer.unref();
  let drain: NodeJS.Timeout | undefined;
  function cancel() {
    clearInterval(timer);
    // A stuck driver or handler must not leave a live scheduler reporting a
    // healthy worker forever. Never start the next job alongside a stalled one.
    if (options.onStall) drain = setTimeout(options.onStall, options.drainMs ?? 15_000);
  }
  if (stop.aborted) cancel();
  else stop.addEventListener('abort', cancel, { once: true });
  let acknowledged = false;
  try {
    stop.throwIfAborted();
    const result = await (options.handler ?? runActivity)(checked.data, {
      db,
      now,
      signal: stop,
      heartbeat,
      async finishInTransaction(tx, counts) {
        stop.throwIfAborted();
        const at = now();
        if (!(await finish(tx, job, at, countResult(counts), stop)))
          throw new Error('lease no longer held');
        acknowledged = true;
        return at;
      },
    });
    if (acknowledged) return true;
    stop.throwIfAborted();
    if (!(await finish(db, job, now(), countResult(result), stop)))
      options.note?.('Job result discarded after lease expiry.');
  } catch (error) {
    clearInterval(timer);
    // Let any cancelled renewal release its row before recovery uses SKIP LOCKED.
    await inFlight?.catch(() => undefined);
    const reason = timeout.aborted ? 'timed_out' : signal.aborted ? 'interrupted' : 'failed';
    if (!lost.signal.aborted) await recoverJobs(db, now(), { job, reason });
    options.note?.(`Activity job stopped before completion (${safeErrorTag(error)}).`);
  } finally {
    clearInterval(timer);
    await inFlight?.catch(() => undefined);
    stop.removeEventListener('abort', cancel);
    if (drain) clearTimeout(drain);
  }
  return true;
}

export async function runLoop(options: LoopOptions): Promise<void> {
  const { signal, note } = options;
  let delay = 1000;
  while (!signal.aborted) {
    try {
      const ran = await runNext(options);
      delay = 1000;
      if (ran) continue;
    } catch (error) {
      if (signal.aborted) break;
      note?.(`Activity queue unavailable (${safeErrorTag(error)}). Retrying.`);
      delay = Math.min(30_000, delay * 2);
    }
    if (!signal.aborted) await wait(delay, undefined, { signal }).catch(() => undefined);
  }
}
