// The job loop. One process runs one job at a time: it claims the next due job of a kind it has a
// handler for, runs the handler under the job's lease (heartbeats every third of it), and completes
// or fails the job. It talks to the queue through the plain functions of @panoptes/capabilities, as the
// platform itself (the system actor), never through invoke: a polling loop would bury the audit log,
// so it writes no audit row and logs every failure itself.
//
// Nothing here sends usage or analytics. A log line holds fixed fields only: never a payload, a
// result or an error's text, which can quote a repository or a remote answer.

import { randomUUID } from 'node:crypto';
import {
  type Actor,
  type QueueCall,
  SCAN_WORKER_MAX_CHARACTERS,
  claimScanJob,
  completeScanJob,
  failScanJob,
  heartbeatScanJob,
  reclaimScanJobs,
  storableText,
} from '@panoptes/capabilities';
import { PanoptesError, IDENTIFIER_PATTERN, type Job } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import { cutText } from './close.js';

/** What a handler gets besides its job. */
export interface JobContext {
  db: Sql;
  /** Renews the lease now. Rejects (and the signal aborts) when the claim is no longer this worker's. */
  heartbeat: () => Promise<void>;
  /** Aborted when the job passes maxRunMs or its claim is lost: stop, the result is not kept. */
  signal: AbortSignal;
}

/** Runs one job. What it returns is stored as the job's result (a non-object is wrapped). */
export type JobHandler = (job: Job, ctx: JobContext) => Promise<unknown>;

const registered = new Map<string, JobHandler>();

/** Registers the handler for jobs of `kind`, which the loop then claims. */
export function registerHandler(kind: string, handler: JobHandler): void {
  if (!IDENTIFIER_PATTERN.test(kind)) throw new Error('a job kind must be an identifier');
  registered.set(kind, handler);
}

/** How long a job may run before its signal is aborted and it is failed: 30 minutes. */
export const MAX_RUN_MS = 30 * 60_000;
/** How often expired leases are reclaimed. */
export const RECLAIM_EVERY_MS = 60_000;
/** The longest wait between polls after database errors (the wait doubles from pollMs). */
export const ERROR_BACKOFF_MAX_MS = 30_000;
/** The longest error text the scanner stores for a job: the message only, never a stack. */
export const JOB_ERROR_MESSAGE_MAX = 2_000;

/** The error a job that ran past maxRunMs is failed with. */
export const JOB_TIMED_OUT = 'the job ran longer than its time limit and was stopped';
/** The error a job still running when the scanner stopped is put back with. */
export const JOB_INTERRUPTED = 'the scanner stopped during this job';
/** How long a stopping scanner lets the running job go on before it puts it back. */
export const STOP_GRACE_MS = 10_000;
/** How long an aborted handler gets to unwind before the loop marks itself stalled. */
export const DRAIN_GRACE_MS = 10_000;
const MAX_RESULT_DEPTH = 30;
const MAX_RAW_RESULT_CHARS = 2_000_000;
const MAX_STORED_RESULT_CHARS = 90_000;
/** The error a job whose result has no JSON object form is failed with. */
export const RESULT_NOT_STORABLE = 'the job result could not be stored as a JSON object';
/** The error a job of a kind with no handler is failed with (a handler removed after the claim). */
export const NO_HANDLER = 'no handler is registered for this job kind';
const NOT_AN_ERROR = 'the job handler failed with a value that is not an Error';

/** One line of the scanner's log: fixed fields only, never a payload, result or error text. */
export type LogLine = Record<string, string | number | boolean | null>;

export interface LoopOptions {
  db: Sql;
  /** The process's base name (host and pid); each claim adds a fresh uuid to it. */
  worker: string;
  /** How long to wait when no job was due. */
  pollMs: number;
  /** Aborting it stops claiming; the running job finishes, then runLoop resolves. */
  signal: AbortSignal;
  /** How long one job may run; MAX_RUN_MS by default. */
  maxRunMs?: number;
  /** The handlers by kind; those registered with registerHandler by default. */
  handlers?: ReadonlyMap<string, JobHandler>;
  /** The clock the queue runs on; the system clock by default. */
  now?: () => Date;
  /** Where log lines go; one JSON line each on stderr by default. */
  log?: (line: LogLine) => void;
  /**
   * Applied to every error text and every string of a result before it is stored: the last
   * guard that keeps a credential the process holds out of the database, whatever a handler or a
   * child process put in a message.
   */
  redact?: (text: string) => string;
  reclaimEveryMs?: number;
  maxBackoffMs?: number;
  /** STOP_GRACE_MS by default. */
  stopGraceMs?: number;
  /** How long an aborted handler gets to unwind before triggering `onStall`. */
  drainMs?: number;
  /** Called if an aborted handler refuses to unwind within `drainMs`. */
  onStall?: () => void;
}

/** The error a handler's heartbeat rejects with once the claim is gone. */
export class ClaimLost extends Error {
  constructor() {
    super('the claim on this job is no longer held by this worker');
    this.name = 'ClaimLost';
  }
}

const SYSTEM: Actor = { kind: 'system' };

function stderrLine(line: LogLine): void {
  process.stderr.write(`${JSON.stringify({ at: new Date().toISOString(), ...line })}\n`);
}

/** Resolves after `ms`, or at once when `signal` aborts. */
function sleep(ms: number, signal: AbortSignal): Promise<void> {
  return new Promise((resolve) => {
    if (signal.aborted) {
      resolve();
      return;
    }
    const done = (): void => {
      clearTimeout(timer);
      signal.removeEventListener('abort', done);
      resolve();
    };
    const timer = setTimeout(done, ms);
    signal.addEventListener('abort', done, { once: true });
  });
}

/** True for a refusal that means the job is no longer this worker's: its claim is gone. */
function claimGone(error: unknown): boolean {
  return (
    error instanceof PanoptesError && (error.code === 'conflict' || error.code === 'not_found')
  );
}

/** The class name of a failure, for the log: a fixed word, never the message. */
function errorClass(error: unknown): string {
  try {
    if (error instanceof Error && /^[A-Za-z][A-Za-z0-9]{0,60}$/.test(error.name)) return error.name;
  } catch {
    // A name getter that throws leaves the fixed word.
  }
  return 'Unknown';
}

/** The SQLSTATE of a database error, or null. Never throws. */
function sqlstateOf(error: unknown): string | null {
  try {
    if (typeof error !== 'object' || error === null || !('code' in error)) return null;
    const code: unknown = error.code;
    return typeof code === 'string' && /^[0-9A-Z]{5}$/.test(code) ? code : null;
  } catch {
    return null;
  }
}

/** The full error message before redaction and truncation. Never a stack. */
function rawFailureText(error: unknown): string {
  try {
    if (error instanceof Error && typeof error.message === 'string') {
      return error.message;
    }
  } catch {
    // A message getter that throws leaves the fixed text.
  }
  return NOT_AN_ERROR;
}

const jsonObject = z.record(z.string(), z.unknown());

type Stored = { storable: true; result?: Record<string, unknown> } | { storable: false };

/** `value` with every string (keys included) passed through `redact` and `storableText`, depth-bounded. */
function redacted(value: unknown, redact: (text: string) => string, depth = 1): unknown {
  if (depth >= MAX_RESULT_DEPTH) return '[truncated]';
  if (typeof value === 'string') return storableText(redact(value));
  if (Array.isArray(value)) return value.map((part) => redacted(part, redact, depth + 1));
  if (typeof value === 'object' && value !== null)
    return Object.fromEntries(
      Object.entries(value).map(([key, part]) => [
        storableText(redact(key)),
        redacted(part, redact, depth + 1),
      ])
    );
  return value;
}

/** Builds a compact, storable summary when a committed handler's result exceeds the DB column limit. */
function summarizedResult(
  value: unknown,
  originalChars: number,
  redact: (text: string) => string
): Record<string, unknown> {
  const summary: Record<string, unknown> = {
    truncated: true,
    original_chars: originalChars,
  };
  if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
    let added = 0;
    for (const [rawKey, rawPart] of Object.entries(value)) {
      if (added >= 32) break;
      const key = cutText(storableText(redact(rawKey)), 100);
      if (key === 'truncated' || key === 'original_chars') continue;
      if (typeof rawPart === 'number' || typeof rawPart === 'boolean' || rawPart === null) {
        summary[key] = rawPart;
        added += 1;
      } else if (typeof rawPart === 'string') {
        summary[key] = cutText(storableText(redact(rawPart)), 200);
        added += 1;
      }
    }
  }
  return summary;
}

/**
 * A handler's return value as the result column takes it: a JSON object as it is, any other JSON
 * value wrapped as { value }, undefined as no result. A value with no JSON form is not storable.
 * Every string passes through `redact` and `storableText`, depth is capped, and oversized results
 * are summarized instead of failing and retrying an already-committed scan.
 */
function storedResult(value: unknown, redact: (text: string) => string): Stored {
  if (value === undefined) return { storable: true };
  let text: string | undefined;
  try {
    text = JSON.stringify(value);
  } catch {
    return { storable: false };
  }
  if (text === undefined) return { storable: false };
  if (text.length > MAX_RAW_RESULT_CHARS) {
    return { storable: true, result: summarizedResult(value, text.length, redact) };
  }
  const parsed = redacted(JSON.parse(text), redact);
  const object = jsonObject.safeParse(parsed);
  const candidate = object.success ? object.data : { value: parsed };
  let serializedLength: number;
  try {
    serializedLength = JSON.stringify(candidate).length;
  } catch {
    return { storable: false };
  }
  if (serializedLength > MAX_STORED_RESULT_CHARS) {
    return { storable: true, result: summarizedResult(candidate, serializedLength, redact) };
  }
  return { storable: true, result: candidate };
}

/**
 * Runs jobs until `opts.signal` aborts. A job still running then gets `stopGraceMs` to finish;
 * after that its own signal is aborted and the job goes back to the queue. Claims only
 * the kinds that have a handler, one job at a time, each claim under a fresh worker name (the base
 * name, a dot and a uuid), so a late call from an earlier claim never acts on a later one.
 * Reclaims expired leases at start and every minute. A database error while polling is logged and
 * waited out, the wait doubling up to a cap; it never stops the loop. Rejects only for a base name
 * that is not an identifier.
 */
export async function runLoop(opts: LoopOptions): Promise<void> {
  const { db, signal } = opts;
  const now = opts.now ?? ((): Date => new Date());
  const log = opts.log ?? stderrLine;
  const handlers = opts.handlers ?? registered;
  const maxRunMs = opts.maxRunMs ?? MAX_RUN_MS;
  const maxBackoffMs = opts.maxBackoffMs ?? ERROR_BACKOFF_MAX_MS;
  const stopGraceMs = opts.stopGraceMs ?? STOP_GRACE_MS;
  const pollMs = Math.max(1, opts.pollMs);
  const redact = (text: string): string => {
    try {
      return opts.redact === undefined ? text : opts.redact(text);
    } catch {
      // A guard that cannot run keeps nothing rather than risk what it guards.
      return '[withheld]';
    }
  };
  // Room for the dot and the uuid a claim adds.
  const base = opts.worker.slice(0, SCAN_WORKER_MAX_CHARACTERS - 37);
  if (!IDENTIFIER_PATTERN.test(base)) throw new Error('the worker name must be an identifier');

  const loopError = (where: string, error: unknown): void => {
    log({
      message: 'loop error',
      where,
      error_class: errorClass(error),
      sqlstate: sqlstateOf(error),
    });
  };
  const call = (): QueueCall => ({ db, actor: SYSTEM, now: now() });
  const kinds = (): string[] => [...handlers.keys()].sort();

  // Reclaiming runs beside the jobs, at most once at a time.
  const background = new Set<Promise<void>>();
  const inBackground = (task: () => Promise<void>): void => {
    const running = task().finally(() => background.delete(running));
    background.add(running);
  };
  let reclaiming = false;
  const reclaim = async (): Promise<void> => {
    if (reclaiming) return;
    reclaiming = true;
    try {
      const reclaimed = await reclaimScanJobs(db, now());
      if (reclaimed > 0) log({ message: 'jobs reclaimed', count: reclaimed });
    } catch (error) {
      loopError('reclaim', error);
    } finally {
      reclaiming = false;
    }
  };

  let stalled = false;

  /** Runs one claimed job to its end, under the per-claim name `worker`. */
  const runJob = async (job: Job, worker: string): Promise<void> => {
    const started = performance.now();
    const leaseMs = Math.max(1_000, job.lease_seconds * 1_000);
    const leaseAbortMs = Math.max(500, Math.floor(leaseMs * 0.9));
    let lastRenewedMono = started;
    const held = { id: job.id, worker };
    const facts = { job_id: job.id, kind: job.kind };
    const elapsed = (): number => Math.round(performance.now() - started);
    const line = (outcome: string): void => {
      log({ message: 'job', ...facts, attempt: job.attempts, outcome, duration_ms: elapsed() });
    };

    const controller = new AbortController();
    let finished = false;
    let lost = false;
    let timedOut = false;
    let interrupted = false;
    let stop: (reason: 'lost' | 'timeout' | 'interrupted') => void = () => undefined;
    const stopped = new Promise<'lost' | 'timeout' | 'interrupted'>((resolve) => {
      stop = resolve;
    });
    // A stopping scanner lets the job finish for a short grace, then gives it back to the queue
    // rather than leave it claimed until its lease runs out.
    let grace: NodeJS.Timeout | undefined;
    const onStop = (): void => {
      grace = setTimeout(() => {
        if (lost || finished) return;
        interrupted = true;
        controller.abort();
        stop('interrupted');
      }, stopGraceMs);
    };
    if (signal.aborted) onStop();
    else signal.addEventListener('abort', onStop, { once: true });
    const loseClaim = (): void => {
      if (lost || finished) return;
      lost = true;
      controller.abort();
      stop('lost');
    };

    let beatInFlight: Promise<void> | undefined;
    const heartbeat = (): Promise<void> => {
      if (lost) return Promise.reject(new ClaimLost());
      if (beatInFlight !== undefined) return beatInFlight;
      beatInFlight = (async (): Promise<void> => {
        try {
          await heartbeatScanJob(call(), held);
          lastRenewedMono = performance.now();
        } catch (error) {
          if (claimGone(error)) {
            loseClaim();
            throw new ClaimLost();
          }
          // If renewals keep failing until lease expiry is imminent, abort the handler before
          // another scanner can reclaim the job.
          if (performance.now() - lastRenewedMono >= leaseAbortMs) {
            loseClaim();
            throw new ClaimLost();
          }
          throw error;
        }
      })().finally(() => {
        beatInFlight = undefined;
      });
      return beatInFlight;
    };
    const beat = setInterval(
      () => {
        if (beatInFlight !== undefined) {
          if (performance.now() - lastRenewedMono >= leaseAbortMs) loseClaim();
          return;
        }
        heartbeat().catch((error: unknown) => {
          if (!(error instanceof ClaimLost) && !finished) loopError('heartbeat', error);
        });
      },
      Math.max(1_000, Math.floor(leaseMs / 3))
    );
    const limit = setTimeout(() => {
      if (lost || finished) return;
      timedOut = true;
      controller.abort();
      stop('timeout');
    }, maxRunMs);

    const handler = handlers.get(job.kind);
    let handlerSettled = false;
    // The handler runs in its own promise, so a handler that throws at once is a rejection, and one
    // abandoned at the time limit or a lost claim leaves nothing unhandled.
    const running = (async (): Promise<unknown> => {
      if (handler === undefined) throw new Error(NO_HANDLER);
      return handler(job, { db, heartbeat, signal: controller.signal });
    })();
    const runningOutcome = running.then(
      (value): Outcome => {
        handlerSettled = true;
        return { ok: true, value };
      },
      (error: unknown): Outcome => {
        handlerSettled = true;
        return { ok: false, error };
      }
    );
    type Outcome = { ok: true; value: unknown } | { ok: false; error: unknown };
    let outcome: Outcome | 'lost' | 'timeout' | 'interrupted';
    try {
      outcome = await Promise.race([runningOutcome, stopped]);
    } finally {
      finished = true;
      clearInterval(beat);
      clearTimeout(limit);
      clearTimeout(grace);
      signal.removeEventListener('abort', onStop);
    }
    if (lost) outcome = 'lost';
    else if (timedOut) outcome = 'timeout';
    else if (interrupted) outcome = 'interrupted';

    // Wait for any in-flight heartbeat DB query to finish before updating or releasing the row.
    await beatInFlight?.catch(() => undefined);

    // When a handler was aborted (timeout, claim loss, shutdown), give it a bounded drain window
    // to unwind subprocesses/transactions before failing the job or claiming another. If it refuses
    // to unwind, stop the loop and invoke `onStall` instead of running a second job concurrently.
    const drainAbortedHandler = async (
      reason: 'lost' | 'timeout' | 'interrupted'
    ): Promise<void> => {
      if (handlerSettled) return;
      const drainBudget =
        opts.drainMs ?? Math.min(DRAIN_GRACE_MS, reason === 'interrupted' ? stopGraceMs : maxRunMs);
      let drainTimer: NodeJS.Timeout | undefined;
      await Promise.race([
        runningOutcome.then(() => undefined),
        new Promise<void>((resolve) => {
          drainTimer = setTimeout(resolve, Math.max(1, drainBudget));
        }),
      ]);
      clearTimeout(drainTimer);
      if (!handlerSettled) {
        stalled = true;
        log({
          message: 'job stalled',
          ...facts,
          attempt: job.attempts,
          outcome: reason,
          duration_ms: elapsed(),
        });
      }
    };

    const claimLost = (): void => {
      line('claim_lost');
    };
    const fail = async (text: string): Promise<void> => {
      // Redact the FULL error text BEFORE surrogate-safe truncation so a credential straddling
      // JOB_ERROR_MESSAGE_MAX is never cut in half and stored raw.
      const safeError = cutText(redact(text), JOB_ERROR_MESSAGE_MAX);
      try {
        const failed = await failScanJob(call(), { ...held, error: safeError });
        line(failed.state === 'failed' ? 'failed' : 'retry');
      } catch (error) {
        if (claimGone(error)) claimLost();
        else loopError('fail', error);
      }
    };

    if (outcome === 'lost') {
      await drainAbortedHandler('lost');
      claimLost();
      if (stalled) opts.onStall?.();
      return;
    }
    if (outcome === 'timeout') {
      await drainAbortedHandler('timeout');
      await fail(JOB_TIMED_OUT);
      if (stalled) opts.onStall?.();
      return;
    }
    if (outcome === 'interrupted') {
      await drainAbortedHandler('interrupted');
      await fail(JOB_INTERRUPTED);
      if (stalled) opts.onStall?.();
      return;
    }
    if (!outcome.ok) {
      await fail(rawFailureText(outcome.error));
      return;
    }
    const stored = storedResult(outcome.value, redact);
    if (!stored.storable) {
      await fail(RESULT_NOT_STORABLE);
      return;
    }
    try {
      await completeScanJob(
        call(),
        stored.result === undefined ? held : { ...held, result: stored.result }
      );
    } catch (error) {
      if (claimGone(error)) claimLost();
      else if (error instanceof PanoptesError && error.code === 'invalid_input') {
        await fail(RESULT_NOT_STORABLE);
      } else loopError('complete', error);
      return;
    }
    line('done');
  };

  log({ message: 'scanner started', handlers: kinds().join(',') });
  await reclaim();
  const reclaimTimer = setInterval(
    () => inBackground(reclaim),
    opts.reclaimEveryMs ?? RECLAIM_EVERY_MS
  );

  try {
    let failures = 0;
    while (!signal.aborted && !stalled) {
      const wanted = kinds();
      if (wanted.length === 0) {
        await sleep(pollMs, signal);
        continue;
      }
      const worker = `${base}.${randomUUID()}`;
      let job: Job | null;
      try {
        job = await claimScanJob(call(), { kinds: wanted, worker });
        failures = 0;
      } catch (error) {
        failures += 1;
        loopError('claim', error);
        await sleep(Math.min(maxBackoffMs, pollMs * 2 ** Math.min(failures, 20)), signal);
        continue;
      }
      if (job === null) {
        await sleep(pollMs, signal);
        continue;
      }
      await runJob(job, worker);
    }
  } finally {
    clearInterval(reclaimTimer);
    await Promise.allSettled([...background]);
    log({ message: 'scanner stopped' });
  }
}
