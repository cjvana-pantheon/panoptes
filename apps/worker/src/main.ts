import { existsSync, realpathSync } from 'node:fs';
import { writeFile } from 'node:fs/promises';
import { posthogUsage, type InternalUsage, type QueueSummary } from '@panoptes/analytics/posthog';
import { ensureDetectionRows } from '@panoptes/capabilities';
import { createDb } from '@panoptes/db';
import { runActivity, type ActivityHandler } from './behaviour.js';
import { safeErrorTag } from './error-tag.js';
import { runLoop } from './loop.js';
import { operations, runOperations, type Cycle } from './operations.js';
import { runSearchLoop } from './search.js';

// Log only fixed application messages. A driver or provider exception can
// include a URL, a database statement or remote output.
function note(message: string): void {
  process.stderr.write(message + '\n');
}

function fatal(error?: unknown): never {
  note(
    error === undefined
      ? 'Background worker could not continue.'
      : `Background worker could not continue (${safeErrorTag(error)}).`
  );
  process.exit(1);
}

export function measuredActivity(
  usage: Pick<InternalUsage, 'job'>,
  handle: ActivityHandler = runActivity
): ActivityHandler {
  return async (job, ctx) => {
    const start = performance.now();
    let outcome: 'failed' | 'completed' = 'failed';
    try {
      const result = await handle(job, ctx);
      outcome = 'completed';
      return result;
    } finally {
      try {
        usage.job(
          job.kind,
          ctx.signal.aborted ? 'interrupted' : outcome,
          performance.now() - start
        );
      } catch {
        // Reporting cannot change the result of a job or its retry policy.
      }
    }
  };
}

// A separate read-only cycle. Stop each indexed count at the largest reported
// bucket and skip the sample entirely if the database is busy.
const interval = 15 * 60_000;
export function summaryCycle(usage: Pick<InternalUsage, 'summary'>): Cycle {
  let next = 0;
  return async (db, now, signal) => {
    if (signal?.aborted || now.getTime() < next) return;
    next = now.getTime() + interval;
    try {
      const counts = await db.begin('read only', async (tx) => {
        await tx`set local statement_timeout = '1s'`;
        const [row] = await tx<QueueSummary[]>`
          select
            (select count(*)::int from (select 1 from jobs where state='queued' limit 1000) q) as queued,
            (select count(*)::int from (select 1 from jobs where state='claimed' limit 1000) c) as claimed,
            (select count(*)::int from (select 1 from events
              where at > ${new Date(now.getTime() - interval)} and at <= ${now} limit 1000) e) as activity_15m`;
        return row;
      });
      if (counts) usage.summary(counts);
    } catch {
      // This measurement is optional. The next scheduled sample is independent.
    }
  };
}

async function main(): Promise<void> {
  const connection = process.env.PANOPTES_APP_DATABASE_URL;
  if (!connection) {
    note('Set PANOPTES_APP_DATABASE_URL for the worker application role.');
    process.exitCode = 1;
    return;
  }
  const db = createDb(connection);
  const usage = posthogUsage(process.env, { warn: note });
  const shutdown = new AbortController();
  let deadline: NodeJS.Timeout | undefined;
  function stop() {
    if (shutdown.signal.aborted) return;
    shutdown.abort();
    usage?.close();
    // A stopped task that cannot finish within grace can be reclaimed by the next worker.
    deadline = setTimeout(() => fatal(), 15_000);
    deadline.unref();
  }
  process.once('SIGTERM', stop);
  process.once('SIGINT', stop);
  try {
    await ensureDetectionRows(db);
    // In containers a private tmpfs records the last successful database-backed
    // scheduling pass. A wedged worker cannot stay healthy just by keeping its PID.
    const services =
      process.env.PANOPTES_WORKER_HEALTHCHECK === '1'
        ? {
            ...operations,
            schedule: async (...args: Parameters<typeof operations.schedule>) => {
              await operations.schedule(...args);
              await writeFile('/tmp/desk-worker-ready', 'ready\n', { mode: 0o600 });
            },
          }
        : operations;
    if (!shutdown.signal.aborted)
      await Promise.all([
        runLoop({
          db,
          signal: shutdown.signal,
          onStall: () => {
            note('Activity job did not stop after cancellation. Exiting the worker.');
            process.exit(1);
          },
          note,
          ...(usage ? { handler: measuredActivity(usage) } : {}),
        }),
        runOperations(
          db,
          shutdown.signal,
          note,
          usage ? { ...services, usage: summaryCycle(usage) } : services
        ),
        runSearchLoop({ db, signal: shutdown.signal, note }),
      ]);
  } finally {
    stop();
    await db.end({ timeout: 2 });
    if (deadline) clearTimeout(deadline);
  }
}

// Early Node 24 releases lack import.meta.main. An entry path may include
// symlinks, whereas the module filename is normally canonical.
const entry = process.argv[1];
if (
  import.meta.main ??
  (entry && existsSync(entry) && realpathSync(entry) === import.meta.filename)
) {
  process.once('uncaughtException', fatal);
  process.once('unhandledRejection', fatal);
  void main()
    .then(() => process.exit(process.exitCode ?? 0))
    .catch(fatal);
}
