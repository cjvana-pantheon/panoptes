// A claim is unique for each attempt, including a retry by the same process.
// Every state transition checks both ownership and the lease deadline.
import { randomUUID } from 'node:crypto';
import { JOB_KINDS } from '@panoptes/capabilities';
import { jobFromRow, type Job } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';

// Queue bookkeeping should finish well before a production lease expires.
function deadline(signal?: AbortSignal) {
  const timeout = AbortSignal.timeout(30_000);
  return signal ? AbortSignal.any([signal, timeout]) : timeout;
}

export async function claimNext(db: Sql, now: Date, signal?: AbortSignal): Promise<Job | null> {
  const owner = randomUUID();
  const [row] = await db`
    with next as (
      select id from jobs where state='queued' and run_after<=${now}
        and attempts<max_attempts and kind=any(${[...JOB_KINDS]}::text[])
      order by priority desc,run_after,created_at,id
      limit 1 for update skip locked
    )
    update jobs j set state='claimed',attempts=attempts+1,claimed_by=${owner},
      claimed_at=${now},heartbeat_at=${now},error=null
    from next where j.id=next.id returning j.*`.signal(deadline(signal));
  return row ? jobFromRow(row) : null;
}

function owns(db: Sql | TransactionSql, job: Job, now: Date) {
  return db`id=${job.id}::uuid and state='claimed' and claimed_by=${job.claimed_by}
    and heartbeat_at+lease_seconds*interval '1 second'>${now}`;
}

export async function renew(db: Sql, job: Job, now: Date, signal?: AbortSignal): Promise<boolean> {
  const result = await db`update jobs set heartbeat_at=greatest(heartbeat_at,${now})
    where ${owns(db, job, now)} returning id`.signal(deadline(signal));
  return result.length === 1;
}

export async function finish(
  db: Sql | TransactionSql,
  job: Job,
  now: Date,
  counts: Record<string, number>,
  signal?: AbortSignal
): Promise<boolean> {
  const result = await db`
    update jobs set state='done',result=${db.json(counts)},finished_at=${now},
      claimed_by=null,claimed_at=null,heartbeat_at=null,error=null
    where ${owns(db, job, now)} returning id`.signal(deadline(signal));
  return result.length === 1;
}

export const QUEUE_ERROR = {
  expired: 'Worker lease expired.',
  invalid: 'The job arguments are invalid.',
  interrupted: 'Worker stopped during processing.',
  failed: 'The activity task failed.',
  timed_out: 'The activity task exceeded its time limit.',
} as const;

/** Requeue a failed attempt with a capped exponential delay. Keep a terminal
 * failure and its saved activity query consistent in the same SQL statement. */
export async function recoverJobs(
  db: Sql,
  now: Date,
  failed?: { job: Job; reason: Exclude<keyof typeof QUEUE_ERROR, 'expired'> }
): Promise<number> {
  const condition =
    failed === undefined
      ? db`state='claimed' and heartbeat_at+lease_seconds*interval '1 second'<=${now}
      and kind=any(${[...JOB_KINDS]}::text[])`
      : owns(db, failed.job, now);
  const terminal = db`(j.attempts>=j.max_attempts or ${failed?.reason === 'invalid'}::boolean)`;
  const rows = await db`
    with candidates as (
      select id from jobs where ${condition} order by id limit 100 for update skip locked
    ), changed as (
      update jobs j set
        state=case when ${terminal} then 'failed' else 'queued' end,
        run_after=case when ${terminal} then j.run_after
          else ${now}::timestamptz+least(3600,30*power(2,least(j.attempts-1,7)))*interval '1 second' end,
        finished_at=case when ${terminal} then ${now}::timestamptz else null end,
        error=${QUEUE_ERROR[failed?.reason ?? 'expired']},
        claimed_by=null,claimed_at=null,heartbeat_at=null
      from candidates c where j.id=c.id returning j.kind,j.state,j.payload
    ), failed_hunts as (
      update hunts h set state='failed',finished_at=${now}
      from changed j where j.kind='hunts.run' and j.state='failed'
        and h.state in ('running','queued') and h.id::text=j.payload->>'hunt'
    )
    select kind from changed`.signal(deadline());
  return rows.length;
}
