// The API can inspect the queue. Only the scheduler and the handlers for a
// validated rerun or saved activity query can add work.
import { randomUUID } from 'node:crypto';
import {
  BEHAVIORAL_WINDOWS,
  PanoptesError,
  JOB_STATES,
  jobSchema,
  untrusted,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  type Actor,
  actorAllows,
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  defineCapability,
  identifierSchema,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
export {
  runBehavioralAnalysis,
  type BehavioralAnalysisCtx,
  type BehavioralAnalysisOptions,
  type BehavioralAnalysisResult,
} from './behavior.js';

export const JOB_KINDS = [
  'detections.evaluate',
  'detections.rerun',
  'baselines.refresh',
  'hunts.run',
  'behavior.analyze',
  'redteam.agent',
] as const;
export type JobKind = (typeof JOB_KINDS)[number];

const when = z.iso.datetime({ offset: true });
export const activityJob = z.discriminatedUnion('kind', [
  z.object({ kind: z.literal('detections.evaluate'), payload: z.strictObject({}) }),
  z.object({ kind: z.literal('baselines.refresh'), payload: z.strictObject({}) }),
  z.object({ kind: z.literal('hunts.run'), payload: z.strictObject({ hunt: z.guid() }) }),
  z.object({
    kind: z.literal('behavior.analyze'),
    payload: z.strictObject({
      window: z.enum(BEHAVIORAL_WINDOWS).default('24h'),
      source: storedTextSchema(1, 100).optional(),
    }),
  }),
  z.object({
    kind: z.literal('detections.rerun'),
    payload: z
      .strictObject({
        detection: z.string().regex(/^[a-z][a-z_]{0,59}$/),
        since: when,
        until: when,
      })
      .refine(({ since, until }) => {
        const span = Date.parse(until) - Date.parse(since);
        return span > 0 && span <= 92 * 86_400_000;
      }),
  }),
  z.object({
    kind: z.literal('redteam.agent'),
    payload: z.strictObject({ workflow_id: z.guid(), agent_run_id: z.guid() }),
  }),
]);
export type ActivityJob = z.output<typeof activityJob>;

export interface QueueCall {
  db: Sql | TransactionSql;
  actor: Actor;
  now: Date;
}
const queueInput = z.strictObject({
  kind: z.enum(JOB_KINDS),
  payload: z.record(z.string(), z.unknown()).default({}),
  priority: z.int().min(-100).max(100).default(0),
  dedupe_key: identifierSchema.optional(),
  lease_seconds: z.int().min(10).max(3600).default(300),
  max_attempts: z.int().min(1).max(10).default(3),
  run_after: z.date().optional(),
});
const receipt = z.object({
  id: z.guid(),
  kind: z.enum(JOB_KINDS),
  state: z.enum(JOB_STATES),
  deduplicated: z.boolean(),
});
export type EnqueuedJob = z.infer<typeof receipt>;

/** Internal helper for callers already admitted by a domain-specific capability. */
export async function enqueueJob(
  { db, actor, now }: QueueCall,
  input: unknown
): Promise<EnqueuedJob> {
  if (!actorAllows(actor, 'run'))
    throw new PanoptesError('forbidden', 'Queue admission requires run access.');
  const settings = queueInput.safeParse(input);
  const job = activityJob.safeParse(settings.data);
  if (!settings.success || !job.success)
    throw new PanoptesError('invalid_input', 'Unsupported job or invalid payload.');
  if (actor.kind !== 'system' && job.data.kind !== 'detections.rerun')
    throw new PanoptesError('forbidden', 'Only the scheduler can dispatch this task.');
  const opts = settings.data;
  const id = randomUUID();
  const key = opts.dedupe_key ?? null;
  const [row] = await db`
    insert into jobs (id,kind,payload,priority,dedupe_key,max_attempts,lease_seconds,created_at,run_after)
    values (${id},${job.data.kind},${db.json(job.data.payload)},${opts.priority},${key},
      ${opts.max_attempts},${opts.lease_seconds},${now},${opts.run_after ?? now})
    on conflict (dedupe_key) where dedupe_key is not null and state in ('queued','claimed')
      do update set dedupe_key=excluded.dedupe_key
      where jobs.kind=excluded.kind and jobs.payload=excluded.payload
    returning id,kind,state,id<>${id}::uuid as deduplicated`;
  if (!row) throw new PanoptesError('conflict', 'Another task already owns this queue slot.');
  return receipt.parse(row);
}

const item = jobSchema.pick({
  id: true,
  kind: true,
  state: true,
  attempts: true,
  max_attempts: true,
  run_after: true,
  created_at: true,
  finished_at: true,
  error: true,
});
const row = item.extend({ error: z.string().nullable(), stamp: z.string() });
const wait = z.object({ kind: z.enum(JOB_KINDS), seconds: z.int().nonnegative() });

export const jobsList = defineCapability({
  name: 'jobs.list',
  title: 'Read background jobs',
  description:
    'Inspect stored activity tasks and retry status, newest first. Wait times summarize the oldest due job of each kind. Payloads and claim identifiers are excluded.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    state: z.enum(JOB_STATES).optional(),
    kind: z.enum(JOB_KINDS).optional(),
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([cursorTimePart, z.guid()])).optional(),
  }),
  output: pageSchema(item).extend({ oldest_queued_seconds: z.array(wait) }),
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const records = await db`
      select id,kind,state,attempts,max_attempts,run_after,created_at,finished_at,error,
        to_char(created_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) as stamp
      from jobs where kind=any(${[...JOB_KINDS]}::text[])
        ${input.state === undefined ? db`` : db`and state=${input.state}`}
        ${input.kind === undefined ? db`` : db`and kind=${input.kind}`}
        ${input.cursor === undefined ? db`` : db`and (created_at,id)<(${input.cursor[0]}::timestamptz,${input.cursor[1]}::uuid)`}
      order by created_at desc,id desc limit ${input.limit + 1}`;
    const waits = await db`
      select kind, floor(extract(epoch from (${now}::timestamptz-min(run_after))))::float8 as seconds
      from jobs where state='queued' and run_after<=${now} and kind=any(${[...JOB_KINDS]}::text[])
      group by kind order by min(run_after),kind`;
    const entries = records.map((r) => row.parse(r));
    return {
      ...pageFrom(
        entries,
        input.limit,
        (entry) =>
          item.parse({
            ...entry,
            error: entry.error === null ? null : untrusted(entry.error),
          }),
        (entry) => [entry.stamp, entry.id]
      ),
      oldest_queued_seconds: waits.map((entry) => wait.parse(entry)),
    };
  },
});

export const jobsCapabilities = [jobsList] as const;
