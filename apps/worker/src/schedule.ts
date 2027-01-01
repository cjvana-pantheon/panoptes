import { enqueueJob } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import { recoverJobs } from './loop-queue.js';

/** One scheduling decision at a time across replicas. Work already queued
 * keeps its original lease and retry time. Empty installations remain idle. */
export async function scheduleCycle(db: Sql, now: Date, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return;
  await recoverJobs(db, now);
  if (signal?.aborted) return;
  await db.begin(async (tx) => {
    const [lock] = await tx<{ acquired: boolean }[]>`
      select pg_try_advisory_xact_lock(hashtextextended('activity.schedule',0)) as acquired`;
    if (!lock?.acquired) return;
    const call = { db: tx, actor: { kind: 'system' as const }, now };
    const [due] = await tx<{ evaluation: boolean; baselines: boolean; behavior: boolean }[]>`
      select exists(
        select 1 from detections d
        where d.enabled
          and d.kind = 'rule'
          and d.version is not null
          and exists(select 1 from events e where e.id>d.cursor_event_id)
      ) and not exists (
        select 1 from jobs where kind='detections.evaluate' and
          (state in ('queued','claimed') or (state='failed' and finished_at>${now}::timestamptz-interval '5 minutes'))
      ) as evaluation,
      (exists(select 1 from events) or exists(select 1 from baselines))
        and not exists(
          select 1 from jobs where kind='baselines.refresh' and (
            state in ('queued','claimed') or
            (state='done' and finished_at>${now}::timestamptz-interval '24 hours') or
            (state='failed' and finished_at>${now}::timestamptz-interval '15 minutes')
          )
        ) as baselines,
      -- The events that the analysis of the last 24 hours reads.
      exists(
        select 1 from events
        where at>=${now}::timestamptz-interval '24 hours' and at<=${now}
          and action<>'risk_score_crossed'
      ) and not exists(
        select 1 from jobs where kind='behavior.analyze' and (
          state in ('queued','claimed') or
          (state in ('done','failed') and finished_at>${now}::timestamptz-interval '1 hour')
        )
      ) as behavior`;
    if (due?.evaluation)
      await enqueueJob(call, {
        kind: 'detections.evaluate',
        dedupe_key: 'detections.evaluate',
        lease_seconds: 600,
        priority: 10,
      });
    if (due?.baselines)
      await enqueueJob(call, {
        kind: 'baselines.refresh',
        dedupe_key: 'baselines.refresh',
        lease_seconds: 900,
      });
    // Below alert rules: one worker runs one job at a time, and an analysis can take minutes.
    if (due?.behavior)
      await enqueueJob(call, {
        kind: 'behavior.analyze',
        dedupe_key: 'behavior.analyze',
        lease_seconds: 900,
        // The next hourly run retries with a fresh window, without a short queue retry.
        max_attempts: 1,
        payload: { window: '24h' },
      });
  });
}
