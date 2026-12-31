// The database is the only source for these jobs. No arbitrary command or
// caller-provided handler name is executable.
import {
  type ActivityJob,
  evaluateNewEvents,
  refreshBaselines,
  rerunDetection,
  runBehavioralAnalysis,
  runHunt,
} from '@panoptes/capabilities';
import type { Sql, TransactionSql } from '@panoptes/db';

export interface TaskContext {
  db: Sql;
  now: () => Date;
  signal: AbortSignal;
  heartbeat: () => Promise<void>;
  finishHunt?: (tx: TransactionSql, result: unknown) => Promise<Date>;
}

export type ActivityHandler = (job: ActivityJob, ctx: TaskContext) => Promise<unknown>;

export const runActivity: ActivityHandler = async (job, ctx) => {
  ctx.signal.throwIfAborted();
  switch (job.kind) {
    case 'detections.evaluate':
      return evaluateNewEvents(ctx);
    case 'detections.rerun':
      return rerunDetection({
        ...ctx,
        key: job.payload.detection,
        since: new Date(job.payload.since),
        until: new Date(job.payload.until),
      });
    case 'hunts.run': {
      const result = await runHunt({ ...ctx, huntId: job.payload.hunt });
      if (result.error || result.timed_out) throw new Error('Stored activity query failed.');
      return result;
    }
    case 'baselines.refresh':
      return refreshBaselines(ctx.db, ctx.now(), ctx.signal);
    case 'behavior.analyze': {
      const summary = await runBehavioralAnalysis(
        { db: ctx.db, now: ctx.now, signal: ctx.signal },
        {
          window: job.payload.window,
          ...(job.payload.source !== undefined ? { source: job.payload.source } : {}),
        }
      );
      return {
        profiles: summary.profiles_updated,
        insights: summary.insights_upserted,
        campaigns: summary.campaigns_upserted,
        cross_layer_enriched: summary.cross_layer_enriched,
      };
    }
  }
};

/** Do not put arbitrary task output, identifiers or error strings in the queue. */
export function countResult(value: unknown): Record<string, number> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return {};
  const result: Record<string, number> = {};
  const allowed = new Set([
    'events',
    'events_judged',
    'events_read',
    'alerts_updated',
    'cases_joined',
    'detections',
    'rules',
    'matches',
    'groups',
    'identities',
    'evaluated',
    'alerts',
    'alerts_opened',
    'cases',
    'cases_opened',
    'skipped',
    'skipped_no_history',
    'duration_ms',
    'profiles',
    'insights',
    'campaigns',
    'cross_layer_enriched',
  ]);
  for (const [key, count] of Object.entries(value)) {
    if (allowed.has(key) && typeof count === 'number' && Number.isSafeInteger(count) && count >= 0)
      result[key] = count;
  }
  return result;
}
