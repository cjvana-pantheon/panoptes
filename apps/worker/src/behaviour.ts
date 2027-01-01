// The database is the only source for these jobs. No arbitrary command or
// caller-provided handler name is executable.
import {
  type ActivityJob,
  evaluateNewEvents,
  refreshBaselines,
  redteamAgentExecution,
  rerunDetection,
  runBehavioralAnalysis,
  runHunt,
  type RedteamAgentConfig,
} from '@panoptes/capabilities';
import type { Sql, TransactionSql } from '@panoptes/db';
import { resolveWorkerProvider } from './models-provider.js';

export interface TaskContext {
  db: Sql;
  now: () => Date;
  signal: AbortSignal;
  heartbeat: () => Promise<void>;
  finishInTransaction: (tx: TransactionSql, result: unknown) => Promise<Date>;
}

export type ActivityHandler = (job: ActivityJob, ctx: TaskContext) => Promise<unknown>;
export type RedteamActivityConfig = Partial<RedteamAgentConfig>;

export function activityHandler(config: RedteamActivityConfig = {}): ActivityHandler {
  const execute = redteamAgentExecution({
    modelEnv: config.modelEnv ?? process.env,
    ...(config.now === undefined ? {} : { now: config.now }),
    loadProvider: config.loadProvider ?? resolveWorkerProvider,
  });
  return async (job, ctx) => {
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
        const result = await runHunt({
          ...ctx,
          huntId: job.payload.hunt,
          finishHunt: ctx.finishInTransaction,
        });
        if (result.error || result.timed_out) throw new Error('Stored activity query failed.');
        return result;
      }
      case 'baselines.refresh':
        return refreshBaselines(ctx.db, ctx.now(), ctx.signal);
      case 'behavior.analyze': {
        // A worker that lost its lease must roll back every profile, insight and campaign.
        return ctx.db
          .begin(async (tx) => {
            const summary = await runBehavioralAnalysis(
              { db: tx, now: ctx.now, signal: ctx.signal },
              {
                window: job.payload.window,
                ...(job.payload.source !== undefined ? { source: job.payload.source } : {}),
              }
            );
            const counts = {
              profiles: summary.profiles_updated,
              insights: summary.insights_upserted,
              campaigns: summary.campaigns_upserted,
              cross_layer_enriched: summary.cross_layer_enriched,
            };
            await ctx.finishInTransaction(tx, counts);
            return counts;
          })
          .signal(ctx.signal);
      }
      case 'redteam.agent': {
        // The run row is the durable result; the activity receipt carries no model output.
        const outcome = await execute({ payload: { text: JSON.stringify(job.payload) } }, ctx);
        if (
          typeof outcome === 'object' &&
          outcome !== null &&
          'reason' in outcome &&
          outcome.reason === 'interrupted_or_active_run'
        ) {
          const [run] = await ctx.db<{ state: string }[]>`
            select state from redteam_agent_runs
            where id = ${job.payload.agent_run_id} and workflow_id = ${job.payload.workflow_id}`;
          if (run && (run.state === 'queued' || run.state === 'running')) {
            // An active skip is not a completion: leave recovery pending for the stale-run path.
            throw new Error('Red-team agent run is still active; retrying the activity.');
          }
        }
        return {};
      }
    }
  };
}

export const runActivity: ActivityHandler = activityHandler();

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
