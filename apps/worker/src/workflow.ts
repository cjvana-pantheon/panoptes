import type { Sql } from '@panoptes/db';
import { processWorkflow } from '@panoptes/capabilities';

/** One scheduler tick for local deadlines and account routing. */
export async function workflowCycle(db: Sql, now: Date, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return;
  await processWorkflow(db, now);
}
