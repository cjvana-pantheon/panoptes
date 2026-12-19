import { processPlaybooks } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
export async function playbooksCycle(db: Sql, now: Date, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return;
  await processPlaybooks(db, now);
}
