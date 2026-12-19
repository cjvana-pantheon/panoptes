import { expireResponses } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';

// Handoffs remain manual. The worker only archives expired decisions and their audit records.
export async function responseCycle(db: Sql, now: Date, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return;
  await db.begin((tx) => expireResponses(tx, now));
}
