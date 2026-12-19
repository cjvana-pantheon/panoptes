// A new worker can resume between batches. The fixed cutoff, daily progress, lock and
// counts-only audit are in the database so retries cannot expand the deletion window.
import type { Sql } from '@panoptes/db';

export async function reportsCycle(db: Sql, _now?: Date, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return;
  // Cap activity cleanup at 20,000 events. Yield to other work if there is still a backlog.
  for (let batch = 0; batch < 4; batch += 1) {
    if (signal?.aborted) return;
    const [row] = await db<{ more: boolean }[]>`select public.prune_activity_batch() as more`;
    if (!row?.more) break;
  }
  if (signal?.aborted) return;
  // Saved results expire independently of the daily activity checkpoint.
  await db`select public.prune_hunts_batch()`;
}
