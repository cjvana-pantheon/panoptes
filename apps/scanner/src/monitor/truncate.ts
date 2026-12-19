// events.truncate_addresses, daily: every event address older than 30 days becomes its /24 (IPv4)
// or /48 (IPv6) network, through the one function migration 0003 grants the runtime role (events
// stay append-only otherwise), in batches; and the collector's counter copies whose window began
// 30 days ago are dropped, since a share counter's key holds its visitor's address.

import type { Sql } from '@panoptes/db';
import { COUNTER_VIEWS, COUNTER_WINDOW_MAX_MS } from './map.js';

/** How long an address is kept raw. */
export const ADDRESS_KEEP_MS = 30 * 86_400_000;
/** Events cut per call of the function, and calls per run. */
const BATCH = 10_000;
const BATCHES_MAX = 50;

export async function truncateAddresses(
  db: Sql,
  now: Date,
  signal?: AbortSignal
): Promise<{ addresses_truncated: number; counter_copies_dropped: number }> {
  const cutoff = new Date(now.getTime() - ADDRESS_KEEP_MS);
  let truncated = 0;
  for (let batch = 0; batch < BATCHES_MAX; batch += 1) {
    if (signal?.aborted === true) throw new Error('the truncation was stopped');
    const [row] = await db<
      { n: number }[]
    >`select truncate_event_addresses(${cutoff}, ${BATCH}) as n`;
    const n = row?.n ?? 0;
    truncated += n;
    if (n < BATCH) break;
  }
  if (signal?.aborted === true) throw new Error('the truncation was stopped');
  const oldest = new Date(now.getTime() - COUNTER_WINDOW_MAX_MS);
  const dropped = await db`
    delete from activity_state
    where (view = any(${[...COUNTER_VIEWS]}::text[])
        or (value ? 'window_start' and value ? 'attempt_count'))
      and (value ->> 'window_start')::timestamptz < ${oldest}
    returning 1`;
  return { addresses_truncated: truncated, counter_copies_dropped: dropped.length };
}
