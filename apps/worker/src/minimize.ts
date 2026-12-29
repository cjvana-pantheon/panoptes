// Only the database's bounded operations may shorten retained event addresses or prune finished
// scan jobs and security searches. Cleanup and minimization share advisory transaction locks so
// replicas do not compete.
import type { Sql } from '@panoptes/db';

const ADDRESS_DAYS = 30;
const SCAN_JOB_DAYS = 30;
const SEARCH_DAYS = 30;
const TELEMETRY_DEFAULT_DAYS = 30;
const BATCH = 10_000;
const SCAN_JOB_BATCH = 5_000;
const SEARCH_BATCH = 5_000;
const TELEMETRY_DEFAULT_BATCH = 5_000;

export async function minimizeCycle(db: Sql, now: Date, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) return;
  const cutoff = new Date(now.getTime() - ADDRESS_DAYS * 86_400_000);
  for (let batch = 0; batch < 4; batch += 1) {
    if (signal?.aborted) return;
    const [row] = await db<{ n: number }[]>`
      select case when pg_try_advisory_xact_lock(hashtextextended('events.retention',0))
        then public.truncate_event_addresses(${cutoff},${BATCH}) else 0 end as n`;
    if ((row?.n ?? 0) < BATCH) break;
  }
  const scanCutoff = new Date(now.getTime() - SCAN_JOB_DAYS * 86_400_000);
  for (let batch = 0; batch < 4; batch += 1) {
    if (signal?.aborted) return;
    const [row] = await db<{ n: number }[]>`
      select case when pg_try_advisory_xact_lock(hashtextextended('scan_jobs.retention',0))
        then public.prune_scan_jobs_batch(${scanCutoff},${SCAN_JOB_BATCH}) else 0 end as n`;
    if ((row?.n ?? 0) < SCAN_JOB_BATCH) break;
  }
  const searchCutoff = new Date(now.getTime() - SEARCH_DAYS * 86_400_000);
  for (let batch = 0; batch < 4; batch += 1) {
    if (signal?.aborted) return;
    const [row] = await db<{ n: number }[]>`
      select case when pg_try_advisory_xact_lock(hashtextextended('security_searches.retention',0))
        then public.prune_security_searches_batch(${searchCutoff},${SEARCH_BATCH}) else 0 end as n`;
    if ((row?.n ?? 0) < SEARCH_BATCH) break;
  }
  if (signal?.aborted) return;
  await db`
    select case when pg_try_advisory_xact_lock(hashtextextended('telemetry_partitions',1))
      then public.ensure_telemetry_partitions((timezone('UTC', now()))::date, 14) else 0 end as n`;
  if (signal?.aborted) return;
  await db`
    select case when pg_try_advisory_xact_lock(hashtextextended('telemetry_partitions',1))
      then public.drop_expired_telemetry_partitions(((timezone('UTC', now()))::date - 30)) else 0 end as n`;
  const telemetryDefaultCutoff = new Date(now.getTime() - TELEMETRY_DEFAULT_DAYS * 86_400_000);
  for (let batch = 0; batch < 4; batch += 1) {
    if (signal?.aborted) return;
    const [row] = await db<{ n: number }[]>`
      select case when pg_try_advisory_xact_lock(hashtextextended('telemetry_default.retention',0))
        then public.prune_default_telemetry_events_batch(
          least(
            ${telemetryDefaultCutoff}::timestamptz,
            (((timezone('UTC', now()))::date - ${TELEMETRY_DEFAULT_DAYS}::integer)::timestamp at time zone 'UTC')
          ),
          ${TELEMETRY_DEFAULT_BATCH}::integer
        ) else 0 end as n`;
    if ((row?.n ?? 0) < TELEMETRY_DEFAULT_BATCH) break;
  }
}
