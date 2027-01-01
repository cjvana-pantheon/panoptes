// Decides whether a log source has stopped, from the hours in which its events arrived.

import { z } from 'zod';
import { SIEM_SOURCE_TYPES } from './siem.js';
import { untrustedTextSchema } from './untrusted.js';

export const LOG_SOURCE_STATUSES = ['stopped', 'late', 'new', 'receiving'] as const;
export type LogSourceStatus = (typeof LOG_SOURCE_STATUSES)[number];

export const HOUR_MS = 3_600_000;
export const LOG_SOURCE_WINDOW_HOURS = 168;
/** No source counts as stopped before this many quiet hours. */
export const LOG_SOURCE_STOPPED_MIN_HOURS = 6;
const STOPPED_MAX_HOURS = 120;
const LATE_MIN_HOURS = 2;
const STEADY_GAP_HOURS = 2;
const MIN_ARRIVAL_HOURS = 3;
const MIN_SPAN_HOURS = 24;

export const logSourceSchema = z.object({
  source_type: z.enum(SIEM_SOURCE_TYPES),
  source_name: untrustedTextSchema,
  status: z.enum(LOG_SOURCE_STATUSES),
  last_arrival_at: z.date(),
  last_event_hour: z.date(),
  silent_hours: z.int().nonnegative(),
  usual_longest_gap_hours: z.int().nonnegative().nullable(),
  events_24h: z.string(),
  events_7d: z.string(),
});

export interface LogSourceJudgement {
  readonly status: LogSourceStatus;
  readonly silentHours: number;
  readonly usualLongestGapHours: number | null;
}

const hourOf = (time: Date) => Math.floor(time.getTime() / HOUR_MS);

/**
 * Compares the current silence with the longest pause between arrivals in the 7 days before it.
 * Arrival times are used, not event times, so a source that always delivers late, in a daily
 * batch or with a wrong clock keeps its own rhythm.
 *
 * Returns null after 7 quiet days: the source was probably retired.
 */
export function judgeLogSource(arrivals: readonly Date[], now: Date): LogSourceJudgement | null {
  const current = hourOf(now);
  const hours = [...new Set(arrivals.map(hourOf))]
    .filter((h) => h <= current)
    .sort((a, b) => a - b);
  const last = hours.at(-1);
  if (last === undefined) return null;
  // The current hour isn't over, so it doesn't count as quiet yet.
  const silentHours = Math.max(0, current - last - 1);
  if (silentHours >= LOG_SOURCE_WINDOW_HOURS) return null;

  // One arrival from before the 7 days stays, or a pause across that edge would look shorter.
  const edge = Math.max(
    0,
    hours.findLastIndex((h) => h <= last - LOG_SOURCE_WINDOW_HOURS)
  );
  // A pause of 7 days or more ended the source's earlier life. What came before doesn't count.
  const restart = hours.findLastIndex(
    (h, i) => i > 0 && h - hours[i - 1]! > LOG_SOURCE_WINDOW_HOURS
  );
  const baseline = hours.slice(Math.max(edge, restart));
  const span = last - baseline[0]!;
  const gap = Math.max(0, ...baseline.slice(1).map((h, i) => h - baseline[i]! - 1));

  const known =
    baseline.length >= MIN_ARRIVAL_HOURS &&
    span >= MIN_SPAN_HOURS &&
    // A source that rests at weekends hasn't shown that in its first week.
    (span >= LOG_SOURCE_WINDOW_HOURS || gap <= STEADY_GAP_HOURS);
  if (!known) return { status: 'new', silentHours, usualLongestGapHours: null };

  // An outage stays in the baseline as a long pause. The limit keeps the next one detectable.
  const stoppedAt = Math.min(
    STOPPED_MAX_HOURS,
    gap + Math.max(LOG_SOURCE_STOPPED_MIN_HOURS, Math.ceil(gap / 2))
  );
  const lateAt = Math.min(stoppedAt, gap + Math.max(LATE_MIN_HOURS, Math.ceil(gap / 4)));
  const status =
    silentHours >= stoppedAt ? 'stopped' : silentHours >= lateAt ? 'late' : 'receiving';
  return { status, silentHours, usualLongestGapHours: gap };
}
