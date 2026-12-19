import { retentionSchema } from '@panoptes/core/reports';
import { z } from 'zod';
import { defineCapability } from './define.js';

const MONTHS = 13;
const ADDRESS_DAYS = 30;

// Match PostgreSQL's interval subtraction in UTC, including month-end and leap day.
export function retentionCutoff(now: Date): Date {
  const cutoff = new Date(now);
  cutoff.setUTCMonth(cutoff.getUTCMonth() - MONTHS, 1);
  const last = new Date(cutoff);
  last.setUTCMonth(last.getUTCMonth() + 1, 0);
  cutoff.setUTCDate(Math.min(now.getUTCDate(), last.getUTCDate()));
  return cutoff;
}

export function retentionWarning(since: Date, now: Date): string | null {
  const cutoff = retentionCutoff(now);
  if (since >= cutoff) return null;
  return `Results may be incomplete before ${cutoff.toISOString()}. Events older than ${MONTHS} months can be removed unless a case or alert cites them.`;
}

export const retentionGet = defineCapability({
  name: 'retention.get',
  title: 'Read the activity retention policy',
  description:
    'Returns the event retention window, address minimization policy and latest daily cleanup counts. Cited evidence is held even when a case is closed.',
  scope: 'read',
  write: false,
  input: z.strictObject({}),
  output: retentionSchema(z.date()),
  async handler(ctx) {
    const [last] = await ctx.db<
      { updated_at: Date; cutoff: Date; removed: number; complete: boolean }[]
    >`
      select updated_at, cutoff, removed::float8 as removed, complete
      from report_retention_runs order by day desc limit 1`;
    return {
      months: MONTHS,
      address_days: ADDRESS_DAYS,
      cutoff: retentionCutoff(ctx.now()),
      policy:
        'Daily cleanup removes activity older than 13 months, except events cited by cases or alerts. After 30 days, event addresses are reduced to /24 for IPv4 or /48 for IPv6, including on held events.',
      last_run: last ?? null,
    } as const;
  },
});
