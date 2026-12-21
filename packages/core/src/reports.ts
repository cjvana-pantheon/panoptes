// The report tables are maintained by the database. Reason is the only human input.
import { z } from 'zod';
import { FINDING_SOURCES, SEVERITIES } from './enums.js';
import type { TableRecord } from './records.js';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const REPORT_TRANSITIONS = [
  'opened',
  'reopened',
  'fixed',
  'accepted_risk',
  'false_positive',
  'retired',
] as const;

const history = z.object({
  id: z.string(),
  finding_id: z.guid(),
  transition: z.enum(REPORT_TRANSITIONS),
  at: z.date(),
  source: z.enum(FINDING_SOURCES),
  severity: z.enum(SEVERITIES),
  first_seen_at: z.date(),
  target_at: z.date().nullable(),
  reason: z.string().nullable(),
  reconstructed: z.boolean(),
});

const wrapped = history.extend({ reason: untrustedTextSchema.nullable() });
function fromHistory(row: unknown) {
  const data = history.parse(row);
  return { ...data, reason: data.reason === null ? null : untrusted(data.reason) };
}

function plain<S extends z.ZodObject>(schema: S): TableRecord<S> {
  return { schema, row: schema, fromRow: (row) => schema.parse(row), untrusted: [] };
}

export const reportsRecords = {
  report_finding_history: {
    schema: wrapped,
    row: history,
    fromRow: fromHistory,
    untrusted: ['reason'],
  } satisfies TableRecord<typeof wrapped>,
  report_case_events: plain(z.object({ case_id: z.guid(), event_id: z.string() })),
  report_retention_runs: plain(
    z.object({
      day: z.date(),
      cutoff: z.date(),
      updated_at: z.date(),
      removed: z.string(),
      batches: z.int().positive(),
      complete: z.boolean(),
    })
  ),
};
// One contract for server-side Date values and ISO timestamps on the wire.
// This subpath has no dependency on Node APIs, so the site can import it directly.
const count = z.int().nonnegative();
const totals = z.object({
  opened: count,
  reopened: count,
  fixed: count,
  accepted_risk: count,
  false_positive: count,
  retired: count,
});

export function retentionSchema<T>(time: z.ZodType<T>) {
  return z.object({
    months: z.literal(13),
    address_days: z.literal(30),
    cutoff: time,
    policy: z.string(),
    last_run: z
      .object({
        updated_at: time,
        cutoff: time,
        removed: count,
        complete: z.boolean(),
      })
      .nullable(),
  });
}

export function postureSchema<T>(time: z.ZodType<T>) {
  const item = z.object({
    id: z.guid(),
    title: untrustedTextSchema,
    severity: z.enum(SEVERITIES),
    source: z.enum(FINDING_SOURCES),
    due_at: time.nullable(),
  });
  return z.object({
    days: z.int().min(1).max(366),
    since: time,
    until: time,
    total: totals,
    previous: totals,
    reconstructed: z.boolean(),
    weekly: z.array(
      totals.extend({
        week: z.iso.date(),
        severity: z.enum(SEVERITIES),
        source: z.enum(FINDING_SOURCES),
      })
    ),
    resolution: z.array(
      z.object({
        severity: z.enum(SEVERITIES),
        fixed: count,
        targeted: count,
        on_time: count,
        median_days: z.number().nonnegative().nullable(),
      })
    ),
    open: count,
    overdue: count,
    risks: z.array(item),
    late: z.array(item),
    accepted: z.array(item.extend({ at: time, reason: untrustedTextSchema.nullable() })),
    cases: z.object({ opened: count, closed: count, active: count, overdue: count }),
    detections: z.array(
      z.object({
        key: untrustedTextSchema,
        enabled: z.boolean(),
        usable: z.boolean(),
        fed: z.boolean(),
        replay_passed: z.boolean().nullable(),
        last_run_at: time.nullable(),
        alerts: count,
      })
    ),
    responses: z.array(
      z.object({ action: untrustedTextSchema, state: untrustedTextSchema, total: count })
    ),
    coverage: z.array(
      z.object({
        family: z.enum(['Inventory', 'Activity', 'Provider', 'Import']),
        subject: untrustedTextSchema,
        status: z.enum([
          'Current',
          'Partial',
          'Missing',
          'Stale',
          'Failed',
          'Disabled',
          'Recorded',
        ]),
        detail: z.string(),
        at: time.nullable(),
      })
    ),
    controls: z.array(
      z.object({
        framework: z.string(),
        id: z.string(),
        title: z.string(),
        checks: z.array(z.string()),
        evidence: z.string(),
        open: count.nullable(),
      })
    ),
    retention: retentionSchema(time),
  });
}

export const postureOutput = postureSchema(z.date()).extend({ markdown: untrustedTextSchema });
export type PostureRecord = Omit<z.infer<typeof postureOutput>, 'markdown'>;

export const REPORT_DISCLAIMER =
  'These records provide evidence toward selected controls. They do not establish compliance or constitute an audit.';
export const REPORT_HISTORY_NOTE =
  'Older findings use first-seen dates and dated resolutions. Earlier reopenings and unknown deadlines are excluded.';
export const REPORT_CLOSURE_NOTE =
  'Fix time runs from first sight to each recorded fix. Accepted risks, false positives and retired repository findings are tracked separately. The on-time rate excludes fixes without targets.';

export function reportCases({ opened, closed }: PostureRecord['cases']): string {
  return `${opened} case${opened === 1 ? '' : 's'} opened during this period. ${closed} recorded case closure${closed === 1 ? '' : 's'}.`;
}

export function reportDecisions(shown: number, total: number): string {
  if (total === 0) return 'No risks accepted in this period.';
  const count =
    total === shown
      ? `${total} decision${total === 1 ? '' : 's'} recorded in this period.`
      : `Showing the latest ${shown} of ${total} decisions in this period.`;
  return count + ' Long titles and reasons are shortened.';
}

export function reportPercentage(onTime: number, withTarget: number): string {
  return withTarget === 0
    ? 'No targets'
    : `${Math.round((onTime * 100) / withTarget)}% (${onTime}/${withTarget})`;
}
