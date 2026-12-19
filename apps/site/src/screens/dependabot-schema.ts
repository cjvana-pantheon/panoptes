import { z } from 'zod';
import { dependabotAlertSchema, DEPENDABOT_STATES } from '@panoptes/core/providers';
import { untrustedTextSchema } from '@panoptes/core/untrusted';

const field = dependabotAlertSchema.shape;
const alert = z.object({
  ...field,
  package_name: untrustedTextSchema.unwrap().extend({ text: field.package_name }).readonly(),
  ecosystem: untrustedTextSchema.unwrap().extend({ text: field.ecosystem }).readonly(),
  manifest_path: untrustedTextSchema.unwrap().extend({ text: field.manifest_path }).readonly(),
  last_seen_at: z.iso.datetime(),
  missing: z.boolean(),
  finding_id: z.guid().nullable(),
});
export type SavedAlert = z.output<typeof alert>;

const count = z.int().nonnegative();
const cursor = z.string().regex(/^[A-Za-z0-9_-]{1,512}$/);
export const alertsSchema = z
  .object({
    last_ok_at: z.iso.datetime().nullable(),
    items: z.array(alert).max(200),
    next_cursor: cursor.nullable(),
    counts: z
      .object({
        total: count,
        open: count,
        fixed: count,
        dismissed: count,
        auto_dismissed: count,
        missing: count,
      })
      .refine(
        (value) =>
          value.missing <= value.total &&
          DEPENDABOT_STATES.reduce((sum, state) => sum + value[state], 0) === value.total
      ),
  })
  .refine(
    ({ last_ok_at, items, counts, next_cursor }) =>
      last_ok_at !== null || (counts.total === 0 && items.length === 0 && next_cursor === null)
  );

// Save only the scoped source, filter and opaque cursor trail in history.
// A finding can return to the same page without putting report data in the URL.
const history = z.strictObject({
  origin: z.literal('providers'),
  alertSource: z.string().regex(/^provider-dependabot-[a-f0-9]{16}$/),
  alertState: z.enum(['all', ...DEPENDABOT_STATES]),
  alertPages: z.string(),
});
export type AlertSelection = {
  source: string;
  state: z.output<typeof history>['alertState'];
  pages: string[];
};

export function alertHistory({ source, state, pages }: AlertSelection): Record<string, string> {
  return {
    origin: 'providers',
    alertSource: source,
    alertState: state,
    alertPages: JSON.stringify(pages),
  };
}

export function alertSelection(input: unknown): AlertSelection | null {
  const route = history.safeParse(input);
  if (!route.success) return null;
  const { alertSource: source, alertState: state, alertPages } = route.data;
  try {
    const pages = z.array(cursor).parse(JSON.parse(alertPages));
    return { source, state, pages };
  } catch {
    return null;
  }
}
