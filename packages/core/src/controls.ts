import { z } from 'zod';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const CONTROL_LIMIT = 5;
export const CONTROL_ACTIONS = [
  'assign',
  'submit',
  'correct',
  'approve',
  'return',
  'expire',
] as const;
export const REFERENCE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9 ._/#-]{0,95}$/;
export const CONTROL_NOTE =
  'Local evidence reviews cover selected controls only. They do not establish compliance or constitute an audit.';
const row = z.object({
  id: z.guid(),
  framework: z.string(),
  control_id: z.string(),
  revision: z.int().positive(),
  slot: z.int().min(0).max(CONTROL_LIMIT),
  action: z.enum(CONTROL_ACTIONS),
  actor_id: z.guid(),
  owner_account_id: z.guid().nullable(),
  reference: z.string().nullable(),
  summary: z.string().nullable(),
  review_note: z.string().nullable(),
  expires_at: z.date().nullable(),
  at: z.date(),
});
const textFields = {
  reference: untrustedTextSchema.nullable(),
  summary: untrustedTextSchema.nullable(),
  review_note: untrustedTextSchema.nullable(),
};
function outside(value: string | null) {
  return value === null ? null : untrusted(value);
}
const schema = row.extend(textFields);
export const controlsRecords = {
  control_changes: {
    row,
    schema,
    fromRow: (value: unknown) => {
      const item = row.parse(value);
      return {
        ...item,
        reference: outside(item.reference),
        summary: outside(item.summary),
        review_note: outside(item.review_note),
      };
    },
    untrusted: ['reference', 'summary', 'review_note'],
  },
} as const;

export const controlOwner = z.object({ id: z.guid(), name: untrustedTextSchema });
export const controlOwners = z.object({ items: z.array(controlOwner), more: z.boolean() });
export const controlSaved = z.object({ revision: z.int().positive() });
export const controlPacket = z.object({ json: untrustedTextSchema, day: z.iso.date() });

export function controlChange<T>(time: z.ZodType<T>) {
  return z.object({
    revision: row.shape.revision,
    slot: row.shape.slot,
    action: row.shape.action,
    actor: untrustedTextSchema,
    owner: untrustedTextSchema.nullable(),
    ...textFields,
    at: time,
    expires_at: time.nullable(),
  });
}
export function controlRegister<T>(time: z.ZodType<T>) {
  return z.object({
    framework: z.string(),
    frameworks: z.array(z.string()),
    as_of: time,
    can_edit: z.boolean(),
    controls: z.array(
      z.object({
        id: z.string(),
        title: z.string(),
        area: z.string().nullable(),
        revision: z.int().nonnegative(),
        owner_id: z.guid().nullable(),
        owner: untrustedTextSchema.nullable(),
        owner_active: z.boolean(),
        evidence: z
          .array(
            controlChange(time).extend({
              status: z.enum(['pending', 'approved', 'changes', 'expired']),
              reference: untrustedTextSchema,
              summary: untrustedTextSchema,
              expires_at: time,
            })
          )
          .max(CONTROL_LIMIT),
      })
    ),
  });
}
