import { z } from 'zod';
import { COMPLIANCE_FRAMEWORKS } from './parity.js';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const CONTROL_LIMIT = 5;
export const CONTROL_EXPIRING_SOON_DAYS = 30;
export const CONTROL_ACTIONS = [
  'assign',
  'submit',
  'correct',
  'approve',
  'return',
  'expire',
] as const;
export const CONTROL_EVIDENCE_KINDS = ['document', 'check', 'drill', 'policy', 'ticket'] as const;
export type ControlEvidenceKind = (typeof CONTROL_EVIDENCE_KINDS)[number];
export const CONTROL_DRILL_OUTCOMES = ['passed', 'issues_found', 'scheduled'] as const;
export type ControlDrillOutcome = (typeof CONTROL_DRILL_OUTCOMES)[number];
export const CONTROL_DRILL_KINDS = [
  'incident_response',
  'backup_restore',
  'access_review',
  'key_rotation',
  'failover',
  'tabletop',
] as const;
export type ControlDrillKind = (typeof CONTROL_DRILL_KINDS)[number];
export const REFERENCE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9 ._/#-]{0,95}$/;
export const CONTROL_NOTE =
  'Local evidence reviews cover selected controls only. They do not establish compliance or constitute an external audit attestation.';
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
  service_id: z.guid().nullable(),
  evidence_owner_account_id: z.guid().nullable(),
  evidence_kind: z.enum(CONTROL_EVIDENCE_KINDS),
  reviewed_at: z.date().nullable(),
  drill_outcome: z.enum(CONTROL_DRILL_OUTCOMES).nullable(),
  next_due_at: z.date().nullable(),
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

const drillRow = z.object({
  id: z.guid(),
  framework: z.enum(COMPLIANCE_FRAMEWORKS),
  control_id: z.string(),
  service_id: z.guid().nullable(),
  drill_kind: z.enum(CONTROL_DRILL_KINDS),
  title: z.string(),
  owner_account_id: z.guid().nullable(),
  outcome: z.enum(CONTROL_DRILL_OUTCOMES),
  performed_at: z.date(),
  reviewed_at: z.date().nullable(),
  next_due_at: z.date().nullable(),
  expires_at: z.date().nullable(),
  evidence_ref: z.string().nullable(),
  notes: z.string().nullable(),
  recorded_by: z.guid(),
  created_at: z.date(),
});
const drillSchema = drillRow.extend({
  title: untrustedTextSchema,
  evidence_ref: untrustedTextSchema.nullable(),
  notes: untrustedTextSchema.nullable(),
});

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
  control_drills: {
    row: drillRow,
    schema: drillSchema,
    fromRow: (value: unknown) => {
      const item = drillRow.parse(value);
      return {
        ...item,
        title: untrusted(item.title),
        evidence_ref: outside(item.evidence_ref),
        notes: outside(item.notes),
      };
    },
    untrusted: ['title', 'evidence_ref', 'notes'],
  },
} as const;

export const controlOwner = z.object({ id: z.guid(), name: untrustedTextSchema });
export const controlOwners = z.object({ items: z.array(controlOwner), more: z.boolean() });
export const controlSaved = z.object({ revision: z.int().positive() });
export const controlPacket = z.object({ json: untrustedTextSchema, day: z.iso.date() });

export const controlScopeSummary = z.object({
  mode: z.enum(['installation', 'service']),
  service_id: z.guid().nullable(),
  service_name: untrustedTextSchema.nullable(),
});

export function controlChange<T>(time: z.ZodType<T>) {
  return z.object({
    revision: row.shape.revision,
    slot: row.shape.slot,
    action: row.shape.action,
    actor: untrustedTextSchema,
    owner: untrustedTextSchema.nullable(),
    service_id: z.guid().nullable().optional(),
    evidence_kind: z.enum(CONTROL_EVIDENCE_KINDS).optional(),
    evidence_owner: untrustedTextSchema.nullable().optional(),
    reviewed_at: time.nullable().optional(),
    drill_outcome: z.enum(CONTROL_DRILL_OUTCOMES).nullable().optional(),
    next_due_at: time.nullable().optional(),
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
    service_scope: controlScopeSummary,
    empty_scope_warning: z.boolean().default(false),
    scope_warnings: z.array(z.string()).default([]),
    not_audit_attestation_notice: z.string(),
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
              evidence_kind: z.enum(CONTROL_EVIDENCE_KINDS),
              evidence_owner_id: z.guid().nullable(),
              evidence_owner: untrustedTextSchema.nullable(),
              evidence_owner_active: z.boolean(),
              reviewed_at: time.nullable(),
              expiring_soon: z.boolean(),
              drill_outcome: z.enum(CONTROL_DRILL_OUTCOMES).nullable(),
              next_due_at: time.nullable(),
            })
          )
          .max(CONTROL_LIMIT),
      })
    ),
  });
}
