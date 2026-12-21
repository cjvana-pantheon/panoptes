import { z } from 'zod';
import { SEVERITIES } from './enums.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const WORKFLOW_KINDS = ['finding', 'alert'] as const;
export const WORKFLOW_META_KINDS = ['finding', 'case', 'alert'] as const;
export const WORKFLOW_EXPORT_LIMIT = 10_000;
export const workflowExportSize = z.union([
  z.int().min(0).max(WORKFLOW_EXPORT_LIMIT),
  z.literal('over_limit'),
]);
export const EXCEPTION_STATUSES = ['open', 'triaged', 'awaiting_promotion'] as const;
export const RULE_EXCEPTION_SEVERITIES = ['info', 'low', 'medium', 'high'] as const;
export const EXCEPTION_SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export const EXCEPTION_MAX_DAYS = 90;
export const CRITICAL_EXCEPTION_MAX_DAYS = 30;
export const EXCEPTION_EXPIRING_SOON_DAYS = 7;
export const EXCEPTION_STATES = [
  'pending',
  'approved',
  'declined',
  'revoked',
  'expired',
  'superseded',
] as const;

const id = z.guid();
const date = z.date();
const period = z.int().min(1).max(3650);
const json = z.record(z.string(), z.unknown());
export const workflowPolicySchema = z.object({
  singleton: z.literal(true),
  revision: id,
  require_review: z.boolean(),
  low: period,
  medium: period,
  high: period,
  critical: period,
});
const ticketMeta = z.object({
  kind: z.enum(WORKFLOW_META_KINDS),
  id,
  labels: z.array(z.string()),
  due_days: period.nullable(),
  change_id: id.nullable(),
  closed_target_at: date.nullable(),
});
const workflowRule = z.object({
  id,
  kind: z.enum(WORKFLOW_KINDS),
  name: z.string(),
  filters: json,
  actions: json,
  created_at: date,
  removed_at: date.nullable(),
});
const receipt = z.object({
  id,
  kind: z.enum(WORKFLOW_KINDS),
  subject_id: id,
  change_id: id,
  rule_id: id,
  applied_at: date,
  severity: z.enum(SEVERITIES),
  notify: z.boolean(),
  outcome: json,
  playbook: z.literal('case_review').nullable(),
});
const request = z.object({
  id,
  finding_id: id,
  state: z.enum(EXCEPTION_STATES),
  initial_status: z.enum(EXCEPTION_STATUSES),
  severity: z.enum(EXCEPTION_SEVERITIES),
  reason: z.string(),
  days: z.int().min(1).max(EXCEPTION_MAX_DAYS),
  requested_at: date,
  requested_by_account_id: id.nullable(),
  rule_id: id.nullable(),
  reviewed_by_account_id: id.nullable(),
  decided_at: date.nullable(),
  review_note: z.string().nullable(),
  expires_at: date.nullable(),
  compensating_controls: z.string().nullable(),
  risk_owner_account_id: id.nullable(),
  revoked_by_account_id: id.nullable(),
  revoked_at: date.nullable(),
  revocation_note: z.string().nullable(),
  renewed_from_id: id.nullable(),
});

// Preserve an explicit origin marker on all free text and JSON at the API boundary.
export const workflowRecords = {
  workflow_policy: {
    row: workflowPolicySchema,
    schema: workflowPolicySchema,
    untrusted: [],
    fromRow: (raw: unknown) => workflowPolicySchema.parse(raw),
  },
  workflow_ticket_meta: {
    row: ticketMeta,
    schema: ticketMeta.extend({ labels: untrustedTextSchema }),
    untrusted: ['labels'],
    fromRow(raw: unknown) {
      const item = ticketMeta.parse(raw);
      return { ...item, labels: untrustedJson(item.labels) };
    },
  },
  workflow_rules: {
    row: workflowRule,
    schema: workflowRule.extend({
      name: untrustedTextSchema,
      actions: untrustedTextSchema,
      filters: untrustedTextSchema,
    }),
    untrusted: ['name', 'actions', 'filters'],
    fromRow(raw: unknown) {
      const item = workflowRule.parse(raw);
      return {
        ...item,
        name: untrusted(item.name),
        actions: untrustedJson(item.actions),
        filters: untrustedJson(item.filters),
      };
    },
  },
  workflow_applications: {
    row: receipt,
    schema: receipt.extend({ outcome: untrustedTextSchema }),
    untrusted: ['outcome'],
    fromRow(raw: unknown) {
      const item = receipt.parse(raw);
      return { ...item, outcome: untrustedJson(item.outcome) };
    },
  },
  workflow_exceptions: {
    row: request,
    schema: request.extend({
      reason: untrustedTextSchema,
      review_note: untrustedTextSchema.nullable(),
      compensating_controls: untrustedTextSchema.nullable(),
      revocation_note: untrustedTextSchema.nullable(),
    }),
    untrusted: ['reason', 'review_note', 'compensating_controls', 'revocation_note'],
    fromRow(raw: unknown) {
      const item = request.parse(raw);
      return {
        ...item,
        reason: untrusted(item.reason),
        review_note: item.review_note === null ? null : untrusted(item.review_note),
        compensating_controls:
          item.compensating_controls === null ? null : untrusted(item.compensating_controls),
        revocation_note: item.revocation_note === null ? null : untrusted(item.revocation_note),
      };
    },
  },
} as const;
