// Workspace finding suppression and auto-triage rule contracts.
// Operator-provided rule names, repository filters, rule patterns, path globs and reasons
// leave the storage boundary wrapped as untrusted text.
import { z } from 'zod';
import { SEVERITIES } from './enums.js';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const SUPPRESSION_ACTIONS = [
  'suppress_at_scan',
  'auto_false_positive',
  'lower_severity',
] as const;
export type SuppressionAction = (typeof SUPPRESSION_ACTIONS)[number];

export const SUPPRESSION_TARGET_SEVERITIES = ['low', 'info'] as const;
export type SuppressionTargetSeverity = (typeof SUPPRESSION_TARGET_SEVERITIES)[number];

/** Maximum lifetime in days for a suppression rule before mandatory review. */
export const SUPPRESSION_MAX_DAYS = 365;

export const suppressionActionSchema = z.enum(SUPPRESSION_ACTIONS);
export const suppressionTargetSeveritySchema = z.enum(SUPPRESSION_TARGET_SEVERITIES);

const boundedText = (min: number, max: number) =>
  z
    .string()
    .trim()
    .min(min)
    .max(max)
    .refine((value) => !value.includes('\0') && value.isWellFormed());

const stampPattern = /^[0-9]{1,15}\.[0-9a-f]{64}$/;

const uuid = z.guid();
const time = z.date();
const text = z.string();
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

function mark(value: string | null) {
  return value === null ? null : untrusted(value);
}

const findingSuppressionRow = z.object({
  id: uuid,
  name: text,
  repo_name: text.nullable(),
  source: text.nullable(),
  rule_pattern: text,
  path_glob: text.nullable(),
  action: suppressionActionSchema,
  target_severity: suppressionTargetSeveritySchema.nullable(),
  reason: text,
  expires_at: time,
  allow_critical: z.boolean(),
  created_by: uuid.nullable(),
  created_at: time,
  revoked_at: time.nullable(),
  revoked_by: uuid.nullable(),
  hit_count: z.int().min(0),
  last_hit_at: time.nullable(),
});

export const findingSuppressionSchema = findingSuppressionRow.extend({
  name: outside,
  repo_name: optionalOutside,
  source: optionalOutside,
  rule_pattern: outside,
  path_glob: optionalOutside,
  reason: outside,
});
export type FindingSuppression = z.output<typeof findingSuppressionSchema>;

export function findingSuppressionFromRow(this: void, input: unknown): FindingSuppression {
  const row = findingSuppressionRow.parse(input);
  return {
    ...row,
    name: untrusted(row.name),
    repo_name: mark(row.repo_name),
    source: mark(row.source),
    rule_pattern: untrusted(row.rule_pattern),
    path_glob: mark(row.path_glob),
    reason: untrusted(row.reason),
  };
}

const suppressionDraftObject = z.strictObject({
  name: boundedText(1, 120),
  repo_name: boundedText(1, 200).nullable().optional(),
  source: boundedText(1, 64).nullable().optional(),
  rule_pattern: boundedText(1, 200),
  path_glob: boundedText(1, 300).nullable().optional(),
  action: suppressionActionSchema,
  target_severity: suppressionTargetSeveritySchema.nullable().optional(),
  reason: boundedText(4, 500),
  expires_days: z.int().min(1).max(SUPPRESSION_MAX_DAYS).default(90),
  allow_critical: z.boolean().default(false),
});

function hasValidTargetSeverity(input: {
  action: SuppressionAction;
  target_severity?: SuppressionTargetSeverity | null | undefined;
}): boolean {
  const hasTarget = input.target_severity !== undefined && input.target_severity !== null;
  return input.action === 'lower_severity' ? hasTarget : !hasTarget;
}

export const suppressionDraftSchema = suppressionDraftObject.refine(
  hasValidTargetSeverity,
  'target_severity is required only when action is lower_severity'
);
export type SuppressionDraft = z.output<typeof suppressionDraftSchema>;

export const suppressionPreviewSchema = z.object({
  count: z.int().min(0),
  stamp: z.string().regex(stampPattern),
  sample: z.array(
    z.object({
      id: uuid,
      severity: z.enum(SEVERITIES),
      rule_id: text,
      title: outside,
      path: optionalOutside,
    })
  ),
});
export type SuppressionPreview = z.output<typeof suppressionPreviewSchema>;

export const suppressionCreateSchema = suppressionDraftObject
  .extend({
    stamp: z.string().regex(stampPattern),
  })
  .refine(hasValidTargetSeverity, 'target_severity is required only when action is lower_severity');
export type SuppressionCreate = z.output<typeof suppressionCreateSchema>;

export const suppressionRevokeSchema = z.strictObject({
  id: uuid,
  reason: boundedText(4, 500).optional(),
});
export type SuppressionRevoke = z.output<typeof suppressionRevokeSchema>;

export const suppressionRecords = {
  finding_suppressions: {
    row: findingSuppressionRow,
    schema: findingSuppressionSchema,
    fromRow: findingSuppressionFromRow,
    untrusted: ['name', 'repo_name', 'source', 'rule_pattern', 'path_glob', 'reason'],
  },
} as const;
