// Records and constants for budgeted deep security audits using the vendored
// cloudflare/security-audit-skill method.
import { z } from 'zod';
import { SEVERITIES } from './enums.js';
import { MODEL_CAP_MAX_MICROS, MODEL_MICROS_MAX, MODEL_PROFILES } from './models.js';
import { isRepoName } from './scanner.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const DEEP_AUDIT_SKILL_COMMIT = 'ff8913ca900023b4b50b7d0db54fb9c321d7d29f';
export const DEEP_AUDIT_SKILL_VERSION = '095116d14429';

export const DEEP_AUDIT_MODES = ['unit', 'diff'] as const;
export type DeepAuditMode = (typeof DEEP_AUDIT_MODES)[number];

export const DEEP_AUDIT_RUN_STATES = [
  'queued',
  'running',
  'done',
  'budget_capped',
  'failed',
] as const;
export type DeepAuditRunState = (typeof DEEP_AUDIT_RUN_STATES)[number];

export const DEEP_AUDIT_UNIT_STATUSES = [
  'planned',
  'skipped_unchanged',
  'skipped_budget',
  'reviewing',
  'reviewed',
  'failed',
] as const;
export type DeepAuditUnitStatus = (typeof DEEP_AUDIT_UNIT_STATUSES)[number];

export const DEEP_AUDIT_VERDICTS = [
  'confirmed',
  'primitive',
  'refuted',
  'not_security',
  'unclear',
] as const;
export type DeepAuditVerdict = (typeof DEEP_AUDIT_VERDICTS)[number];

export const DEEP_AUDIT_CONFIDENCES = ['high', 'medium', 'low'] as const;
export type DeepAuditConfidence = (typeof DEEP_AUDIT_CONFIDENCES)[number];

export const DEEP_AUDIT_TRIGGER_SOURCES = ['manual', 'schedule', 'ci_gate'] as const;
export type DeepAuditTriggerSource = (typeof DEEP_AUDIT_TRIGGER_SOURCES)[number];

/** Default per-run budget: 5 dollars (within the 100-dollar monthly ceiling). */
export const DEEP_AUDIT_DEFAULT_BUDGET_MICROS = 5_000_000;
/** Planning estimate per strong-model review session before calibration: 0.35 dollars. */
export const DEEP_AUDIT_ESTIMATED_SESSION_MICROS = 350_000;
/** Planning estimate per verification session (covers up to 10 findings): 0.25 dollars. */
export const DEEP_AUDIT_ESTIMATED_VERIFY_MICROS = 250_000;

export const DEEP_AUDIT_UNIT_ID_PATTERN = /^(u[0-9]{3,6}|diff)$/;

const runRow = z.object({
  id: z.guid(),
  repo: z.string().refine(isRepoName),
  branch: z.string().min(1).max(100),
  commit: z
    .string()
    .regex(/^[0-9a-f]{40,64}$/)
    .nullable(),
  mode: z.enum(DEEP_AUDIT_MODES),
  pr_number: z.int().min(1).nullable(),
  budget_micros: z.int().min(0).max(MODEL_CAP_MAX_MICROS),
  spent_micros: z.int().min(0).max(MODEL_MICROS_MAX),
  units_planned: z.int().min(0),
  units_reviewed: z.int().min(0),
  state: z.enum(DEEP_AUDIT_RUN_STATES),
  model_profile: z.enum(MODEL_PROFILES),
  skill_commit: z.string().regex(/^[0-9a-f]{40}$/),
  skill_version: z.string().regex(/^[0-9a-f]{12}$/),
  diff_hash: z
    .string()
    .regex(/^[0-9a-f]{64}$/)
    .nullable(),
  trigger_source: z.enum(DEEP_AUDIT_TRIGGER_SOURCES),
  ci_context: z.record(z.string(), z.unknown()),
  created_at: z.date(),
  finished_at: z.date().nullable(),
});
export const deepAuditRunSchema = runRow.extend({
  ci_context: untrustedTextSchema,
});
export type DeepAuditRun = z.output<typeof deepAuditRunSchema>;
export function deepAuditRunFromRow(this: void, input: unknown): DeepAuditRun {
  const row = runRow.parse(input);
  return {
    ...row,
    ci_context: untrustedJson(row.ci_context),
  };
}

const unitRow = z.object({
  id: z.guid(),
  run_id: z.guid(),
  unit_id: z.string().regex(DEEP_AUDIT_UNIT_ID_PATTERN),
  files: z.array(z.unknown()),
  risk_score: z.int().min(0),
  risk_reasons: z.array(z.unknown()),
  blob_hash: z.string().regex(/^[0-9a-f]{64}$/),
  status: z.enum(DEEP_AUDIT_UNIT_STATUSES),
  model_call_id: z.guid().nullable(),
  findings_count: z.int().min(0),
});
export const deepAuditUnitSchema = unitRow.extend({
  files: untrustedTextSchema,
  risk_reasons: untrustedTextSchema,
});
export type DeepAuditUnit = z.output<typeof deepAuditUnitSchema>;
export function deepAuditUnitFromRow(this: void, input: unknown): DeepAuditUnit {
  const row = unitRow.parse(input);
  return {
    ...row,
    files: untrustedJson(row.files),
    risk_reasons: untrustedJson(row.risk_reasons),
  };
}

const auditFindingRow = z.object({
  id: z.guid(),
  run_id: z.guid(),
  unit_id: z.string().regex(DEEP_AUDIT_UNIT_ID_PATTERN),
  finding_id: z.guid().nullable(),
  verdict: z.enum(DEEP_AUDIT_VERDICTS),
  severity: z.enum(SEVERITIES),
  confidence: z.enum(DEEP_AUDIT_CONFIDENCES),
  title: z.string().min(1).max(500),
  file_path: z.string().min(1).max(1000),
  evidence: z.record(z.string(), z.unknown()),
  model_call_id: z.guid(),
  verify_call_id: z.guid().nullable(),
  created_at: z.date(),
});
export const deepAuditFindingSchema = auditFindingRow.extend({
  title: untrustedTextSchema,
  file_path: untrustedTextSchema,
  evidence: untrustedTextSchema,
});
export type DeepAuditFinding = z.output<typeof deepAuditFindingSchema>;
export function deepAuditFindingFromRow(this: void, input: unknown): DeepAuditFinding {
  const row = auditFindingRow.parse(input);
  return {
    ...row,
    title: untrusted(row.title),
    file_path: untrusted(row.file_path),
    evidence: untrustedJson(row.evidence),
  };
}

export const deepAuditRecords = {
  deep_audit_runs: {
    row: runRow,
    schema: deepAuditRunSchema,
    fromRow: deepAuditRunFromRow,
    untrusted: ['ci_context'],
  },
  deep_audit_units: {
    row: unitRow,
    schema: deepAuditUnitSchema,
    fromRow: deepAuditUnitFromRow,
    untrusted: ['files', 'risk_reasons'],
  },
  deep_audit_findings: {
    row: auditFindingRow,
    schema: deepAuditFindingSchema,
    fromRow: deepAuditFindingFromRow,
    untrusted: ['title', 'file_path', 'evidence'],
  },
} as const;
