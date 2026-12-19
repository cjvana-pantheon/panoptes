// Shared records and closed vocabularies for platform parity gaps: CIEM access
// graphs, DSPM data classifications, hosted configuration baselines and drift
// checks, and compliance framework rule mappings.
import { z } from 'zod';
import { FINDING_SOURCES } from './enums.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const CIEM_SOURCES = ['repo_sql', 'catalog', 'combined'] as const;
export type CiemSource = (typeof CIEM_SOURCES)[number];

export const CIEM_PRINCIPAL_KINDS = [
  'role',
  'definer',
  'share_link',
  'bucket',
  'override',
  'function',
] as const;
export type CiemPrincipalKind = (typeof CIEM_PRINCIPAL_KINDS)[number];

export const CIEM_RESOURCE_KINDS = [
  'table',
  'function',
  'bucket',
  'share_link',
  'edge_function',
  'policy',
  'override',
] as const;
export type CiemResourceKind = (typeof CIEM_RESOURCE_KINDS)[number];

export const CIEM_PRIVILEGES = [
  'read',
  'write',
  'execute',
  'admin',
  'public_access',
  'bypass_rls',
] as const;
export type CiemPrivilege = (typeof CIEM_PRIVILEGES)[number];

export const DSPM_RESOURCE_KINDS = ['table', 'column', 'bucket', 'edge_function', 'asset'] as const;
export type DspmResourceKind = (typeof DSPM_RESOURCE_KINDS)[number];

export const DSPM_DATA_CLASSES = ['public', 'internal', 'pii', 'financial', 'credentials'] as const;
export type DspmDataClass = (typeof DSPM_DATA_CLASSES)[number];

export const DSPM_EXPOSURES = ['private', 'authenticated', 'public', 'unknown'] as const;
export type DspmExposure = (typeof DSPM_EXPOSURES)[number];

export const DSPM_ENCRYPTIONS = ['encrypted', 'hashed', 'plaintext', 'unknown'] as const;
export type DspmEncryption = (typeof DSPM_ENCRYPTIONS)[number];

export const DSPM_SOURCES = ['scanner', 'manual'] as const;
export type DspmSource = (typeof DSPM_SOURCES)[number];

export const HOSTED_PROVIDERS = [
  'supabase_auth',
  'netlify_headers',
  'cloudflare_access',
  'stripe_webhooks',
  'github_branch_protection',
] as const;
export type HostedProvider = (typeof HOSTED_PROVIDERS)[number];

export const HOSTED_CHECK_STATUSES = ['passed', 'drifted', 'not_run', 'error'] as const;
export type HostedCheckStatus = (typeof HOSTED_CHECK_STATUSES)[number];

export const COMPLIANCE_FRAMEWORKS = [
  'soc2',
  'iso27001',
  'nist_csf_2',
  'cis',
  'owasp_asvs',
  'owasp_llm',
  'cnsa2_pqc',
] as const;
export type ComplianceFramework = (typeof COMPLIANCE_FRAMEWORKS)[number];

const uuid = z.guid();
const time = z.date();
const text = z.string();
const jsonObject = z.record(text, z.unknown());
const jsonArray = z.array(z.unknown());
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

function mark(value: string | null) {
  return value === null ? null : untrusted(value);
}

const ciemSnapshotRow = z.object({
  id: uuid,
  repo_id: uuid.nullable(),
  branch: text.nullable(),
  commit_sha: text.nullable(),
  source: z.enum(CIEM_SOURCES),
  summary: jsonObject,
  created_at: time,
});
export const ciemSnapshotSchema = ciemSnapshotRow.extend({ summary: outside });
export type CiemSnapshot = z.output<typeof ciemSnapshotSchema>;
export function ciemSnapshotFromRow(this: void, input: unknown): CiemSnapshot {
  const row = ciemSnapshotRow.parse(input);
  return { ...row, summary: untrustedJson(row.summary) };
}

const ciemAccessEntryRow = z.object({
  id: uuid,
  snapshot_id: uuid,
  repo_id: uuid.nullable(),
  branch: text.nullable(),
  principal: text,
  principal_kind: z.enum(CIEM_PRINCIPAL_KINDS),
  resource_kind: z.enum(CIEM_RESOURCE_KINDS),
  resource_name: text,
  privilege: z.enum(CIEM_PRIVILEGES),
  overly_permissive: z.boolean(),
  risk_reason: text.nullable(),
  source_path: text.nullable(),
  attrs: jsonObject,
  observed_at: time,
});
export const ciemAccessEntrySchema = ciemAccessEntryRow.extend({
  principal: outside,
  resource_name: outside,
  risk_reason: optionalOutside,
  source_path: optionalOutside,
  attrs: outside,
});
export type CiemAccessEntry = z.output<typeof ciemAccessEntrySchema>;
export function ciemAccessEntryFromRow(this: void, input: unknown): CiemAccessEntry {
  const row = ciemAccessEntryRow.parse(input);
  return {
    ...row,
    principal: untrusted(row.principal),
    resource_name: untrusted(row.resource_name),
    risk_reason: mark(row.risk_reason),
    source_path: mark(row.source_path),
    attrs: untrustedJson(row.attrs),
  };
}

const dataClassificationRow = z.object({
  id: uuid,
  asset_id: uuid.nullable(),
  repo_id: uuid.nullable(),
  resource_kind: z.enum(DSPM_RESOURCE_KINDS),
  resource_key: text,
  data_class: z.enum(DSPM_DATA_CLASSES),
  exposure: z.enum(DSPM_EXPOSURES),
  encryption: z.enum(DSPM_ENCRYPTIONS),
  owner_account_id: uuid.nullable(),
  source: z.enum(DSPM_SOURCES),
  manual_override: z.boolean(),
  source_path: text.nullable(),
  reason: text.nullable(),
  attrs: jsonObject,
  classified_at: time,
  updated_at: time,
});
export const dataClassificationSchema = dataClassificationRow.extend({
  resource_key: outside,
  source_path: optionalOutside,
  reason: optionalOutside,
  attrs: outside,
});
export type DataClassification = z.output<typeof dataClassificationSchema>;
export function dataClassificationFromRow(this: void, input: unknown): DataClassification {
  const row = dataClassificationRow.parse(input);
  return {
    ...row,
    resource_key: untrusted(row.resource_key),
    source_path: mark(row.source_path),
    reason: mark(row.reason),
    attrs: untrustedJson(row.attrs),
  };
}

const hostedBaselineRow = z.object({
  id: uuid,
  provider: z.enum(HOSTED_PROVIDERS),
  target_key: text,
  target_url: text.nullable(),
  expected: jsonObject,
  enabled: z.boolean(),
  asset_key: text.nullable(),
  updated_by: uuid.nullable(),
  created_at: time,
  updated_at: time,
});
export const hostedBaselineSchema = hostedBaselineRow.extend({
  target_url: optionalOutside,
  expected: outside,
});
export type HostedBaseline = z.output<typeof hostedBaselineSchema>;
export function hostedBaselineFromRow(this: void, input: unknown): HostedBaseline {
  const row = hostedBaselineRow.parse(input);
  return {
    ...row,
    target_url: mark(row.target_url),
    expected: untrustedJson(row.expected),
  };
}

const hostedDriftCheckRow = z.object({
  id: uuid,
  baseline_id: uuid,
  provider: z.enum(HOSTED_PROVIDERS),
  target_key: text,
  status: z.enum(HOSTED_CHECK_STATUSES),
  diffs: jsonArray,
  observed: jsonObject,
  error: text.nullable(),
  checked_at: time,
});
export const hostedDriftCheckSchema = hostedDriftCheckRow.extend({
  diffs: outside,
  observed: outside,
  error: optionalOutside,
});
export type HostedDriftCheck = z.output<typeof hostedDriftCheckSchema>;
export function hostedDriftCheckFromRow(this: void, input: unknown): HostedDriftCheck {
  const row = hostedDriftCheckRow.parse(input);
  return {
    ...row,
    diffs: untrustedJson(row.diffs),
    observed: untrustedJson(row.observed),
    error: mark(row.error),
  };
}

const controlRuleMappingRow = z.object({
  id: uuid,
  framework: z.enum(COMPLIANCE_FRAMEWORKS),
  control_id: text,
  control_title: text,
  desk_control_id: text.nullable(),
  rule_prefix: text,
  finding_source: z.enum(FINDING_SOURCES).nullable(),
  enabled: z.boolean(),
  notes: text.nullable(),
  updated_by: uuid.nullable(),
  created_at: time,
  updated_at: time,
});
export const controlRuleMappingSchema = controlRuleMappingRow.extend({
  control_title: outside,
  notes: optionalOutside,
});
export type ControlRuleMapping = z.output<typeof controlRuleMappingSchema>;
export function controlRuleMappingFromRow(this: void, input: unknown): ControlRuleMapping {
  const row = controlRuleMappingRow.parse(input);
  return {
    ...row,
    control_title: untrusted(row.control_title),
    notes: mark(row.notes),
  };
}

export const parityRecords = {
  ciem_snapshots: {
    row: ciemSnapshotRow,
    schema: ciemSnapshotSchema,
    fromRow: ciemSnapshotFromRow,
    untrusted: ['summary'],
  },
  ciem_access_entries: {
    row: ciemAccessEntryRow,
    schema: ciemAccessEntrySchema,
    fromRow: ciemAccessEntryFromRow,
    untrusted: ['principal', 'resource_name', 'risk_reason', 'source_path', 'attrs'],
  },
  data_classifications: {
    row: dataClassificationRow,
    schema: dataClassificationSchema,
    fromRow: dataClassificationFromRow,
    untrusted: ['resource_key', 'source_path', 'reason', 'attrs'],
  },
  hosted_baselines: {
    row: hostedBaselineRow,
    schema: hostedBaselineSchema,
    fromRow: hostedBaselineFromRow,
    untrusted: ['target_url', 'expected'],
  },
  hosted_drift_checks: {
    row: hostedDriftCheckRow,
    schema: hostedDriftCheckSchema,
    fromRow: hostedDriftCheckFromRow,
    untrusted: ['diffs', 'observed', 'error'],
  },
  control_rule_mappings: {
    row: controlRuleMappingRow,
    schema: controlRuleMappingSchema,
    fromRow: controlRuleMappingFromRow,
    untrusted: ['control_title', 'notes'],
  },
} as const;
