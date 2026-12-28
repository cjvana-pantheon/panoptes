// Time-bounded interim mitigations (WAF rules, seccomp blocks, firewall rules, rate limits).
// Mitigations buy time while the underlying vulnerability is fixed; they never close, suppress,
// or replace remediation of the linked CVE, finding, or incident case.
import { z } from 'zod';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const INTERIM_MITIGATION_KINDS = [
  'waf_rule',
  'seccomp_profile',
  'firewall_rule',
  'rate_limit',
  'feature_flag',
  'network_policy',
  'other',
] as const;
export type InterimMitigationKind = (typeof INTERIM_MITIGATION_KINDS)[number];

export const INTERIM_MITIGATION_ENGINES = [
  'cloudflare',
  'fastly',
  'modsecurity',
  'aws_waf',
  'cloud_armor',
  'linux_seccomp',
  'k8s_netpol',
  'application',
  'other',
] as const;
export type InterimMitigationEngine = (typeof INTERIM_MITIGATION_ENGINES)[number];

export const INTERIM_MITIGATION_MODES = ['draft', 'dry_run', 'enforcing', 'retired'] as const;
export type InterimMitigationMode = (typeof INTERIM_MITIGATION_MODES)[number];

export const MITIGATION_REMEDIATION_STATUSES = [
  'unfixed',
  'fix_in_progress',
  'fix_verified',
] as const;
export type MitigationRemediationStatus = (typeof MITIGATION_REMEDIATION_STATUSES)[number];

export const INTERIM_MITIGATION_MAX_DAYS = 90;

const uuid = z.guid();
const time = z.date();
const text = z.string();
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

const interimMitigationRow = z.object({
  id: uuid,
  control_kind: z.enum(INTERIM_MITIGATION_KINDS),
  engine: z.enum(INTERIM_MITIGATION_ENGINES),
  rule_ref: text,
  scope: text,
  cve_id: text.nullable(),
  case_id: uuid.nullable(),
  finding_id: uuid.nullable(),
  mode: z.enum(INTERIM_MITIGATION_MODES),
  remediation_status: z.enum(MITIGATION_REMEDIATION_STATUSES),
  remediation_ref: text.nullable(),
  effective_at: time.nullable(),
  expires_at: time,
  verified_by: uuid.nullable(),
  verified_at: time.nullable(),
  verification_evidence: text.nullable(),
  retired_by: uuid.nullable(),
  retired_at: time.nullable(),
  created_by: uuid.nullable(),
  created_at: time,
  updated_at: time,
});
export const interimMitigationSchema = interimMitigationRow.extend({
  rule_ref: outside,
  scope: outside,
  remediation_ref: optionalOutside,
  verification_evidence: optionalOutside,
});
export type InterimMitigationRecord = z.output<typeof interimMitigationSchema>;
export function interimMitigationFromRow(input: unknown): InterimMitigationRecord {
  const row = interimMitigationRow.parse(input);
  return interimMitigationSchema.parse({
    ...row,
    rule_ref: untrusted(row.rule_ref),
    scope: untrusted(row.scope),
    remediation_ref: row.remediation_ref === null ? null : untrusted(row.remediation_ref),
    verification_evidence:
      row.verification_evidence === null ? null : untrusted(row.verification_evidence),
  });
}

export const interimMitigationRecords = {
  interim_mitigations: {
    row: interimMitigationRow,
    schema: interimMitigationSchema,
    fromRow: interimMitigationFromRow,
    untrusted: ['rule_ref', 'scope', 'remediation_ref', 'verification_evidence'] as const,
  },
} as const;
