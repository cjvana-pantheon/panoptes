// Forensic evidence preservation contracts, active cloud-resource maintenance holds,
// and dependency-ordered credential containment plans for incident cases.
import { z } from 'zod';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const EVIDENCE_SOURCE_KINDS = [
  'cdn_logs',
  'idp_logs',
  'cloud_audit_logs',
  'host_disk_snapshot',
  'database_backup',
  'application_logs',
  'other',
] as const;
export type EvidenceSourceKind = (typeof EVIDENCE_SOURCE_KINDS)[number];

export const EVIDENCE_PRESERVATION_STATUSES = [
  'requested',
  'preserved',
  'verified',
  'expired',
  'not_needed',
] as const;
export type EvidencePreservationStatus = (typeof EVIDENCE_PRESERVATION_STATUSES)[number];

export const ASSET_HOLD_KINDS = [
  'no_reboot',
  'no_delete',
  'no_modify',
  'snapshot_required',
] as const;
export type AssetHoldKind = (typeof ASSET_HOLD_KINDS)[number];

export const CONTAINMENT_PHASES = [
  'preserve_evidence',
  'revoke_root_identity',
  'revoke_derived_tokens',
  'disable_keys',
  'close_entry_vector',
  'rotate_secrets',
  'verify',
] as const;
export type ContainmentPhase = (typeof CONTAINMENT_PHASES)[number];

export const CONTAINMENT_STEP_STATUSES = ['pending', 'completed', 'skipped'] as const;
export type ContainmentStepStatus = (typeof CONTAINMENT_STEP_STATUSES)[number];

const PHASE_ORDER: Readonly<Record<ContainmentPhase, number>> = Object.freeze({
  preserve_evidence: 0,
  revoke_root_identity: 1,
  revoke_derived_tokens: 2,
  disable_keys: 3,
  close_entry_vector: 4,
  rotate_secrets: 5,
  verify: 6,
});

export interface ContainmentStepSummary {
  readonly id: string;
  readonly step_order: number;
  readonly phase: ContainmentPhase;
  readonly status: ContainmentStepStatus;
  readonly depends_on_step_id: string | null;
  readonly credential_expires_at: Date | null;
}

/**
 * Evaluates dependency readiness and phase-ordering safety across a case's containment steps.
 * Flags steps whose prerequisite is still pending and warns when derived token revocation or
 * secret rotation is ordered ahead of evidence preservation, root identity revocation, or entry
 * vector closure.
 */
export function evaluateContainmentReadiness(
  steps: readonly ContainmentStepSummary[],
  now: Date
): {
  readonly blocked_step_ids: readonly string[];
  readonly ready_step_ids: readonly string[];
  readonly phase_order_warnings: readonly string[];
  readonly live_credentials_count: number;
} {
  const ordered = [...steps].sort((a, b) => a.step_order - b.step_order);
  const byId = new Map(ordered.map((s) => [s.id, s] as const));
  const blocked: string[] = [];
  const ready: string[] = [];
  const warnings: string[] = [];
  let liveCredentials = 0;

  let highestPhaseSeen = -1;
  let sawRevokeDerived = false;
  let sawRotateSecrets = false;

  for (const step of ordered) {
    if (
      step.status === 'pending' &&
      step.credential_expires_at !== null &&
      step.credential_expires_at.getTime() > now.getTime()
    ) {
      liveCredentials += 1;
    }

    if (step.status === 'pending') {
      const prereq = step.depends_on_step_id ? byId.get(step.depends_on_step_id) : undefined;
      if (prereq && prereq.status !== 'completed') {
        blocked.push(step.id);
      } else {
        ready.push(step.id);
      }
    }

    const rank = PHASE_ORDER[step.phase];
    if (step.phase === 'revoke_derived_tokens') sawRevokeDerived = true;
    if (step.phase === 'rotate_secrets') sawRotateSecrets = true;

    if (step.phase === 'preserve_evidence' && highestPhaseSeen > PHASE_ORDER.preserve_evidence) {
      warnings.push(
        `Step ${step.step_order} (preserve_evidence) is ordered after containment or rotation work; save evidence before changing live state.`
      );
    }
    if (step.phase === 'revoke_root_identity' && sawRevokeDerived) {
      warnings.push(
        `Step ${step.step_order} (revoke_root_identity) comes after revoke_derived_tokens; cut off renewing certificates or root identities first.`
      );
    }
    if (step.phase === 'close_entry_vector' && sawRotateSecrets) {
      warnings.push(
        `Step ${step.step_order} (close_entry_vector) comes after rotate_secrets; close the entry path before issuing replacement credentials.`
      );
    }
    if (rank > highestPhaseSeen) highestPhaseSeen = rank;
  }

  return {
    blocked_step_ids: blocked,
    ready_step_ids: ready,
    phase_order_warnings: warnings,
    live_credentials_count: liveCredentials,
  };
}

const uuid = z.guid();
const time = z.date();
const text = z.string();
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

const caseEvidencePreservationRow = z.object({
  id: uuid,
  case_id: uuid,
  source_kind: z.enum(EVIDENCE_SOURCE_KINDS),
  source_ref: text,
  window_start: time.nullable(),
  window_end: time.nullable(),
  retention_expires_at: time,
  status: z.enum(EVIDENCE_PRESERVATION_STATUSES),
  archive_ref: text.nullable(),
  sha256_digest: text.nullable(),
  owner_account_id: uuid.nullable(),
  verified_by: uuid.nullable(),
  verified_at: time.nullable(),
  notes: text.nullable(),
  created_by: uuid.nullable(),
  created_at: time,
  updated_at: time,
  /** The deadline that the last reminder on the case was about. */
  reminded_for: time.nullable(),
});
export const caseEvidencePreservationSchema = caseEvidencePreservationRow.extend({
  source_ref: outside,
  archive_ref: optionalOutside,
  notes: optionalOutside,
});
export type CaseEvidencePreservationRecord = z.output<typeof caseEvidencePreservationSchema>;
export function caseEvidencePreservationFromRow(input: unknown): CaseEvidencePreservationRecord {
  const row = caseEvidencePreservationRow.parse(input);
  return caseEvidencePreservationSchema.parse({
    ...row,
    source_ref: untrusted(row.source_ref),
    archive_ref: row.archive_ref === null ? null : untrusted(row.archive_ref),
    notes: row.notes === null ? null : untrusted(row.notes),
  });
}

const caseAssetHoldRow = z.object({
  id: uuid,
  case_id: uuid,
  cloud_resource_id: uuid.nullable(),
  resource_uid: text,
  resource_group: text.nullable(),
  hold_kind: z.enum(ASSET_HOLD_KINDS),
  reason: text,
  placed_by: uuid.nullable(),
  placed_at: time,
  expires_at: time.nullable(),
  released_by: uuid.nullable(),
  released_at: time.nullable(),
  release_reason: text.nullable(),
});
export const caseAssetHoldSchema = caseAssetHoldRow.extend({
  resource_uid: outside,
  resource_group: optionalOutside,
  reason: outside,
  release_reason: optionalOutside,
});
export type CaseAssetHoldRecord = z.output<typeof caseAssetHoldSchema>;
export function caseAssetHoldFromRow(input: unknown): CaseAssetHoldRecord {
  const row = caseAssetHoldRow.parse(input);
  return caseAssetHoldSchema.parse({
    ...row,
    resource_uid: untrusted(row.resource_uid),
    resource_group: row.resource_group === null ? null : untrusted(row.resource_group),
    reason: untrusted(row.reason),
    release_reason: row.release_reason === null ? null : untrusted(row.release_reason),
  });
}

const caseContainmentStepRow = z.object({
  id: uuid,
  case_id: uuid,
  step_order: z.int().min(1).max(500),
  phase: z.enum(CONTAINMENT_PHASES),
  title: text,
  target_ref: text.nullable(),
  credential_expires_at: time.nullable(),
  depends_on_step_id: uuid.nullable(),
  status: z.enum(CONTAINMENT_STEP_STATUSES),
  completed_by: uuid.nullable(),
  completed_at: time.nullable(),
  completion_note: text.nullable(),
  override_reason: text.nullable(),
  created_by: uuid.nullable(),
  created_at: time,
  updated_at: time,
});
export const caseContainmentStepSchema = caseContainmentStepRow.extend({
  title: outside,
  target_ref: optionalOutside,
  completion_note: optionalOutside,
  override_reason: optionalOutside,
});
export type CaseContainmentStepRecord = z.output<typeof caseContainmentStepSchema>;
export function caseContainmentStepFromRow(input: unknown): CaseContainmentStepRecord {
  const row = caseContainmentStepRow.parse(input);
  return caseContainmentStepSchema.parse({
    ...row,
    title: untrusted(row.title),
    target_ref: row.target_ref === null ? null : untrusted(row.target_ref),
    completion_note: row.completion_note === null ? null : untrusted(row.completion_note),
    override_reason: row.override_reason === null ? null : untrusted(row.override_reason),
  });
}

export const forensicsRecords = {
  case_evidence_preservations: {
    row: caseEvidencePreservationRow,
    schema: caseEvidencePreservationSchema,
    fromRow: caseEvidencePreservationFromRow,
    untrusted: ['source_ref', 'archive_ref', 'notes'] as const,
  },
  case_asset_holds: {
    row: caseAssetHoldRow,
    schema: caseAssetHoldSchema,
    fromRow: caseAssetHoldFromRow,
    untrusted: ['resource_uid', 'resource_group', 'reason', 'release_reason'] as const,
  },
  case_containment_steps: {
    row: caseContainmentStepRow,
    schema: caseContainmentStepSchema,
    fromRow: caseContainmentStepFromRow,
    untrusted: ['title', 'target_ref', 'completion_note', 'override_reason'] as const,
  },
} as const;
