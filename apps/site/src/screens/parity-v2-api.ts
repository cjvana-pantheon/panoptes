// Shared Zod schemas, defensive defaults, and capability contracts for Wave 2 Enterprise Parity UI.
// Typed directly against @panoptes/core/parity-v2, @panoptes/core/models, @panoptes/core/providers,
// @panoptes/core/parity, and @panoptes/core/intake.
import {
  ALERT_SINK_DELIVERY_STATUSES,
  ALERT_SINK_KINDS,
  ALERT_SINK_SUBJECT_KINDS,
  CLOUD_ENVIRONMENTS,
  CLOUD_EXPOSURES,
  CLOUD_POSTURE_PROVIDERS,
  CLOUD_RESOURCE_KINDS,
  CLOUD_SCAN_STATUSES,
  COMPLIANCE_EXPORT_FORMATS,
  COMPLIANCE_EXPORT_FRAMEWORKS,
  PENTEST_ENGAGEMENT_STATUSES,
  PENTEST_METHODOLOGIES,
  PENTEST_RETEST_STATUSES,
  PENTEST_VERIFICATION_MODES,
  POSTURE_CHECK_ENGINES,
  POSTURE_CHECK_STATUSES,
  PQC_ASSET_TYPES,
  PQC_PRIMITIVES,
  PQC_STATUSES,
  PQC_TLS_VERDICTS,
  SBOM_FORMATS,
  SBOM_GENERATORS,
  SCANNER_ENGINES,
  THREAT_MODEL_GENERATORS,
  THREAT_MODEL_SCOPES,
} from '@panoptes/core/parity-v2';
import {
  COMPLIANCE_FRAMEWORKS,
  CONTROL_DRILL_KINDS,
  CONTROL_DRILL_OUTCOMES,
  GATEWAY_ADDRESS_PROBLEMS,
  MODEL_KEY_DETAILS,
  MODEL_KEY_SOURCES,
  MODEL_PROVIDERS,
  SEVERITIES,
  type ComplianceFramework,
  type GatewayHostKind,
  type ModelProviderName,
  isInternalHostName,
} from '@panoptes/core';
import { INTAKE_FORMATS } from '@panoptes/core/intake';
import { z } from 'zod';
import type { ApiClient } from '../api.js';

const outside = z.object({ untrusted: z.literal(true), text: z.string() }).readonly();

export {
  ALERT_SINK_DELIVERY_STATUSES,
  ALERT_SINK_KINDS,
  ALERT_SINK_SUBJECT_KINDS,
  CLOUD_ENVIRONMENTS,
  CLOUD_EXPOSURES,
  CLOUD_POSTURE_PROVIDERS,
  CLOUD_RESOURCE_KINDS,
  CLOUD_SCAN_STATUSES,
  COMPLIANCE_EXPORT_FORMATS,
  COMPLIANCE_EXPORT_FRAMEWORKS,
  COMPLIANCE_FRAMEWORKS,
  CONTROL_DRILL_KINDS,
  CONTROL_DRILL_OUTCOMES,
  INTAKE_FORMATS,
  MODEL_KEY_SOURCES,
  MODEL_PROVIDERS,
  PENTEST_ENGAGEMENT_STATUSES,
  PENTEST_METHODOLOGIES,
  PENTEST_RETEST_STATUSES,
  PENTEST_VERIFICATION_MODES,
  POSTURE_CHECK_ENGINES,
  POSTURE_CHECK_STATUSES,
  PQC_ASSET_TYPES,
  PQC_PRIMITIVES,
  PQC_STATUSES,
  PQC_TLS_VERDICTS,
  SBOM_FORMATS,
  SBOM_GENERATORS,
  SCANNER_ENGINES,
  THREAT_MODEL_GENERATORS,
  THREAT_MODEL_SCOPES,
};

/**
 * Authoritative capability names aligned with PARITY_BLUEPRINT.md (`area.verb` format).
 * Centralized here so Stage 2 integration can adjust any verb in one place if needed.
 */
export const PARITY_V2_CAPABILITIES = {
  // Cloud / K8s / Host posture (Worker 2A)
  cloudSummaryGet: 'cloudposture.summary_get',
  cloudAccountsList: 'cloudposture.accounts_list',
  cloudAccountUpsert: 'cloudposture.account_upsert',
  cloudResourcesList: 'cloudposture.resources_list',
  cloudChecksList: 'cloudposture.checks_list',
  cloudScanRun: 'cloudposture.scan_run',

  // Scanner engines & SBOM/CBOM (Worker 2A)
  scannerEnginesStatus: 'scans.engines_status',
  sbomSnapshotsList: 'sbom.snapshots_list',
  sbomSnapshotGet: 'sbom.snapshot_get',
  sbomGenerateRun: 'sbom.generate_run',

  // PQC Crypto-Agility & TLS 1.3 probes (Worker 2A)
  pqcSummaryGet: 'pqc.summary_get',
  pqcInventoryList: 'pqc.inventory_list',
  pqcTlsProbesList: 'pqc.tls_probes_list',
  pqcScanRun: 'pqc.scan_run',

  // Multi-LLM & Alert Sinks (Worker 2B)
  modelsProvidersList: 'models.providers_list',
  modelsProviderSelect: 'models.provider_select',
  modelsProviderKeySet: 'models.provider_key_set',
  modelsProviderKeyClear: 'models.provider_key_clear',
  modelsProviderTest: 'models.provider_test',
  sinksList: 'sinks.list',
  sinksUpsert: 'sinks.upsert',
  sinksDelete: 'sinks.delete',
  sinksTest: 'sinks.test',
  sinksDeliveriesList: 'sinks.deliveries',

  // Compliance v2 (Worker 2C)
  complianceFrameworksList: 'compliance.frameworks_list',
  complianceScorecardGet: 'compliance.scorecard_get',
  complianceSlaList: 'compliance.sla_list',
  complianceSlaSet: 'compliance.sla_set',
  complianceEvidenceExport: 'compliance.evidence_export',
  complianceEvidenceList: 'compliance.evidence_list',
  controlsDrillsList: 'controls.drills_list',
  controlsDrillsRecord: 'controls.drills_record',

  // CTEM, MITRE ATT&CK, STRIDE & LLM/MCP guardrails (Worker 2C)
  ctemPrioritiesList: 'ctem.priorities_list',
  ctemRecompute: 'ctem.recompute',
  ctemCrownJewelsSummary: 'ctem.crown_jewels_summary',
  mitreCoverageGet: 'mitre.coverage_get',
  mitreCoverageRefresh: 'mitre.coverage_refresh',
  threatModelList: 'threatmodel.list',
  threatModelGet: 'threatmodel.get',
  threatModelGenerate: 'threatmodel.generate',
  guardrailsLlmMcpAudit: 'guardrails.llm_mcp_audit',

  // PTaaS Pentest & Retests (Worker 2C)
  ptaasEngagementsList: 'ptaas.engagements_list',
  ptaasEngagementCreate: 'ptaas.engagement_create',
  ptaasEngagementUpdate: 'ptaas.engagement_update',
  ptaasEngagementGet: 'ptaas.engagement_get',
  ptaasReportImport: 'ptaas.report_import',
  ptaasRetestRequest: 'ptaas.retest_request',
  ptaasRetestRecord: 'ptaas.retest_record',
  ptaasRetestsList: 'ptaas.retests_list',
  ptaasAttestationExport: 'ptaas.attestation_export',
} as const;

/** True when the server does not yet expose a Wave 2 capability (distinct from runtime failure). */
export function isCapabilityNotWired(errorCode: string | null): boolean {
  return errorCode === 'not_found';
}

/** Untrusted or plain string normalized to UntrustedText so screens always render safely via <Text>. */
export const safeOutside = z
  .union([outside, z.string().transform((text) => ({ untrusted: true as const, text }))])
  .readonly();
export const safeOutsideNullable = safeOutside.nullable();

// ---------------------------------------------------------------------------
// 1. Cloud / K8s / Host CIS Posture Schemas
// ---------------------------------------------------------------------------
export const cloudAccountItemSchema = z.object({
  id: z.string(),
  provider: z.enum(CLOUD_POSTURE_PROVIDERS),
  account_key: z.string(),
  display_name: safeOutside,
  environment: z.enum(CLOUD_ENVIRONMENTS),
  scope_config: safeOutside.optional(),
  enabled: z.boolean(),
  last_scanned_at: z.string().nullable(),
  last_status: z.enum(CLOUD_SCAN_STATUSES),
  updated_at: z.string().optional(),
});
export type CloudAccountItem = z.output<typeof cloudAccountItemSchema>;

export const cloudResourceItemSchema = z.object({
  id: z.string(),
  cloud_account_id: z.string(),
  provider: z.enum(CLOUD_POSTURE_PROVIDERS),
  resource_kind: z.enum(CLOUD_RESOURCE_KINDS),
  resource_uid: safeOutside,
  name: safeOutside,
  region: safeOutsideNullable.optional().default(null),
  exposure: z.enum(CLOUD_EXPOSURES),
  crown_jewel: z.boolean(),
  tags: safeOutside.optional(),
  posture_attrs: safeOutside.optional(),
  last_seen_at: z.string(),
});
export type CloudResourceItem = z.output<typeof cloudResourceItemSchema>;

export const postureCheckItemSchema = z.object({
  id: z.string(),
  cloud_account_id: z.string().nullable().optional().default(null),
  cloud_resource_id: z.string().nullable().optional().default(null),
  repo_id: z.string().nullable().optional().default(null),
  engine: z.enum(POSTURE_CHECK_ENGINES),
  check_id: z.string(),
  title: safeOutside,
  severity: z.enum(SEVERITIES),
  status: z.enum(POSTURE_CHECK_STATUSES),
  finding_id: z.string().nullable().optional().default(null),
  evidence: safeOutside.optional(),
  remediation: safeOutsideNullable.optional().default(null),
  checked_at: z.string(),
});
export type PostureCheckItem = z.output<typeof postureCheckItemSchema>;

export const cloudAccountsListSchema = z.object({
  items: z.array(cloudAccountItemSchema),
  as_of: z.string().optional(),
});

export const cloudResourcesListSchema = z.object({
  items: z.array(cloudResourceItemSchema),
  next_cursor: z.string().nullable().optional().default(null),
});

export const postureChecksListSchema = z.object({
  items: z.array(postureCheckItemSchema),
  next_cursor: z.string().nullable().optional().default(null),
});

export const launchedScanJobsSchema = z.object({
  jobs: z.array(
    z.object({
      id: z.string(),
      kind: z.string(),
      state: z.string(),
      deduplicated: z.boolean(),
    })
  ),
});

// ---------------------------------------------------------------------------
// 2. Scanner Engines & SBOM / CBOM Schemas
// ---------------------------------------------------------------------------
export const scannerEngineRecentFailureSchema = z.object({
  repo_name: z.string().nullable().optional().default(null),
  branch: z.string().nullable().optional().default(null),
  finished_at: z.string(),
  reason: z.string(),
});
export type ScannerEngineRecentFailure = z.output<typeof scannerEngineRecentFailureSchema>;

export const scannerEngineLastGoodRunSchema = z.object({
  finished_at: z.string(),
  job_id: z.string().nullable().optional().default(null),
  commit: z.string().nullable().optional().default(null),
  repo_name: z.string().nullable().optional().default(null),
  branch: z.string().nullable().optional().default(null),
});
export type ScannerEngineLastGoodRun = z.output<typeof scannerEngineLastGoodRunSchema>;

export const scannerEngineStatusItemSchema = z
  .object({
    engine: z.string(),
    label: z.string().optional(),
    version: z.string().nullable().optional(),
    pinned_version: z.string().nullable().optional(),
    license: z.string().nullable().optional().default(null),
    enabled: z.boolean().optional(),
    status: z
      .enum(['ok', 'partial', 'failing', 'not_run', 'pass', 'warn', 'fail'])
      .default('not_run'),
    coverage_status: z.enum(['complete', 'degraded', 'failed', 'not_run']).optional(),
    last_run_at: z.string().nullable().optional().default(null),
    last_success_at: z.string().nullable().optional().default(null),
    last_good_run: scannerEngineLastGoodRunSchema.nullable().optional().default(null),
    last_failure_at: z.string().nullable().optional().default(null),
    last_failure_reason: z.string().nullable().optional().default(null),
    partial_coverage: z.boolean().optional().default(false),
    last_job_state: z.string().nullable().optional().default(null),
    recent_failures: z.array(scannerEngineRecentFailureSchema).optional().default([]),
    job_kind: z.string().optional(),
    env_flag: z.string().optional(),
    note: z.string().nullable().optional().default(null),
  })
  .transform((raw) => {
    const normalizedStatus: 'ok' | 'partial' | 'failing' | 'not_run' =
      raw.status === 'pass'
        ? 'ok'
        : raw.status === 'warn'
          ? 'partial'
          : raw.status === 'fail'
            ? 'failing'
            : raw.status;
    const enabled = raw.enabled ?? normalizedStatus !== 'not_run';
    const coverageStatus: 'complete' | 'degraded' | 'failed' | 'not_run' =
      raw.coverage_status ??
      (normalizedStatus === 'ok'
        ? 'complete'
        : normalizedStatus === 'not_run'
          ? 'not_run'
          : normalizedStatus === 'failing'
            ? 'failed'
            : 'degraded');
    return {
      engine: raw.engine,
      ...(raw.label !== undefined ? { label: raw.label } : {}),
      version: raw.version ?? raw.pinned_version ?? null,
      license: raw.license ?? null,
      enabled,
      status: normalizedStatus,
      coverage_status: coverageStatus,
      last_run_at: raw.last_run_at ?? null,
      last_success_at: raw.last_success_at ?? raw.last_good_run?.finished_at ?? null,
      last_good_run: raw.last_good_run ?? null,
      last_failure_at: raw.last_failure_at ?? null,
      last_failure_reason: raw.last_failure_reason ?? null,
      partial_coverage:
        raw.partial_coverage || normalizedStatus === 'partial' || normalizedStatus === 'failing',
      last_job_state: raw.last_job_state ?? null,
      recent_failures: raw.recent_failures,
      ...(raw.env_flag !== undefined ? { env_flag: raw.env_flag } : {}),
      note: raw.note ?? null,
    };
  });
export type ScannerEngineStatusItem = z.output<typeof scannerEngineStatusItemSchema>;

export const scannerEnginesStatusSchema = z.object({
  as_of: z.string().optional(),
  engines: z.array(scannerEngineStatusItemSchema),
});

export const sbomSnapshotSummarySchema = z.object({
  id: z.string(),
  repo_id: z.string().nullable().optional().default(null),
  repo: z.string().nullable().optional().default(null),
  branch: z.string().nullable().optional().default(null),
  commit_sha: z.string().nullable().optional().default(null),
  image_ref: safeOutsideNullable.optional().default(null),
  format: z.enum(SBOM_FORMATS),
  generator: z.enum(SBOM_GENERATORS),
  generator_version: z.string(),
  digest_sha256: z.string(),
  component_count: z.int().min(0),
  license_summary: safeOutside.optional(),
  vuln_summary: safeOutside.optional(),
  created_at: z.string(),
});
export type SbomSnapshotSummary = z.output<typeof sbomSnapshotSummarySchema>;

export const sbomSnapshotDetailSchema = sbomSnapshotSummarySchema.extend({
  document: safeOutside,
});
export type SbomSnapshotDetail = z.output<typeof sbomSnapshotDetailSchema>;

export const sbomSnapshotsListSchema = z.object({
  items: z.array(sbomSnapshotSummarySchema),
  next_cursor: z.string().nullable().optional().default(null),
});

// ---------------------------------------------------------------------------
// 3. Post-Quantum Cryptography (PQC) Schemas
// ---------------------------------------------------------------------------
export const HNDL_URGENCY_TIERS = [
  'immediate_hndl',
  'urgent_migration',
  'plan_transition',
  'ephemeral_low_risk',
  'quantum_safe',
] as const;
export type HndlUrgencyTier = (typeof HNDL_URGENCY_TIERS)[number];

export const pqcAssetItemSchema = z.object({
  id: z.string(),
  repo_id: z.string().nullable().optional().default(null),
  repo: z.string().nullable().optional().default(null),
  branch: z.string().nullable().optional().default(null),
  source_path: safeOutside,
  line_number: z.int().nullable().optional().default(null),
  asset_type: z.enum(PQC_ASSET_TYPES),
  algorithm: safeOutside,
  key_size_bits: z.int().nullable().optional().default(null),
  primitive: z.enum(PQC_PRIMITIVES),
  pqc_status: z.enum(PQC_STATUSES),
  cnsa2_target: safeOutsideNullable.optional().default(null),
  rule_id: z.string().nullable().optional().default(null),
  finding_id: z.string().nullable().optional().default(null),
  hndl_urgency: z.enum(HNDL_URGENCY_TIERS).nullable().optional(),
  hndl_shelf_life_years: z.number().nullable().optional(),
  hndl_margin_years: z.number().nullable().optional(),
  observed_at: z.string(),
});
export type PqcAssetItem = z.output<typeof pqcAssetItemSchema>;

export const pqcTlsProbeItemSchema = z.object({
  id: z.string(),
  domain_id: z.string().nullable().optional().default(null),
  hostname: safeOutside,
  port: z.int(),
  tls_version: safeOutsideNullable.optional().default(null),
  cipher_suite: safeOutsideNullable.optional().default(null),
  key_exchange_group: safeOutsideNullable.optional().default(null),
  key_exchange_code: z.int().nullable().optional().default(null),
  pqc_hybrid_negotiated: z.boolean(),
  cert_sig_alg: safeOutsideNullable.optional().default(null),
  cert_key_alg: safeOutsideNullable.optional().default(null),
  cert_key_bits: z.int().nullable().optional().default(null),
  cnsa2_verdict: z.enum(PQC_TLS_VERDICTS),
  error: safeOutsideNullable.optional().default(null),
  probed_at: z.string(),
});
export type PqcTlsProbeItem = z.output<typeof pqcTlsProbeItemSchema>;

export const pqcInventoryListSchema = z.object({
  items: z.array(pqcAssetItemSchema),
  next_cursor: z.string().nullable().optional().default(null),
});

export const pqcTlsProbesListSchema = z.object({
  items: z.array(pqcTlsProbeItemSchema),
  next_cursor: z.string().nullable().optional().default(null),
});

export const pqcSummarySchema = z.object({
  total_assets: z.int(),
  by_status: z.object({
    quantum_safe: z.int(),
    hybrid_ready: z.int(),
    vulnerable_2030: z.int(),
    deprecated_now: z.int(),
  }),
  tls_endpoints_probed: z.int(),
});
export type PqcSummaryTotals = z.output<typeof pqcSummarySchema>;

const LIST_PAGE_ROWS = 200;
/** Most rows a screen reads from one list. */
export const MAX_LISTED_ROWS = 2_000;

/** Every page of a list, up to `MAX_LISTED_ROWS`, and the number of pages that were read. */
export async function loadAllPages<Row>(
  api: ApiClient,
  operation: string,
  schema: z.ZodType<{ items: Row[]; next_cursor: string | null }>
): Promise<{ items: Row[]; pages: number }> {
  const items: Row[] = [];
  let pages = 0;
  let cursor: string | null = null;
  do {
    const page: { items: Row[]; next_cursor: string | null } = await api.call(
      operation,
      { limit: LIST_PAGE_ROWS, ...(cursor === null ? {} : { cursor }) },
      schema
    );
    items.push(...page.items);
    pages += 1;
    cursor = page.next_cursor;
  } while (cursor !== null && items.length < MAX_LISTED_ROWS);
  return { items, pages };
}

// ---------------------------------------------------------------------------
// 4. Compliance v2 (7 Frameworks, SLAs, SHA-256 Evidence Export)
// ---------------------------------------------------------------------------
export const FRAMEWORK_LABELS: Record<ComplianceFramework, string> = {
  soc2: 'SOC 2',
  iso27001: 'ISO 27001',
  nist_csf_2: 'NIST CSF 2.0',
  cis: 'CIS',
  owasp_asvs: 'OWASP ASVS',
  owasp_llm: 'OWASP LLM',
  cnsa2_pqc: 'CNSA 2.0 PQC',
};

export const complianceSlaRuleItemSchema = z.object({
  id: z.string(),
  framework: z.enum(COMPLIANCE_FRAMEWORKS).nullable(),
  severity: z.enum(SEVERITIES),
  remediate_within_hours: z.int(),
  retest_within_hours: z.int(),
  escalate_at_pct: z.int(),
  updated_at: z.string().optional(),
});
export type ComplianceSlaRuleItem = z.output<typeof complianceSlaRuleItemSchema>;

export const complianceSlaListSchema = z.object({
  items: z.array(complianceSlaRuleItemSchema),
});

export const complianceClockPolicySchema = z.object({
  work_queue_deadline: z.object({
    source: z.literal('workflow_policy'),
    clock_start: z.string(),
    governs: z.string(),
    critical_days: z.int(),
    critical_hours: z.int(),
    high_days: z.int(),
    medium_days: z.int(),
    low_days: z.int(),
    week_window_days: z.int().optional().default(7),
  }),
  framework_remediation_sla: z.object({
    source: z.literal('compliance_sla_rules'),
    clock_start: z.string(),
    scope: z.string(),
    governs: z.string(),
    critical_hours: z.int(),
    high_hours: z.int(),
    medium_hours: z.int(),
    low_hours: z.int(),
    info_hours: z.int(),
    critical_retest_hours: z.int().optional().default(24),
    high_retest_hours: z.int().optional(),
    medium_retest_hours: z.int().optional(),
    low_retest_hours: z.int().optional(),
    info_retest_hours: z.int().optional(),
    escalate_at_pct: z.int().optional().default(80),
    critical_at_risk_after_hours: z.number().optional().default(57.6),
    high_at_risk_after_hours: z.number().optional(),
    medium_at_risk_after_hours: z.number().optional(),
    low_at_risk_after_hours: z.number().optional(),
    info_at_risk_after_hours: z.number().optional(),
  }),
  critical_at_risk_after_hours: z.number().optional().default(57.6),
  escalate_at_pct: z.int().optional().default(80),
  work_queue_week_window_days: z.int().optional().default(7),
  policy_divergence_warning: z.boolean().optional().default(false),
  policy_divergence_summary: z.string().nullable().optional().default(null),
  at_risk_vs_due_soon_note: z.string().optional().default(''),
  explanation: z.string(),
});
export type ComplianceClockPolicy = z.output<typeof complianceClockPolicySchema>;

export const complianceCoverageScopeSchema = z.object({
  mode: z.enum(['installation', 'service']),
  service_id: z.string().nullable(),
  service_name: safeOutsideNullable,
  workspace_count: z.int().optional().default(0),
  repositories: z.array(safeOutside).optional().default([]),
  evaluated_controls: z.int().optional().default(0),
  not_run_controls: z.int().optional().default(0),
  total_controls: z.int().optional().default(0),
  summary: z.string(),
});
export type ComplianceCoverageScope = z.output<typeof complianceCoverageScopeSchema>;

export const complianceLatestDrillSchema = z.object({
  id: z.string(),
  drill_kind: z.enum(CONTROL_DRILL_KINDS),
  title: safeOutside,
  outcome: z.enum(CONTROL_DRILL_OUTCOMES),
  owner_name: safeOutsideNullable.optional().default(null),
  performed_at: z.string(),
  reviewed_at: z.string().nullable().optional().default(null),
  next_due_at: z.string().nullable().optional().default(null),
  expires_at: z.string().nullable().optional().default(null),
  expired: z.boolean().optional().default(false),
});
export type ComplianceLatestDrill = z.output<typeof complianceLatestDrillSchema>;

export const controlDrillItemSchema = z.object({
  id: z.string(),
  framework: z.enum(COMPLIANCE_FRAMEWORKS),
  control_id: z.string(),
  service_id: z.string().nullable().optional().default(null),
  service_name: safeOutsideNullable.optional().default(null),
  drill_kind: z.enum(CONTROL_DRILL_KINDS),
  title: safeOutside,
  owner_name: safeOutsideNullable.optional().default(null),
  owner_active: z.boolean().optional().default(false),
  outcome: z.enum(CONTROL_DRILL_OUTCOMES),
  performed_at: z.string(),
  reviewed_at: z.string().nullable().optional().default(null),
  next_due_at: z.string().nullable().optional().default(null),
  expires_at: z.string().nullable().optional().default(null),
  expired: z.boolean().optional().default(false),
  expiring_soon: z.boolean().optional().default(false),
  evidence_ref: safeOutsideNullable.optional().default(null),
  notes: safeOutsideNullable.optional().default(null),
  recorded_by_name: safeOutside,
  created_at: z.string(),
});
export type ControlDrillItem = z.output<typeof controlDrillItemSchema>;

export const controlDrillsListSchema = z.object({
  items: z.array(controlDrillItemSchema),
  next_cursor: z.string().nullable().optional().default(null),
});

export const complianceScorecardControlSchema = z.object({
  control_id: z.string(),
  control_title: safeOutside,
  desk_control_id: z.string().nullable().optional().default(null),
  desk_approved_evidence: z.int().optional().default(0),
  evidence_owner: safeOutsideNullable.optional().default(null),
  last_reviewed_at: z.string().nullable().optional().default(null),
  earliest_expiry_at: z.string().nullable().optional().default(null),
  expiring_soon_count: z.int().optional().default(0),
  expired_evidence_count: z.int().optional().default(0),
  drill_count: z.int().optional().default(0),
  latest_drill: complianceLatestDrillSchema.nullable().optional().default(null),
  evidence_count: z.int().optional().default(0),
  rule_prefixes: z.array(z.string()).optional().default([]),
  open_findings: z.int().optional().default(0),
  accepted_risk_findings: z.int().optional().default(0),
  sla_breaches: z.int().optional().default(0),
  sla_at_risk: z.int().optional().default(0),
  empty_scope_warning: z.boolean().optional().default(false),
  scope_warnings: z.array(z.string()).optional().default([]),
  status: z.enum(['passing', 'failing', 'unverified', 'pass', 'fail', 'warn', 'not_run']),
});

export const complianceScorecardFrameworkSchema = z
  .object({
    framework: z.enum(COMPLIANCE_FRAMEWORKS),
    total_controls: z.int(),
    passing_controls: z.int().optional(),
    pass_controls: z.int().optional(),
    failing_controls: z.int().optional(),
    fail_controls: z.int().optional(),
    warn_controls: z.int().optional().default(0),
    unverified_controls: z.int().optional(),
    not_run_controls: z.int().optional(),
    open_findings: z.int(),
    sla_breaches: z.int().optional().default(0),
    sla_at_risk: z.int().optional().default(0),
    unique_evidence_count: z.int().optional().default(0),
    deduped_evidence_count: z.int().optional(),
    readiness_pct: z.number().nullable().optional().default(null),
    automated_coverage_pct: z.number().nullable().optional(),
    drills_recorded: z.int().optional().default(0),
    expiring_soon_evidence: z.int().optional().default(0),
    expired_evidence: z.int().optional().default(0),
    empty_scope_warning: z.boolean().optional().default(false),
    scope_warnings: z.array(z.string()).optional().default([]),
    controls: z.array(complianceScorecardControlSchema),
  })
  .transform((raw) => {
    const passing = raw.passing_controls ?? raw.pass_controls ?? 0;
    const failing = raw.failing_controls ?? raw.fail_controls ?? 0;
    const warned = raw.warn_controls ?? 0;
    const unverified = raw.unverified_controls ?? raw.not_run_controls ?? 0;
    const evaluated = passing + failing + warned;
    const coveragePct = evaluated === 0 ? null : (raw.automated_coverage_pct ?? raw.readiness_pct);
    const uniqueEvidence = raw.unique_evidence_count ?? raw.deduped_evidence_count ?? 0;
    return {
      framework: raw.framework,
      total_controls: raw.total_controls,
      passing_controls: passing,
      failing_controls: failing,
      warn_controls: warned,
      unverified_controls: unverified,
      open_findings: raw.open_findings,
      sla_breaches: raw.sla_breaches,
      sla_at_risk: raw.sla_at_risk,
      unique_evidence_count: uniqueEvidence,
      deduped_evidence_count: raw.deduped_evidence_count ?? uniqueEvidence,
      readiness_pct: coveragePct,
      automated_coverage_pct: coveragePct,
      drills_recorded: raw.drills_recorded,
      expiring_soon_evidence: raw.expiring_soon_evidence,
      expired_evidence: raw.expired_evidence,
      empty_scope_warning: raw.empty_scope_warning,
      scope_warnings: raw.scope_warnings,
      controls: raw.controls,
    };
  });
export type ComplianceScorecardFramework = z.output<typeof complianceScorecardFrameworkSchema>;

export const complianceScorecardSchema = z.object({
  as_of: z.string(),
  note: z.string().optional().default(''),
  not_audit_attestation_notice: z.string().optional().default(''),
  coverage_scope: complianceCoverageScopeSchema.optional(),
  clock_policy: complianceClockPolicySchema.optional(),
  empty_scope_warning: z.boolean().optional().default(false),
  scope_warnings: z.array(z.string()).optional().default([]),
  frameworks: z.array(complianceScorecardFrameworkSchema),
});

export const complianceEvidenceExportResultSchema = z
  .object({
    id: z.string().optional(),
    framework: z.enum(COMPLIANCE_EXPORT_FRAMEWORKS).optional(),
    format: z.enum(COMPLIANCE_EXPORT_FORMATS).optional(),
    filename: z.string().optional(),
    note: z.string().optional(),
    not_audit_attestation_notice: z.string().optional(),
    coverage_scope: complianceCoverageScopeSchema.optional(),
    export: z
      .object({
        id: z.string(),
        framework: z.enum(COMPLIANCE_EXPORT_FRAMEWORKS),
        format: z.enum(COMPLIANCE_EXPORT_FORMATS),
        created_at: z.string().optional(),
      })
      .optional(),
    digest_sha256: z.string(),
    content: safeOutside,
    created_at: z.string().optional(),
  })
  .transform((raw) => ({
    id: raw.id ?? raw.export?.id,
    framework: raw.framework ?? raw.export?.framework ?? ('all' as const),
    format: raw.format ?? raw.export?.format ?? ('markdown' as const),
    filename: raw.filename,
    note: raw.note,
    not_audit_attestation_notice: raw.not_audit_attestation_notice,
    coverage_scope: raw.coverage_scope,
    digest_sha256: raw.digest_sha256,
    content: raw.content,
    created_at: raw.created_at ?? raw.export?.created_at,
  }));

// ---------------------------------------------------------------------------
// 5. CTEM Blast-Radius, MITRE ATT&CK, STRIDE & OWASP LLM/MCP Guardrails
// ---------------------------------------------------------------------------
export const ctemPriorityItemSchema = z.object({
  finding_id: z.string(),
  title: safeOutside.optional(),
  severity: z.enum(SEVERITIES).optional(),
  asset_key: z.string().optional(),
  composite_score: z.number(),
  blast_radius_nodes: z.int(),
  reachable_crown_jewels: z.int(),
  crown_jewel_weight: z.number(),
  exposure_multiplier: z.number(),
  sla_due_at: z.string().nullable().optional().default(null),
  sla_breached: z.boolean(),
  computed_at: z.string(),
});
export type CtemPriorityItem = z.output<typeof ctemPriorityItemSchema>;

export const ctemPrioritiesListSchema = z.object({
  items: z.array(ctemPriorityItemSchema),
  as_of: z.string().optional(),
});

export const mitreTechniqueItemSchema = z.object({
  id: z.string(),
  name: z.string(),
  tactic: z.string(),
  tactic_id: z.string().optional(),
  status: z.enum(['covered', 'partial', 'blind_spot']),
  rules: z.array(z.string()).default([]),
  active_rules: z.array(z.string()).default([]),
  telemetry_sources: z.array(z.string()).default([]),
  recommendation: z.string().nullable().optional().default(null),
});
export type MitreTechniqueItem = z.output<typeof mitreTechniqueItemSchema>;

const backendMitreRuleSchema = z.object({
  key: z.string(),
  title: z.string().optional(),
  severity: z.string().optional(),
  installed: z.boolean().optional(),
  enabled: z.boolean().optional().default(false),
  last_run_at: z.string().nullable().optional(),
});

const backendMitreTechniqueSchema = z.object({
  id: z.string(),
  name: z.string(),
  tactics: z.array(z.string()).default([]),
  status: z.enum(['covered', 'partial', 'blind_spot']),
  active_rules: z.int().min(0).optional(),
  installed_rules: z.int().min(0).optional(),
  posture_signals: z.int().min(0).optional(),
  rules: z.array(backendMitreRuleSchema).default([]),
  recommendation: z.string().nullable().optional().default(null),
});

const backendMitrePayloadSchema = z.object({
  framework_version: z.string().default('enterprise-v16'),
  covered_techniques: z.int(),
  partial_techniques: z.int(),
  blind_spot_techniques: z.int(),
  tactics: z
    .array(z.object({ id: z.string(), name: z.string(), short_name: z.string().optional() }))
    .default([]),
  techniques: z.array(backendMitreTechniqueSchema).default([]),
});

const flatMitreCoverageSchema = z.object({
  id: z.string().optional(),
  framework_version: z.string().default('enterprise-v16'),
  covered_techniques: z.int(),
  partial_techniques: z.int(),
  blind_spot_techniques: z.int(),
  techniques: z.array(mitreTechniqueItemSchema).optional().default([]),
  matrix: safeOutside.optional(),
  created_at: z.string().nullable().optional().default(null),
});

const wrappedMitreCoverageSchema = z
  .object({
    stored: z.boolean().optional(),
    snapshot: z
      .object({
        id: z.string(),
        framework_version: z.string(),
        covered_techniques: z.int(),
        partial_techniques: z.int(),
        blind_spot_techniques: z.int(),
        matrix: safeOutside,
        created_at: z.string(),
      })
      .nullable()
      .optional(),
    coverage: backendMitrePayloadSchema,
  })
  .transform((raw) => {
    const tacticNames = new Map(raw.coverage.tactics.map((t) => [t.id, t.name]));
    const techniques: MitreTechniqueItem[] = raw.coverage.techniques.map((tech) => {
      const tacticId = tech.tactics[0];
      return {
        id: tech.id,
        name: tech.name,
        tactic: (tacticId ? tacticNames.get(tacticId) : undefined) ?? tacticId ?? 'General',
        ...(tacticId !== undefined ? { tactic_id: tacticId } : {}),
        status: tech.status,
        rules: tech.rules.map((r) => r.key),
        active_rules: tech.rules.filter((r) => r.enabled).map((r) => r.key),
        telemetry_sources: [],
        recommendation: tech.recommendation ?? null,
      };
    });
    return {
      ...(raw.snapshot?.id !== undefined ? { id: raw.snapshot.id } : {}),
      framework_version: raw.coverage.framework_version,
      covered_techniques: raw.coverage.covered_techniques,
      partial_techniques: raw.coverage.partial_techniques,
      blind_spot_techniques: raw.coverage.blind_spot_techniques,
      techniques,
      ...(raw.snapshot?.matrix !== undefined ? { matrix: raw.snapshot.matrix } : {}),
      created_at: raw.snapshot?.created_at ?? null,
    };
  });

export const mitreCoverageSchema = z.union([wrappedMitreCoverageSchema, flatMitreCoverageSchema]);
export type MitreCoverageView = z.output<typeof mitreCoverageSchema>;

export const threatModelSnapshotItemSchema = z.object({
  id: z.string(),
  scope_kind: z.enum(THREAT_MODEL_SCOPES),
  scope_key: z.string(),
  generator: z.enum(THREAT_MODEL_GENERATORS),
  model_call_id: z.string().nullable().optional().default(null),
  stride_matrix: safeOutside,
  tabletop_scenarios: safeOutside,
  llm_mcp_audit: safeOutside,
  evidence_hash: z.string(),
  created_at: z.string(),
});
export type ThreatModelSnapshotItem = z.output<typeof threatModelSnapshotItemSchema>;

export const threatModelListSchema = z.object({
  items: z.array(threatModelSnapshotItemSchema),
});

export const threatModelGenerateResultSchema = z.object({
  snapshot: threatModelSnapshotItemSchema,
});

export const llmGuardrailCheckSchema = z.object({
  id: z.string(),
  framework: z.enum(['owasp_llm', 'owasp_mcp']).optional().default('owasp_llm'),
  title: z.string(),
  status: z.enum(['pass', 'warn', 'fail', 'not_run']),
  evidence: safeOutsideNullable.optional().default(null),
  recommendation: z.string().nullable().optional().default(null),
});
export type LlmGuardrailCheck = z.output<typeof llmGuardrailCheckSchema>;

const backendGuardrailCheckSchema = z.object({
  check_id: z.string(),
  control_id: z.string(),
  title: z.string(),
  severity: z.enum(SEVERITIES).optional(),
  status: z.enum(['pass', 'warn', 'fail', 'not_run']),
  detail: z.string(),
  recommendation: z.string().nullable().optional().default(null),
});

const wrappedGuardrailAuditSchema = z
  .object({
    checks_recorded: z.int().optional(),
    findings_recorded: z.int().optional(),
    scorecard: z.object({
      audited_at: z.string(),
      checks: z.array(backendGuardrailCheckSchema),
    }),
  })
  .transform((raw) => ({
    as_of: raw.scorecard.audited_at,
    checks: raw.scorecard.checks.map((c): LlmGuardrailCheck => ({
      id: c.control_id,
      framework:
        c.check_id.startsWith('mcp_guard:') || c.control_id.startsWith('MCP')
          ? 'owasp_mcp'
          : 'owasp_llm',
      title: c.title,
      status: c.status,
      evidence: { untrusted: true as const, text: c.detail },
      recommendation: c.recommendation ?? null,
    })),
  }));

const flatGuardrailAuditSchema = z.object({
  as_of: z.string(),
  checks: z.array(llmGuardrailCheckSchema),
});

export const llmGuardrailAuditSchema = z.union([
  wrappedGuardrailAuditSchema,
  flatGuardrailAuditSchema,
]);

// ---------------------------------------------------------------------------
// 6. PTaaS Pentest Engagements, Report Intake & Proof-of-Fix Retests
// ---------------------------------------------------------------------------
export const pentestEngagementItemSchema = z.object({
  id: z.string(),
  title: safeOutside,
  vendor_or_team: safeOutside,
  methodology: z.enum(PENTEST_METHODOLOGIES),
  scope_summary: safeOutside,
  target_repos: z.array(safeOutside).default([]),
  target_domains: z.array(safeOutside).default([]),
  status: z.enum(PENTEST_ENGAGEMENT_STATUSES),
  started_at: z.string().nullable().optional().default(null),
  ended_at: z.string().nullable().optional().default(null),
  report_digest_sha256: z.string().nullable().optional().default(null),
  open_findings: z.int().optional().default(0),
  overdue_findings: z.int().optional().default(0),
  verified_findings: z.int().optional().default(0),
  created_at: z.string(),
  updated_at: z.string().optional(),
});
export type PentestEngagementItem = z.output<typeof pentestEngagementItemSchema>;

export const pentestEngagementsListSchema = z.object({
  items: z.array(pentestEngagementItemSchema),
  next_cursor: z.string().nullable().optional(),
});

export const pentestRetestItemSchema = z.object({
  id: z.string(),
  engagement_id: z.string().nullable().optional().default(null),
  finding_id: z.string(),
  finding_title: safeOutsideNullable.optional().default(null),
  finding_severity: z.enum(SEVERITIES).nullable().optional().default(null),
  sla_due_at: z.string().nullable().optional().default(null),
  sla_breached: z.boolean().optional().default(false),
  verification_mode: z.enum(PENTEST_VERIFICATION_MODES),
  scan_job_id: z.string().nullable().optional().default(null),
  status: z.enum(PENTEST_RETEST_STATUSES),
  evidence_summary: safeOutsideNullable.optional().default(null),
  evidence_digest_sha256: z.string().nullable().optional().default(null),
  requested_at: z.string(),
  completed_at: z.string().nullable().optional().default(null),
});
export type PentestRetestItem = z.output<typeof pentestRetestItemSchema>;

export const pentestRetestsListSchema = z.object({
  items: z.array(pentestRetestItemSchema),
});

export const ptaasEngagementDetailSchema = z.object({
  engagement: pentestEngagementItemSchema,
  metrics: z.object({
    total_findings: z.int(),
    open_findings: z.int(),
    fixed_findings: z.int(),
    accepted_risk_findings: z.int(),
    sla_breached: z.int(),
    sla_at_risk: z.int(),
    retests_total: z.int(),
    retests_verified_fixed: z.int(),
    retests_still_vulnerable: z.int(),
    retests_pending: z.int(),
  }),
  findings: z.array(
    z.object({
      id: z.string(),
      rule_id: z.string(),
      title: safeOutside,
      severity: z.enum(SEVERITIES),
      status: z.string(),
      asset_key: z.string(),
      sla_due_at: z.string(),
      sla_breached: z.boolean(),
      latest_retest_status: z.enum(PENTEST_RETEST_STATUSES).nullable(),
    })
  ),
  retests: z.array(pentestRetestItemSchema),
});

export const ptaasReportImportResultSchema = z.object({
  engagement: pentestEngagementItemSchema,
  intake_report_id: z.string(),
  format: z.enum(INTAKE_FORMATS),
  digest: z.string(),
  reused: z.boolean(),
  imported_count: z.int(),
  created_findings: z.int(),
  skipped: z.int(),
  duplicates: z.int(),
  finding_ids: z.array(z.string()),
});

export const ptaasRetestRequestResultSchema = z.object({
  retest: pentestRetestItemSchema,
  queued_scan_kind: z.string().nullable(),
});

export const ptaasRetestRecordResultSchema = z.object({
  retest: pentestRetestItemSchema,
  finding_status: z.string(),
});

export const ptaasAttestationExportSchema = z.object({
  engagement_id: z.string().optional(),
  format: z.enum(['markdown', 'json']),
  filename: z.string().optional(),
  digest_sha256: z.string(),
  note: z.string().optional(),
  content: safeOutside,
  generated_at: z.string().optional(),
});

// ---------------------------------------------------------------------------
// 7. Alert & Ticketing Sinks Schemas
// ---------------------------------------------------------------------------
export const alertSinkItemSchema = z
  .object({
    id: z.string(),
    kind: z.enum(ALERT_SINK_KINDS),
    name: safeOutside,
    enabled: z.boolean(),
    min_severity: z.enum(SEVERITIES),
    topics: z.array(z.string()).default([]),
    target_config: safeOutside.optional(),
    secret_configured: z.boolean().optional(),
    secret_present: z.boolean().optional(),
    secret_masked: z.string().nullable().optional().default(null),
    secret_updated_at: z.string().nullable().optional().default(null),
    last_delivery_at: z.string().nullable().optional().default(null),
    last_error: safeOutsideNullable.optional().default(null),
    updated_at: z.string().optional(),
  })
  .transform((raw) => ({
    ...raw,
    secret_configured: raw.secret_configured ?? raw.secret_present ?? false,
  }));
export type AlertSinkItem = z.output<typeof alertSinkItemSchema>;

export const alertSinksListSchema = z.object({
  as_of: z.string().optional(),
  ui_key_available: z.boolean().optional(),
  items: z.array(alertSinkItemSchema),
});

export const alertSinkUpsertResultSchema = z.object({
  sink: alertSinkItemSchema,
  secret_fingerprint: z.string().nullable(),
});

export const alertSinkTestResultSchema = z.object({
  delivery_id: z.string(),
  sink_id: z.string(),
  dedup_key: z.string(),
  status: z.literal('queued'),
});

export const alertSinkDeleteResultSchema = z.object({
  id: z.string(),
  deleted: z.boolean(),
  secret_cleared: z.boolean(),
});

// ---------------------------------------------------------------------------
// 7b. Multi-LLM Provider Management Schemas
// ---------------------------------------------------------------------------
export const modelsProviderSummarySchema = z.object({
  provider: z.enum(MODEL_PROVIDERS),
  display_name: z.string(),
  active: z.boolean(),
  requires_api_key: z.boolean(),
  key_present: z.boolean(),
  key_source: z.enum(MODEL_KEY_SOURCES),
  key_masked: z.string().nullable(),
  key_updated_at: z.string().nullable(),
  endpoint_url: safeOutsideNullable,
  zdr_enforced: z.boolean(),
  bound_endpoint_url: safeOutsideNullable.default(null),
  default_model: z.string().nullable(),
  default_model_stored: z.boolean().optional(),
  metadata: z
    .object({
      wire_protocol: z.enum(['openai', 'anthropic']).optional(),
      reasoning_effort: z.enum(['none', 'default', 'low', 'medium', 'high']).optional(),
      tags: z.array(z.string()).optional(),
      send_session_id: z.boolean().optional(),
    })
    .nullable()
    .optional()
    .default(null),
  environment: z
    .object({
      endpoint_url: safeOutsideNullable,
      endpoint_problem: z.enum(GATEWAY_ADDRESS_PROBLEMS).nullable().default(null),
      default_model: z.string().nullable(),
      default_model_invalid: z.boolean().default(false),
      wire_protocol: z.enum(['openai', 'anthropic']).nullable(),
      reasoning_effort: z.enum(['none', 'default', 'low', 'medium', 'high']).nullable(),
      allowed_hosts: z.array(z.string()),
      allow_private_network: z.boolean(),
      allow_insecure_private_http: z.boolean(),
      allow_remote_https: z.boolean(),
      broker: z.enum(['off', 'ready', 'invalid']),
    })
    .nullable()
    .default(null),
  external_key: z.boolean().default(false),
  last_check: z.string().nullable(),
  last_checked_at: z.string().nullable(),
  last_check_detail: z.enum(MODEL_KEY_DETAILS).nullable().default(null),
  check_requested_at: z.string().nullable().default(null),
});
export type ModelsProviderSummary = z.output<typeof modelsProviderSummarySchema>;

export const modelsProvidersListSchema = z.object({
  as_of: z.string(),
  revision: z.int(),
  enabled: z.boolean(),
  active_provider: z.enum(MODEL_PROVIDERS),
  ui_key_available: z.boolean(),
  providers: z.array(modelsProviderSummarySchema),
});

export const modelsProviderSelectResultSchema = z.object({
  revision: z.int(),
  active_provider: z.enum(MODEL_PROVIDERS),
  key_present: z.boolean(),
  changed_at: z.string(),
});

export const modelsProviderKeySetResultSchema = z.object({
  provider: z.enum(MODEL_PROVIDERS),
  key_source: z.enum(MODEL_KEY_SOURCES),
  key_present: z.boolean(),
  key_masked: z.string(),
  key_fingerprint: z.string(),
  endpoint_url: safeOutsideNullable,
  zdr_enforced: z.boolean(),
  default_model: z.string().nullable(),
  updated_at: z.string(),
});

export const modelsProviderKeyClearResultSchema = z.object({
  provider: z.enum(MODEL_PROVIDERS),
  cleared: z.boolean(),
  key_source: z.enum(MODEL_KEY_SOURCES),
  key_present: z.boolean(),
});

export const modelsProviderTestResultSchema = z.object({
  provider: z.enum(MODEL_PROVIDERS),
  ready: z.boolean(),
  key_source: z.enum(MODEL_KEY_SOURCES),
  zdr_enforced: z.boolean(),
  check: z.enum(['ok', 'key_missing', 'invalid_setting', 'decrypt_failed', 'not_tested']),
  detail: z.enum(MODEL_KEY_DETAILS).nullable().default(null),
  checked_at: z.string(),
});

export const modelsProviderModelsListSchema = z.object({
  provider: z.literal('litellm'),
  ok: z.boolean(),
  source: z.enum(['model_info', 'v1_models']).nullable(),
  error: z.string().nullable(),
  detail: z.enum(MODEL_KEY_DETAILS).nullable().default(null),
  ask_worker: z.boolean().default(false),
  models: z.array(
    z.object({
      id: safeOutside,
      canonical_id: z.string(),
      mode: safeOutsideNullable,
      provider: safeOutsideNullable,
      max_input_tokens: z.int().nullable(),
      max_output_tokens: z.int().nullable(),
      input_cost_micros_per_million: z.int().nullable(),
      output_cost_micros_per_million: z.int().nullable(),
      supports_reasoning: z.boolean().nullable(),
    })
  ),
  truncated: z.boolean(),
  skipped: z.int(),
  checked_by: z.enum(['api', 'worker']),
  checked_at: z.string(),
});

export const alertSinkDeliveryItemSchema = z.object({
  id: z.string(),
  sink_id: z.string(),
  subject_kind: z.enum(ALERT_SINK_SUBJECT_KINDS),
  dedup_key: safeOutside,
  status: z.enum(ALERT_SINK_DELIVERY_STATUSES),
  http_status: z.int().nullable().optional().default(null),
  external_ref: safeOutsideNullable.optional().default(null),
  attempts: z.int(),
  error_class: z.string().nullable().optional().default(null),
  delivered_at: z.string(),
});
export type AlertSinkDeliveryItem = z.output<typeof alertSinkDeliveryItemSchema>;

export const alertSinkDeliveriesListSchema = z.object({
  items: z.array(alertSinkDeliveryItemSchema),
});

// ---------------------------------------------------------------------------
// 8. Multi-LLM Provider Metadata & Key Validation Helpers
// ---------------------------------------------------------------------------
export interface LlmProviderMeta {
  id: ModelProviderName;
  name: string;
  keyLabel: string;
  keyPlaceholder: string;
  keyPattern: RegExp;
  keyHint: string;
  zdrNote: string;
  envFile: string;
  requiresKey: boolean;
  supportsCustomEndpoint: boolean;
  defaultEndpoint?: string;
  endpointLabel?: string;
  endpointHint?: string;
}

export const LLM_PROVIDER_META: Record<ModelProviderName, LlmProviderMeta> = {
  openrouter: {
    id: 'openrouter',
    name: 'OpenRouter',
    keyLabel: 'OpenRouter API key',
    keyPlaceholder: 'sk-or-v1-...',
    keyPattern: /^sk-or-v1-[!-~]{11,247}$/,
    keyHint:
      'Enter a valid OpenRouter key starting with sk-or-v1- (20 to 256 printable ASCII characters, no spaces).',
    zdrNote: 'Pinned profiles enforce ZDR headers (data_collection: deny, zdr: true).',
    envFile: 'PANOPTES_OPENROUTER_KEY_FILE',
    requiresKey: true,
    supportsCustomEndpoint: false,
  },
  anthropic: {
    id: 'anthropic',
    name: 'Anthropic',
    keyLabel: 'Anthropic API key',
    keyPlaceholder: 'sk-ant-...',
    keyPattern: /^sk-ant-[A-Za-z0-9_-]{20,240}$/,
    keyHint: 'Enter a valid Anthropic API key starting with sk-ant- (no spaces).',
    zdrNote: 'Direct HTTPS to api.anthropic.com with explicit zero-training API posture.',
    envFile: 'PANOPTES_ANTHROPIC_KEY_FILE',
    requiresKey: true,
    supportsCustomEndpoint: false,
  },
  openai: {
    id: 'openai',
    name: 'OpenAI',
    keyLabel: 'OpenAI API key',
    keyPlaceholder: 'sk-proj-...',
    keyPattern: /^sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,240}$/,
    keyHint: 'Enter a valid OpenAI API key starting with sk- (no spaces).',
    zdrNote: 'Sends store: false on every request so payloads are not stored by OpenAI.',
    envFile: 'PANOPTES_OPENAI_KEY_FILE',
    requiresKey: true,
    supportsCustomEndpoint: false,
  },
  gemini: {
    id: 'gemini',
    name: 'Google Gemini',
    keyLabel: 'Google Gemini API key',
    keyPlaceholder: 'AIza...',
    keyPattern: /^AIza[0-9A-Za-z_-]{30,60}$/,
    keyHint: 'Enter a valid Google Gemini API key starting with AIza (no spaces).',
    zdrNote: 'Direct HTTPS to generativelanguage.googleapis.com with structured JSON output.',
    envFile: 'PANOPTES_GEMINI_KEY_FILE',
    requiresKey: true,
    supportsCustomEndpoint: false,
  },
  ollama: {
    id: 'ollama',
    name: 'Ollama (local)',
    keyLabel: 'Ollama bearer token (optional)',
    keyPlaceholder: 'Optional local gateway token',
    keyPattern: /^[!-~]{8,256}$/,
    keyHint: 'Optional bearer token (8 to 256 printable ASCII characters, no spaces).',
    zdrNote: 'Runs locally on loopback or allowlisted LAN with $0.00 spend and zero cloud egress.',
    envFile: 'PANOPTES_OLLAMA_BASE_URL',
    requiresKey: false,
    supportsCustomEndpoint: true,
    defaultEndpoint: 'http://127.0.0.1:11434',
    endpointLabel: 'Ollama endpoint URL',
    endpointHint:
      'Default http://127.0.0.1:11434 (loopback or private LAN only; HTTPS required elsewhere).',
  },
  llamacpp: {
    id: 'llamacpp',
    name: 'llama.cpp (local)',
    keyLabel: 'llama.cpp API key (optional)',
    keyPlaceholder: 'Optional llama-server --api-key token',
    keyPattern: /^[!-~]{8,256}$/,
    keyHint:
      'Optional bearer token for llama-server --api-key (8 to 256 printable ASCII characters, no spaces).',
    zdrNote:
      'Runs locally via llama-server with json_schema structured output, $0.00 spend, and zero cloud egress.',
    envFile: 'PANOPTES_LLAMACPP_BASE_URL',
    requiresKey: false,
    supportsCustomEndpoint: true,
    defaultEndpoint: 'http://127.0.0.1:8080',
    endpointLabel: 'llama.cpp endpoint URL',
    endpointHint:
      'Default http://127.0.0.1:8080 (loopback or private LAN only; HTTPS required elsewhere).',
  },
  litellm: {
    id: 'litellm',
    name: 'LiteLLM (AI Gateway)',
    keyLabel: 'LiteLLM virtual key',
    keyPlaceholder: 'sk-...',
    keyPattern: /^[!-~]{8,512}$/,
    keyHint:
      'Enter a LiteLLM virtual key of 8 to 512 printable ASCII characters without spaces. A longer token goes in a key file on the server.',
    zdrNote:
      'ZDR cannot be forced over the wire on a proxy; attest gateway store_prompts_in_spend_logs=false and ZDR upstreams before enabling.',
    envFile: 'PANOPTES_LITELLM_KEY_FILE',
    requiresKey: true,
    supportsCustomEndpoint: true,
    endpointLabel: 'LiteLLM gateway URL',
    endpointHint:
      'HTTPS URL, with a path such as /proxy/v1 if the gateway has one. Leave it empty to use the address from the server environment.',
  },
};

function validateLocalModelEndpoint(
  raw: string,
  defaultUrl: string,
  providerLabel: string
): { ok: true; url: string } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) return { ok: true, url: defaultUrl };
  if (trimmed.length > 500 || trimmed.includes('\0') || trimmed.includes('#')) {
    return {
      ok: false,
      error: 'Enter a clean base URL under 500 characters without URL fragments.',
    };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: `Enter a valid URL such as ${defaultUrl}.` };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Use http:// for local loopback or https:// for remote endpoints.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Do not place credentials inside the endpoint URL.' };
  }
  if (parsed.search !== '' || parsed.hash !== '') {
    return {
      ok: false,
      error: `Do not include query strings or fragments in the ${providerLabel} endpoint.`,
    };
  }
  if (!['/', '/v1', '/v1/'].includes(parsed.pathname)) {
    return {
      ok: false,
      error: `Use the ${providerLabel} root URL or /v1 path only (for example ${defaultUrl}).`,
    };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    host === '' ||
    /^0\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^fe80:/i.test(host) ||
    /^fd00:ec2:/i.test(host) ||
    /^::ffff:169\.254\./i.test(host)
  ) {
    return {
      ok: false,
      error: 'Link-local, unspecified, and cloud metadata addresses are blocked.',
    };
  }
  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  if (
    parsed.protocol === 'http:' &&
    !isLoopback &&
    !/^10\.|^192\.168\.|^172\.(1[6-9]|2\d|3[01])\./.test(host)
  ) {
    return {
      ok: false,
      error:
        'Plain HTTP is allowed only for loopback (127.0.0.1) or private LAN hosts. Use HTTPS elsewhere.',
    };
  }
  return { ok: true, url: parsed.origin };
}

/** Validates a custom Ollama endpoint URL before submitting to the server. */
export function validateOllamaEndpoint(
  raw: string
): { ok: true; url: string } | { ok: false; error: string } {
  return validateLocalModelEndpoint(raw, 'http://127.0.0.1:11434', 'Ollama');
}

/** Validates a custom llama.cpp (`llama-server`) endpoint URL before submitting to the server. */
export function validateLlamaCppEndpoint(
  raw: string
): { ok: true; url: string } | { ok: false; error: string } {
  return validateLocalModelEndpoint(raw, 'http://127.0.0.1:8080', 'llama.cpp');
}

/** What kind of host an address names, judged by its spelling as the server first does. */
export function gatewayHostKind(host: string): GatewayHostKind {
  if (
    host === '' ||
    host === 'metadata.google.internal' ||
    /^0\./.test(host) ||
    /^169\.254\./.test(host) ||
    /^fe80:/i.test(host) ||
    /^fd00:ec2:/i.test(host) ||
    /^::ffff:169\.254\./i.test(host)
  ) {
    return 'blocked';
  }
  if (host === '127.0.0.1' || host === 'localhost' || host === '::1') return 'loopback';
  if (/^\d+(?:\.\d+){3}$/.test(host)) {
    return /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2[0-9]|3[0-1])\.)/.test(host) ? 'private' : 'public';
  }
  if (host.includes(':')) return /^f[cd][0-9a-f]{2}:/i.test(host) ? 'private' : 'public';
  return isInternalHostName(host) ? 'private' : 'public';
}

/** Validates a LiteLLM AI gateway URL (supporting clean subpaths) before submitting to the server. */
export function validateLiteLlmEndpoint(
  raw: string
): { ok: true; url: string } | { ok: false; error: string } {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { ok: false, error: 'Enter a LiteLLM gateway URL such as https://gateway.example.com.' };
  }
  if (
    trimmed.length > 500 ||
    trimmed.includes('\0') ||
    trimmed.includes('#') ||
    trimmed.includes('\\') ||
    /(?:^|\/)\.\.(?:\/|$)/.test(trimmed) ||
    /%2f|%5c|%00/i.test(trimmed)
  ) {
    return {
      ok: false,
      error: 'Enter a clean gateway URL under 500 characters without fragments or path traversal.',
    };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'Enter a valid gateway URL such as https://gateway.example.com.' };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: 'Use https:// for remote gateways or http:// on local loopback.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: 'Do not place credentials inside the gateway URL.' };
  }
  if (parsed.search !== '' || parsed.hash !== '') {
    return { ok: false, error: 'Do not include query strings or fragments in the gateway URL.' };
  }
  if (
    parsed.pathname !== '/' &&
    (parsed.pathname.includes('//') || !/^\/[A-Za-z0-9._/-]{0,160}$/.test(parsed.pathname))
  ) {
    return { ok: false, error: 'Gateway subpath may contain only clean ASCII path segments.' };
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const kind = gatewayHostKind(host);
  if (kind === 'blocked') {
    return {
      ok: false,
      error: 'Link-local, unspecified, and cloud metadata addresses are blocked.',
    };
  }
  if (parsed.protocol === 'http:' && kind === 'public') {
    return {
      ok: false,
      error:
        'Use https:// for public LiteLLM gateways (http:// is allowed only on loopback or private hosts when enabled on the server).',
    };
  }
  let cleanPath = parsed.pathname.replace(/\/+$/, '');
  if (cleanPath === '/v1') cleanPath = '';
  else if (cleanPath.endsWith('/v1')) cleanPath = cleanPath.slice(0, -3);
  return { ok: true, url: `${parsed.origin}${cleanPath}` };
}

/** Computes a lowercase hex SHA-256 digest via SubtleCrypto (with safe deterministic fallback). */
export async function sha256Hex(content: string): Promise<string> {
  const bytes = new TextEncoder().encode(content);
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const hash = await crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, '0')).join('');
  }
  // Fallback only for environments lacking SubtleCrypto (never used for security proofs).
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (const byte of bytes) {
    h1 = Math.imul(h1 ^ byte, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ byte, 0x85ebca6b) >>> 0;
  }
  return (h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0')).repeat(4);
}
