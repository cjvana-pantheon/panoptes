// Wave 2 Enterprise Defensive Parity contracts: cloud/K8s/host posture,
// SBOM/CBOM snapshots, post-quantum cryptography inventory and TLS probes,
// compliance SLAs and evidence exports, PTaaS engagements and proof-of-fix
// retests, CTEM blast-radius scores, defensive STRIDE threat models, MITRE
// ATT&CK coverage matrices, and multi-channel alert/ticketing sinks.
import { z } from 'zod';
import { SEVERITIES } from './enums.js';
import { COMPLIANCE_FRAMEWORKS } from './parity.js';
import { PROVIDER_ERRORS } from './providers.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const SCANNER_ENGINES = [
  'opengrep',
  'gitleaks',
  'kingfisher',
  'trivy',
  'syft',
  'osv',
  'zizmor',
  'actionlint',
  'nuclei_passive',
  'pqc',
  'cloud_posture',
  'k8s_posture',
  'host_posture',
] as const;
export type ScannerEngine = (typeof SCANNER_ENGINES)[number];

export const CLOUD_POSTURE_PROVIDERS = ['aws', 'gcp', 'azure', 'kubernetes', 'ssh_host'] as const;
export type CloudPostureProvider = (typeof CLOUD_POSTURE_PROVIDERS)[number];

export const CLOUD_ENVIRONMENTS = [
  'production',
  'staging',
  'development',
  'shared',
  'sandbox',
] as const;
export type CloudEnvironment = (typeof CLOUD_ENVIRONMENTS)[number];

export const CLOUD_SCAN_STATUSES = ['ok', 'partial', 'error', 'not_run'] as const;
export type CloudScanStatus = (typeof CLOUD_SCAN_STATUSES)[number];

/**
 * How one part of a collection went. `partial` read some of it. `disabled` means the project has
 * that API turned off, so there was nothing to read.
 */
export const COLLECTION_SECTION_STATUSES = ['ok', 'partial', 'error', 'disabled'] as const;
export type CollectionSectionStatus = (typeof COLLECTION_SECTION_STATUSES)[number];

export const CLOUD_RESOURCE_KINDS = [
  'vm_instance',
  'storage_bucket',
  'iam_role',
  'iam_user',
  'iam_policy',
  'security_group',
  'database_instance',
  'k8s_cluster',
  'k8s_namespace',
  'k8s_workload',
  'k8s_rbac',
  'host_os',
  'docker_daemon',
  'gke_node_pool',
  'artifact_repository',
  'cloud_run_service',
] as const;
export type CloudResourceKind = (typeof CLOUD_RESOURCE_KINDS)[number];

export const CLOUD_EXPOSURES = ['public', 'authenticated', 'private', 'unknown'] as const;
export type CloudExposure = (typeof CLOUD_EXPOSURES)[number];

export const POSTURE_CHECK_ENGINES = [
  'cspm',
  'kspm',
  'host_cis',
  'trivy_config',
  'owasp_llm_mcp',
] as const;
export type PostureCheckEngine = (typeof POSTURE_CHECK_ENGINES)[number];

export const POSTURE_CHECK_STATUSES = ['pass', 'fail', 'warn', 'error', 'skipped'] as const;
export type PostureCheckStatus = (typeof POSTURE_CHECK_STATUSES)[number];

export const SBOM_FORMATS = ['cyclonedx_1_7', 'spdx_2_3', 'cbom_cyclonedx_1_7'] as const;
export type SbomFormat = (typeof SBOM_FORMATS)[number];

export const SBOM_GENERATORS = ['syft', 'panoptes_inventory', 'panoptes_pqc'] as const;
export type SbomGenerator = (typeof SBOM_GENERATORS)[number];

export const PQC_ASSET_TYPES = [
  'algorithm',
  'certificate',
  'key',
  'protocol',
  'jwt',
  'library',
] as const;
export type PqcAssetType = (typeof PQC_ASSET_TYPES)[number];

export const PQC_PRIMITIVES = [
  'kem',
  'signature',
  'symmetric',
  'hash',
  'kdf',
  'tls',
  'unknown',
] as const;
export type PqcPrimitive = (typeof PQC_PRIMITIVES)[number];

export const PQC_STATUSES = [
  'quantum_safe',
  'hybrid_ready',
  'vulnerable_2030',
  'deprecated_now',
] as const;
export type PqcStatus = (typeof PQC_STATUSES)[number];

/** Scoring bucket separating active traffic encryption, TLS compatibility floors, and non-traffic primitives. */
export const PQC_SCORING_CATEGORIES = [
  'traffic_encryption',
  'tls_compatibility_floor',
  'non_traffic_primitives',
] as const;
export type PqcScoringCategory = (typeof PQC_SCORING_CATEGORIES)[number];

/**
 * Classifies a PQC cryptographic asset into its transparent CNSA 2.0 scoring category so
 * compatibility floor configs (`pqc:tls_1_2_min_floor`) and non-traffic primitives (hashes,
 * signatures, symmetric ciphers) are reported distinctly from active traffic encryption.
 */
export function classifyPqcScoringCategory(input: {
  ruleId?: string | null;
  primitive?: string | null;
  assetType?: string | null;
}): PqcScoringCategory {
  if (input.ruleId === 'pqc:tls_1_2_min_floor') {
    return 'tls_compatibility_floor';
  }
  if (input.primitive === 'tls' || input.primitive === 'kem' || input.assetType === 'protocol') {
    return 'traffic_encryption';
  }
  return 'non_traffic_primitives';
}

export const PQC_TLS_VERDICTS = [
  'compliant',
  'hybrid_ready',
  'classical_only',
  'legacy_insecure',
  'error',
] as const;
export type PqcTlsVerdict = (typeof PQC_TLS_VERDICTS)[number];

export const COMPLIANCE_EXPORT_FRAMEWORKS = [...COMPLIANCE_FRAMEWORKS, 'all'] as const;
export type ComplianceExportFramework = (typeof COMPLIANCE_EXPORT_FRAMEWORKS)[number];

export const COMPLIANCE_EXPORT_FORMATS = ['json', 'csv', 'markdown', 'oscal_summary'] as const;
export type ComplianceExportFormat = (typeof COMPLIANCE_EXPORT_FORMATS)[number];

export const PENTEST_METHODOLOGIES = [
  'white_box',
  'gray_box',
  'black_box',
  'architecture_review',
  'cloud_audit',
  'llm_red_team_report',
] as const;
export type PentestMethodology = (typeof PENTEST_METHODOLOGIES)[number];

export const PENTEST_ENGAGEMENT_STATUSES = [
  'planned',
  'in_progress',
  'remediation',
  'retesting',
  'closed',
] as const;
export type PentestEngagementStatus = (typeof PENTEST_ENGAGEMENT_STATUSES)[number];

export const PENTEST_VERIFICATION_MODES = [
  'static_scan',
  'passive_probe',
  'posture_check',
  'manual_attestation',
] as const;
export type PentestVerificationMode = (typeof PENTEST_VERIFICATION_MODES)[number];

export const PENTEST_RETEST_STATUSES = [
  'requested',
  'running',
  'verified_fixed',
  'still_vulnerable',
  'inconclusive',
] as const;
export type PentestRetestStatus = (typeof PENTEST_RETEST_STATUSES)[number];

export const THREAT_MODEL_SCOPES = ['workspace', 'repo', 'service', 'cloud_account'] as const;
export type ThreatModelScope = (typeof THREAT_MODEL_SCOPES)[number];

export const THREAT_MODEL_GENERATORS = ['deterministic', 'deterministic_plus_llm'] as const;
export type ThreatModelGenerator = (typeof THREAT_MODEL_GENERATORS)[number];

export const ALERT_SINK_KINDS = [
  'discord',
  'slack',
  'pagerduty',
  'linear',
  'jira',
  'webhook',
] as const;
export type AlertSinkKind = (typeof ALERT_SINK_KINDS)[number];

export const ALERT_SINK_SUBJECT_KINDS = [
  'finding',
  'alert',
  'case',
  'notice',
  'test',
  'autoupdate',
] as const;
export type AlertSinkSubjectKind = (typeof ALERT_SINK_SUBJECT_KINDS)[number];

export const ALERT_SINK_DELIVERY_STATUSES = [
  'queued',
  'sent',
  'failed',
  'rate_limited',
  'skipped',
] as const;
export type AlertSinkDeliveryStatus = (typeof ALERT_SINK_DELIVERY_STATUSES)[number];

const uuid = z.guid();
const time = z.date();
const text = z.string();
const sha256 = text.regex(/^[0-9a-f]{64}$/);
const jsonObject = z.record(text, z.unknown());
const jsonArray = z.array(z.unknown());
const bytes = z.instanceof(Uint8Array);
const numericRowValue = z.union([text.regex(/^\d+(?:\.\d+)?$/), z.number().finite()]);
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

function mark(value: string | null) {
  return value === null ? null : untrusted(value);
}

// ---------------------------------------------------------------------------
// 1. Cloud / Instance / Host & Kubernetes Posture
// ---------------------------------------------------------------------------
export const collectionSectionSchema = z.object({
  status: z.enum(COLLECTION_SECTION_STATUSES),
  /** Why the section is partial or failed. The upstream message is never kept. */
  error: z.enum(PROVIDER_ERRORS).nullable(),
  /** How many items were read, even when the section is partial. */
  items: z.int().min(0),
});
export type CollectionSection = Readonly<z.output<typeof collectionSectionSchema>>;

export const cloudAccountRow = z.object({
  id: uuid,
  provider: z.enum(CLOUD_POSTURE_PROVIDERS),
  account_key: text,
  display_name: text,
  environment: z.enum(CLOUD_ENVIRONMENTS),
  scope_config: jsonObject,
  ingest_token_ids: z.array(uuid),
  exclude_path_globs: z.array(text),
  collection_sections: z.record(text.regex(/^[a-z_]{1,40}$/), collectionSectionSchema),
  collected_labels: jsonObject,
  resources_snapshot_id: uuid.nullable(),
  resources_snapshot_at: time.nullable(),
  bindings_snapshot_id: uuid.nullable(),
  bindings_snapshot_at: time.nullable(),
  enabled: z.boolean(),
  last_scanned_at: time.nullable(),
  last_status: z.enum(CLOUD_SCAN_STATUSES),
  created_by: uuid.nullable(),
  created_at: time,
  updated_at: time,
});
export const cloudAccountSchema = cloudAccountRow.extend({
  display_name: outside,
  scope_config: outside,
  collected_labels: outside,
});
export type CloudAccount = z.output<typeof cloudAccountSchema>;
export function cloudAccountFromRow(this: void, input: unknown): CloudAccount {
  const row = cloudAccountRow.parse(input);
  return {
    ...row,
    display_name: untrusted(row.display_name),
    scope_config: untrustedJson(row.scope_config),
    collected_labels: untrustedJson(row.collected_labels),
  };
}

export const cloudResourceRow = z.object({
  id: uuid,
  cloud_account_id: uuid,
  asset_id: uuid.nullable(),
  provider: z.enum(CLOUD_POSTURE_PROVIDERS),
  resource_kind: z.enum(CLOUD_RESOURCE_KINDS),
  resource_uid: text,
  name: text,
  region: text.nullable(),
  exposure: z.enum(CLOUD_EXPOSURES),
  crown_jewel: z.boolean(),
  tags: jsonObject,
  posture_attrs: jsonObject,
  first_seen_at: time,
  last_seen_at: time,
});
export const cloudResourceSchema = cloudResourceRow.extend({
  resource_uid: outside,
  name: outside,
  region: optionalOutside,
  tags: outside,
  posture_attrs: outside,
});
export type CloudResource = z.output<typeof cloudResourceSchema>;
export type CloudPostureResource = CloudResource;
export function cloudResourceFromRow(this: void, input: unknown): CloudResource {
  const row = cloudResourceRow.parse(input);
  return {
    ...row,
    resource_uid: untrusted(row.resource_uid),
    name: untrusted(row.name),
    region: mark(row.region),
    tags: untrustedJson(row.tags),
    posture_attrs: untrustedJson(row.posture_attrs),
  };
}

export const postureCheckRow = z.object({
  id: uuid,
  cloud_account_id: uuid.nullable(),
  cloud_resource_id: uuid.nullable(),
  repo_id: uuid.nullable(),
  engine: z.enum(POSTURE_CHECK_ENGINES),
  check_id: text,
  title: text,
  severity: z.enum(SEVERITIES),
  status: z.enum(POSTURE_CHECK_STATUSES),
  finding_id: uuid.nullable(),
  evidence: jsonObject,
  checked_at: time,
});
export const postureCheckSchema = postureCheckRow.extend({
  title: outside,
  evidence: outside,
});
export type PostureCheck = z.output<typeof postureCheckSchema>;
export function postureCheckFromRow(this: void, input: unknown): PostureCheck {
  const row = postureCheckRow.parse(input);
  return {
    ...row,
    title: untrusted(row.title),
    evidence: untrustedJson(row.evidence),
  };
}

// ---------------------------------------------------------------------------
// 2. SBOM & CBOM Snapshots
// ---------------------------------------------------------------------------
export const sbomSnapshotRow = z.object({
  id: uuid,
  repo_id: uuid.nullable(),
  branch: text.nullable(),
  commit_sha: text.nullable(),
  image_ref: text.nullable(),
  format: z.enum(SBOM_FORMATS),
  generator: z.enum(SBOM_GENERATORS),
  generator_version: text,
  digest_sha256: sha256,
  component_count: z.int().min(0),
  license_summary: jsonObject,
  vuln_summary: jsonObject,
  document: jsonObject,
  created_at: time,
});
export const sbomSnapshotSchema = sbomSnapshotRow.extend({
  image_ref: optionalOutside,
  license_summary: outside,
  vuln_summary: outside,
  document: outside,
});
export type SbomSnapshot = z.output<typeof sbomSnapshotSchema>;
export function sbomSnapshotFromRow(this: void, input: unknown): SbomSnapshot {
  const row = sbomSnapshotRow.parse(input);
  return {
    ...row,
    image_ref: mark(row.image_ref),
    license_summary: untrustedJson(row.license_summary),
    vuln_summary: untrustedJson(row.vuln_summary),
    document: untrustedJson(row.document),
  };
}

// ---------------------------------------------------------------------------
// 3. Post-Quantum Cryptography (PQC) Crypto-Agility & Live TLS Probes
// ---------------------------------------------------------------------------
export const pqcCryptoAssetRow = z.object({
  id: uuid,
  repo_id: uuid.nullable(),
  branch: text.nullable(),
  source_path: text,
  line_number: z.int().min(1).nullable(),
  asset_type: z.enum(PQC_ASSET_TYPES),
  algorithm: text,
  key_size_bits: z.int().min(1).max(65536).nullable(),
  primitive: z.enum(PQC_PRIMITIVES),
  pqc_status: z.enum(PQC_STATUSES),
  cnsa2_target: text.nullable(),
  rule_id: text.nullable(),
  finding_id: uuid.nullable(),
  observed_at: time,
});
export const pqcCryptoAssetSchema = pqcCryptoAssetRow.extend({
  source_path: outside,
  algorithm: outside,
  cnsa2_target: optionalOutside,
});
export type PqcCryptoAsset = z.output<typeof pqcCryptoAssetSchema>;
export type PqcAssetFinding = PqcCryptoAsset;
export function pqcCryptoAssetFromRow(this: void, input: unknown): PqcCryptoAsset {
  const row = pqcCryptoAssetRow.parse(input);
  return {
    ...row,
    source_path: untrusted(row.source_path),
    algorithm: untrusted(row.algorithm),
    cnsa2_target: mark(row.cnsa2_target),
  };
}

export const pqcTlsProbeRow = z.object({
  id: uuid,
  domain_id: uuid.nullable(),
  hostname: text,
  port: z.int().min(1).max(65535),
  tls_version: text.nullable(),
  cipher_suite: text.nullable(),
  key_exchange_group: text.nullable(),
  key_exchange_code: z.int().min(0).max(65535).nullable(),
  pqc_hybrid_negotiated: z.boolean(),
  cert_sig_alg: text.nullable(),
  cert_key_alg: text.nullable(),
  cert_key_bits: z.int().min(0).nullable(),
  cnsa2_verdict: z.enum(PQC_TLS_VERDICTS),
  error: text.nullable(),
  probed_at: time,
});
export const pqcTlsProbeSchema = pqcTlsProbeRow.extend({
  hostname: outside,
  tls_version: optionalOutside,
  cipher_suite: optionalOutside,
  key_exchange_group: optionalOutside,
  cert_sig_alg: optionalOutside,
  cert_key_alg: optionalOutside,
  error: optionalOutside,
});
export type PqcTlsProbe = z.output<typeof pqcTlsProbeSchema>;
export function pqcTlsProbeFromRow(this: void, input: unknown): PqcTlsProbe {
  const row = pqcTlsProbeRow.parse(input);
  return {
    ...row,
    hostname: untrusted(row.hostname),
    tls_version: mark(row.tls_version),
    cipher_suite: mark(row.cipher_suite),
    key_exchange_group: mark(row.key_exchange_group),
    cert_sig_alg: mark(row.cert_sig_alg),
    cert_key_alg: mark(row.cert_key_alg),
    error: mark(row.error),
  };
}

// ---------------------------------------------------------------------------
// 4. Compliance SLAs & Evidence Exports
// ---------------------------------------------------------------------------
export const complianceSlaRuleRow = z.object({
  id: uuid,
  framework: z.enum(COMPLIANCE_FRAMEWORKS).nullable(),
  severity: z.enum(SEVERITIES),
  remediate_within_hours: z.int().min(1).max(8760),
  retest_within_hours: z.int().min(1).max(2160),
  escalate_at_pct: z.int().min(10).max(99),
  updated_by: uuid.nullable(),
  updated_at: time,
});
export const complianceSlaRuleSchema = complianceSlaRuleRow;
export type ComplianceSlaRule = z.output<typeof complianceSlaRuleSchema>;
export function complianceSlaRuleFromRow(this: void, input: unknown): ComplianceSlaRule {
  return complianceSlaRuleRow.parse(input);
}

export const complianceEvidenceExportRow = z.object({
  id: uuid,
  framework: z.enum(COMPLIANCE_EXPORT_FRAMEWORKS),
  format: z.enum(COMPLIANCE_EXPORT_FORMATS),
  digest_sha256: sha256,
  summary: jsonObject,
  created_by: uuid.nullable(),
  created_at: time,
});
export const complianceEvidenceExportSchema = complianceEvidenceExportRow.extend({
  summary: outside,
});
export type ComplianceEvidenceExport = z.output<typeof complianceEvidenceExportSchema>;
export function complianceEvidenceExportFromRow(
  this: void,
  input: unknown
): ComplianceEvidenceExport {
  const row = complianceEvidenceExportRow.parse(input);
  return {
    ...row,
    summary: untrustedJson(row.summary),
  };
}

// ---------------------------------------------------------------------------
// 5. PTaaS Engagements & Proof-of-Fix Retests
// ---------------------------------------------------------------------------
export const pentestEngagementRow = z.object({
  id: uuid,
  title: text,
  vendor_or_team: text,
  methodology: z.enum(PENTEST_METHODOLOGIES),
  scope_summary: text,
  target_repos: z.array(text),
  target_domains: z.array(text),
  status: z.enum(PENTEST_ENGAGEMENT_STATUSES),
  started_at: time.nullable(),
  ended_at: time.nullable(),
  report_digest_sha256: sha256.nullable(),
  intake_report_id: uuid.nullable(),
  created_by: uuid.nullable(),
  created_at: time,
  updated_at: time,
});
export const pentestEngagementSchema = pentestEngagementRow.extend({
  title: outside,
  vendor_or_team: outside,
  scope_summary: outside,
  target_repos: z.array(outside),
  target_domains: z.array(outside),
});
export type PentestEngagement = z.output<typeof pentestEngagementSchema>;
export function pentestEngagementFromRow(this: void, input: unknown): PentestEngagement {
  const row = pentestEngagementRow.parse(input);
  return {
    ...row,
    title: untrusted(row.title),
    vendor_or_team: untrusted(row.vendor_or_team),
    scope_summary: untrusted(row.scope_summary),
    target_repos: row.target_repos.map(untrusted),
    target_domains: row.target_domains.map(untrusted),
  };
}

export const pentestRetestRow = z.object({
  id: uuid,
  engagement_id: uuid.nullable(),
  finding_id: uuid,
  verification_mode: z.enum(PENTEST_VERIFICATION_MODES),
  scan_job_id: uuid.nullable(),
  status: z.enum(PENTEST_RETEST_STATUSES),
  requested_by: uuid.nullable(),
  verified_by: uuid.nullable(),
  evidence_summary: text.nullable(),
  evidence_digest_sha256: sha256.nullable(),
  requested_at: time,
  completed_at: time.nullable(),
});
export const pentestRetestSchema = pentestRetestRow.extend({
  evidence_summary: optionalOutside,
});
export type PentestRetest = z.output<typeof pentestRetestSchema>;
export function pentestRetestFromRow(this: void, input: unknown): PentestRetest {
  const row = pentestRetestRow.parse(input);
  return {
    ...row,
    evidence_summary: mark(row.evidence_summary),
  };
}

// ---------------------------------------------------------------------------
// 6. CTEM Blast-Radius, Defensive STRIDE Threat Models & MITRE ATT&CK Coverage
// ---------------------------------------------------------------------------
export const ctemRiskScoreRow = z.object({
  finding_id: uuid,
  composite_score: numericRowValue,
  blast_radius_nodes: z.int().min(0),
  reachable_crown_jewels: z.int().min(0),
  crown_jewel_weight: numericRowValue,
  exposure_multiplier: numericRowValue,
  sla_due_at: time.nullable(),
  sla_breached: z.boolean(),
  factors: jsonObject,
  computed_at: time,
});
export const ctemRiskScoreSchema = ctemRiskScoreRow.extend({
  composite_score: z.number().min(0).max(100),
  crown_jewel_weight: z.number().min(1).max(5),
  exposure_multiplier: z.number().min(1).max(3),
  factors: outside,
});
export type CtemRiskScore = z.output<typeof ctemRiskScoreSchema>;
export function ctemRiskScoreFromRow(this: void, input: unknown): CtemRiskScore {
  const row = ctemRiskScoreRow.parse(input);
  return ctemRiskScoreSchema.parse({
    ...row,
    composite_score: Number(row.composite_score),
    crown_jewel_weight: Number(row.crown_jewel_weight),
    exposure_multiplier: Number(row.exposure_multiplier),
    factors: untrustedJson(row.factors),
  });
}

export const threatModelSnapshotRow = z.object({
  id: uuid,
  scope_kind: z.enum(THREAT_MODEL_SCOPES),
  scope_key: text,
  generator: z.enum(THREAT_MODEL_GENERATORS),
  model_call_id: uuid.nullable(),
  stride_matrix: jsonObject,
  tabletop_scenarios: jsonArray,
  llm_mcp_audit: jsonObject,
  evidence_hash: sha256,
  created_by: uuid.nullable(),
  created_at: time,
});
export const threatModelSnapshotSchema = threatModelSnapshotRow.extend({
  stride_matrix: outside,
  tabletop_scenarios: outside,
  llm_mcp_audit: outside,
});
export type ThreatModelSnapshot = z.output<typeof threatModelSnapshotSchema>;
export function threatModelSnapshotFromRow(this: void, input: unknown): ThreatModelSnapshot {
  const row = threatModelSnapshotRow.parse(input);
  return {
    ...row,
    stride_matrix: untrustedJson(row.stride_matrix),
    tabletop_scenarios: untrustedJson(row.tabletop_scenarios),
    llm_mcp_audit: untrustedJson(row.llm_mcp_audit),
  };
}

export const mitreCoverageSnapshotRow = z.object({
  id: uuid,
  framework_version: text,
  covered_techniques: z.int().min(0),
  partial_techniques: z.int().min(0),
  blind_spot_techniques: z.int().min(0),
  matrix: jsonObject,
  created_at: time,
});
export const mitreCoverageSnapshotSchema = mitreCoverageSnapshotRow.extend({
  matrix: outside,
});
export type MitreCoverageSnapshot = z.output<typeof mitreCoverageSnapshotSchema>;
export type AttackCoverageMatrix = MitreCoverageSnapshot;
export function mitreCoverageSnapshotFromRow(this: void, input: unknown): MitreCoverageSnapshot {
  const row = mitreCoverageSnapshotRow.parse(input);
  return {
    ...row,
    matrix: untrustedJson(row.matrix),
  };
}

// ---------------------------------------------------------------------------
// 7. Multi-Channel Alert & Ticketing Sinks
// ---------------------------------------------------------------------------
export const alertSinkRow = z.object({
  id: uuid,
  kind: z.enum(ALERT_SINK_KINDS),
  name: text,
  enabled: z.boolean(),
  min_severity: z.enum(SEVERITIES),
  topics: z.array(text),
  target_config: jsonObject,
  last_delivery_at: time.nullable(),
  last_error: text.nullable(),
  created_by: uuid.nullable(),
  created_at: time,
  updated_at: time,
});
export const alertSinkSchema = alertSinkRow.extend({
  name: outside,
  target_config: outside,
  last_error: optionalOutside,
});
export type AlertSink = z.output<typeof alertSinkSchema>;
export function alertSinkFromRow(this: void, input: unknown): AlertSink {
  const row = alertSinkRow.parse(input);
  return {
    ...row,
    name: untrusted(row.name),
    target_config: untrustedJson(row.target_config),
    last_error: mark(row.last_error),
  };
}

export const alertSinkSecretRow = z.object({
  sink_id: uuid,
  key_version: z.int().min(1),
  iv: bytes,
  ciphertext: bytes,
  auth_tag: bytes,
  secret_masked: text,
  secret_fingerprint: sha256,
  updated_at: time,
  updated_by: uuid.nullable(),
});
export const alertSinkSecretSchema = alertSinkSecretRow;
export type AlertSinkSecret = z.output<typeof alertSinkSecretSchema>;
export function alertSinkSecretFromRow(this: void, input: unknown): AlertSinkSecret {
  return alertSinkSecretRow.parse(input);
}

export const alertSinkDeliveryRow = z.object({
  id: uuid,
  sink_id: uuid,
  notice_id: uuid.nullable(),
  subject_kind: z.enum(ALERT_SINK_SUBJECT_KINDS),
  subject_id: uuid.nullable(),
  dedup_key: text,
  status: z.enum(ALERT_SINK_DELIVERY_STATUSES),
  http_status: z.int().min(100).max(599).nullable(),
  external_ref: text.nullable(),
  attempts: z.int().min(1).max(5),
  error_class: text.nullable(),
  delivered_at: time,
});
export const alertSinkDeliverySchema = alertSinkDeliveryRow.extend({
  dedup_key: outside,
  external_ref: optionalOutside,
});
export type AlertSinkDelivery = z.output<typeof alertSinkDeliverySchema>;
export function alertSinkDeliveryFromRow(this: void, input: unknown): AlertSinkDelivery {
  const row = alertSinkDeliveryRow.parse(input);
  return {
    ...row,
    dedup_key: untrusted(row.dedup_key),
    external_ref: mark(row.external_ref),
  };
}

export const parityV2Records = {
  cloud_accounts: {
    row: cloudAccountRow,
    schema: cloudAccountSchema,
    fromRow: cloudAccountFromRow,
    untrusted: ['display_name', 'scope_config', 'collected_labels'],
  },
  cloud_resources: {
    row: cloudResourceRow,
    schema: cloudResourceSchema,
    fromRow: cloudResourceFromRow,
    untrusted: ['resource_uid', 'name', 'region', 'tags', 'posture_attrs'],
  },
  posture_checks: {
    row: postureCheckRow,
    schema: postureCheckSchema,
    fromRow: postureCheckFromRow,
    untrusted: ['title', 'evidence'],
  },
  sbom_snapshots: {
    row: sbomSnapshotRow,
    schema: sbomSnapshotSchema,
    fromRow: sbomSnapshotFromRow,
    untrusted: ['image_ref', 'license_summary', 'vuln_summary', 'document'],
  },
  pqc_crypto_assets: {
    row: pqcCryptoAssetRow,
    schema: pqcCryptoAssetSchema,
    fromRow: pqcCryptoAssetFromRow,
    untrusted: ['source_path', 'algorithm', 'cnsa2_target'],
  },
  pqc_tls_probes: {
    row: pqcTlsProbeRow,
    schema: pqcTlsProbeSchema,
    fromRow: pqcTlsProbeFromRow,
    untrusted: [
      'hostname',
      'tls_version',
      'cipher_suite',
      'key_exchange_group',
      'cert_sig_alg',
      'cert_key_alg',
      'error',
    ],
  },
  compliance_sla_rules: {
    row: complianceSlaRuleRow,
    schema: complianceSlaRuleSchema,
    fromRow: complianceSlaRuleFromRow,
    untrusted: [],
  },
  compliance_evidence_exports: {
    row: complianceEvidenceExportRow,
    schema: complianceEvidenceExportSchema,
    fromRow: complianceEvidenceExportFromRow,
    untrusted: ['summary'],
  },
  pentest_engagements: {
    row: pentestEngagementRow,
    schema: pentestEngagementSchema,
    fromRow: pentestEngagementFromRow,
    untrusted: ['title', 'vendor_or_team', 'scope_summary', 'target_repos', 'target_domains'],
  },
  pentest_retests: {
    row: pentestRetestRow,
    schema: pentestRetestSchema,
    fromRow: pentestRetestFromRow,
    untrusted: ['evidence_summary'],
  },
  ctem_risk_scores: {
    row: ctemRiskScoreRow,
    schema: ctemRiskScoreSchema,
    fromRow: ctemRiskScoreFromRow,
    untrusted: ['factors'],
  },
  threat_model_snapshots: {
    row: threatModelSnapshotRow,
    schema: threatModelSnapshotSchema,
    fromRow: threatModelSnapshotFromRow,
    untrusted: ['stride_matrix', 'tabletop_scenarios', 'llm_mcp_audit'],
  },
  mitre_coverage_snapshots: {
    row: mitreCoverageSnapshotRow,
    schema: mitreCoverageSnapshotSchema,
    fromRow: mitreCoverageSnapshotFromRow,
    untrusted: ['matrix'],
  },
  alert_sinks: {
    row: alertSinkRow,
    schema: alertSinkSchema,
    fromRow: alertSinkFromRow,
    untrusted: ['name', 'target_config', 'last_error'],
  },
  alert_sink_secrets: {
    row: alertSinkSecretRow,
    schema: alertSinkSecretSchema,
    fromRow: alertSinkSecretFromRow,
    untrusted: [],
  },
  alert_sink_deliveries: {
    row: alertSinkDeliveryRow,
    schema: alertSinkDeliverySchema,
    fromRow: alertSinkDeliveryFromRow,
    untrusted: ['dedup_key', 'external_ref'],
  },
} as const;
