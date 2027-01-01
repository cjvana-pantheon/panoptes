import { z } from 'zod';
import * as values from './enums.js';
import { ERROR_CODES } from './errors.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';
import { workflowRecords } from './workflow.js';
import { inboxRecords } from './inbox.js';
import { playbooksRecords } from './playbooks.js';
import { reportsRecords } from './reports.js';
import { providerRecords } from './providers.js';
import { dependabotRecord } from './dependabot-record.js';
import { governanceRecords } from './governance.js';
import { collectorName } from './providers.js';
import { ciAccess, intakeRecords } from './intake.js';
import { investigatorRecords } from './investigator.js';
import { controlsRecords } from './controls.js';
import { viewsRecords } from './views.js';
import { sharingRecords } from './sharing.js';
import { timelineRecords } from './timeline.js';
import { servicesRecords } from './services.js';
import { releasesRecords } from './releases.js';
import { modelRecords } from './models.js';
import { graphRecords } from './graph.js';
import { pullRequestRecords } from './pulls.js';
import { scannerRecords } from './scanner.js';
import { scannerIntelRecords } from './scanner-intel.js';
import { searchRecords } from './search.js';
import { monitorRecords } from './monitor.js';
import { surfaceDiscoveryRecords } from './surface.js';
import { deepAuditRecords } from './deep-audit.js';
import { parityRecords } from './parity.js';
import { parityV2Records } from './parity-v2.js';
import { suppressionRecords } from './suppressions.js';
import { deploymentRecords } from './deployments.js';
import { desktopFeedRecords } from './desktop-feeds.js';
import { remediationBriefRecords } from './remediation-brief.js';
import { vexRecords } from './vex-import.js';
import { ciGatePolicyRecords } from './ci-gate-policy.js';
import { architectureSnapshotRecords } from './arch-diff.js';
import { licensePolicyRecords } from './licenses.js';
import { fleetInventoryRecords } from './fleet-inventory.js';
import { advisoryRecords } from './advisories.js';
import { endpointCredentialRecords } from './endpoint-credentials.js';
import { exploitabilityRecords } from './exploitability.js';
import { forensicsRecords } from './forensics.js';
import { ticketingSyncRecords } from './ticketing-records.js';
import { behavioralRecords } from './behavioral-patterns.js';
import { findingMitigationRecords, remediationFollowupRecords } from './remediation-followups.js';
import { edrRecords } from './edr.js';
import { siemRecords } from './siem.js';
import { redteamRecords } from './redteam-records.js';
export { redteamRecords } from './redteam-records.js';

export { IDENTIFIER_PATTERN } from './enums.js';
export const COUNTRY_CODE_PATTERN = /^[A-Z]{2}$/;

const uuid = z.guid();
const time = z.date();
const text = z.string();
const number = z.int();
const flag = z.boolean();
const name = text.regex(values.IDENTIFIER_PATTERN);
const country = text.regex(COUNTRY_CODE_PATTERN);
// Postgres returns bigint and bigserial as decimal strings. Do not round them to numbers.
const sequence = text.regex(/^[0-9]+$/);
const object = z.record(text, z.unknown());
const array = z.array(z.unknown());
const actor = z.enum(values.ACTOR_KINDS);
const severity = z.enum(values.SEVERITIES);
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

/** The storage schema and the record exposed to application code can differ. */
export interface TableRecord<S extends z.ZodObject> {
  readonly row: z.ZodObject;
  readonly schema: S;
  readonly fromRow: (input: unknown) => z.output<S>;
  readonly untrusted: readonly (keyof z.output<S> & string)[];
}

function direct<S extends z.ZodObject>(schema: S): TableRecord<S> {
  return { row: schema, schema, fromRow: (input) => schema.parse(input), untrusted: [] };
}

/**
 * Declare the columns that need origin markers exactly once. Validate the raw
 * database shape first, then check the serialized representation on return.
 * JSON objects and arrays stay opaque to consumers until explicitly parsed.
 */
function projected<
  Fields extends Record<string, z.ZodType>,
  Marked extends Record<string, typeof outside | typeof optionalOutside>,
>(fields: Fields, marked: Marked) {
  const row = z.object(fields);
  const schema = row.extend(marked);
  const keys = Object.keys(marked) as (keyof z.output<typeof schema> & string)[];
  const fromRow = (input: unknown) => {
    const record: Record<string, unknown> = row.parse(input);
    for (const key of keys) {
      const value = record[key];
      if (value !== null)
        record[key] = typeof value === 'string' ? untrusted(value) : untrustedJson(value);
    }
    return schema.parse(record);
  };
  return { row, schema, fromRow, untrusted: keys } satisfies TableRecord<typeof schema>;
}

function extendProjected<
  BaseRow extends z.ZodObject,
  Extra extends Record<string, z.ZodType>,
  Marked extends Record<string, typeof outside | typeof optionalOutside>,
>(baseRow: BaseRow, extra: Extra, marked: Marked) {
  const row = baseRow.extend(extra);
  const schema = row.extend(marked);
  const keys = Object.keys(marked) as (keyof z.output<typeof schema> & string)[];
  const fromRow = (input: unknown) => {
    const record: Record<string, unknown> = row.parse(input);
    for (const key of keys) {
      const value = record[key];
      if (value !== null)
        record[key] = typeof value === 'string' ? untrusted(value) : untrustedJson(value);
    }
    return schema.parse(record);
  };
  return { row, schema, fromRow, untrusted: keys } satisfies TableRecord<typeof schema>;
}

const BEHAVIORAL_PATTERN_CLASSES_V2 = [
  'benign_routine',
  'credential_stuffing_spray',
  'impossible_travel_hijack',
  'privilege_escalation_chain',
  'data_exfiltration_staging',
  'lateral_token_abuse',
  'persistence_backdoor_install',
  'defense_evasion_tamper',
  'automated_scraping_beaconing',
  'supply_chain_deploy_abuse',
  'webhook_replay_flood',
  'insider_slow_burn_drift',
  'waf_evasion_origin_probe',
  'container_runtime_escape',
  'cloud_iam_control_plane_takeover',
  'ai_agent_mcp_abuse',
] as const;

const WAF_PROVIDERS_V2 = [
  'cloudflare',
  'aws_waf',
  'modsecurity',
  'nginx',
  'cloud_armor',
  'fastly',
  'envoy',
  'other',
] as const;

const EDR_EVENT_KINDS_V2 = [
  'process_exec',
  'file_access',
  'network_connect',
  'ptrace',
  'namespace_escape',
  'mount_op',
  'memfd_exec',
  'kernel_module',
  'privilege_change',
  'container_drift',
  'bpf_load',
  'io_uring_setup',
  'userfaultfd',
] as const;

const SIEM_SOURCE_TYPES_V2 = [
  'ocsf',
  'cef',
  'syslog',
  'cloud_audit',
  'waf_http',
  'k8s_audit',
  'ebpf_edr',
  'app_activity',
  'dns_query',
  'scm_audit',
  'network_flow',
  'vault_audit',
  'custom',
] as const;

const behavioralPatternClassV2 = z.enum(BEHAVIORAL_PATTERN_CLASSES_V2);

const behavioralProfileV2Record = extendProjected(
  behavioralRecords.behavioral_profiles.row,
  {
    ml_pattern_class: behavioralPatternClassV2,
    epistemic_uncertainty: z.number().min(0).max(1),
    mahalanobis_distance: z.number().min(0),
    counterfactuals: array,
  },
  { subject_id: outside }
);

const behavioralCampaignV2Record = extendProjected(
  behavioralRecords.behavioral_campaigns.row,
  { pattern_class: behavioralPatternClassV2 },
  {
    title: outside,
    summary: outside,
    shared_indicators: outside,
    actor_keys: outside,
  }
);

const behavioralInsightV2Record = extendProjected(
  behavioralRecords.behavioral_insights.row,
  {
    pattern_class: behavioralPatternClassV2,
    epistemic_uncertainty: z.number().min(0).max(1),
    mahalanobis_distance: z.number().min(0),
    counterfactuals: array,
  },
  {
    subject_id: outside,
    title: outside,
    summary: outside,
    evidence: outside,
    review_note: optionalOutside,
  }
);

const findingMitigationV2Record = extendProjected(
  findingMitigationRecords.finding_mitigations.row,
  { provider: z.enum(WAF_PROVIDERS_V2) },
  {
    rule_name: outside,
    rule_expression: outside,
    target_scope: outside,
    coverage_gaps: outside,
    rollout_notes: optionalOutside,
    deployed_reference: optionalOutside,
    retirement_reason: optionalOutside,
  }
);

const edrEventV2Record = extendProjected(
  edrRecords.edr_events.row,
  { event_kind: z.enum(EDR_EVENT_KINDS_V2) },
  {
    hostname: outside,
    comm: outside,
    exe: optionalOutside,
    cmdline: optionalOutside,
    cgroup_id: optionalOutside,
    container_id: optionalOutside,
    image_digest: optionalOutside,
    k8s_namespace: optionalOutside,
    k8s_pod: optionalOutside,
    target_path: optionalOutside,
    attrs: outside,
  }
);

const siemEventV2Record = extendProjected(
  siemRecords.siem_events.row,
  { source_type: z.enum(SIEM_SOURCE_TYPES_V2) },
  {
    source_name: outside,
    host: optionalOutside,
    actor: optionalOutside,
    target: optionalOutside,
    http_path: optionalOutside,
    waf_rule_id: optionalOutside,
    user_agent: optionalOutside,
    message: optionalOutside,
    indicators: outside,
    attrs: outside,
  }
);

const siemRollupHourlyV2Record = extendProjected(
  siemRecords.siem_rollups_hourly.row,
  { source_type: z.enum(SIEM_SOURCE_TYPES_V2) },
  { source_name: outside }
);

const accountRecord = direct(
  z.object({
    id: uuid,
    email: text,
    display_name: text,
    role: z.enum(values.ACCOUNT_ROLES),
    created_at: time,
    disabled_at: time.nullable(),
    access_valid_after: time.nullable(),
  })
);
// Session binding and revocation state belong to storage only. Keep the
// application record and API output stable when parsing a complete row.
export const accountSchema = accountRecord.schema.omit({ access_valid_after: true });
export const accountFromRow = (input: unknown) => accountSchema.parse(input);
export type Account = z.output<typeof accountSchema>;

const signinLinkRecord = direct(
  z.object({
    id: uuid,
    account_id: uuid,
    token_hash: text,
    expires_at: time,
    used_at: time.nullable(),
  })
);
export const signinLinkSchema = signinLinkRecord.schema;
export const signinLinkFromRow = signinLinkRecord.fromRow;
export type SigninLink = z.output<typeof signinLinkSchema>;

const accountPasswordRecord = direct(
  z.object({
    account_id: uuid,
    password_hash: text,
    updated_at: time,
  })
);
export const accountPasswordSchema = accountPasswordRecord.schema;
export type AccountPassword = z.output<typeof accountPasswordSchema>;

const accountPasskeyRecord = direct(
  z.object({
    id: uuid,
    account_id: uuid,
    credential_id: text,
    public_key_spki: z.instanceof(Uint8Array),
    algorithm: number,
    sign_count: sequence,
    transports: z.array(text),
    label: text,
    created_at: time,
    last_used_at: time.nullable(),
  })
);
export const accountPasskeySchema = accountPasskeyRecord.schema;
export type AccountPasskey = z.output<typeof accountPasskeySchema>;

const webauthnChallengeRecord = direct(
  z.object({
    id: uuid,
    challenge: text,
    kind: z.enum(['register', 'authenticate']),
    account_id: uuid.nullable(),
    expires_at: time,
    created_at: time,
  })
);
export const webauthnChallengeSchema = webauthnChallengeRecord.schema;
export type WebauthnChallenge = z.output<typeof webauthnChallengeSchema>;

const oidcSettingsRecord = direct(
  z.object({
    singleton: flag,
    enabled: flag,
    issuer: text,
    client_id: text,
    label: text,
    trust_mode: z.enum(values.OIDC_TRUST_MODES),
    allowed_domains: z.array(text),
    allowed_emails: z.array(text),
    allowed_groups: z.array(text),
    admin_groups: z.array(text),
    scopes: text,
    state_cookie_key: text,
    updated_by_account_id: uuid.nullable(),
    updated_at: time,
  })
);
export const oidcSettingsSchema = oidcSettingsRecord.schema;
export type OidcSettingsRow = z.output<typeof oidcSettingsSchema>;

const oidcClientSecretRecord = direct(
  z.object({
    singleton: flag,
    ciphertext: text,
    secret_masked: text,
    secret_fingerprint: text,
    updated_at: time,
  })
);
export const oidcClientSecretSchema = oidcClientSecretRecord.schema;
export type OidcClientSecretRow = z.output<typeof oidcClientSecretSchema>;

const sessionRecord = direct(
  z.object({
    id: uuid,
    account_id: uuid,
    token_hash: text,
    created_at: time,
    expires_at: time,
    last_seen_at: time,
    access_subject_hash: text.regex(/^[0-9a-f]{64}$/).nullable(),
  })
);
export const sessionSchema = sessionRecord.schema.omit({ access_subject_hash: true });
export const sessionFromRow = (input: unknown) => sessionSchema.parse(input);
export type Session = z.output<typeof sessionSchema>;

const apiTokenRecord = direct(
  z.object({
    id: uuid,
    name: text,
    owner_account_id: uuid,
    prefix: text,
    token_hash: text,
    scopes: z.array(z.enum(values.SCOPES)),
    ci: ciAccess.nullable(),
    collector: collectorName.nullable(),
    created_at: time,
    expires_at: time,
    revoked_at: time.nullable(),
    last_used_at: time.nullable(),
  })
);
export const apiTokenSchema = apiTokenRecord.schema;
export const apiTokenFromRow = apiTokenRecord.fromRow;
export type ApiToken = z.output<typeof apiTokenSchema>;

const auditEntryRecord = projected(
  {
    id: sequence,
    at: time,
    actor_kind: actor,
    actor_id: uuid.nullable(),
    capability: name,
    args: object,
    outcome: z.enum(values.AUDIT_OUTCOMES),
    error_code: z.enum(ERROR_CODES).nullable(),
    target_kind: name.nullable(),
    target_id: text.nullable(),
  },
  { args: outside, target_id: optionalOutside }
);
export const auditEntrySchema = auditEntryRecord.schema;
export const auditEntryFromRow = auditEntryRecord.fromRow;
export type AuditEntry = z.output<typeof auditEntrySchema>;

const assetRecord = projected(
  {
    id: uuid,
    kind: z.enum(values.ASSET_KINDS),
    key: name,
    name: text,
    parent_id: uuid.nullable(),
    attrs: object,
    first_seen_at: time,
    last_seen_at: time,
    retired_at: time.nullable(),
  },
  { name: outside, attrs: outside }
);
export const assetSchema = assetRecord.schema;
export const assetFromRow = assetRecord.fromRow;
export type Asset = z.output<typeof assetSchema>;

const findingRecord = projected(
  {
    id: uuid,
    fingerprint: text,
    source: z.enum(values.FINDING_SOURCES),
    rule_id: name,
    title: text,
    severity,
    status: z.enum(values.FINDING_STATUSES),
    asset_id: uuid,
    location: object.nullable(),
    seen_on: z.record(text, text),
    evidence: object.nullable(),
    description: text.nullable(),
    remediation: text.nullable(),
    owner_account_id: uuid.nullable(),
    suppressed_reason: text.nullable(),
    false_positive_severity: severity.nullable(),
    first_seen_at: time,
    last_seen_at: time,
    resolved_at: time.nullable(),
    reopened_at: time.nullable(),
    fresh_review_required: flag,
    fresh_review_reason: text.nullable(),
    verified_absent_at: time.nullable(),
    closure_evidence: object.nullable(),
  },
  {
    title: outside,
    location: optionalOutside,
    seen_on: outside,
    evidence: optionalOutside,
    description: optionalOutside,
    remediation: optionalOutside,
    suppressed_reason: optionalOutside,
  }
);
export const findingSchema = findingRecord.schema;
export const findingFromRow = findingRecord.fromRow;
export type Finding = z.output<typeof findingSchema>;

const findingCommentRecord = projected(
  {
    id: uuid,
    finding_id: uuid,
    author_kind: actor,
    author_id: uuid.nullable(),
    body: text,
    created_at: time,
  },
  { body: outside }
);
export const findingCommentSchema = findingCommentRecord.schema;
export const findingCommentFromRow = findingCommentRecord.fromRow;
export type FindingComment = z.output<typeof findingCommentSchema>;

const jobRecord = projected(
  {
    id: uuid,
    kind: name,
    payload: object,
    state: z.enum(values.JOB_STATES),
    priority: number,
    run_after: time,
    attempts: number,
    max_attempts: number,
    lease_seconds: number,
    claimed_by: name.nullable(),
    claimed_at: time.nullable(),
    heartbeat_at: time.nullable(),
    result: object.nullable(),
    error: text.nullable(),
    dedupe_key: name.nullable(),
    created_at: time,
    finished_at: time.nullable(),
  },
  { payload: outside, result: optionalOutside, error: optionalOutside }
);
export const jobSchema = jobRecord.schema;
export const jobFromRow = jobRecord.fromRow;
export type Job = z.output<typeof jobSchema>;

const activityEventRecord = projected(
  {
    id: sequence,
    at: time,
    source: name,
    actor_kind: z.enum(values.EVENT_ACTOR_KINDS),
    actor_id: text.nullable(),
    action: name,
    target_kind: name.nullable(),
    target_id: text.nullable(),
    org_id: uuid.nullable(),
    project_id: uuid.nullable(),
    ip: text.nullable(),
    ip_truncated_at: time.nullable(),
    country: country.nullable(),
    asn: number.nullable(),
    user_agent: text.nullable(),
    outcome: z.enum(values.EVENT_OUTCOMES),
    attrs: object,
    ingest_key: name,
    asn_name: text.nullable(),
    address_lists: z.array(z.enum(values.ADDRESS_LISTS)),
    intel_at: time.nullable(),
  },
  {
    actor_id: optionalOutside,
    target_id: optionalOutside,
    user_agent: optionalOutside,
    attrs: outside,
    asn_name: optionalOutside,
  }
);
export const activityEventSchema = activityEventRecord.schema;
export const activityEventFromRow = activityEventRecord.fromRow;
export type ActivityEvent = z.output<typeof activityEventSchema>;

const identityRecord = projected(
  {
    id: uuid,
    kind: z.enum(values.IDENTITY_KINDS),
    external_id: text,
    display_name: text.nullable(),
    plan: text.nullable(),
    role: text.nullable(),
    team_admin: flag.nullable(),
    account_created_at: time.nullable(),
    org_ids: z.array(uuid),
    project_ids: z.array(uuid),
    attrs: object,
    created_at: time,
    updated_at: time,
  },
  {
    external_id: outside,
    display_name: optionalOutside,
    plan: optionalOutside,
    role: optionalOutside,
    attrs: outside,
  }
);
export const identitySchema = identityRecord.schema;
export const identityFromRow = identityRecord.fromRow;
export type Identity = z.output<typeof identitySchema>;

const detectionRecord = projected(
  {
    id: uuid,
    key: text,
    title: text,
    severity,
    enabled: flag,
    definition: object,
    must_fire_replay: text.nullable(),
    must_not_fire_replay: text.nullable(),
    created_by: text,
    created_at: time,
    updated_at: time,
    last_proved_at: time.nullable(),
    cursor_event_id: sequence,
    last_run_at: time.nullable(),
    last_replay_at: time.nullable(),
    last_replay_passed: flag.nullable(),
    kind: z.enum(values.DETECTION_KINDS),
    builtin: flag,
    version: number.nullable(),
    enabled_at: time.nullable(),
    description: text.nullable(),
  },
  { title: outside, description: optionalOutside }
);
export const detectionSchema = detectionRecord.schema;
export const detectionFromRow = detectionRecord.fromRow;
export type Detection = z.output<typeof detectionSchema>;

const detectionVersionRecord = projected(
  {
    id: uuid,
    detection_id: uuid,
    version: number,
    document: object,
    created_by_kind: actor,
    created_by_id: uuid.nullable(),
    created_at: time,
  },
  { document: outside }
);
export const detectionVersionSchema = detectionVersionRecord.schema;
export const detectionVersionFromRow = detectionVersionRecord.fromRow;
export type DetectionVersion = z.output<typeof detectionVersionSchema>;

const alertRecord = projected(
  {
    id: uuid,
    detection_id: uuid,
    at: time,
    state: z.enum(values.ALERT_STATES),
    actor_kind: z.enum(values.EVENT_ACTOR_KINDS).nullable(),
    actor_id: text.nullable(),
    event_ids: z.array(sequence),
    case_id: uuid.nullable(),
    summary: text.nullable(),
    severity,
    network: text.nullable(),
    subject_key: text.nullable(),
    first_event_at: time,
    last_event_at: time,
    event_count: number,
    evidence: object,
    updated_at: time,
    rule_version: number.nullable(),
  },
  {
    actor_id: optionalOutside,
    subject_key: optionalOutside,
    summary: optionalOutside,
    evidence: outside,
  }
);
export const alertSchema = alertRecord.schema;
export const alertFromRow = alertRecord.fromRow;
export type Alert = z.output<typeof alertSchema>;

const caseRecord = projected(
  {
    id: uuid,
    title: text,
    status: z.enum(values.CASE_STATUSES),
    verdict: z.enum(values.CASE_VERDICTS),
    timeline: array,
    evidence: array,
    recommended_action: object.nullable(),
    written_by_kind: actor,
    written_by_id: uuid.nullable(),
    opened_at: time,
    closed_at: time.nullable(),
    severity,
    assignee_account_id: uuid.nullable(),
    identity_keys: z.array(text),
    network_keys: z.array(text),
    last_alert_at: time,
    updated_at: time,
  },
  {
    title: outside,
    timeline: outside,
    evidence: outside,
    recommended_action: optionalOutside,
    identity_keys: outside,
  }
);
export const caseSchema = caseRecord.schema;
export const caseFromRow = caseRecord.fromRow;
export type Case = z.output<typeof caseSchema>;

const caseNoteRecord = projected(
  {
    id: uuid,
    case_id: uuid,
    author_kind: actor,
    author_id: uuid.nullable(),
    body: text,
    created_at: time,
  },
  { body: outside }
);
export const caseNoteSchema = caseNoteRecord.schema;
export const caseNoteFromRow = caseNoteRecord.fromRow;
export type CaseNote = z.output<typeof caseNoteSchema>;

const baselineRecord = projected(
  {
    id: uuid,
    subject_kind: text,
    subject_id: text,
    metric: text,
    window_name: text,
    stats: object,
    sample_count: number,
    computed_at: time,
  },
  { subject_id: outside }
);
export const baselineSchema = baselineRecord.schema;
export const baselineFromRow = baselineRecord.fromRow;
export type Baseline = z.output<typeof baselineSchema>;

const analysisItemRecord = projected(
  {
    id: uuid,
    kind: z.enum(values.ANALYSIS_KINDS),
    subject_id: uuid,
    state: z.enum(values.ANALYSIS_STATES),
    priority: number,
    created_at: time,
    claimed_by: text.nullable(),
    claimed_at: time.nullable(),
    heartbeat_at: time.nullable(),
    lease_seconds: number,
    lease_expires_at: time.nullable(),
    claims: number,
    completed_at: time.nullable(),
    verdict: z.enum(values.ANALYSIS_VERDICTS).nullable(),
    conclusion: text.nullable(),
    proposals: object,
    completed_by_kind: actor.nullable(),
    completed_by_id: uuid.nullable(),
  },
  { conclusion: optionalOutside, proposals: outside }
);
export const analysisItemSchema = analysisItemRecord.schema;
export const analysisItemFromRow = analysisItemRecord.fromRow;
export type AnalysisItem = z.output<typeof analysisItemSchema>;

const responseActionRecord = projected(
  {
    id: uuid,
    case_id: uuid.nullable(),
    action: text,
    target_kind: text,
    target_id: text,
    state: z.enum(values.RESPONSE_ACTION_STATES),
    proposed_by_kind: actor,
    proposed_by_id: uuid.nullable(),
    approved_by_account_id: uuid.nullable(),
    result: object.nullable(),
    undo: object.nullable(),
    created_at: time,
    updated_at: time,
    source: z.enum(['manual-staging', 'manual-production']),
    alert_id: uuid.nullable(),
    reason: text,
    digest: text.regex(/^[a-f0-9]{64}$/),
    approved_digest: text.regex(/^[a-f0-9]{64}$/).nullable(),
    approved_at: time.nullable(),
    rejected_by_account_id: uuid.nullable(),
    started_at: time.nullable(),
    finished_at: time.nullable(),
    expires_at: time,
  },
  { reason: outside }
);
export const responseActionSchema = responseActionRecord.schema;
export const responseActionFromRow = responseActionRecord.fromRow;
export type ResponseAction = z.output<typeof responseActionSchema>;

const addressRangeRecord = projected(
  {
    id: sequence,
    first_ip: text,
    last_ip: text,
    country: country.nullable(),
    asn: sequence.nullable(),
    asn_name: text.nullable(),
  },
  { asn_name: optionalOutside }
);
export const addressRangeSchema = addressRangeRecord.schema;
export const addressRangeFromRow = addressRangeRecord.fromRow;
export type AddressRange = z.output<typeof addressRangeSchema>;

const addressListEntryRecord = direct(
  z.object({
    id: sequence,
    list: z.enum(values.ADDRESS_LISTS),
    source: z.enum(values.ADDRESS_SOURCES),
    network: text,
  })
);
export const addressListEntrySchema = addressListEntryRecord.schema;
export const addressListEntryFromRow = addressListEntryRecord.fromRow;
export type AddressListEntry = z.output<typeof addressListEntrySchema>;

const addressSourceRecord = direct(
  z.object({
    source: z.enum(values.ADDRESS_SOURCES),
    last_run_at: time,
    last_outcome: z.enum(values.ADDRESS_SOURCE_OUTCOMES),
    last_class: z.enum(values.ADDRESS_SOURCE_CLASSES).nullable(),
    last_ok_at: time.nullable(),
    last_rows: number.nullable(),
    last_bytes: number.nullable(),
    last_sha256: text.nullable(),
  })
);
export const addressSourceSchema = addressSourceRecord.schema;
export const addressSourceFromRow = addressSourceRecord.fromRow;
export type AddressSourceState = z.output<typeof addressSourceSchema>;

const huntRecord = projected(
  {
    id: uuid,
    detection_key: text.nullable(),
    rule_version: number.nullable(),
    document: object,
    since: time,
    until: time,
    state: z.enum(values.HUNT_STATES),
    started_by_kind: actor,
    started_by_id: uuid.nullable(),
    created_at: time,
    finished_at: time.nullable(),
    result: object.nullable(),
  },
  { document: outside }
);
export const huntSchema = huntRecord.schema;
export const huntFromRow = huntRecord.fromRow;
export type Hunt = z.output<typeof huntSchema>;

const huntMatchRecord = projected(
  {
    id: uuid,
    hunt_id: uuid,
    identity_key: text.nullable(),
    network: text.nullable(),
    event_count: number,
    first_at: time,
    last_at: time,
    sample_event_ids: z.array(sequence),
    severity,
    summary: text.nullable(),
    evidence: object,
    case_id: uuid.nullable(),
  },
  { identity_key: optionalOutside, summary: optionalOutside, evidence: outside }
);
export const huntMatchSchema = huntMatchRecord.schema;
export const huntMatchFromRow = huntMatchRecord.fromRow;
export type HuntMatch = z.output<typeof huntMatchSchema>;

const referenceListRecord = projected(
  {
    id: uuid,
    name: text,
    value_type: z.enum(values.LIST_VALUE_TYPES),
    description: text.nullable(),
    created_by_kind: actor,
    created_by_id: uuid.nullable(),
    created_at: time,
    updated_at: time,
  },
  { description: optionalOutside }
);
export const referenceListSchema = referenceListRecord.schema;
export const referenceListFromRow = referenceListRecord.fromRow;
export type ReferenceList = z.output<typeof referenceListSchema>;

const referenceListEntryRecord = projected(
  {
    id: uuid,
    list_id: uuid,
    value: text,
    reason: text.nullable(),
    added_by_kind: actor,
    added_by_id: uuid.nullable(),
    added_at: time,
    expires_at: time.nullable(),
  },
  { value: outside, reason: optionalOutside }
);
export const referenceListEntrySchema = referenceListEntryRecord.schema;
export const referenceListEntryFromRow = referenceListEntryRecord.fromRow;
export type ReferenceListEntry = z.output<typeof referenceListEntrySchema>;

const identityRiskRecord = projected(
  {
    identity_key: text,
    score: number,
    contributions: array,
    above_threshold: flag,
    computed_at: time,
  },
  { identity_key: outside }
);
export const identityRiskSchema = identityRiskRecord.schema;
export const identityRiskFromRow = identityRiskRecord.fromRow;
export type IdentityRisk = z.output<typeof identityRiskSchema>;

export const TABLE_RECORDS = {
  accounts: accountRecord,
  account_passwords: accountPasswordRecord,
  account_passkeys: accountPasskeyRecord,
  webauthn_challenges: webauthnChallengeRecord,
  oidc_settings: oidcSettingsRecord,
  oidc_client_secrets: oidcClientSecretRecord,
  signin_links: signinLinkRecord,
  sessions: sessionRecord,
  api_tokens: apiTokenRecord,
  audit_log: auditEntryRecord,
  assets: assetRecord,
  findings: findingRecord,
  finding_comments: findingCommentRecord,
  jobs: jobRecord,
  events: activityEventRecord,
  identities: identityRecord,
  detections: detectionRecord,
  detection_versions: detectionVersionRecord,
  alerts: alertRecord,
  cases: caseRecord,
  case_notes: caseNoteRecord,
  baselines: baselineRecord,
  analysis_items: analysisItemRecord,
  response_actions: responseActionRecord,
  address_ranges: addressRangeRecord,
  address_list_entries: addressListEntryRecord,
  address_sources: addressSourceRecord,
  hunts: huntRecord,
  hunt_matches: huntMatchRecord,
  reference_lists: referenceListRecord,
  reference_list_entries: referenceListEntryRecord,
  identity_risk: identityRiskRecord,
  ...workflowRecords,
  ...inboxRecords,
  ...playbooksRecords,
  ...reportsRecords,
  ...providerRecords,
  dependabot_alerts: dependabotRecord,
  ...governanceRecords,
  ...intakeRecords,
  ...investigatorRecords,
  ...controlsRecords,
  ...viewsRecords,
  ...sharingRecords,
  ...timelineRecords,
  ...servicesRecords,
  ...releasesRecords,
  ...modelRecords,
  ...scannerRecords,
  ...scannerIntelRecords,
  ...graphRecords,
  ...pullRequestRecords,
  ...surfaceDiscoveryRecords,
  ...monitorRecords,
  ...deepAuditRecords,
  // The scanner's queue has the columns of the activity queue.
  scan_jobs: jobRecord,
  ...searchRecords,
  ...parityRecords,
  ...parityV2Records,
  ...suppressionRecords,
  ...deploymentRecords,
  ...desktopFeedRecords,
  ...remediationBriefRecords,
  ...vexRecords,
  ...ciGatePolicyRecords,
  ...architectureSnapshotRecords,
  ...licensePolicyRecords,
  ...fleetInventoryRecords,
  ...exploitabilityRecords,
  ...advisoryRecords,
  ...ticketingSyncRecords,
  behavioral_profiles: behavioralProfileV2Record,
  behavioral_campaigns: behavioralCampaignV2Record,
  behavioral_insights: behavioralInsightV2Record,
  finding_mitigations: findingMitigationV2Record,
  ...remediationFollowupRecords,
  edr_sensors: edrRecords.edr_sensors,
  edr_events: edrEventV2Record,
  edr_detections: edrRecords.edr_detections,
  siem_events: siemEventV2Record,
  siem_rollups_hourly: siemRollupHourlyV2Record,
  siem_iocs: siemRecords.siem_iocs,
  siem_correlation_rules: siemRecords.siem_correlation_rules,
  ...redteamRecords,
  ...forensicsRecords,
  ...endpointCredentialRecords,
} as const;

export type TableName = keyof typeof TABLE_RECORDS;
