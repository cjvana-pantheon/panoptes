// Values shared by imports, the API and local persistence.

export const IDENTIFIER_PATTERN = /^[A-Za-z0-9._:/@+#~=-]{1,300}$/;

export const ACCOUNT_ROLES = ['admin', 'member'] as const;
export type AccountRole = (typeof ACCOUNT_ROLES)[number];

export const OIDC_TRUST_MODES = ['allowlist', 'existing_accounts', 'idp_groups', 'issuer'] as const;
export type OidcTrustMode = (typeof OIDC_TRUST_MODES)[number];

export const SCOPES = ['read', 'triage', 'run', 'respond', 'investigate', 'admin'] as const;
export type Scope = (typeof SCOPES)[number];

export const ACTOR_KINDS = ['account', 'token', 'system'] as const;
export type ActorKind = (typeof ACTOR_KINDS)[number];

export const AUDIT_OUTCOMES = ['ok', 'denied', 'error'] as const;
export type AuditOutcome = (typeof AUDIT_OUTCOMES)[number];

export const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];

export const FINDING_STATUSES = [
  'open',
  'triaged',
  'accepted_risk',
  'false_positive',
  'awaiting_promotion',
  'fixed',
  'retired',
] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

export const FINDING_SOURCES = [
  'scanner',
  'intel',
  'deep_analysis',
  'detection',
  'posture',
  'pentest',
  'pqc',
  'cloud_posture',
] as const;
export type FindingSource = (typeof FINDING_SOURCES)[number];

export const ASSET_KINDS = [
  'repo',
  'branch',
  'package',
  'action_pin',
  'container_image',
  'runtime',
  'database_object',
  'edge_function',
  'site',
  'domain',
  'account',
  'pull_request',
  'cloud_account',
  'vm_instance',
  'storage_bucket',
  'iam_principal',
  'k8s_cluster',
  'k8s_workload',
  'host',
  'llm_endpoint',
  'mcp_server',
] as const;
export type AssetKind = (typeof ASSET_KINDS)[number];

export const JOB_STATES = ['queued', 'claimed', 'done', 'failed'] as const;
export type JobState = (typeof JOB_STATES)[number];

export const IDENTITY_KINDS = ['user', 'organisation', 'api_key', 'share_link'] as const;
export type IdentityKind = (typeof IDENTITY_KINDS)[number];

export const EVENT_ACTOR_KINDS = [
  'user',
  'api_key',
  'share_link',
  'anonymous',
  'admin',
  'system',
] as const;
export type EventActorKind = (typeof EVENT_ACTOR_KINDS)[number];

export const EVENT_OUTCOMES = ['success', 'failure', 'denied'] as const;
export type EventOutcome = (typeof EVENT_OUTCOMES)[number];

export const EVENT_ACTIONS = [
  'sign_in',
  'sign_in_failed',
  'sign_out',
  'password_changed',
  'password_reset_requested',
  'mfa_changed',
  'account_created',
  'share_created',
  'share_verify',
  'share_verify_failed',
  'share_not_found',
  'read',
  'bulk_read',
  'export',
  'delete',
  'role_change',
  'key_created',
  'key_used',
  'admin_action',
  'session_refreshed',
  'session_revoked',
  'account_changed',
  'verification_requested',
  'member_added',
  'member_removed',
  'member_expiry_changed',
  'invite_created',
  'invite_accepted',
  'invite_expired',
  'invite_revoked',
  'key_revoked',
  'rate_limit_counted',
  'risk_score_crossed',
  'deployment_recorded',
  'deployment_published',
  'provider_change',
  'billing_event',
  'webhook_failed',
  'webhook_replayed',
  'cron_job_changed',
  'catalog_rls_disabled',
  'catalog_definer_unpinned',
  'cloud_config_changed',
  'iam_policy_changed',
  'k8s_rbac_changed',
  'idp_mfa_bypassed',
  'secret_rotated',
] as const;
export type EventAction = (typeof EVENT_ACTIONS)[number];

export const DEPLOYMENT_STATUSES = [
  'live_in_prod',
  'staging_only',
  'ahead_of_prod',
  'unknown',
] as const;
export type DeploymentStatus = (typeof DEPLOYMENT_STATUSES)[number];

export const DETECTION_KINDS = ['code', 'rule'] as const;
export type DetectionKind = (typeof DETECTION_KINDS)[number];

export const ALERT_STATES = ['new', 'investigating', 'closed'] as const;
export type AlertState = (typeof ALERT_STATES)[number];

export const CASE_STATUSES = ['open', 'closed'] as const;
export type CaseStatus = (typeof CASE_STATUSES)[number];

export const CASE_VERDICTS = ['undetermined', 'benign', 'suspicious', 'confirmed'] as const;
export type CaseVerdict = (typeof CASE_VERDICTS)[number];

export const ANALYSIS_KINDS = ['case'] as const;
export type AnalysisKind = (typeof ANALYSIS_KINDS)[number];

export const ANALYSIS_STATES = ['queued', 'claimed', 'done'] as const;
export type AnalysisState = (typeof ANALYSIS_STATES)[number];

export const ANALYSIS_VERDICTS = ['true_positive', 'benign', 'needs_more_data'] as const;
export type AnalysisVerdict = (typeof ANALYSIS_VERDICTS)[number];

export const RESPONSE_ACTION_STATES = [
  'proposed',
  'approved',
  'done',
  'failed',
  'rejected',
  'expired',
  'refused',
  'no_change',
  'not_found',
] as const;
export type ResponseActionState = (typeof RESPONSE_ACTION_STATES)[number];

export const ADDRESS_LISTS = ['tor_exit', 'feodo', 'spamhaus_drop'] as const;
export type AddressList = (typeof ADDRESS_LISTS)[number];

export const ADDRESS_SOURCES = [
  'iptoasn',
  'tor_exit',
  'feodo',
  'spamhaus_drop_v4',
  'spamhaus_drop_v6',
] as const;
export type AddressSource = (typeof ADDRESS_SOURCES)[number];

export const ADDRESS_SOURCE_OUTCOMES = ['ok', 'not_run'] as const;
export type AddressSourceOutcome = (typeof ADDRESS_SOURCE_OUTCOMES)[number];

export const ADDRESS_SOURCE_CLASSES = [
  'unreachable',
  'http_error',
  'too_large',
  'malformed',
] as const;
export type AddressSourceClass = (typeof ADDRESS_SOURCE_CLASSES)[number];

export const HUNT_STATES = ['queued', 'running', 'done', 'failed'] as const;
export type HuntState = (typeof HUNT_STATES)[number];

export const LIST_VALUE_TYPES = [
  'address',
  'email_domain',
  'identity',
  'country',
  'asn',
  'user_agent',
  'string',
] as const;
export type ListValueType = (typeof LIST_VALUE_TYPES)[number];

/** Administrator access includes each individual permission. Other scopes are independent. */
export function scopeAllows(permissions: readonly Scope[], required: Scope): boolean {
  return permissions.some((permission) => permission === 'admin' || permission === required);
}
