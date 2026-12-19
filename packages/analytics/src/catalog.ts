// Local instrumentation receives typed inputs. Only the numeric and boolean
// fields enumerated in METRICS below are eligible for a diagnostic sample.
export type Service = 'site' | 'api' | 'worker' | 'script';
export type Face = 'rest' | 'mcp' | 'inprocess';
export type AnalyticsActorKind = 'session' | 'token' | 'system' | 'anonymous';
export type CapabilityOutcome =
  'ok' | 'denied' | 'invalid_input' | 'not_found' | 'conflict' | 'error';
export type CredentialKind = 'token' | 'session' | 'signin_link';
export type SigninMethod = 'signin_link';
export type WorkerReason = 'startup' | 'SIGTERM' | 'SIGINT' | 'error';
export type ErrorSurface = 'page' | 'form' | 'dialog' | 'toast';
export type HuntBucket = 'hour' | 'day' | 'minute';
export type FeatureArea =
  | 'signin'
  | 'overview'
  | 'inbox'
  | 'reports'
  | 'findings'
  | 'jobs'
  | 'events'
  | 'alerts'
  | 'cases'
  | 'identities'
  | 'tokens'
  | 'audit'
  | 'lists'
  | 'detections'
  | 'hunts'
  | 'intake'
  | 'work'
  | 'response'
  | 'playbooks'
  | 'governance'
  | 'providers'
  | 'investigations';
export type FindingFilterKey = 'severity' | 'source' | 'status' | 'q' | 'asset_key';
export type CaseFilterKey = 'status' | 'severity' | 'assignee';
export type AlertFilterKey = 'detection' | 'severity' | 'state';
export type IdentityFilterKey = 'q' | 'kind';
export type EventFilterKey = 'source' | 'identity' | 'since' | 'until' | 'address' | 'action';
export type AuditFilterKey = 'actor_id' | 'capability' | 'outcome';
export type PropertyValue = string | number | boolean | null | readonly (string | number)[];
export type NoProps = Record<never, never>;
export interface SharedProps {
  service: Service;
  app_env?: string;
  app_version?: string;
}
export interface ServerProps {
  face: Face;
  actor_kind: AnalyticsActorKind;
}
export interface McpCommonProps {
  $mcp_protocol_version?: string;
}
export interface McpToolCallProps extends McpCommonProps {
  $mcp_tool_name: string;
  $mcp_duration_ms: number;
  $mcp_is_error: boolean;
  $mcp_error_type?: string;
}
type Query<Key extends string> = { filter_keys: readonly Key[]; result_count: number };
type Job = { job_id: string; kind: string };
type Attempt = Job & { attempt: number };
type RecordSeverity = { severity: string };
type Finding = { finding_id: string };
type RecordState = Finding & RecordSeverity & { source: string };
type Duration = { duration_ms: number };
type TokenAction = { scopes: readonly string[] };
type Snapshot = Record<
  | 'open_critical'
  | 'open_high'
  | 'open_medium'
  | 'open_low'
  | 'open_info'
  | 'untriaged_over_7d'
  | 'findings_total'
  | 'jobs_queued'
  | 'jobs_claimed'
  | 'jobs_failed_24h'
  | 'oldest_queued_seconds'
  | 'active_tokens'
  | 'accounts',
  number
>;

interface Actions {
  capability_invoked: Duration & {
    capability: string;
    write: boolean | null;
    scope: string | null;
    outcome: CapabilityOutcome;
    error_code: string | null;
  };
  account_created: { account_id: string; role: string };
  signin_link_issued: { for_account_id: string; issued_by: 'system' | 'admin' };
  token_created: TokenAction & {
    created_token_id: string;
    expires_in_days: number;
    created_by_token: boolean;
  };
  token_revoked: { revoked_token_id: string; age_days: number };
  job_enqueued: Job & { deduplicated: boolean; delayed: boolean };
  finding_filed: RecordState & {
    asset_kind: string;
    rule_id: string;
    created: boolean;
    reopened: boolean;
    status: string;
  };
  finding_triaged: RecordState & {
    from_status: string;
    to_status: string;
    hours_since_first_seen: number;
  };
  finding_assigned: Finding & RecordSeverity & { assigned: boolean; self_assigned: boolean };
  finding_commented: Finding & { comment_length: number };
  events_ingested: { received: number; inserted: number; duplicates: number; sources: number };
  case_closed: RecordSeverity & { case_id: string; alerts: number; hours_open: number };
  analysis_claimed: {
    item_id: string;
    kind: string;
    wait_seconds: number;
    lease_had_lapsed: boolean;
  };
  analysis_completed: {
    item_id: string;
    kind: string;
    verdict: string;
    held_seconds: number;
    findings_proposed: number;
    detection_change_proposed: boolean;
  };
}
interface Requests {
  signin_completed: { method: SigninMethod; role: string };
  signin_failed: { method: SigninMethod; reason: 'invalid_or_used' | 'rate_limited' };
  user_signed_out: NoProps;
  auth_failed: { credential: CredentialKind; face: Face };
  auth_rate_limited: NoProps;
  request_deadline_exceeded: { face: Face; tool: string | null };
}
interface Worker {
  worker_started: { handlers: readonly string[]; reason: WorkerReason };
  worker_stopped: { handlers: readonly string[]; reason: WorkerReason };
  job_started: Attempt & { queue_wait_ms: number };
  job_completed: Attempt & Duration;
  job_failed: Attempt & Duration & { final: boolean; error_class: string; timed_out: boolean };
  job_claim_lost: Job;
  jobs_reclaimed: { count: number };
  platform_snapshot_recorded: Snapshot;
  detections_evaluated: Duration & {
    detections: number;
    events_judged: number;
    alerts_opened: number;
    alerts_updated: number;
    cases_opened: number;
    cases_joined: number;
    skipped_no_history: number;
    rerun: boolean;
  };
  alert_opened: RecordSeverity & { alert_id: string; detection: string };
  case_opened: RecordSeverity & { case_id: string };
}
interface Site {
  $pageview: { route: string };
  $pageleave: { route: string };
  route_viewed: { route: string; feature_area: FeatureArea };
  signin_started: { method: SigninMethod; has_token: boolean };
  session_expired_redirected: { route: string };
  error_shown: { code: string; surface: ErrorSurface; capability: string | null };
  token_dialog_opened: NoProps;
  token_value_copied: TokenAction;
  token_revoke_confirmed: TokenAction;
  token_revoke_cancelled: TokenAction;
  audit_filtered: { filter_keys: readonly AuditFilterKey[] };
  cases_filtered: Query<CaseFilterKey> & { status: string | null; severity: string | null };
  alerts_filtered: Query<AlertFilterKey> & { state: string | null; severity: string | null };
  events_searched: Query<EventFilterKey>;
  events_hunted: {
    filter_count: number;
    group_by_count: number;
    bucket: HuntBucket | null;
    result_count: number;
    truncated: boolean;
  };
  identities_searched: Query<IdentityFilterKey> & { kind: string | null };
  findings_filtered: Query<FindingFilterKey> & {
    severity: readonly string[];
    status: readonly string[];
    source: string | null;
  };
  findings_page_changed: { direction: 'next' | 'previous' };
  finding_opened: RecordState & { status: string; opened_from: 'table' | 'link' };
  finding_evidence_viewed: Finding;
  triage_form_abandoned: Finding & { had_reason: boolean };
  findings_view_changed: { view: 'all' | 'refined' };
  finding_group_opened: RecordSeverity & {
    kind: string;
    source: string;
    count: number;
    lowered: number;
  };
  finding_group_triaged: {
    action: 'assign' | 'comment' | 'status';
    to_status: string | null;
    findings: number;
    failed: number;
  };
}
interface Categories {
  capability: Actions;
  transport: Requests;
  worker: Worker;
  server: { $exception: { error_class: string; sqlstate?: string } };
  mcp_analytics: {
    $mcp_initialize: McpCommonProps;
    $mcp_tool_call: McpToolCallProps;
    $mcp_tools_list: McpCommonProps & { $mcp_listed_tool_names?: readonly string[] };
    $mcp_unknown_tool: McpCommonProps;
  };
  site: Site;
}
export type EventOrigin = keyof Categories;
export type EventsFrom<O extends EventOrigin> = O extends EventOrigin ? keyof Categories[O] : never;
export type EventPropertyMap = Actions &
  Requests &
  Worker &
  Site &
  Categories['server'] &
  Categories['mcp_analytics'];
export type EventName = keyof EventPropertyMap;
export type ServerEventName = Exclude<EventName, keyof Site>;
export type CapabilityEventName = Exclude<keyof Actions, 'capability_invoked'>;
export type OwnProps<N extends EventName> = EventPropertyMap[N];
export type EventProps<N extends EventName> = OwnProps<N> &
  SharedProps &
  (N extends ServerEventName ? ServerProps : unknown);

type MetricName<P> = { [K in keyof P]: P[K] extends number | boolean | null ? K : never }[keyof P];
type MetricMap = {
  [O in EventOrigin]: { [E in keyof Categories[O]]: readonly MetricName<Categories[O][E]>[] };
};
const METRICS = {
  capability: {
    capability_invoked: ['write', 'duration_ms'],
    account_created: [],
    signin_link_issued: [],
    token_created: [],
    token_revoked: [],
    job_enqueued: ['deduplicated', 'delayed'],
    finding_filed: ['created', 'reopened'],
    finding_triaged: ['hours_since_first_seen'],
    finding_assigned: ['assigned', 'self_assigned'],
    finding_commented: [],
    events_ingested: ['received', 'inserted', 'duplicates', 'sources'],
    case_closed: ['alerts', 'hours_open'],
    analysis_claimed: ['wait_seconds', 'lease_had_lapsed'],
    analysis_completed: ['held_seconds', 'findings_proposed', 'detection_change_proposed'],
  },
  transport: {
    signin_completed: [],
    signin_failed: [],
    user_signed_out: [],
    auth_failed: [],
    auth_rate_limited: [],
    request_deadline_exceeded: [],
  },
  worker: {
    worker_started: [],
    worker_stopped: [],
    job_started: ['attempt', 'queue_wait_ms'],
    job_completed: ['attempt', 'duration_ms'],
    job_failed: ['attempt', 'duration_ms', 'final', 'timed_out'],
    job_claim_lost: [],
    jobs_reclaimed: ['count'],
    platform_snapshot_recorded: [
      'open_critical',
      'open_high',
      'open_medium',
      'open_low',
      'open_info',
      'findings_total',
      'untriaged_over_7d',
      'jobs_queued',
      'jobs_claimed',
      'jobs_failed_24h',
      'oldest_queued_seconds',
      'accounts',
      'active_tokens',
    ],
    detections_evaluated: [
      'duration_ms',
      'detections',
      'events_judged',
      'alerts_opened',
      'alerts_updated',
      'cases_opened',
      'cases_joined',
      'skipped_no_history',
      'rerun',
    ],
    alert_opened: [],
    case_opened: [],
  },
  server: { $exception: [] },
  mcp_analytics: {
    $mcp_tool_call: ['$mcp_duration_ms', '$mcp_is_error'],
    $mcp_initialize: [],
    $mcp_tools_list: [],
    $mcp_unknown_tool: [],
  },
  site: {
    $pageview: [],
    $pageleave: [],
    route_viewed: [],
    signin_started: [],
    session_expired_redirected: [],
    error_shown: [],
    token_dialog_opened: [],
    token_value_copied: [],
    token_revoke_confirmed: [],
    token_revoke_cancelled: [],
    audit_filtered: [],
    cases_filtered: ['result_count'],
    alerts_filtered: ['result_count'],
    events_searched: ['result_count'],
    events_hunted: ['filter_count', 'group_by_count', 'result_count', 'truncated'],
    identities_searched: ['result_count'],
    findings_filtered: ['result_count'],
    findings_page_changed: [],
    finding_opened: [],
    finding_evidence_viewed: [],
    triage_form_abandoned: [],
    findings_view_changed: [],
    finding_group_opened: ['count', 'lowered'],
    finding_group_triaged: ['findings', 'failed'],
  },
} as const satisfies MetricMap;

type Catalog = Readonly<
  Record<EventName, { readonly origin: EventOrigin; readonly properties: readonly string[] }>
>;
function makeCatalog(): Catalog {
  const entries = Object.entries(METRICS).flatMap(([origin, names]) =>
    Object.entries<readonly string[]>(names).map(([name, properties]) => [
      name,
      Object.freeze({ origin, properties: Object.freeze(properties) }),
    ])
  );
  return Object.freeze(Object.fromEntries(entries)) as Catalog;
}
export const EVENTS = makeCatalog();
export const CAPABILITY_EVENTS = Object.freeze(
  Object.keys(METRICS.capability).filter(
    (key) => key !== 'capability_invoked'
  ) as CapabilityEventName[]
);
