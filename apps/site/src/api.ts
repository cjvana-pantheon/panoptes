import { z } from 'zod';
import { ERROR_STATUS } from '@panoptes/core/errors';
import { RUN_FAILURES } from '@panoptes/core/investigator';
import { collectorName } from '@panoptes/core/providers';
import { ciAccess } from '@panoptes/core/intake';
import { planResult, type PlanAction } from '@panoptes/core/chatgpt';
import { SessionCookieBlockedError, sessionCookieBlockedReason } from './errors.js';
import {
  ACCOUNT_ROLES,
  ACTOR_KINDS,
  ALERT_STATES,
  ANALYSIS_STATES,
  ANALYSIS_VERDICTS,
  AUDIT_OUTCOMES,
  CASE_STATUSES,
  CASE_VERDICTS,
  EVENT_ACTOR_KINDS,
  EVENT_OUTCOMES,
  FINDING_SOURCES,
  FINDING_STATUSES,
  IDENTITY_KINDS,
  JOB_STATES,
  LIST_VALUE_TYPES,
  SCOPES,
  SEVERITIES,
} from './enums.js';
/** An error the API answered with (its `code`), or `internal` for anything the site cannot read. */
export class ApiError extends Error {
  readonly code: string;
  readonly status: number;
  /** For invalid_input, the messages of its issues as the API gave them (never a value sent). */
  readonly issues: readonly string[];

  /** The server may have committed a write without returning a usable reply. */
  readonly responseMissing: boolean;

  constructor(
    code: string,
    status: number,
    issues: readonly string[] = [],
    responseMissing = false
  ) {
    super(code);
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
    this.issues = issues;
    this.responseMissing = responseMissing;
  }
}

/** The error code of anything a call threw. */
export function errorCodeOf(error: unknown): string {
  return error instanceof ApiError ? error.code : 'internal';
}

/**
 * Verifies that a newly issued browser session cookie persisted across requests by immediately
 * probing GET /api/v1/session. Throws SessionCookieBlockedError if the probe returns 401.
 */
export async function confirmSessionCookiePersisted(
  probeSession: () => Promise<{ account: Account }>,
  loc?: Pick<Location, 'protocol' | 'hostname'> | null
): Promise<Account> {
  try {
    const verified = await probeSession();
    return verified.account;
  } catch (error) {
    if (errorCodeOf(error) === 'unauthenticated') {
      throw new SessionCookieBlockedError(sessionCookieBlockedReason(loc));
    }
    throw error;
  }
}

/** The issue messages of an invalid_input refusal, or none. */
export function issuesOf(error: unknown): readonly string[] {
  return error instanceof ApiError ? error.issues : [];
}

const untrusted = z.object({ untrusted: z.literal(true), text: z.string() }).readonly();
const time = z.string();

const severity = z.enum(SEVERITIES);
const findingStatus = z.enum(FINDING_STATUSES);
const findingSource = z.enum(FINDING_SOURCES);
const jobState = z.enum(JOB_STATES);
const actorKind = z.enum(ACTOR_KINDS);

export const accountSchema = z.object({
  id: z.string(),
  email: z.string(),
  display_name: z.string(),
  role: z.enum(ACCOUNT_ROLES),
});
export type Account = z.infer<typeof accountSchema>;

const findingFields = {
  id: z.string(),
  source: findingSource,
  rule_id: z.string(),
  title: untrusted,
  severity,
  status: findingStatus,
  owner_account_id: z.string().nullable(),
  due_at: time.nullable().optional(),
  overdue: z.boolean().default(false),
  first_seen_at: time,
  last_seen_at: time,
  resolved_at: time.nullable(),
};

export function pageOf<T extends z.ZodType>(item: T) {
  return z.object({ items: z.array(item), next_cursor: z.string().nullable() });
}

export const jobSchema = z.object({
  id: z.string(),
  kind: z.string(),
  state: jobState,
  attempts: z.number(),
  max_attempts: z.number(),
  run_after: time,
  created_at: time,
  finished_at: time.nullable(),
  error: untrusted.nullable(),
});
export type Job = z.infer<typeof jobSchema>;

export const jobPageSchema = pageOf(jobSchema).extend({
  oldest_queued_seconds: z.array(z.object({ kind: z.string(), seconds: z.number() })),
});

const scope = z.enum(SCOPES);

export const tokenSchema = z.object({
  id: z.string(),
  name: z.string(),
  prefix: z.string(),
  scopes: z.array(scope),
  ci: ciAccess.nullable(),
  collector: collectorName.nullable(),
  owner_account_id: z.string(),
  owner_name: z.string(),
  created_at: time,
  expires_at: time,
  revoked_at: time.nullable(),
  last_used_at: time.nullable(),
});
export type Token = z.infer<typeof tokenSchema>;

export const createdTokenSchema = tokenSchema
  .pick({ id: true, name: true, prefix: true, scopes: true, expires_at: true })
  .extend({ token: z.string() });

export const auditEntrySchema = z.object({
  id: z.string(),
  at: time,
  actor_kind: actorKind,
  actor_id: z.string().nullable(),
  capability: z.string(),
  args: untrusted,
  outcome: z.enum(AUDIT_OUTCOMES),
  error_code: z.string().nullable(),
  target_kind: z.string().nullable(),
  target_id: untrusted.nullable(),
});
export type AuditEntry = z.infer<typeof auditEntrySchema>;

const caseStatus = z.enum(CASE_STATUSES);
const eventActorKind = z.enum(EVENT_ACTOR_KINDS);
const identityKind = z.enum(IDENTITY_KINDS);

export const alertSchema = z.object({
  detection_title: untrusted,
  id: z.string(),
  detection: z.string(),
  at: time,
  state: z.enum(ALERT_STATES),
  actor_kind: eventActorKind.nullable(),
  actor_id: untrusted.nullable(),
  event_ids: z.array(z.string()),
  case_id: z.string().nullable(),
  summary: untrusted.nullable(),
  severity,
  network: z.string().nullable(),
  subject_key: untrusted.nullable().optional(),
  first_event_at: time,
  last_event_at: time,
  event_count: z.number(),
  evidence: untrusted,
});
export type Alert = z.infer<typeof alertSchema>;

const caseFields = {
  id: z.string(),
  title: untrusted,
  status: caseStatus,
  verdict: z.enum(CASE_VERDICTS),
  severity,
  assignee_account_id: z.string().nullable(),
  identity_keys: untrusted,
  network_keys: z.array(z.string()),
  opened_at: time,
  closed_at: time.nullable(),
  last_alert_at: time,
};

export const caseListItemSchema = z.object({
  ...caseFields,
  assignee_name: untrusted.nullable(),
  owner_inactive: z.boolean(),
  alerts: z.number(),
});
export type CaseListItem = z.infer<typeof caseListItemSchema>;

export const activityEventSchema = z.object({
  id: z.string(),
  at: time,
  source: z.string(),
  actor_kind: eventActorKind,
  actor_id: untrusted.nullable(),
  action: z.string(),
  target_kind: z.string().nullable(),
  target_id: untrusted.nullable(),
  ip: z.string().nullable(),
  country: z.string().nullable(),
  asn: z.number().nullable(),
  outcome: z.enum(EVENT_OUTCOMES),
  user_agent: untrusted.nullable(),
  attrs: untrusted,
});
export type ActivityEvent = z.infer<typeof activityEventSchema>;

export const identitySchema = z.object({
  id: z.string(),
  kind: identityKind,
  external_id: untrusted,
  display_name: untrusted.nullable(),
  plan: untrusted.nullable(),
  role: untrusted.nullable(),
  team_admin: z.boolean().nullable(),
  account_created_at: time.nullable(),
  org_ids: z.array(z.string()),
  project_ids: z.array(z.string()),
  attrs: untrusted,
  updated_at: time,
});
export type Identity = z.infer<typeof identitySchema>;

/** An identity as identities.search lists it, with its risk score. */
export const identityListItemSchema = identitySchema.extend({ risk_score: z.number() });

/** What adds up to a risk score; the kinds are the platform's own (detect/risk.ts). */
export const riskContributionSchema = z.object({
  kind: z.string(),
  points: z.number(),
  detection: z.string().nullable(),
  severity: severity.nullable(),
  age_days: z.number().nullable(),
  count: z.number().nullable(),
});
export type RiskContribution = z.infer<typeof riskContributionSchema>;

export const caseDetailSchema = z.object({
  assignee_name: untrusted.nullable(),
  owner_inactive: z.boolean(),
  ...caseFields,
  alerts: z.array(alertSchema),
  identities: z.array(identitySchema),
  timeline: z.array(activityEventSchema),
  timeline_total: z.number(),
  findings: z.array(z.object({ ...findingFields, asset_key: z.string() })),
  notes: z.array(
    z.object({
      id: z.string(),
      author_kind: actorKind,
      author_id: z.string().nullable(),
      body: untrusted,
      created_at: time,
    })
  ),
  analysis: z.array(
    z.object({
      id: z.string(),
      state: z.enum(ANALYSIS_STATES),
      claimed_by: z.string().nullable(),
      claimed_at: time.nullable(),
      lease_expires_at: time.nullable(),
      claims: z.number(),
      queue_status: z.enum(['queued', 'delayed', 'manual_retry_required']).nullable(),
      last_failure: z.enum(RUN_FAILURES).nullable(),
      completed_at: time.nullable(),
      verdict: z.enum(ANALYSIS_VERDICTS).nullable(),
      conclusion: untrusted.nullable(),
    })
  ),
});
export type CaseDetail = z.infer<typeof caseDetailSchema>;

export const caseUpdatedSchema = z.object({ ...caseFields });
export const caseNoteSchema = caseDetailSchema.shape.notes.element;

const replayResultSchema = z.object({
  replay: z.enum(['fires', 'benign']),
  scenario: z.string(),
  passed: z.boolean(),
  alerts: z.number(),
  unexpected: z.number(),
});

export const detectionSchema = z.object({
  key: z.string(),
  /** Written in code, or a rule in the detection language. */
  kind: z.enum(['code', 'rule']),
  builtin: z.boolean(),
  version: z.number().nullable(),
  // A saved rule's title and description are what a person wrote.
  title: untrusted,
  severity,
  description: untrusted,
  actions: z.array(z.string()),
  window_seconds: z.number(),
  enabled: z.boolean(),
  enabled_at: time.nullable(),
  last_proved_at: time.nullable(),
  last_run_at: time.nullable(),
  last_replay_at: time.nullable(),
  last_replay_passed: z.boolean().nullable(),
  alerts_7d: z.number(),
  alerts_30d: z.number(),
  replays: z.object({ fires: z.string(), benign: z.string() }).nullable(),
  tests: z.number(),
  /** Whether a live source feeds it, and which activity sources do. */
  source: z.object({ state: z.enum(['live', 'none']), views: z.array(z.string()) }),
});
export type Detection = z.infer<typeof detectionSchema>;

export const detectionListSchema = z.object({ items: z.array(detectionSchema) });

export const replayedSchema = z.object({
  key: z.string(),
  passed: z.boolean(),
  replays: z.array(replayResultSchema),
});
export type Replayed = z.infer<typeof replayedSchema>;

export const enabledSchema = z.object({
  key: z.string(),
  enabled: z.boolean(),
  replays: z.array(replayResultSchema),
});

/** A rule's own tests, as detections.test runs them. A test's name is what its author wrote. */
export const ruleTestedSchema = z.object({
  passed: z.boolean(),
  issues: z.array(untrusted),
  results: z.array(
    z.object({
      name: untrusted,
      expect: z.enum(['fire', 'no_fire']),
      passed: z.boolean(),
      alerts: z.number(),
    })
  ),
});
export type RuleTested = z.infer<typeof ruleTestedSchema>;

// Retrohunts (hunts.*): a rule run over past events. Its title, its document and a match's
// identity, summary and evidence are what a person, a file or an event wrote. The state is only
// shown, so it is a free string.
const retrohuntFields = {
  id: z.string(),
  detection_key: z.string().nullable(),
  rule_version: z.number().nullable(),
  title: untrusted,
  since: time,
  until: time,
  state: z.string(),
  created_at: time,
  finished_at: time.nullable(),
  result: z.record(z.string(), z.unknown()).nullable(),
};

export const retrohuntListSchema = z.object({
  items: z.array(z.object({ ...retrohuntFields, matches: z.number() })),
  next_cursor: z.string().nullable(),
});
export type RetrohuntListItem = z.infer<typeof retrohuntListSchema>['items'][number];

export const retrohuntSchema = z.object({
  retention_warning: z.string().nullable().default(null),
  ...retrohuntFields,
  bounds: z.object({
    row_cap: z.number(),
    statement_timeout_ms: z.number(),
    range_days: z.number(),
  }),
  samples: z.array(activityEventSchema),
  matches: z.array(
    z.object({
      id: z.string(),
      identity: untrusted.nullable(),
      network: z.string().nullable(),
      events: z.number(),
      first_at: time,
      last_at: time,
      sample_event_ids: z.array(z.string()),
      severity,
      summary: untrusted.nullable(),
      evidence: untrusted,
      case_id: z.string().nullable(),
    })
  ),
});
export type Retrohunt = z.infer<typeof retrohuntSchema>;
export type RetrohuntMatch = Retrohunt['matches'][number];

export const retrohuntStartedSchema = z.object({
  id: z.string(),
  job_id: z.string(),
  state: z.string(),
});
export const caseOpenedSchema = z.object({ case_id: z.string() });

const referenceListFields = {
  name: z.string(),
  value_type: z.enum(LIST_VALUE_TYPES),
  description: untrusted.nullable(),
  derived: z.boolean(),
  updated_at: time.nullable(),
};

export const referenceListsSchema = z.object({
  items: z.array(z.object({ ...referenceListFields, entries: z.number(), active: z.number() })),
});
export type ReferenceListItem = z.infer<typeof referenceListsSchema>['items'][number];

export const referenceListSchema = z.object({
  ...referenceListFields,
  entries: z.array(
    z.object({
      value: untrusted,
      reason: untrusted.nullable(),
      added_by_kind: z.string(),
      added_at: time.nullable(),
      expires_at: time.nullable(),
      expired: z.boolean(),
    })
  ),
});
export type ReferenceList = z.infer<typeof referenceListSchema>;

export const listSavedSchema = z.object({ name: z.string(), created: z.boolean() });
export const entriesAddedSchema = z.object({ added: z.number(), updated: z.number() });
export const entriesRemovedSchema = z.object({ removed: z.number() });

const huntValue = z.union([untrusted, z.string(), z.number(), z.null()]);

export const huntSchema = z.object({
  retention_warning: z.string().nullable().default(null),
  query: z.object({
    since: time,
    until: time,
    where: z.record(z.string(), z.unknown()),
    group_by: z.array(z.string()),
    bucket: z.string().nullable(),
    limit: z.number(),
    sql: z.string(),
    params: z.array(z.union([z.string(), z.number(), z.array(z.string())])),
  }),
  rows: z.array(
    z.object({ group: z.record(z.string(), huntValue), bucket: time.nullable(), count: z.number() })
  ),
  truncated: z.boolean(),
});
export type Hunt = z.infer<typeof huntSchema>;

export const identityDetailSchema = z.object({
  kind: identityKind,
  external_id: untrusted,
  context: identitySchema.nullable(),
  baseline: z
    .object({
      computed_at: time,
      enough_history: z.boolean(),
      active_days: z.number(),
      events: z.number(),
      countries: z.array(z.string()),
      network_numbers: z.array(z.number()),
      networks: z.number(),
      usual_hours_utc: z.array(z.number()),
      busiest_day: z.record(z.string(), z.number()),
    })
    .nullable(),
  risk: z.object({
    score: z.number(),
    computed_at: time.nullable(),
    contributions: z.array(riskContributionSchema),
  }),
});
export type IdentityDetail = z.infer<typeof identityDetailSchema>;

export const mcpOnboardingSchema = z.object({
  server_name: z.string(),
  server_version: z.string(),
  mcp_path: z.string(),
  protocol_version: z.string(),
  public_url: z.string(),
  private_client_port: z.number().int().positive().nullable(),
  separate_client_listener: z.boolean(),
  public_mcp_enabled: z.boolean(),
  mcp_available: z.boolean(),
  origin_check_required: z.string(),
  has_allowed_origins: z.boolean(),
});
export type McpOnboardingInfo = z.infer<typeof mcpOnboardingSchema>;

const sessionSchema = z.object({ account: accountSchema, app_version: z.string() });
export type SessionInfo = z.infer<typeof sessionSchema>;

const errorSchema = z.object({
  error: z.object({
    code: z.string(),
    details: z
      .array(z.object({ message: z.string().max(200) }))
      .max(100)
      .optional()
      .catch(undefined),
  }),
});

export interface ApiClient {
  chatgpt(action: PlanAction): Promise<z.infer<typeof planResult>>;
  /** A live 401 tells onUnauthenticated. Pass a signal only to abandon a read. */
  call<S extends z.ZodType>(
    name: string,
    input: object,
    schema: S,
    signal?: AbortSignal
  ): Promise<z.output<S>>;
  /** The signed-in account, or ApiError `unauthenticated`. */
  session(): Promise<SessionInfo>;
  /** Open the desk with a verified Access identity, never during a background check. */
  openAccess(): Promise<SessionInfo>;
  /** Exchanges a one-time sign-in token for a session. Never tells `onUnauthenticated`. */
  exchange(signinToken: string): Promise<Account>;
  signOut(): Promise<void>;
  /** The names of the capabilities the signed-in account may use. */
  capabilityNames(): Promise<string[]>;
  /** Safe, non-secret MCP connection metadata for the running installation. */
  mcpOnboarding(signal?: AbortSignal): Promise<McpOnboardingInfo>;
}

export interface ApiOptions {
  /** The desk session ended or the gateway interrupted the request. */
  onUnauthenticated: (status: 401 | 403) => void;
  cloudflareAccess?: boolean;
  /** Capability name only. A cancelled read has no completion event. */
  onTaskStart?: (name: string) => ((error?: ApiError) => void) | undefined;
}

// Observing an operation must never change its result or prevent the request.
function observe<T>(callback: () => T): T | undefined {
  try {
    return callback();
  } catch {
    return undefined;
  }
}

function taskError(error: unknown): ApiError {
  // Preserve the actual exception and any validation details for the caller alone.
  if (!(error instanceof ApiError)) return new ApiError('internal', 200);
  const code = Object.hasOwn(ERROR_STATUS, error.code) ? error.code : 'internal';
  return new ApiError(code, error.status);
}

async function readJson(response: Response): Promise<unknown> {
  try {
    const body: unknown = await response.json();
    return body;
  } catch {
    return null;
  }
}

export const requestTimeoutMs = 30_000;

export function createApi(options: ApiOptions): ApiClient {
  async function request(
    method: string,
    path: string,
    body: object | undefined,
    tellOn401: boolean,
    signal?: AbortSignal
  ): Promise<unknown> {
    const headers: Record<string, string> = { Accept: 'application/json' };
    if (method !== 'GET') headers['Content-Type'] = 'application/json';

    let response: Response;
    try {
      const deadline = AbortSignal.timeout(requestTimeoutMs);
      response = await fetch(path, {
        method,
        headers,
        credentials: 'same-origin',
        // Detect Access redirects without following them or forwarding any request body.
        redirect: options.cloudflareAccess ? 'manual' : 'error',
        signal: signal ? AbortSignal.any([signal, deadline]) : deadline,
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
    } catch {
      throw new ApiError('internal', 0, [], true);
    }
    if (options.cloudflareAccess && response.type === 'opaqueredirect') {
      signal?.throwIfAborted();
      if (tellOn401) options.onUnauthenticated(401);
      throw new ApiError('unauthenticated', 401);
    }
    const parsed = await readJson(response);
    // The view that started this read may have gone away during body consumption.
    signal?.throwIfAborted();
    if (!response.ok) {
      const envelope = errorSchema.safeParse(parsed);
      const code = envelope.success ? envelope.data.error.code : 'internal';
      const issues = envelope.success
        ? (envelope.data.error.details ?? []).map((detail) => detail.message)
        : [];
      // A permission refusal from a desk operation leaves other views available.
      // An Access denial from the gateway ends the entire session.
      if (tellOn401 && response.status === 401) options.onUnauthenticated(401);
      if (
        tellOn401 &&
        options.cloudflareAccess &&
        response.status === 403 &&
        (!envelope.success || path === '/api/v1/session')
      )
        options.onUnauthenticated(403);
      throw new ApiError(
        code,
        response.status,
        issues,
        response.status === 408 ||
          response.status === 502 ||
          response.status === 504 ||
          (response.status >= 500 && (!envelope.success || !Object.hasOwn(ERROR_STATUS, code)))
      );
    }
    return parsed;
  }

  function shaped<S extends z.ZodType>(value: unknown, schema: S): z.output<S> {
    const result = schema.safeParse(value);
    if (!result.success) throw new ApiError('internal', 200, [], true);
    return result.data;
  }

  return {
    async chatgpt(action) {
      return shaped(await request('POST', '/api/v1/chatgpt', action, true), planResult);
    },
    async call(name, input, schema, signal) {
      signal?.throwIfAborted();
      const finish = observe(() => options.onTaskStart?.(name));
      try {
        const body = await request('POST', `/api/v1/capabilities/${name}`, input, true, signal);
        signal?.throwIfAborted();
        const envelope = shaped(body, z.object({ result: z.unknown() }));
        const result = shaped(envelope.result, schema);
        observe(() => finish?.(undefined));
        return result;
      } catch (error) {
        signal?.throwIfAborted();
        observe(() => finish?.(taskError(error)));
        throw error;
      }
    },
    async session() {
      return shaped(await request('GET', '/api/v1/session', undefined, false), sessionSchema);
    },
    async openAccess() {
      return shaped(await request('POST', '/api/v1/session/access', {}, false), sessionSchema);
    },
    async exchange(signinToken) {
      const body = await request('POST', '/api/v1/session', { signin_token: signinToken }, false);
      return shaped(body, z.object({ account: accountSchema })).account;
    },
    async signOut() {
      const reply = await request('DELETE', '/api/v1/session', undefined, true);
      if (options.cloudflareAccess) shaped(reply, z.object({ ok: z.literal(true) }));
    },
    async capabilityNames() {
      const body = await request('GET', '/api/v1/capabilities', undefined, true);
      const list = shaped(
        body,
        z.object({ capabilities: z.array(z.object({ name: z.string() })) })
      );
      return list.capabilities.map((capability) => capability.name);
    },
    async mcpOnboarding(signal) {
      return shaped(
        await request('GET', '/api/v1/mcp/onboarding', undefined, true, signal),
        mcpOnboardingSchema
      );
    },
  };
}
