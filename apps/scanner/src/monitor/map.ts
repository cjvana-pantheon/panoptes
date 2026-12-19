// The PostgreSQL monitor collector's mapping rules: rows of security_monitor views to the
// platform's events and identity context. Pure functions over rows and the stored copies of earlier
// reads; source.ts reads the rows and collect.ts stores what these return.
//
// Every event keeps the source's own words: detail.source_view names the view and
// detail.source_action the action as the monitored database wrote it (detail is outside text).
// Event ids are `<view>:<key>...`, so each change has an id of its own and a repeated read adds
// nothing (ingest is idempotent on source and id). No event id and no stored copy holds an address.
//
// The tie between a login entry and its session: Supabase writes a `login` audit entry and creates
// the session in one request, so they share the user and fall within TIE_WINDOW_MS of each other.
// One sign-in is one `sign_in` event: when both exist, its id is the audit entry's, whichever side
// is read first, and it carries the session's address and user agent (the entry has none). A
// session with no login entry is a sign-in of its own (`auth_sessions:<id>`), and a login entry
// whose session already spoke for itself that way adds nothing. Logs and new sessions are read only
// once HOLD_BACK_MS old, so the other side of a pair has been written by then.

import { createHash, randomUUID } from 'node:crypto';
import { isAddress, networkOf, storableText } from '@panoptes/capabilities';
import {
  IDENTIFIER_PATTERN,
  type EventAction,
  type EventInput,
  type ExtraMonitorView,
  type IdentityInput,
} from '@panoptes/core';
import { z } from 'zod';
import { cutText } from '../close.js';
import { type Invalid, type Skipped, SkipCounter, boundedDetail } from './collector.js';

/** How close a login entry and its session are in time. */
export const TIE_WINDOW_MS = 10_000;
/** How old a log row or a new session must be before it is read. */
export const HOLD_BACK_MS = 120_000;
/** The most failure events one counter rise gives; the rest are counted as capped. */
export const COUNTER_EVENTS_MAX = 50;
/** A counter whose window began longer ago than this is dead: skipped, and its copy dropped. */
export const COUNTER_WINDOW_MAX_MS = 30 * 86_400_000;

export interface MapContext {
  /** The events' source name (monitor, monitor-staging or monitor-production). */
  source: string;
  /** The time of the collection: when a change with no time of its own is said to happen. */
  now: Date;
  /**
   * Whether the source's agent request log is read: each use of a key is then its own key_used
   * event there, and a key's newer last_used_at adds none (so a use is counted once).
   */
  keyUseLogged?: boolean;
}

/** The stored copy of one row of a view read as state, and how many times it has changed. */
export interface Stored {
  value: Record<string, unknown>;
  version: number;
}

/** What one read of a state, session or counter view changes. */
export interface StateChange {
  events: EventInput[];
  upserts: Map<string, Stored>;
  deletes: string[];
  invalid: Invalid[];
}

const NIL_USER = '00000000-0000-0000-0000-000000000000';
const id = z.string().min(1).max(300);
const time = z.date();
const maybe = <T extends z.ZodType>(schema: T) => schema.nullable().optional();

function iso(value: Date | null | undefined): string | null {
  return value === null || value === undefined ? null : value.toISOString();
}

function addressOf(value: string | null | undefined): string | undefined {
  return typeof value === 'string' && isAddress(value) ? value : undefined;
}

/** Text the platform stores as a target id or user agent: cut to `max`, none when empty. */
function storable(value: string | null | undefined, max: number): string | undefined {
  if (typeof value !== 'string') return undefined;
  const cut = [...value.replaceAll(String.fromCharCode(0), '')].slice(0, max).join('');
  return cut.length === 0 || !cut.isWellFormed() ? undefined : cut;
}

/** Maximum characters permitted by `activity_state.key` (`activity_state_key_check`). */
export const STATE_KEY_MAX = 300;
/**
 * Maximum characters emitted for composite `target.id` values (such as Postgres function
 * signatures), leaving room for `<target_kind>:` so `alerts.subject_key` stays within 300 chars
 * without truncating the hash suffix.
 */
export const TARGET_ID_MAX = 250;
const KEY_HASH_LEN = 32;

function eventKeyHash(value: string): string {
  return createHash('sha256').update(value).digest('hex').slice(0, KEY_HASH_LEN);
}

/**
 * Deterministically bounds a state or target key to `max` characters (default 300). Short
 * well-formed storable keys are preserved verbatim; longer (or empty) keys keep a UTF-16
 * surrogate-safe prefix followed by `#<32-hex-sha256(raw)>` so distinct overloads sharing the
 * same prefix never collide.
 */
export function boundedStateKey(raw: string, max = STATE_KEY_MAX): string {
  const safe = storableText(raw);
  if (safe.length >= 1 && safe.length <= max) return safe;
  const hash = eventKeyHash(raw);
  const prefixMax = max - KEY_HASH_LEN - 1;
  if (prefixMax <= 0) return hash.slice(0, max);
  const prefix = cutText(raw, prefixMax);
  return `${prefix}#${hash}`;
}

function boundedTargetId(
  value: string | null | undefined,
  max = TARGET_ID_MAX
): string | undefined {
  if (typeof value !== 'string') return undefined;
  const stripped = value.replaceAll(String.fromCharCode(0), '');
  if (stripped.length === 0) return undefined;
  const bounded = boundedStateKey(stripped, max);
  return bounded.length === 0 || !bounded.isWellFormed() ? undefined : bounded;
}

function boundedTarget(kind: string, value: string | null | undefined): Target {
  const targetId = boundedTargetId(value);
  return targetId === undefined ? { kind } : { kind, id: targetId };
}

function cronTargetOf(jobname: unknown, fallbackKey: string): Target {
  return boundedTarget('cron_job', boundedTargetId(str(jobname)) ?? fallbackKey);
}

function safeIdPart(value: string, maxLen = 80): string {
  return value.length <= maxLen && IDENTIFIER_PATTERN.test(value) ? value : eventKeyHash(value);
}

function base(ctx: MapContext, eventId: string, at: Date, action: EventAction): EventInput {
  return {
    source: ctx.source,
    event_id: eventId,
    at: at.toISOString(),
    actor: { kind: 'system' },
    action,
  };
}

/** Parses each row with `schema`; a row that does not fit is reported by position. */
function parseRows<T>(
  rows: readonly unknown[],
  schema: z.ZodType<T>,
  invalid: Invalid[]
): { row: T; position: number }[] {
  const parsed: { row: T; position: number }[] = [];
  rows.forEach((raw, position) => {
    const result = schema.safeParse(raw);
    if (result.success) parsed.push({ row: result.data, position });
    else invalid.push({ position, reason: 'the row does not have the view shape' });
  });
  return parsed;
}

// Auth audit entries.

/** Supabase's action to the platform's. Unlisted actions are skipped and counted by kind. */
const AUDIT_ACTIONS: Readonly<Record<string, EventAction>> = {
  login: 'sign_in',
  logout: 'sign_out',
  user_signedup: 'account_created',
  invite_accepted: 'account_created',
  user_repeated_signup: 'account_created',
  user_invited: 'admin_action',
  user_deleted: 'admin_action',
  user_updated_password: 'password_changed',
  user_recovery_requested: 'password_reset_requested',
  user_modified: 'account_changed',
  user_confirmation_requested: 'verification_requested',
  token_refreshed: 'session_refreshed',
  token_revoked: 'session_revoked',
  factor_in_progress: 'mfa_changed',
  factor_unenrolled: 'mfa_changed',
  factor_deleted: 'mfa_changed',
  factor_updated: 'mfa_changed',
  passkey_created: 'mfa_changed',
  passkey_updated: 'mfa_changed',
  passkey_deleted: 'mfa_changed',
  recovery_codes_generated: 'mfa_changed',
  recovery_codes_regenerated: 'mfa_changed',
  recovery_codes_deleted: 'mfa_changed',
};

/** Actions one user takes on another (Supabase's `team` log type): the actor acts as an admin. */
const ON_ANOTHER_USER = new Set(['user_invited', 'user_deleted']);
/** Actions Supabase records for an attempt that did not succeed. */
const FAILED = new Set(['user_repeated_signup']);

const auditRowSchema = z.object({
  id,
  created_at: time,
  ip_address: maybe(z.string()),
  action: maybe(z.string()),
  actor_id: maybe(z.string()),
  log_type: maybe(z.string()),
});

/** The session a login entry is tied to, as read from the source. */
export interface SessionTie {
  session_id: string;
  ip_address: string | null;
  user_agent: string | null;
}

/**
 * Events for auth audit entries. `ties` gives a login entry's session; `spokeForItself` says
 * whether a session was already stored as a sign-in of its own, in which case its login adds none.
 */
export function auditEvents(
  ctx: MapContext,
  rows: readonly unknown[],
  ties: ReadonlyMap<string, SessionTie>,
  spokeForItself: (sessionId: string) => boolean
): { events: EventInput[]; skipped: Skipped[]; invalid: Invalid[]; tied: number } {
  const events: EventInput[] = [];
  const skipped = new SkipCounter();
  const invalid: Invalid[] = [];
  let tied = 0;
  for (const { row } of parseRows(rows, auditRowSchema, invalid)) {
    const written = row.action ?? '';
    const action = AUDIT_ACTIONS[written];
    if (action === undefined) {
      skipped.add(written);
      continue;
    }
    const tie = written === 'login' ? ties.get(row.id) : undefined;
    if (tie !== undefined && spokeForItself(tie.session_id)) {
      tied += 1;
      continue;
    }
    const actorId = storable(row.actor_id, 300);
    const event = base(ctx, `auth_audit_entries:${row.id}`, row.created_at, action);
    if (actorId === undefined) event.actor = { kind: 'anonymous' };
    else if (actorId === NIL_USER) event.actor = { kind: 'system' };
    else event.actor = { kind: ON_ANOTHER_USER.has(written) ? 'admin' : 'user', id: actorId };
    if (FAILED.has(written)) event.outcome = 'failure';
    const ip = addressOf(tie?.ip_address) ?? addressOf(row.ip_address);
    if (ip !== undefined) event.ip = ip;
    const agent = storable(tie?.user_agent, 1_000);
    if (agent !== undefined) event.user_agent = agent;
    event.detail = boundedDetail({
      source_view: 'auth_audit_entries',
      source_action: written,
      log_type: row.log_type ?? null,
      ...(written === 'login' ? { session: tie === undefined ? 'none' : 'tied' } : {}),
    });
    events.push(event);
  }
  return { events, skipped: skipped.list(), invalid, tied };
}

// Sessions.

const sessionRowSchema = z.object({
  id,
  user_id: id,
  created_at: time,
  updated_at: maybe(time),
  refreshed_at: maybe(time),
  not_after: maybe(time),
  aal: maybe(z.string()),
  ip_address: maybe(z.string()),
  user_agent: maybe(z.string()),
});

/**
 * The sign-ins among `rows` (auth sessions read in full) and the stored copies to keep. A new
 * session is a sign-in (under its login entry's id when `loginTies` names one); one younger than
 * HOLD_BACK_MS is left for the next read. A refreshed session updates its copy and is no sign-in.
 * A stored session no longer read has ended: its copy is dropped. No copy holds the address, only
 * its network.
 */
export function sessionChanges(
  ctx: MapContext,
  previous: ReadonlyMap<string, Stored>,
  rows: readonly unknown[],
  loginTies: ReadonlyMap<string, string>
): StateChange & { deferred: number } {
  const events: EventInput[] = [];
  const upserts = new Map<string, Stored>();
  const invalid: Invalid[] = [];
  const seen = new Set<string>();
  let deferred = 0;
  for (const { row } of parseRows(rows, sessionRowSchema, invalid)) {
    seen.add(row.id);
    const known = previous.get(row.id);
    const value = {
      user_id: row.user_id,
      created_at: iso(row.created_at),
      refreshed_at: iso(row.refreshed_at),
      updated_at: iso(row.updated_at),
      network: networkOf(addressOf(row.ip_address) ?? null),
      aal: row.aal ?? null,
    };
    if (known !== undefined) {
      const next = { ...value, emitted: known.value.emitted ?? null };
      if (JSON.stringify(next) !== JSON.stringify(known.value)) {
        upserts.set(row.id, { value: next, version: known.version + 1 });
      }
      continue;
    }
    if (row.created_at.getTime() > ctx.now.getTime() - HOLD_BACK_MS) {
      deferred += 1;
      continue;
    }
    const login = loginTies.get(row.id);
    const event = base(
      ctx,
      login === undefined ? `auth_sessions:${row.id}` : `auth_audit_entries:${login}`,
      row.created_at,
      'sign_in'
    );
    event.actor = { kind: 'user', id: row.user_id };
    const ip = addressOf(row.ip_address);
    if (ip !== undefined) event.ip = ip;
    const agent = storable(row.user_agent, 1_000);
    if (agent !== undefined) event.user_agent = agent;
    event.detail = {
      source_view: 'auth_sessions',
      aal: row.aal ?? null,
      tied_login: login !== undefined,
      ...(login === undefined ? {} : { source_action: 'login' }),
    };
    events.push(event);
    upserts.set(row.id, {
      value: { ...value, emitted: login === undefined ? 'session' : 'login' },
      version: 1,
    });
  }
  const deletes = [...previous.keys()].filter((key) => !seen.has(key));
  return { events, upserts, deletes, invalid, deferred };
}

// Logs: staff actions and agent requests.

export const LOG_VIEWS = [
  'admin_ai_allowance_actions',
  'admin_credit_actions',
  'admin_subscription_actions',
  'admin_trial_extensions',
  'enterprise_access_audit',
  'app_config_changes',
  'agent_requests',
  'share_lookup_events',
  'webhook_receipts',
] as const;
export type LogView = (typeof LOG_VIEWS)[number];

const WEBHOOK_FAILED_STATUSES = new Set([
  'failed',
  'failure',
  'rejected',
  'error',
  'invalid_signature',
  'unauthorized',
  'denied',
  'dead_letter',
]);

const WEBHOOK_REJECTED_STATUSES = new Set([
  'rejected',
  'invalid_signature',
  'unauthorized',
  'denied',
]);

const staffBase = z.object({ changed_by: maybe(id), created_at: time });
const LOG_SCHEMAS = {
  admin_ai_allowance_actions: staffBase.extend({
    id,
    request_id: maybe(id),
    grant_id: maybe(id),
    action: maybe(z.string()),
  }),
  admin_credit_actions: staffBase.extend({
    id,
    request_id: maybe(id),
    user_id: maybe(id),
    organization_id: maybe(id),
    action: maybe(z.string()),
  }),
  admin_subscription_actions: staffBase.extend({
    id,
    subscription_id: maybe(id),
    user_id: maybe(id),
    organization_id: maybe(id),
    action: maybe(z.string()),
  }),
  admin_trial_extensions: staffBase.extend({
    id,
    user_id: maybe(id),
    previous_ends_at: maybe(time),
    new_ends_at: maybe(time),
  }),
  enterprise_access_audit: staffBase.extend({
    request_id: id,
    grant_id: maybe(id),
    organization_id: maybe(id),
    action: maybe(z.string()),
    operator_role: maybe(z.string()),
  }),
  app_config_changes: staffBase.extend({ id, setting_name: maybe(z.string()) }),
  agent_requests: z.object({
    id,
    agent_credential_id: maybe(id),
    user_id: maybe(id),
    organization_id: maybe(id),
    project_id: maybe(id),
    op: maybe(z.string()),
    http_status: maybe(z.number().int()),
    error_kind: maybe(z.string()),
    dry_run: maybe(z.string()),
    surface: maybe(z.string()),
    created_at: time,
  }),
  share_lookup_events: z.object({
    id,
    occurred_at: time,
    share_family: z.string().min(1).max(300),
    outcome: z.string().min(1).max(64),
    token_hash_prefix: maybe(z.string()),
    client_address: maybe(z.string()),
  }),
  webhook_receipts: z.object({
    provider: z.string().min(1).max(200),
    event_id: z.string().min(1).max(500),
    event_type: maybe(z.string()),
    status: maybe(z.string()),
    attempts: maybe(z.number().int()),
    received_at: maybe(time),
    processed_at: maybe(time),
    updated_at: time,
    _wm_at: maybe(z.string()),
  }),
} as const;

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function uuidOrUndefined(value: string | null | undefined): string | undefined {
  return typeof value === 'string' && UUID.test(value) ? value : undefined;
}

type Target = NonNullable<EventInput['target']>;

function target(kind: string, value: string | null | undefined): Target {
  const targetId = storable(value, 300);
  return targetId === undefined ? { kind } : { kind, id: targetId };
}

function withOrg(event: EventInput, org: string | null | undefined, project?: string | null) {
  const orgId = uuidOrUndefined(org);
  if (orgId !== undefined) event.org_id = orgId;
  const projectId = uuidOrUndefined(project);
  if (projectId !== undefined) event.project_id = projectId;
}

/** Events for rows of a staff-action log or the agent request log. */
export function logEvents(
  ctx: MapContext,
  view: LogView,
  rows: readonly unknown[]
): { events: EventInput[]; invalid: Invalid[] } {
  const events: EventInput[] = [];
  const invalid: Invalid[] = [];
  if (view === 'agent_requests') {
    for (const { row } of parseRows(rows, LOG_SCHEMAS.agent_requests, invalid)) {
      const event = base(ctx, `agent_requests:${row.id}`, row.created_at, 'key_used');
      const key = storable(row.agent_credential_id, 300);
      const user = storable(row.user_id, 300);
      event.actor =
        key !== undefined
          ? { kind: 'api_key', id: key }
          : user !== undefined
            ? { kind: 'user', id: user }
            : { kind: 'anonymous' };
      const status = row.http_status ?? null;
      if (status === 401 || status === 403) event.outcome = 'denied';
      else if (status !== null && status >= 400) event.outcome = 'failure';
      else event.outcome = 'success';
      withOrg(event, row.organization_id, row.project_id);
      event.detail = boundedDetail({
        source_view: view,
        via: 'request',
        op: row.op ?? null,
        http_status: status,
        error_kind: row.error_kind ?? null,
        dry_run: row.dry_run ?? null,
        surface: row.surface ?? null,
      });
      events.push(event);
    }
    return { events, invalid };
  }
  if (view === 'share_lookup_events') {
    for (const { row } of parseRows(rows, LOG_SCHEMAS.share_lookup_events, invalid)) {
      let action: EventAction | undefined;
      let outcome: EventInput['outcome'] = 'success';
      if (row.outcome === 'miss') {
        action = 'share_not_found';
        outcome = 'failure';
      } else if (
        row.outcome === 'expired' ||
        row.outcome === 'revoked' ||
        row.outcome === 'rate_limited'
      ) {
        action = 'share_verify_failed';
        outcome = row.outcome === 'rate_limited' ? 'denied' : 'failure';
      } else if (row.outcome === 'ok') {
        action = 'share_verify';
        outcome = 'success';
      }
      if (action === undefined) continue;
      const event = base(ctx, `share_lookup_events:${safeIdPart(row.id)}`, row.occurred_at, action);
      event.actor = { kind: 'anonymous' };
      event.outcome = outcome;
      event.target = target('share_family', row.share_family);
      const ip = addressOf(row.client_address);
      if (ip !== undefined) event.ip = ip;
      event.detail = boundedDetail({
        source_view: view,
        source_action: row.outcome,
        share_family: row.share_family,
        token_hash_prefix: row.token_hash_prefix ?? null,
      });
      events.push(event);
    }
    return { events, invalid };
  }
  if (view === 'webhook_receipts') {
    for (const { row } of parseRows(rows, LOG_SCHEMAS.webhook_receipts, invalid)) {
      const statusLower = (row.status ?? '').trim().toLowerCase();
      const attempts = row.attempts ?? 1;
      const isFailed =
        WEBHOOK_FAILED_STATUSES.has(statusLower) ||
        statusLower.startsWith('fail') ||
        statusLower.startsWith('reject');
      const isRejected =
        WEBHOOK_REJECTED_STATUSES.has(statusLower) || statusLower.startsWith('reject');
      let action: EventAction | undefined;
      if (isFailed) action = 'webhook_failed';
      else if (attempts >= 3) action = 'webhook_replayed';
      if (action === undefined) continue;
      const updatedAtKey =
        typeof row._wm_at === 'string' && row._wm_at !== ''
          ? row._wm_at
          : row.updated_at.toISOString();
      const hash = eventKeyHash(
        `${row.provider}\0${row.event_id}\0${statusLower}\0${String(attempts)}\0${updatedAtKey}`
      );
      const event = base(ctx, `webhook_receipts:${action}:${hash}`, row.updated_at, action);
      event.actor = { kind: 'system' };
      event.outcome = action === 'webhook_failed' && isRejected ? 'denied' : 'failure';
      event.target = target('webhook_provider', row.provider);
      event.detail = boundedDetail({
        source_view: view,
        source_action: row.status ?? null,
        provider: row.provider,
        event_id: storable(row.event_id, 200) ?? null,
        event_type: row.event_type ?? null,
        attempts,
        received_at: iso(row.received_at),
        processed_at: iso(row.processed_at),
      });
      events.push(event);
    }
    return { events, invalid };
  }
  const staff = (
    key: string,
    row: { changed_by?: string | null | undefined; created_at: Date }
  ) => {
    const event = base(ctx, `${view}:${key}`, row.created_at, 'admin_action');
    const by = storable(row.changed_by, 300);
    event.actor = by === undefined ? { kind: 'system' } : { kind: 'admin', id: by };
    return event;
  };
  const push = (event: EventInput, detail: Record<string, unknown>) => {
    event.detail = boundedDetail({ source_view: view, ...detail });
    events.push(event);
  };
  switch (view) {
    case 'admin_ai_allowance_actions':
      for (const { row } of parseRows(rows, LOG_SCHEMAS[view], invalid)) {
        const event = staff(row.id, row);
        event.target = target('ai_allowance_grant', row.grant_id);
        push(event, { source_action: row.action ?? null, request_id: row.request_id ?? null });
      }
      break;
    case 'admin_credit_actions':
      for (const { row } of parseRows(rows, LOG_SCHEMAS[view], invalid)) {
        const event = staff(row.id, row);
        event.target =
          row.user_id === null || row.user_id === undefined
            ? target('organisation', row.organization_id)
            : target('user', row.user_id);
        withOrg(event, row.organization_id);
        push(event, { source_action: row.action ?? null, request_id: row.request_id ?? null });
      }
      break;
    case 'admin_subscription_actions':
      for (const { row } of parseRows(rows, LOG_SCHEMAS[view], invalid)) {
        const event = staff(row.id, row);
        event.target = target('subscription', row.subscription_id);
        withOrg(event, row.organization_id);
        push(event, { source_action: row.action ?? null, user_id: row.user_id ?? null });
      }
      break;
    case 'admin_trial_extensions':
      for (const { row } of parseRows(rows, LOG_SCHEMAS[view], invalid)) {
        const event = staff(row.id, row);
        event.target = target('user', row.user_id);
        push(event, {
          source_action: 'trial_extended',
          previous_ends_at: iso(row.previous_ends_at),
          new_ends_at: iso(row.new_ends_at),
        });
      }
      break;
    case 'enterprise_access_audit':
      for (const { row } of parseRows(rows, LOG_SCHEMAS[view], invalid)) {
        const event = staff(row.request_id, row);
        event.target = target('organisation', row.organization_id);
        withOrg(event, row.organization_id);
        push(event, {
          source_action: row.action ?? null,
          operator_role: row.operator_role ?? null,
          grant_id: row.grant_id ?? null,
        });
      }
      break;
    case 'app_config_changes':
      for (const { row } of parseRows(rows, LOG_SCHEMAS[view], invalid)) {
        const event = staff(row.id, row);
        event.target = target('app_setting', row.setting_name);
        push(event, { source_action: 'setting_changed' });
      }
      break;
  }
  return { events, invalid };
}

// State: memberships, invitations, staff admins and agent keys.

export const STATE_VIEWS = [
  'admin_users',
  'organization_members',
  'project_members',
  'organization_invites',
  'project_invites',
  'agent_credentials',
  'catalog_rls_status',
  'catalog_definer_functions',
  'cron_jobs',
] as const;
export type StateView = (typeof STATE_VIEWS)[number];

const STATE_SCHEMAS = {
  admin_users: z.object({ user_id: maybe(id), role: maybe(z.string()), created_at: time }),
  organization_members: z.object({
    id,
    organization_id: id,
    user_id: id,
    role: maybe(z.string()),
    created_at: time,
    updated_at: maybe(time),
  }),
  project_members: z.object({
    id,
    project_id: id,
    user_id: id,
    role: maybe(z.string()),
    added_by: maybe(id),
    created_at: time,
    updated_at: maybe(time),
    expires_at: maybe(time),
  }),
  organization_invites: z.object({
    id,
    organization_id: id,
    role: maybe(z.string()),
    status: maybe(z.string()),
    invited_by: maybe(id),
    created_at: time,
    expires_at: maybe(time),
    accepted_at: maybe(time),
  }),
  project_invites: z.object({
    id,
    project_id: id,
    role: maybe(z.string()),
    status: maybe(z.string()),
    invited_by: maybe(id),
    created_at: time,
    expires_at: maybe(time),
    accepted_at: maybe(time),
  }),
  agent_credentials: z.object({
    id,
    user_id: id,
    organization_id: maybe(id),
    project_id: maybe(id),
    scopes: maybe(z.array(z.string())),
    audience: maybe(z.string()),
    expires_at: maybe(time),
    last_used_at: maybe(time),
    revoked_at: maybe(time),
    created_at: time,
  }),
  catalog_rls_status: z.object({
    table_schema: z.string().min(1).max(200),
    table_name: z.string().min(1).max(200),
    rls_enabled: z.boolean(),
    rls_forced: z.boolean(),
    policy_count: z.number().int(),
  }),
  catalog_definer_functions: z.object({
    function_schema: z.string().min(1).max(200),
    function_name: z.string().min(1).max(200),
    identity_args: z.string().max(4_000),
    has_search_path: z.boolean(),
    anon_execute: z.boolean(),
    authenticated_execute: z.boolean(),
    public_execute: z.boolean(),
  }),
  cron_jobs: z.object({
    jobid: z
      .union([z.string().min(1).max(64), z.number().int(), z.bigint()])
      .transform((value) => String(value)),
    jobname: maybe(z.string()),
    schedule: maybe(z.string()),
    active: maybe(z.boolean()),
    nodename: maybe(z.string()),
    database: maybe(z.string()),
    username: maybe(z.string()),
  }),
} as const;

/** One row of a state view, normalised: its key, its stored copy and the change rules' inputs. */
interface StateRow {
  key: string;
  value: Record<string, unknown>;
  createdAt: Date | null;
}

function stateRows(view: StateView, rows: readonly unknown[], invalid: Invalid[]): StateRow[] {
  switch (view) {
    case 'admin_users':
      return parseRows(rows, STATE_SCHEMAS[view], invalid).map(({ row }) => ({
        key: boundedStateKey(row.user_id ?? `none:${row.created_at.toISOString()}`),
        value: {
          user_id: row.user_id ?? null,
          role: row.role ?? null,
          created_at: iso(row.created_at),
        },
        createdAt: row.created_at,
      }));
    case 'organization_members':
      return parseRows(rows, STATE_SCHEMAS[view], invalid).map(({ row }) => ({
        key: boundedStateKey(row.id),
        value: {
          organization_id: row.organization_id,
          user_id: row.user_id,
          role: row.role ?? null,
          created_at: iso(row.created_at),
          updated_at: iso(row.updated_at),
        },
        createdAt: row.created_at,
      }));
    case 'project_members':
      return parseRows(rows, STATE_SCHEMAS[view], invalid).map(({ row }) => ({
        key: boundedStateKey(row.id),
        value: {
          project_id: row.project_id,
          user_id: row.user_id,
          role: row.role ?? null,
          added_by: row.added_by ?? null,
          created_at: iso(row.created_at),
          updated_at: iso(row.updated_at),
          expires_at: iso(row.expires_at),
        },
        createdAt: row.created_at,
      }));
    case 'organization_invites':
    case 'project_invites':
      return parseRows(
        rows,
        z.union([STATE_SCHEMAS.organization_invites, STATE_SCHEMAS.project_invites]),
        invalid
      ).map(({ row }) => ({
        key: boundedStateKey(row.id),
        value: {
          organization_id: 'organization_id' in row ? row.organization_id : null,
          project_id: 'project_id' in row ? row.project_id : null,
          role: row.role ?? null,
          status: row.status ?? null,
          invited_by: row.invited_by ?? null,
          created_at: iso(row.created_at),
          expires_at: iso(row.expires_at),
          accepted_at: iso(row.accepted_at),
        },
        createdAt: row.created_at,
      }));
    case 'agent_credentials':
      return parseRows(rows, STATE_SCHEMAS[view], invalid).map(({ row }) => ({
        key: boundedStateKey(row.id),
        value: {
          user_id: row.user_id,
          organization_id: row.organization_id ?? null,
          project_id: row.project_id ?? null,
          scopes: row.scopes ?? [],
          audience: row.audience ?? null,
          expires_at: iso(row.expires_at),
          last_used_at: iso(row.last_used_at),
          revoked_at: iso(row.revoked_at),
          created_at: iso(row.created_at),
        },
        createdAt: row.created_at,
      }));
    case 'catalog_rls_status':
      return parseRows(rows, STATE_SCHEMAS[view], invalid).map(({ row }) => ({
        key: boundedStateKey(`${row.table_schema}.${row.table_name}`),
        value: {
          table_schema: row.table_schema,
          table_name: row.table_name,
          rls_enabled: row.rls_enabled,
          rls_forced: row.rls_forced,
          policy_count: row.policy_count,
        },
        createdAt: null,
      }));
    case 'catalog_definer_functions':
      return parseRows(rows, STATE_SCHEMAS[view], invalid).map(({ row }) => ({
        key: boundedStateKey(`${row.function_schema}.${row.function_name}(${row.identity_args})`),
        value: {
          function_schema: row.function_schema,
          function_name: row.function_name,
          identity_args: row.identity_args,
          has_search_path: row.has_search_path,
          anon_execute: row.anon_execute,
          authenticated_execute: row.authenticated_execute,
          public_execute: row.public_execute,
        },
        createdAt: null,
      }));
    case 'cron_jobs':
      return parseRows(rows, STATE_SCHEMAS[view], invalid).map(({ row }) => ({
        key: boundedStateKey(row.jobid),
        value: {
          jobid: row.jobid,
          jobname: row.jobname ?? null,
          schedule: row.schedule ?? null,
          active: row.active ?? null,
          nodename: row.nodename ?? null,
          database: row.database ?? null,
          username: row.username ?? null,
        },
        createdAt: null,
      }));
  }
}

const str = (value: unknown): string | null => (typeof value === 'string' ? value : null);
const dateOf = (value: unknown): Date | null =>
  typeof value === 'string' ? new Date(value) : null;

/**
 * The events and stored copies for one full read of a state view. The first read of a view
 * (`initialised` false) stores every row and emits nothing.
 */
export function stateChanges(
  ctx: MapContext,
  view: StateView,
  previous: ReadonlyMap<string, Stored>,
  rows: readonly unknown[],
  initialised: boolean
): StateChange {
  const events: EventInput[] = [];
  const upserts = new Map<string, Stored>();
  const invalid: Invalid[] = [];
  const now = ctx.now;
  const seen = new Set<string>();
  for (const row of stateRows(view, rows, invalid)) {
    seen.add(row.key);
    const known = previous.get(row.key);
    const value: Record<string, unknown> = { ...row.value };
    const version = known === undefined ? 1 : known.version + 1;
    const created = (row.createdAt ?? now).toISOString();
    const keyPart = safeIdPart(row.key);
    const emit = (action: EventAction, at: Date, suffix: string): EventInput => {
      const event = base(ctx, `${view}:${keyPart}:${created}:${suffix}`, at, action);
      events.push(event);
      return event;
    };
    const changeId = (action: EventAction) => `${version}:${action}`;
    const old = known?.value;
    if (view === 'organization_invites' || view === 'project_invites') {
      value.expired_seen = old?.expired_seen === true;
    }
    if (!initialised) {
      if (view === 'organization_invites' || view === 'project_invites') {
        value.expired_seen = isExpired(value, now);
      }
      upserts.set(row.key, { value, version: 1 });
      continue;
    }
    describeChange(view, value, old, {
      emit,
      changeId,
      added: known === undefined,
      created,
      now,
      key: row.key,
      createdAt: row.createdAt ?? now,
      keyUseLogged: ctx.keyUseLogged === true,
    });
    if (known === undefined || JSON.stringify(value) !== JSON.stringify(known.value)) {
      upserts.set(row.key, { value, version });
    }
  }
  const deletes: string[] = [];
  for (const [key, known] of previous) {
    if (seen.has(key)) continue;
    deletes.push(key);
    if (!initialised) continue;
    const removed = removedEvent(ctx, view, key, known);
    if (removed !== undefined) events.push(removed);
  }
  return { events, upserts, deletes, invalid };
}

function isExpired(value: Record<string, unknown>, now: Date): boolean {
  if (value.status === 'expired') return true;
  const expires = dateOf(value.expires_at);
  return value.status === 'pending' && expires !== null && expires.getTime() <= now.getTime();
}

interface ChangeTools {
  emit: (action: EventAction, at: Date, suffix: string) => EventInput;
  changeId: (action: EventAction) => string;
  added: boolean;
  created: string;
  now: Date;
  /** The row's key: the invitation's or the agent key's id, for a target. */
  key: string;
  createdAt: Date;
  /** The request log is read too (MapContext.keyUseLogged). */
  keyUseLogged: boolean;
}

function userTarget(userId: unknown): Target {
  return target('user', str(userId));
}

function describeChange(
  view: StateView,
  value: Record<string, unknown>,
  old: Record<string, unknown> | undefined,
  tools: ChangeTools
): void {
  const { emit, changeId, added, now, createdAt } = tools;
  const detail = (extra: Record<string, unknown>) => boundedDetail({ source_view: view, ...extra });
  const updatedAt = dateOf(value.updated_at) ?? now;
  switch (view) {
    case 'organization_members':
    case 'project_members': {
      const scoped = (event: EventInput) =>
        withOrg(event, str(value.organization_id), str(value.project_id));
      if (added) {
        const event = emit('member_added', createdAt, 'added');
        const by = str(value.added_by);
        if (by !== null) event.actor = { kind: 'user', id: by };
        event.target = userTarget(value.user_id);
        scoped(event);
        event.detail = detail({ role: value.role });
        return;
      }
      if (old === undefined) return;
      if (old.role !== value.role) {
        const event = emit('role_change', updatedAt, changeId('role_change'));
        event.target = userTarget(value.user_id);
        scoped(event);
        event.detail = detail({ from: old.role ?? null, to: value.role });
      }
      if (view === 'project_members' && old.expires_at !== value.expires_at) {
        const event = emit('member_expiry_changed', updatedAt, changeId('member_expiry_changed'));
        event.target = userTarget(value.user_id);
        scoped(event);
        event.detail = detail({ from: old.expires_at ?? null, to: value.expires_at });
      }
      return;
    }
    case 'organization_invites':
    case 'project_invites': {
      const scoped = (event: EventInput) => {
        withOrg(event, str(value.organization_id), str(value.project_id));
        event.target = { kind: 'invite', id: tools.key };
      };
      const by = str(value.invited_by);
      if (added) {
        const event = emit('invite_created', createdAt, 'added');
        if (by !== null) event.actor = { kind: 'user', id: by };
        scoped(event);
        event.detail = detail({ role: value.role, status: value.status });
      }
      const was = old?.status ?? (added ? 'pending' : null);
      if (value.status === 'accepted' && was !== 'accepted') {
        const event = emit(
          'invite_accepted',
          dateOf(value.accepted_at) ?? now,
          changeId('invite_accepted')
        );
        scoped(event);
        event.detail = detail({ role: value.role });
      }
      if (value.status === 'revoked' && was !== 'revoked') {
        const event = emit('invite_revoked', now, changeId('invite_revoked'));
        scoped(event);
        event.detail = detail({ role: value.role });
      }
      if (value.expired_seen !== true && isExpired(value, now)) {
        value.expired_seen = true;
        const event = emit(
          'invite_expired',
          dateOf(value.expires_at) ?? now,
          changeId('invite_expired')
        );
        scoped(event);
        event.detail = detail({ role: value.role, status: value.status });
      }
      return;
    }
    case 'admin_users': {
      if (added) {
        const event = emit('role_change', createdAt, 'added');
        event.target = userTarget(value.user_id);
        event.detail = detail({ change: 'staff_admin_added', staff_role: value.role });
        return;
      }
      if (old !== undefined && old.role !== value.role) {
        const event = emit('role_change', now, changeId('role_change'));
        event.target = userTarget(value.user_id);
        event.detail = detail({
          change: 'staff_role_changed',
          from: old.role ?? null,
          to: value.role,
        });
      }
      return;
    }
    case 'agent_credentials': {
      const key = { kind: 'api_key', id: tools.key };
      const owner = str(value.user_id);
      const scoped = (event: EventInput) =>
        withOrg(event, str(value.organization_id), str(value.project_id));
      if (added) {
        const event = emit('key_created', createdAt, 'added');
        if (owner !== null) event.actor = { kind: 'user', id: owner };
        event.target = key;
        scoped(event);
        event.detail = detail({ scopes: value.scopes, audience: value.audience });
      }
      if (old === undefined) return;
      const lastUsed = dateOf(value.last_used_at);
      if (!tools.keyUseLogged && lastUsed !== null && old.last_used_at !== value.last_used_at) {
        const event = emit('key_used', lastUsed, changeId('key_used'));
        event.actor = { kind: 'api_key', id: key.id };
        scoped(event);
        event.detail = detail({ via: 'last_used_at' });
      }
      const revoked = dateOf(value.revoked_at);
      if (revoked !== null && old.revoked_at === null) {
        const event = emit('key_revoked', revoked, changeId('key_revoked'));
        if (owner !== null) event.actor = { kind: 'user', id: owner };
        event.target = key;
        scoped(event);
        event.detail = detail({});
      }
      return;
    }
    case 'catalog_rls_status': {
      if (value.rls_enabled !== false) return;
      if (!added && old?.rls_enabled === false) return;
      const event = emit(
        'catalog_rls_disabled',
        now,
        added ? 'added' : changeId('catalog_rls_disabled')
      );
      const tableSchema = str(value.table_schema);
      const tableName = str(value.table_name);
      const tableTarget =
        tableSchema !== null && tableName !== null ? `${tableSchema}.${tableName}` : tools.key;
      event.target = boundedTarget('db_table', tableTarget);
      event.detail = detail({
        change: added ? 'table_added_without_rls' : 'rls_disabled',
        table_schema: value.table_schema ?? null,
        table_name: value.table_name ?? null,
        rls_forced: value.rls_forced ?? null,
        policy_count: value.policy_count ?? null,
      });
      return;
    }
    case 'catalog_definer_functions': {
      if (value.has_search_path !== false) return;
      if (!added && old?.has_search_path === false) return;
      const event = emit(
        'catalog_definer_unpinned',
        now,
        added ? 'added' : changeId('catalog_definer_unpinned')
      );
      const fnSchema = str(value.function_schema);
      const fnName = str(value.function_name);
      const fnSignature =
        fnSchema !== null && fnName !== null
          ? `${fnSchema}.${fnName}(${str(value.identity_args) ?? ''})`
          : tools.key;
      event.target = boundedTarget('db_function', fnSignature);
      event.detail = detail({
        change: added ? 'definer_added_unpinned' : 'search_path_removed',
        function_schema: value.function_schema ?? null,
        function_name: value.function_name ?? null,
        identity_args: cutText(str(value.identity_args) ?? '', 500),
        anon_execute: value.anon_execute ?? null,
        authenticated_execute: value.authenticated_execute ?? null,
        public_execute: value.public_execute ?? null,
      });
      return;
    }
    case 'cron_jobs': {
      const cronTarget = cronTargetOf(value.jobname, tools.key);
      if (added) {
        const event = emit('cron_job_changed', now, 'added');
        event.target = cronTarget;
        event.detail = detail({
          change: 'added',
          jobid: value.jobid ?? null,
          jobname: value.jobname ?? null,
          schedule: value.schedule ?? null,
          active: value.active ?? null,
          nodename: value.nodename ?? null,
          database: value.database ?? null,
          username: value.username ?? null,
        });
        return;
      }
      if (old === undefined) return;
      const fields = ['jobname', 'schedule', 'active', 'nodename', 'database', 'username'] as const;
      const changedFields = fields.filter((field) => old[field] !== value[field]);
      if (changedFields.length === 0) return;
      const change =
        old.active !== true && value.active === true
          ? 'activated'
          : old.active === true && value.active === false
            ? 'deactivated'
            : 'modified';
      const event = emit('cron_job_changed', now, changeId('cron_job_changed'));
      event.target = cronTarget;
      event.detail = detail({
        change,
        changed_fields: changedFields,
        jobid: value.jobid ?? null,
        jobname: value.jobname ?? null,
        previous_schedule: old.schedule ?? null,
        schedule: value.schedule ?? null,
        previous_active: old.active ?? null,
        active: value.active ?? null,
        nodename: value.nodename ?? null,
        database: value.database ?? null,
        username: value.username ?? null,
      });
      return;
    }
  }
}

function removedEvent(
  ctx: MapContext,
  view: StateView,
  key: string,
  known: Stored
): EventInput | undefined {
  const value = known.value;
  const created =
    typeof value.created_at === 'string'
      ? value.created_at
      : view === 'cron_jobs'
        ? ctx.now.toISOString()
        : 'unknown';
  const eventId = `${view}:${safeIdPart(key)}:${created}:removed`;
  if (view === 'organization_members' || view === 'project_members') {
    const event = base(ctx, eventId, ctx.now, 'member_removed');
    event.target = userTarget(value.user_id);
    withOrg(event, str(value.organization_id), str(value.project_id));
    event.detail = { source_view: view, role: value.role ?? null };
    return event;
  }
  if (view === 'admin_users') {
    const event = base(ctx, eventId, ctx.now, 'role_change');
    event.target = userTarget(value.user_id);
    event.detail = {
      source_view: view,
      change: 'staff_admin_removed',
      staff_role: value.role ?? null,
    };
    return event;
  }
  if (view === 'cron_jobs') {
    const event = base(ctx, eventId, ctx.now, 'cron_job_changed');
    event.target = cronTargetOf(value.jobname, key);
    event.detail = boundedDetail({
      source_view: view,
      change: 'removed',
      jobid: value.jobid ?? key,
      jobname: value.jobname ?? null,
      schedule: value.schedule ?? null,
      active: value.active ?? null,
    });
    return event;
  }
  return undefined;
}

// Counters.

export const COUNTER_VIEWS = ['rate_limit_attempts', 'agent_rate_limit_attempts'] as const;
export type CounterView = (typeof COUNTER_VIEWS)[number];

const COUNTER_SCHEMAS = {
  rate_limit_attempts: z.object({
    id,
    address: maybe(z.string()),
    subject_kind: maybe(z.string()),
    user_id: maybe(id),
    endpoint_name: maybe(z.string()),
    attempt_count: z.number().int(),
    window_start: time,
  }),
  agent_rate_limit_attempts: z.object({
    id,
    agent_credential_id: maybe(id),
    op_class: maybe(z.string()),
    attempt_count: z.number().int(),
    window_start: time,
  }),
} as const;

interface CounterRow {
  key: string;
  count: number;
  window: Date;
  /** Builds the event for one counted attempt (per-attempt counters) or the rise (rate limits). */
  event: (eventId: string, rise: number) => EventInput;
}

function counterRows(
  ctx: MapContext,
  view: CounterView,
  rows: readonly unknown[],
  invalid: Invalid[]
): CounterRow[] {
  const detail = (extra: Record<string, unknown>) => boundedDetail({ source_view: view, ...extra });
  switch (view) {
    case 'rate_limit_attempts':
      return parseRows(rows, COUNTER_SCHEMAS[view], invalid).map(({ row }) => ({
        key: boundedStateKey(row.id),
        count: row.attempt_count,
        window: row.window_start,
        event: (eventId, rise) => {
          const event = base(ctx, eventId, ctx.now, 'rate_limit_counted');
          const user = storable(row.user_id, 300);
          event.actor = user === undefined ? { kind: 'anonymous' } : { kind: 'user', id: user };
          const ip = addressOf(row.address);
          if (ip !== undefined) event.ip = ip;
          event.target = target('endpoint', row.endpoint_name);
          event.detail = detail({
            rise,
            attempt_count: row.attempt_count,
            subject_kind: row.subject_kind ?? null,
            endpoint_name: row.endpoint_name ?? null,
          });
          return event;
        },
      }));
    case 'agent_rate_limit_attempts':
      return parseRows(rows, COUNTER_SCHEMAS[view], invalid).map(({ row }) => ({
        key: boundedStateKey(row.id),
        count: row.attempt_count,
        window: row.window_start,
        event: (eventId, rise) => {
          const event = base(ctx, eventId, ctx.now, 'rate_limit_counted');
          const key = storable(row.agent_credential_id, 300);
          event.actor = key === undefined ? { kind: 'anonymous' } : { kind: 'api_key', id: key };
          event.outcome = 'denied';
          event.target = target('op_class', row.op_class);
          event.detail = detail({
            rise,
            attempt_count: row.attempt_count,
            op_class: row.op_class ?? null,
          });
          return event;
        },
      }));
  }
}

function applyCounterRows(
  view: string,
  previous: ReadonlyMap<string, Stored>,
  parsedRows: readonly CounterRow[],
  invalid: Invalid[],
  now: Date,
  initialised: boolean,
  options: { perAttempt: boolean; opaqueKey: boolean }
): StateChange & { capped: number; skipped_old: number } {
  const events: EventInput[] = [];
  const upserts = new Map<string, Stored>();
  const seen = new Set<string>();
  let capped = 0;
  let skippedOld = 0;
  const oldest = now.getTime() - COUNTER_WINDOW_MAX_MS;
  for (const row of parsedRows) {
    if (row.window.getTime() < oldest) {
      skippedOld += 1;
      continue;
    }
    seen.add(row.key);
    const known = previous.get(row.key);
    const window = row.window.toISOString();
    const sameWindow = known !== undefined && known.value.window_start === window;
    const before = typeof known?.value.attempt_count === 'number' ? known.value.attempt_count : 0;
    let rise: number;
    if (known === undefined) rise = initialised ? row.count : 0;
    else if (!sameWindow || row.count < before) rise = row.count;
    else rise = row.count - before;
    const uid = typeof known?.value.uid === 'string' ? known.value.uid : randomUUID();
    const value = {
      attempt_count: row.count,
      window_start: window,
      ...(options.opaqueKey ? { uid } : {}),
    };
    if (known === undefined || JSON.stringify(value) !== JSON.stringify(known.value)) {
      upserts.set(row.key, { value, version: known === undefined ? 1 : known.version + 1 });
    }
    if (rise <= 0) continue;
    const name = options.opaqueKey ? uid : safeIdPart(row.key);
    if (options.perAttempt) {
      const kept = Math.min(rise, COUNTER_EVENTS_MAX);
      capped += rise - kept;
      for (let n = row.count - kept + 1; n <= row.count; n += 1) {
        events.push(row.event(`${view}:${name}:${window}:${n}`, rise));
      }
    } else {
      events.push(row.event(`${view}:${name}:${window}:${row.count}`, rise));
    }
  }
  const deletes = [...previous.keys()].filter((key) => !seen.has(key));
  return { events, upserts, deletes, invalid, capped, skipped_old: skippedOld };
}

/**
 * The events and stored copies for one full read of a core counter view. A rise since the stored
 * copy is an event carrying the rise. A new window is a reset: its count is the rise. The first
 * read (`initialised` false) stores and emits nothing; a row first seen later rises from zero.
 * A window older than COUNTER_WINDOW_MAX_MS is skipped and its copy dropped.
 */
export function counterChanges(
  ctx: MapContext,
  view: CounterView,
  previous: ReadonlyMap<string, Stored>,
  rows: readonly unknown[],
  initialised: boolean
): StateChange & { capped: number; skipped_old: number } {
  const invalid: Invalid[] = [];
  const parsed = counterRows(ctx, view, rows, invalid);
  return applyCounterRows(view, previous, parsed, invalid, ctx.now, initialised, {
    perAttempt: false,
    opaqueKey: false,
  });
}

// Config-driven extra views (PANOPTES_MONITOR_EXTRA_VIEWS / PANOPTES_MONITOR_CONFIG_PATH).

function asRecord(raw: unknown): Record<string, unknown> | null {
  return typeof raw === 'object' && raw !== null && !Array.isArray(raw)
    ? (raw as Record<string, unknown>)
    : null;
}

function asDate(value: unknown): Date | null {
  if (value instanceof Date && !Number.isNaN(value.getTime())) return value;
  if (typeof value === 'string') {
    const parsed = new Date(value);
    if (!Number.isNaN(parsed.getTime())) return parsed;
  }
  return null;
}

function asInt(value: unknown): number | null {
  if (typeof value === 'number' && Number.isInteger(value)) return value;
  if (typeof value === 'string' && /^-?[0-9]+$/.test(value)) {
    const parsed = Number(value);
    if (Number.isSafeInteger(parsed)) return parsed;
  }
  return null;
}

function asScalarText(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (typeof value === 'number' || typeof value === 'bigint' || typeof value === 'boolean') {
    return String(value);
  }
  if (value instanceof Date && !Number.isNaN(value.getTime())) return value.toISOString();
  return null;
}

function normaliseJsonField(value: unknown): unknown {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) return value.toISOString();
  if (typeof value === 'bigint') return value.toString();
  if (Array.isArray(value)) return value.map(normaliseJsonField);
  return value;
}

function compositeKey(record: Record<string, unknown>, cols: readonly string[]): string | null {
  const parts: string[] = [];
  for (const col of cols) {
    const text = asScalarText(record[col]);
    if (text === null || text === '') return null;
    parts.push(text);
  }
  return boundedStateKey(parts.join(':'));
}

function applyOptionalActor(
  event: EventInput,
  record: Record<string, unknown>,
  actorCol: string | undefined,
  actorKind: EventInput['actor']['kind'] | undefined
): void {
  const actorId =
    actorCol === undefined ? undefined : storable(asScalarText(record[actorCol]), 300);
  const kind = actorKind ?? (actorId !== undefined ? 'user' : 'system');
  if (kind === 'anonymous' || kind === 'system' || actorId === undefined) {
    event.actor = { kind: kind === 'anonymous' ? 'anonymous' : 'system' };
  } else {
    event.actor = { kind, id: actorId };
  }
}

/** Maps rows of a config-driven extra `log` view to events. */
export function extraLogEvents(
  ctx: MapContext,
  spec: Extract<ExtraMonitorView, { kind: 'log' }>,
  rows: readonly unknown[]
): { events: EventInput[]; invalid: Invalid[] } {
  const events: EventInput[] = [];
  const invalid: Invalid[] = [];
  rows.forEach((raw, position) => {
    const record = asRecord(raw);
    if (record === null) {
      invalid.push({ position, reason: 'the row does not have the view shape' });
      return;
    }
    const at = asDate(record[spec.time_col]);
    const key = asScalarText(record[spec.key_col]);
    if (at === null || key === null || key === '') {
      invalid.push({ position, reason: 'the row does not have the view shape' });
      return;
    }
    const event = base(ctx, `${spec.view}:${safeIdPart(key)}`, at, spec.action);
    applyOptionalActor(event, record, spec.actor_col, spec.actor_kind);
    if (spec.outcome !== undefined) event.outcome = spec.outcome;
    if (spec.target_kind !== undefined) {
      const targetVal = spec.target_col === undefined ? key : asScalarText(record[spec.target_col]);
      event.target = boundedTarget(spec.target_kind, targetVal);
    }
    if (spec.ip_col !== undefined) {
      const ip = addressOf(asScalarText(record[spec.ip_col]));
      if (ip !== undefined) event.ip = ip;
    }
    if (spec.org_col !== undefined || spec.project_col !== undefined) {
      withOrg(
        event,
        spec.org_col === undefined ? undefined : asScalarText(record[spec.org_col]),
        spec.project_col === undefined ? undefined : asScalarText(record[spec.project_col])
      );
    }
    const detail: Record<string, unknown> = { source_view: spec.view };
    for (const [col] of spec.columns) {
      if (col === spec.ip_col) continue;
      detail[col] = normaliseJsonField(record[col]);
    }
    event.detail = boundedDetail(detail);
    events.push(event);
  });
  return { events, invalid };
}

/** Maps rows of a config-driven extra `state` view to events and stored copies. */
export function extraStateChanges(
  ctx: MapContext,
  spec: Extract<ExtraMonitorView, { kind: 'state' }>,
  previous: ReadonlyMap<string, Stored>,
  rows: readonly unknown[],
  initialised: boolean
): StateChange {
  const events: EventInput[] = [];
  const upserts = new Map<string, Stored>();
  const invalid: Invalid[] = [];
  const seen = new Set<string>();
  const now = ctx.now;
  rows.forEach((raw, position) => {
    const record = asRecord(raw);
    if (record === null) {
      invalid.push({ position, reason: 'the row does not have the view shape' });
      return;
    }
    const key = compositeKey(record, spec.key_cols);
    if (key === null) {
      invalid.push({ position, reason: 'the row does not have the view shape' });
      return;
    }
    seen.add(key);
    const value: Record<string, unknown> = {};
    for (const [col] of spec.columns) {
      value[col] = normaliseJsonField(record[col]);
    }
    const known = previous.get(key);
    if (!initialised) {
      upserts.set(key, { value, version: 1 });
      return;
    }
    const version = known === undefined ? 1 : known.version + 1;
    const changed = known === undefined || JSON.stringify(value) !== JSON.stringify(known.value);
    if (!changed) return;
    upserts.set(key, { value, version });
    const createdAt =
      (spec.created_col === undefined ? null : asDate(record[spec.created_col])) ?? now;
    const updatedAt =
      (spec.updated_col === undefined ? null : asDate(record[spec.updated_col])) ?? now;
    const suffix = known === undefined ? 'added' : `${version}:${spec.action}`;
    const event = base(
      ctx,
      `${spec.view}:${safeIdPart(key)}:${createdAt.toISOString()}:${suffix}`,
      known === undefined ? createdAt : updatedAt,
      spec.action
    );
    applyOptionalActor(event, record, spec.actor_col, spec.actor_kind);
    if (spec.target_kind !== undefined) {
      const targetVal = spec.target_col === undefined ? key : asScalarText(record[spec.target_col]);
      event.target = boundedTarget(spec.target_kind, targetVal);
    }
    event.detail = boundedDetail({
      source_view: spec.view,
      change: known === undefined ? 'added' : 'modified',
      ...value,
    });
    events.push(event);
  });
  const deletes: string[] = [];
  for (const [key, known] of previous) {
    if (seen.has(key)) continue;
    deletes.push(key);
    if (!initialised || spec.removed_action === undefined) continue;
    const created =
      typeof known.value[spec.created_col ?? 'created_at'] === 'string'
        ? String(known.value[spec.created_col ?? 'created_at'])
        : now.toISOString();
    const event = base(
      ctx,
      `${spec.view}:${safeIdPart(key)}:${created}:removed`,
      now,
      spec.removed_action
    );
    if (spec.target_kind !== undefined) {
      const targetVal =
        spec.target_col === undefined ? key : asScalarText(known.value[spec.target_col]);
      event.target = boundedTarget(spec.target_kind, targetVal);
    }
    event.detail = boundedDetail({
      source_view: spec.view,
      change: 'removed',
      ...known.value,
    });
    events.push(event);
  }
  return { events, upserts, deletes, invalid };
}

/** Maps rows of a config-driven extra `counter` view to events and stored copies. */
export function extraCounterChanges(
  ctx: MapContext,
  spec: Extract<ExtraMonitorView, { kind: 'counter' }>,
  previous: ReadonlyMap<string, Stored>,
  rows: readonly unknown[],
  initialised: boolean
): StateChange & { capped: number; skipped_old: number } {
  const invalid: Invalid[] = [];
  const parsed: CounterRow[] = [];
  rows.forEach((raw, position) => {
    const record = asRecord(raw);
    if (record === null) {
      invalid.push({ position, reason: 'the row does not have the view shape' });
      return;
    }
    const key = compositeKey(record, spec.key_cols);
    const count = asInt(record[spec.count_col]);
    const window = asDate(record[spec.window_col]);
    if (key === null || count === null || window === null) {
      invalid.push({ position, reason: 'the row does not have the view shape' });
      return;
    }
    const updatedAt =
      (spec.updated_col === undefined ? null : asDate(record[spec.updated_col])) ?? ctx.now;
    const lockedUntil =
      spec.locked_until_col === undefined ? null : asDate(record[spec.locked_until_col]);
    const ip = spec.ip_col === undefined ? undefined : addressOf(asScalarText(record[spec.ip_col]));
    parsed.push({
      key,
      count,
      window,
      event: (eventId, rise) => {
        const event = base(ctx, eventId, updatedAt, spec.action);
        applyOptionalActor(event, record, spec.actor_col, spec.actor_kind ?? 'anonymous');
        if (spec.outcome !== undefined) event.outcome = spec.outcome;
        if (ip !== undefined) event.ip = ip;
        if (spec.target_kind !== undefined) {
          const targetVal =
            spec.target_col === undefined ? key : asScalarText(record[spec.target_col]);
          event.target = boundedTarget(spec.target_kind, targetVal);
        }
        event.detail = boundedDetail({
          source_view: spec.view,
          rise,
          attempt_count: count,
          ...(spec.locked_until_col === undefined
            ? {}
            : { locked: lockedUntil !== null && lockedUntil.getTime() > ctx.now.getTime() }),
        });
        return event;
      },
    });
  });
  const opaqueKey =
    spec.opaque_key || (spec.ip_col !== undefined && spec.key_cols.includes(spec.ip_col));
  return applyCounterRows(spec.view, previous, parsed, invalid, ctx.now, initialised, {
    perAttempt: spec.per_attempt,
    opaqueKey,
  });
}

// Identity context.

export interface ContextRows {
  users: readonly unknown[];
  organizations: readonly unknown[];
  subscriptions: readonly unknown[];
  admins: readonly unknown[];
  organizationMembers: readonly unknown[];
  projectMembers: readonly unknown[];
}

const userSchema = z.object({
  id,
  email: maybe(z.string()),
  created_at: time,
  banned_until: maybe(time),
  deleted_at: maybe(time),
});
const orgSchema = z.object({ id, created_at: time, owner_user_id: maybe(id) });
const subscriptionSchema = z.object({
  user_id: maybe(id),
  organization_id: maybe(id),
  tier: maybe(z.string()),
  status: maybe(z.string()),
  updated_at: maybe(time),
  created_at: time,
});
const ROLE_RANK = ['owner', 'admin'];

function rankOf(role: string): number {
  const rank = ROLE_RANK.indexOf(role);
  return rank === -1 ? ROLE_RANK.length : rank;
}

/**
 * The identities the context views give: each account (its email as display name, age, staff and
 * organisation standing, plan, memberships) and each organisation (age, plan, owner). Never events.
 */
export function identitiesFrom(context: ContextRows): IdentityInput[] {
  const ignored: Invalid[] = [];
  const users = parseRows(context.users, userSchema, ignored).map(({ row }) => row);
  const orgs = parseRows(context.organizations, orgSchema, ignored).map(({ row }) => row);
  const subs = parseRows(context.subscriptions, subscriptionSchema, ignored)
    .map(({ row }) => row)
    .sort(
      (a, b) => (b.updated_at ?? b.created_at).getTime() - (a.updated_at ?? a.created_at).getTime()
    );
  const admins = parseRows(context.admins, STATE_SCHEMAS.admin_users, ignored).map(
    ({ row }) => row
  );
  const orgMembers = parseRows(
    context.organizationMembers,
    STATE_SCHEMAS.organization_members,
    ignored
  ).map(({ row }) => row);
  const projectMembers = parseRows(
    context.projectMembers,
    STATE_SCHEMAS.project_members,
    ignored
  ).map(({ row }) => row);
  const adminByUser = new Map<string, (typeof admins)[number]>();
  for (const admin of admins) {
    if (admin.user_id !== null && admin.user_id !== undefined && !adminByUser.has(admin.user_id)) {
      adminByUser.set(admin.user_id, admin);
    }
  }
  const orgMembersByUser = new Map<string, (typeof orgMembers)[number][]>();
  const orgMemberCount = new Map<string, number>();
  for (const member of orgMembers) {
    const list = orgMembersByUser.get(member.user_id) ?? [];
    list.push(member);
    orgMembersByUser.set(member.user_id, list);
    orgMemberCount.set(
      member.organization_id,
      (orgMemberCount.get(member.organization_id) ?? 0) + 1
    );
  }
  const orgsOwnedByUser = new Map<string, (typeof orgs)[number][]>();
  for (const org of orgs) {
    if (org.owner_user_id === null || org.owner_user_id === undefined) continue;
    const list = orgsOwnedByUser.get(org.owner_user_id) ?? [];
    list.push(org);
    orgsOwnedByUser.set(org.owner_user_id, list);
  }
  const projectMembersByUser = new Map<string, (typeof projectMembers)[number][]>();
  for (const member of projectMembers) {
    const list = projectMembersByUser.get(member.user_id) ?? [];
    list.push(member);
    projectMembersByUser.set(member.user_id, list);
  }
  const subByUser = new Map<string, (typeof subs)[number]>();
  const subByOrg = new Map<string, (typeof subs)[number]>();
  for (const sub of subs) {
    if (sub.user_id !== null && sub.user_id !== undefined && !subByUser.has(sub.user_id)) {
      subByUser.set(sub.user_id, sub);
    }
    if (
      sub.organization_id !== null &&
      sub.organization_id !== undefined &&
      !subByOrg.has(sub.organization_id)
    ) {
      subByOrg.set(sub.organization_id, sub);
    }
  }
  const identities: IdentityInput[] = [];
  for (const user of users) {
    const staff = adminByUser.get(user.id);
    const memberships = orgMembersByUser.get(user.id) ?? [];
    const roles = memberships.map((m) => m.role ?? 'member').sort((a, b) => rankOf(a) - rankOf(b));
    const owned = orgsOwnedByUser.get(user.id) ?? [];
    const own = subByUser.get(user.id);
    let ownedSub: (typeof subs)[number] | undefined;
    for (const org of owned) {
      ownedSub = subByOrg.get(org.id);
      if (ownedSub !== undefined) break;
    }
    const plan = own?.tier ?? ownedSub?.tier ?? undefined;
    const topRole = roles[0];
    const identity: IdentityInput = {
      kind: 'user',
      external_id: user.id,
      account_created_at: user.created_at.toISOString(),
      team_admin: staff !== undefined || roles.some((role) => rankOf(role) < ROLE_RANK.length),
      org_ids: [...new Set(memberships.map((m) => m.organization_id))].slice(0, 100),
      project_ids: [
        ...new Set((projectMembersByUser.get(user.id) ?? []).map((m) => m.project_id)),
      ].slice(0, 500),
      attrs: {
        staff_admin: staff !== undefined,
        ...(staff === undefined ? {} : { staff_role: staff.role ?? null }),
        orgs_owned: owned.length,
        banned_until: iso(user.banned_until),
        deleted_at: iso(user.deleted_at),
        subscription_status: (own ?? ownedSub)?.status ?? null,
      },
    };
    const email = storable(user.email, 300);
    if (email !== undefined) identity.display_name = email;
    if (staff !== undefined) identity.role = 'staff_admin';
    else if (topRole !== undefined) identity.role = storable(topRole, 100) ?? 'member';
    const planText = storable(plan, 100);
    if (planText !== undefined) identity.plan = planText;
    identities.push(identity);
  }
  for (const org of orgs) {
    const sub = subByOrg.get(org.id);
    const identity: IdentityInput = {
      kind: 'organisation',
      external_id: org.id,
      account_created_at: org.created_at.toISOString(),
      attrs: {
        owner_user_id: org.owner_user_id ?? null,
        subscription_status: sub?.status ?? null,
        members: orgMemberCount.get(org.id) ?? 0,
      },
    };
    const planText = storable(sub?.tier, 100);
    if (planText !== undefined) identity.plan = planText;
    identities.push(identity);
  }
  return identities;
}
