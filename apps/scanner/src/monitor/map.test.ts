// The collector's mapping rules, on rows shaped like security_monitor views: what each row or
// change becomes, the tie between a login entry and its session, the state and counter diffs
// (their first read silent), config-driven extra views, and the identity context. Every event is
// one events.ingest accepts.

import { eventInputSchema } from '@panoptes/capabilities';
import { type EventInput, extraMonitorViewSchema } from '@panoptes/core';
import { describe, expect, it } from 'vitest';
import {
  COUNTER_EVENTS_MAX,
  HOLD_BACK_MS,
  STATE_KEY_MAX,
  TARGET_ID_MAX,
  type Stored,
  auditEvents,
  boundedStateKey,
  counterChanges,
  extraCounterChanges,
  extraLogEvents,
  extraStateChanges,
  identitiesFrom,
  logEvents,
  sessionChanges,
  stateChanges,
} from './map.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const CTX = { source: 'monitor-staging', now: NOW };
const U1 = '11111111-1111-4111-8111-111111111111';
const U2 = '22222222-2222-4222-8222-222222222222';
const ORG = '33333333-3333-4333-8333-333333333333';
const PROJECT = '44444444-4444-4444-8444-444444444444';
const NIL = '00000000-0000-0000-0000-000000000000';
const ago = (ms: number) => new Date(NOW.getTime() - ms);
const MINUTE = 60_000;
const DAY = 86_400_000;

function valid(events: readonly EventInput[]): void {
  for (const event of events) {
    const parsed = eventInputSchema.safeParse(event);
    expect({ id: event.event_id, ok: parsed.success }).toEqual({ id: event.event_id, ok: true });
  }
}

function audit(id: string, action: string, overrides: Record<string, unknown> = {}) {
  return {
    id,
    created_at: ago(10 * MINUTE),
    ip_address: null,
    action,
    actor_id: U1,
    log_type: 'account',
    ...overrides,
  };
}

const A = (n: number) => `a0000000-0000-4000-8000-${String(n).padStart(12, '0')}`;
const S = (n: number) => `5e000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

describe('auth audit entries', () => {
  it('keep the action as written and map it to the platform action, skipping the unknown by kind', () => {
    const { events, skipped } = auditEvents(
      CTX,
      [
        audit(A(1), 'login', { ip_address: '203.0.113.9' }),
        audit(A(2), 'token_refreshed'),
        audit(A(3), 'token_revoked'),
        audit(A(4), 'user_repeated_signup'),
        audit(A(5), 'user_deleted', { log_type: 'team' }),
        audit(A(6), 'user_recovery_requested', { actor_id: NIL }),
        audit(A(7), 'passkey_created', { ip_address: 'not-an-address' }),
        audit(A(8), 'user_reauthenticate_requested'),
        audit(A(9), 'logout', { actor_id: null }),
      ],
      new Map(),
      () => false
    );
    expect(
      events.map((e) => [
        e.event_id,
        e.action,
        e.outcome ?? 'success',
        e.actor.kind,
        e.ip ?? null,
        e.detail?.source_action,
      ])
    ).toEqual([
      [`auth_audit_entries:${A(1)}`, 'sign_in', 'success', 'user', '203.0.113.9', 'login'],
      [
        `auth_audit_entries:${A(2)}`,
        'session_refreshed',
        'success',
        'user',
        null,
        'token_refreshed',
      ],
      [`auth_audit_entries:${A(3)}`, 'session_revoked', 'success', 'user', null, 'token_revoked'],
      [
        `auth_audit_entries:${A(4)}`,
        'account_created',
        'failure',
        'user',
        null,
        'user_repeated_signup',
      ],
      [`auth_audit_entries:${A(5)}`, 'admin_action', 'success', 'admin', null, 'user_deleted'],
      [
        `auth_audit_entries:${A(6)}`,
        'password_reset_requested',
        'success',
        'system',
        null,
        'user_recovery_requested',
      ],
      [`auth_audit_entries:${A(7)}`, 'mfa_changed', 'success', 'user', null, 'passkey_created'],
      [`auth_audit_entries:${A(9)}`, 'sign_out', 'success', 'anonymous', null, 'logout'],
    ]);
    expect(skipped).toEqual([{ kind: 'user_reauthenticate_requested', count: 1 }]);
    expect(events.every((e) => e.source === 'monitor-staging')).toBe(true);
    valid(events);
  });

  it('give a login its session address and agent, and leave out a login whose session spoke first', () => {
    const ties = new Map([
      [A(1), { session_id: S(1), ip_address: '198.51.100.20', user_agent: 'Mozilla/5.0 test' }],
      [A(2), { session_id: S(2), ip_address: '198.51.100.21', user_agent: null }],
    ]);
    const { events, tied } = auditEvents(
      CTX,
      [audit(A(1), 'login'), audit(A(2), 'login')],
      ties,
      (session) => session === S(2)
    );
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      event_id: `auth_audit_entries:${A(1)}`,
      ip: '198.51.100.20',
      user_agent: 'Mozilla/5.0 test',
      detail: { session: 'tied' },
    });
    expect(tied).toBe(1);
  });
});

function session(n: number, overrides: Record<string, unknown> = {}) {
  return {
    id: S(n),
    user_id: U1,
    created_at: ago(10 * MINUTE),
    updated_at: ago(10 * MINUTE),
    refreshed_at: null,
    not_after: null,
    aal: 'aal1',
    ip_address: '198.51.100.30',
    user_agent: 'Mozilla/5.0 test',
    ...overrides,
  };
}

describe('sessions', () => {
  it('are a sign-in each, under the login entry id when tied, and a refresh is no sign-in', () => {
    const first = sessionChanges(
      CTX,
      new Map(),
      [session(1), session(2), session(3, { created_at: ago(HOLD_BACK_MS / 2) })],
      new Map([[S(2), A(7)]])
    );
    expect(first.events.map((e) => [e.event_id, e.action, e.ip, e.user_agent])).toEqual([
      [`auth_sessions:${S(1)}`, 'sign_in', '198.51.100.30', 'Mozilla/5.0 test'],
      [`auth_audit_entries:${A(7)}`, 'sign_in', '198.51.100.30', 'Mozilla/5.0 test'],
    ]);
    // Too new to judge its tie: left for the next read, not stored.
    expect(first.deferred).toBe(1);
    expect([...first.upserts.keys()].sort()).toEqual([S(1), S(2)]);
    expect(first.upserts.get(S(1))?.value).toMatchObject({ emitted: 'session' });
    expect(first.upserts.get(S(2))?.value).toMatchObject({ emitted: 'login' });
    expect(JSON.stringify([...first.upserts.values()])).not.toContain('198.51.100.30');
    valid(first.events);

    const stored = new Map<string, Stored>([...first.upserts].map(([k, v]) => [k, v]));
    const refreshed = sessionChanges(
      CTX,
      stored,
      [session(1, { refreshed_at: ago(MINUTE), ip_address: '192.0.2.4' })],
      new Map()
    );
    expect(refreshed.events).toEqual([]);
    expect(refreshed.upserts.get(S(1))?.value).toMatchObject({ network: '192.0.2.0/24' });
    expect(refreshed.upserts.get(S(1))?.version).toBe(2);
    expect(refreshed.deletes).toEqual([S(2)]);
  });
});

describe('staff actions and agent requests', () => {
  it('are admin actions by the staff member, and key uses with an outcome from the status', () => {
    const at = ago(20 * MINUTE);
    const staff = logEvents(CTX, 'app_config_changes', [
      { id: A(11), setting_name: 'billing_enabled', changed_by: U2, created_at: at },
      { id: A(12), setting_name: 'x', changed_by: null, created_at: at },
    ]);
    expect(staff.events.map((e) => [e.action, e.actor, e.target])).toEqual([
      ['admin_action', { kind: 'admin', id: U2 }, { kind: 'app_setting', id: 'billing_enabled' }],
      ['admin_action', { kind: 'system' }, { kind: 'app_setting', id: 'x' }],
    ]);
    const enterprise = logEvents(CTX, 'enterprise_access_audit', [
      {
        request_id: A(13),
        grant_id: A(14),
        organization_id: ORG,
        action: 'granted',
        operator_role: 'super_admin',
        changed_by: U2,
        created_at: at,
      },
    ]);
    expect(enterprise.events[0]).toMatchObject({
      event_id: `enterprise_access_audit:${A(13)}`,
      org_id: ORG,
      target: { kind: 'organisation', id: ORG },
      detail: { source_action: 'granted', operator_role: 'super_admin' },
    });
    const requests = logEvents(CTX, 'agent_requests', [
      {
        id: A(15),
        agent_credential_id: A(16),
        user_id: U1,
        organization_id: ORG,
        project_id: null,
        op: 'shows.read',
        http_status: 200,
        error_kind: null,
        dry_run: null,
        surface: 'gateway',
        created_at: at,
      },
      {
        id: A(17),
        agent_credential_id: A(16),
        user_id: U1,
        organization_id: ORG,
        project_id: null,
        op: 'shows.write',
        http_status: 403,
        error_kind: 'forbidden',
        dry_run: 'true',
        surface: null,
        created_at: at,
      },
      {
        id: A(18),
        agent_credential_id: A(16),
        user_id: U1,
        organization_id: ORG,
        project_id: null,
        op: 'shows.write',
        http_status: 500,
        error_kind: 'internal',
        dry_run: null,
        surface: null,
        created_at: at,
      },
    ]);
    expect(requests.events.map((e) => [e.action, e.actor.kind, e.outcome])).toEqual([
      ['key_used', 'api_key', 'success'],
      ['key_used', 'api_key', 'denied'],
      ['key_used', 'api_key', 'failure'],
    ]);
    valid([...staff.events, ...enterprise.events, ...requests.events]);
  });
});

function member(id: string, overrides: Record<string, unknown> = {}) {
  return {
    id,
    project_id: PROJECT,
    user_id: U1,
    role: 'viewer',
    added_by: U2,
    created_at: ago(DAY),
    updated_at: ago(DAY),
    expires_at: null,
    ...overrides,
  };
}

function apply(
  previous: Map<string, Stored>,
  change: { upserts: Map<string, Stored>; deletes: string[] }
) {
  const next = new Map(previous);
  for (const [key, value] of change.upserts) next.set(key, value);
  for (const key of change.deletes) next.delete(key);
  return next;
}

describe('memberships', () => {
  it('store the first read silently, then emit each change with an id of its own', () => {
    const M1 = A(21);
    const M2 = A(22);
    const first = stateChanges(CTX, 'project_members', new Map(), [member(M1)], false);
    expect(first.events).toEqual([]);
    expect([...first.upserts.keys()]).toEqual([M1]);
    let state = apply(new Map(), first);

    const promoted = stateChanges(
      CTX,
      'project_members',
      state,
      [member(M1, { role: 'editor', updated_at: ago(MINUTE) }), member(M2, { user_id: U2 })],
      true
    );
    expect(promoted.events.map((e) => [e.action, e.target?.id, e.detail])).toEqual([
      ['role_change', U1, { source_view: 'project_members', from: 'viewer', to: 'editor' }],
      ['member_added', U2, { source_view: 'project_members', role: 'viewer' }],
    ]);
    expect(promoted.events[0]?.project_id).toBe(PROJECT);
    expect(promoted.events[1]?.actor).toEqual({ kind: 'user', id: U2 });
    state = apply(state, promoted);

    // Back to viewer, then editor again: three changes, three ids.
    const back = stateChanges(
      CTX,
      'project_members',
      state,
      [member(M1), member(M2, { user_id: U2 })],
      true
    );
    state = apply(state, back);
    const again = stateChanges(
      CTX,
      'project_members',
      state,
      [member(M1, { role: 'editor', expires_at: ago(-DAY) }), member(M2, { user_id: U2 })],
      true
    );
    state = apply(state, again);
    expect(again.events.map((e) => e.action)).toEqual(['role_change', 'member_expiry_changed']);
    const ids = [...promoted.events, ...back.events, ...again.events].map((e) => e.event_id);
    expect(new Set(ids).size).toBe(ids.length);

    const removed = stateChanges(
      CTX,
      'project_members',
      state,
      [member(M1, { role: 'editor', expires_at: ago(-DAY) })],
      true
    );
    expect(removed.events.map((e) => [e.action, e.target?.id])).toEqual([['member_removed', U2]]);
    expect(removed.deletes).toEqual([M2]);
    valid([...promoted.events, ...back.events, ...again.events, ...removed.events]);
  });

  it('emit invitations created, accepted, expired (once, by status or by time) and revoked', () => {
    const invite = (id: string, overrides: Record<string, unknown> = {}) => ({
      id,
      organization_id: ORG,
      role: 'member',
      status: 'pending',
      invited_by: U2,
      created_at: ago(DAY),
      expires_at: ago(-DAY),
      accepted_at: null,
      ...overrides,
    });
    const I = [A(31), A(32), A(33), A(34)];
    let state = apply(
      new Map(),
      stateChanges(CTX, 'organization_invites', new Map(), [invite(I[0] ?? '')], false)
    );
    const second = stateChanges(
      CTX,
      'organization_invites',
      state,
      [
        invite(I[0] ?? '', { status: 'accepted', accepted_at: ago(MINUTE) }),
        invite(I[1] ?? ''),
        invite(I[2] ?? '', { expires_at: ago(MINUTE) }),
        invite(I[3] ?? '', { status: 'revoked' }),
      ],
      true
    );
    expect(second.events.map((e) => [e.action, e.target?.id])).toEqual([
      ['invite_accepted', I[0]],
      ['invite_created', I[1]],
      ['invite_created', I[2]],
      ['invite_expired', I[2]],
      ['invite_created', I[3]],
      ['invite_revoked', I[3]],
    ]);
    expect(second.events.every((e) => e.org_id === ORG)).toBe(true);
    state = apply(state, second);
    // The expired one, still pending, is not reported expired twice; its status then says so.
    const third = stateChanges(
      CTX,
      'organization_invites',
      state,
      [
        invite(I[0] ?? '', { status: 'accepted', accepted_at: ago(MINUTE) }),
        invite(I[1] ?? ''),
        invite(I[2] ?? '', { expires_at: ago(MINUTE), status: 'expired' }),
        invite(I[3] ?? '', { status: 'revoked' }),
      ],
      true
    );
    expect(third.events).toEqual([]);
    valid(second.events);
  });

  it('treat a staff admin and an agent key as state', () => {
    const admins = stateChanges(
      CTX,
      'admin_users',
      new Map(),
      [{ user_id: U1, role: 'ops_admin', created_at: ago(DAY) }],
      false
    );
    let state = apply(new Map(), admins);
    const promoted = stateChanges(
      CTX,
      'admin_users',
      state,
      [
        { user_id: U1, role: 'super_admin', created_at: ago(DAY) },
        { user_id: U2, role: 'ops_admin', created_at: ago(MINUTE) },
      ],
      true
    );
    expect(promoted.events.map((e) => [e.action, e.target?.id, e.detail?.change])).toEqual([
      ['role_change', U1, 'staff_role_changed'],
      ['role_change', U2, 'staff_admin_added'],
    ]);
    const key = (overrides: Record<string, unknown>) => ({
      id: A(41),
      user_id: U1,
      organization_id: ORG,
      project_id: null,
      scopes: ['read'],
      audience: 'agent',
      expires_at: null,
      last_used_at: null,
      revoked_at: null,
      created_at: ago(DAY),
      ...overrides,
    });
    state = apply(new Map(), stateChanges(CTX, 'agent_credentials', new Map(), [], false));
    const created = stateChanges(CTX, 'agent_credentials', state, [key({})], true);
    state = apply(state, created);
    const used = stateChanges(
      CTX,
      'agent_credentials',
      state,
      [key({ last_used_at: ago(MINUTE) })],
      true
    );
    state = apply(state, used);
    const revoked = stateChanges(
      CTX,
      'agent_credentials',
      state,
      [key({ last_used_at: ago(MINUTE), revoked_at: ago(1_000) })],
      true
    );
    expect(
      [...created.events, ...used.events, ...revoked.events].map((e) => [e.action, e.actor.kind])
    ).toEqual([
      ['key_created', 'user'],
      ['key_used', 'api_key'],
      ['key_revoked', 'user'],
    ]);
    // With the request log read as well, each use is its own event there: a newer last_used_at
    // adds no second key_used (D9).
    const logged = stateChanges(
      { ...CTX, keyUseLogged: true },
      'agent_credentials',
      state,
      [key({ last_used_at: ago(30_000) })],
      true
    );
    expect(logged.events.map((e) => e.action)).toEqual([]);
    valid([...promoted.events, ...created.events, ...used.events, ...revoked.events]);
  });
});

describe('attempt counters and config-driven extra views', () => {
  const customCounterSpec = extraMonitorViewSchema.parse({
    view: 'custom_share_password_attempts',
    kind: 'counter',
    columns: [
      ['share_id', 'uuid'],
      ['visitor_address', 'text'],
      ['attempt_count', 'integer'],
      ['window_start', 'timestamptz'],
      ['locked_until', 'timestamptz'],
      ['updated_at', 'timestamptz'],
    ],
    key_cols: ['share_id', 'visitor_address'],
    count_col: 'attempt_count',
    window_col: 'window_start',
    updated_col: 'updated_at',
    locked_until_col: 'locked_until',
    action: 'share_verify_failed',
    outcome: 'failure',
    per_attempt: true,
    ip_col: 'visitor_address',
    target_kind: 'share_link',
    target_col: 'share_id',
  });
  if (customCounterSpec.kind !== 'counter') throw new Error('Expected counter spec');

  const share = (
    visitor: string,
    count: number,
    window: Date,
    overrides: Record<string, unknown> = {}
  ) => ({
    share_id: A(51),
    visitor_address: visitor,
    attempt_count: count,
    window_start: window,
    locked_until: null,
    updated_at: ago(MINUTE),
    ...overrides,
  });

  it('keeps custom per-attempt counters silent on first read, then emits one failure per attempt with opaque event ids', () => {
    const window = ago(10 * MINUTE);
    const first = extraCounterChanges(
      CTX,
      customCounterSpec,
      new Map(),
      [share('198.51.100.7', 2, window)],
      false
    );
    expect(first.events).toEqual([]);
    let state = apply(new Map(), first);
    const rose = extraCounterChanges(
      CTX,
      customCounterSpec,
      state,
      [share('198.51.100.7', 5, window), share('198.51.100.8', 1, window)],
      true
    );
    expect(
      rose.events.map((e) => [e.action, e.outcome, e.ip, e.target?.id, e.detail?.rise])
    ).toEqual([
      ['share_verify_failed', 'failure', '198.51.100.7', A(51), 3],
      ['share_verify_failed', 'failure', '198.51.100.7', A(51), 3],
      ['share_verify_failed', 'failure', '198.51.100.7', A(51), 3],
      ['share_verify_failed', 'failure', '198.51.100.8', A(51), 1],
    ]);
    // No address in an event id: the stored copy and the ingest key outlive the address.
    expect(rose.events.some((e) => e.event_id.includes('198.51.100'))).toBe(false);
    expect(new Set(rose.events.map((e) => e.event_id)).size).toBe(4);
    state = apply(state, rose);

    // A new window is a reset: its count is the rise. A big rise is capped.
    const reset = extraCounterChanges(
      CTX,
      customCounterSpec,
      state,
      [
        share('198.51.100.7', 2, ago(MINUTE)),
        share('198.51.100.8', 1 + COUNTER_EVENTS_MAX + 10, window),
      ],
      true
    );
    expect(reset.events.filter((e) => e.ip === '198.51.100.7')).toHaveLength(2);
    expect(reset.events.filter((e) => e.ip === '198.51.100.8')).toHaveLength(COUNTER_EVENTS_MAX);
    expect(reset.capped).toBe(10);
    valid([...rose.events, ...reset.events]);
  });

  it('maps config-driven extra log and state views cleanly', () => {
    const logSpec = extraMonitorViewSchema.parse({
      view: 'custom_export_events',
      kind: 'log',
      columns: [
        ['id', 'uuid'],
        ['created_at', 'timestamptz'],
        ['actor_id', 'uuid'],
        ['export_kind', 'text'],
        ['client_ip', 'text'],
      ],
      time_col: 'created_at',
      key_col: 'id',
      action: 'export',
      actor_col: 'actor_id',
      target_kind: 'export_job',
      target_col: 'export_kind',
      ip_col: 'client_ip',
    });
    if (logSpec.kind !== 'log') throw new Error('Expected log spec');
    const logRes = extraLogEvents(CTX, logSpec, [
      {
        id: A(91),
        created_at: ago(5 * MINUTE),
        actor_id: U1,
        export_kind: 'ledger_csv',
        client_ip: '203.0.113.15',
      },
    ]);
    expect(logRes.invalid).toEqual([]);
    expect(logRes.events[0]).toMatchObject({
      event_id: `custom_export_events:${A(91)}`,
      action: 'export',
      actor: { kind: 'user', id: U1 },
      target: { kind: 'export_job', id: 'ledger_csv' },
      ip: '203.0.113.15',
    });
    expect(logRes.events[0]?.detail).not.toHaveProperty('client_ip');

    const stateSpec = extraMonitorViewSchema.parse({
      view: 'custom_feature_flags',
      kind: 'state',
      columns: [
        ['flag_key', 'text'],
        ['enabled', 'boolean'],
        ['updated_at', 'timestamptz'],
      ],
      key_cols: ['flag_key'],
      updated_col: 'updated_at',
      action: 'admin_action',
      removed_action: 'delete',
      target_kind: 'feature_flag',
      target_col: 'flag_key',
    });
    if (stateSpec.kind !== 'state') throw new Error('Expected state spec');
    const init = extraStateChanges(
      CTX,
      stateSpec,
      new Map(),
      [{ flag_key: 'beta_billing', enabled: false, updated_at: ago(DAY) }],
      false
    );
    expect(init.events).toEqual([]);
    const changed = extraStateChanges(
      CTX,
      stateSpec,
      apply(new Map(), init),
      [{ flag_key: 'beta_billing', enabled: true, updated_at: ago(MINUTE) }],
      true
    );
    expect(changed.events.map((e) => [e.action, e.target, e.detail?.change])).toEqual([
      ['admin_action', { kind: 'feature_flag', id: 'beta_billing' }, 'modified'],
    ]);
    const removed = extraStateChanges(
      CTX,
      stateSpec,
      apply(apply(new Map(), init), changed),
      [],
      true
    );
    expect(removed.events.map((e) => [e.action, e.target, e.detail?.change])).toEqual([
      ['delete', { kind: 'feature_flag', id: 'beta_billing' }, 'removed'],
    ]);
    valid([...logRes.events, ...changed.events, ...removed.events]);
  });

  it('skip a window older than 30 days and drop its stored copy', () => {
    const old = ago(31 * DAY);
    const stored = new Map<string, Stored>([
      ['x', { value: { attempt_count: 4, window_start: old.toISOString() }, version: 1 }],
    ]);
    const changes = counterChanges(
      CTX,
      'rate_limit_attempts',
      stored,
      [
        {
          id: 'x',
          address: '203.0.113.5',
          subject_kind: null,
          user_id: null,
          endpoint_name: 'verify-password',
          attempt_count: 9,
          window_start: old,
          created_at: old,
        },
      ],
      true
    );
    expect(changes.events).toEqual([]);
    expect(changes.deletes).toEqual(['x']);
  });

  it('report a rate-limit rise once, with the rise, the address or subject kind and the endpoint', () => {
    const window = ago(5 * MINUTE);
    const row = (count: number) => ({
      id: A(61),
      address: null,
      subject_kind: 'posthog-recipient',
      user_id: null,
      endpoint_name: 'send-invite',
      attempt_count: count,
      window_start: window,
      created_at: window,
    });
    const state = apply(
      new Map(),
      counterChanges(CTX, 'rate_limit_attempts', new Map(), [row(1)], false)
    );
    const rose = counterChanges(CTX, 'rate_limit_attempts', state, [row(4)], true);
    expect(rose.events).toHaveLength(1);
    expect(rose.events[0]).toMatchObject({
      action: 'rate_limit_counted',
      target: { kind: 'endpoint', id: 'send-invite' },
      detail: { rise: 3, attempt_count: 4, subject_kind: 'posthog-recipient' },
    });
    valid(rose.events);
  });
});

describe('identities', () => {
  it('give accounts their email, age, staff and owner standing, plan and memberships', () => {
    const identities = identitiesFrom({
      users: [
        {
          id: U1,
          email: 'owner@example.com',
          created_at: ago(400 * DAY),
          last_sign_in_at: ago(DAY),
          banned_until: null,
          deleted_at: null,
        },
        {
          id: U2,
          email: 'staff@example.com',
          created_at: ago(30 * DAY),
          last_sign_in_at: null,
          banned_until: null,
          deleted_at: null,
        },
      ],
      organizations: [{ id: ORG, created_at: ago(300 * DAY), owner_user_id: U1 }],
      subscriptions: [
        {
          id: A(71),
          user_id: null,
          organization_id: ORG,
          tier: 'pro',
          status: 'active',
          paused_at: null,
          created_at: ago(DAY),
          updated_at: ago(DAY),
        },
      ],
      admins: [{ user_id: U2, role: 'super_admin', created_at: ago(DAY) }],
      organizationMembers: [
        {
          id: A(72),
          organization_id: ORG,
          user_id: U1,
          role: 'owner',
          created_at: ago(DAY),
          updated_at: ago(DAY),
        },
      ],
      projectMembers: [],
    });
    const owner = identities.find((i) => i.external_id === U1);
    expect(owner).toMatchObject({
      kind: 'user',
      display_name: 'owner@example.com',
      account_created_at: ago(400 * DAY).toISOString(),
      team_admin: true,
      role: 'owner',
      plan: 'pro',
      org_ids: [ORG],
    });
    expect(identities.find((i) => i.external_id === U2)).toMatchObject({
      team_admin: true,
      role: 'staff_admin',
      attrs: { staff_admin: true, staff_role: 'super_admin' },
    });
    expect(identities.find((i) => i.kind === 'organisation')).toMatchObject({
      external_id: ORG,
      plan: 'pro',
      attrs: { owner_user_id: U1 },
    });
  });
});

describe('extended security_monitor views', () => {
  it('maps share_lookup_events outcomes with nullable client_address and share_family target', () => {
    const at = ago(5 * MINUTE);
    const mapped = logEvents(CTX, 'share_lookup_events', [
      {
        id: A(81),
        occurred_at: at,
        share_family: 'budget',
        outcome: 'miss',
        token_hash_prefix: 'abcdef012345',
        client_address: null,
      },
      {
        id: A(82),
        occurred_at: at,
        share_family: 'schedule',
        outcome: 'expired',
        token_hash_prefix: 'abcdef012346',
        client_address: '198.51.100.9',
      },
      {
        id: A(83),
        occurred_at: at,
        share_family: 'schedule',
        outcome: 'revoked',
        token_hash_prefix: 'abcdef012347',
        client_address: null,
      },
      {
        id: A(84),
        occurred_at: at,
        share_family: 'budget',
        outcome: 'rate_limited',
        token_hash_prefix: 'abcdef012348',
        client_address: 'not-an-ip',
      },
      {
        id: A(85),
        occurred_at: at,
        share_family: 'budget',
        outcome: 'ok',
        token_hash_prefix: 'abcdef012349',
        client_address: null,
      },
    ]);
    expect(mapped.invalid).toEqual([]);
    expect(
      mapped.events.map((e) => [e.action, e.outcome, e.actor.kind, e.target, e.ip ?? null])
    ).toEqual([
      ['share_not_found', 'failure', 'anonymous', { kind: 'share_family', id: 'budget' }, null],
      [
        'share_verify_failed',
        'failure',
        'anonymous',
        { kind: 'share_family', id: 'schedule' },
        '198.51.100.9',
      ],
      [
        'share_verify_failed',
        'failure',
        'anonymous',
        { kind: 'share_family', id: 'schedule' },
        null,
      ],
      ['share_verify_failed', 'denied', 'anonymous', { kind: 'share_family', id: 'budget' }, null],
      ['share_verify', 'success', 'anonymous', { kind: 'share_family', id: 'budget' }, null],
    ]);
    valid(mapped.events);
  });

  it('maps webhook_receipts failures, rejections and >=3 replay bursts with updated_at uniqueness', () => {
    const t1 = ago(10 * MINUTE);
    const t2 = ago(5 * MINUTE);
    const mapped = logEvents(CTX, 'webhook_receipts', [
      {
        provider: 'stripe',
        event_id: 'evt_ok_1',
        event_type: 'invoice.paid',
        status: 'processed',
        attempts: 1,
        received_at: t1,
        processed_at: t1,
        updated_at: t1,
      },
      {
        provider: 'stripe',
        event_id: 'evt_fail_1',
        event_type: 'customer.subscription.updated',
        status: 'failed',
        attempts: 1,
        received_at: t1,
        processed_at: null,
        updated_at: t1,
      },
      {
        provider: 'resend',
        event_id: 'msg_rej_1',
        event_type: 'email.bounced',
        status: 'rejected',
        attempts: 1,
        received_at: t1,
        processed_at: null,
        updated_at: t1,
      },
      {
        provider: 'stripe',
        event_id: 'evt_replay_1',
        event_type: 'checkout.session.completed',
        status: 'processed',
        attempts: 3,
        received_at: t1,
        processed_at: t2,
        updated_at: t2,
      },
      // Same Stripe event mutated in place on a later retry: gets a distinct event_id.
      {
        provider: 'stripe',
        event_id: 'evt_fail_1',
        event_type: 'customer.subscription.updated',
        status: 'failed',
        attempts: 3,
        received_at: t1,
        processed_at: null,
        updated_at: t2,
      },
    ]);
    expect(mapped.invalid).toEqual([]);
    expect(mapped.events.map((e) => [e.action, e.outcome, e.target, e.at])).toEqual([
      ['webhook_failed', 'failure', { kind: 'webhook_provider', id: 'stripe' }, t1.toISOString()],
      ['webhook_failed', 'denied', { kind: 'webhook_provider', id: 'resend' }, t1.toISOString()],
      ['webhook_replayed', 'failure', { kind: 'webhook_provider', id: 'stripe' }, t2.toISOString()],
      ['webhook_failed', 'failure', { kind: 'webhook_provider', id: 'stripe' }, t2.toISOString()],
    ]);
    expect(new Set(mapped.events.map((e) => e.event_id)).size).toBe(4);
    valid(mapped.events);

    // Microsecond _wm_at prevents event_id collisions within the same millisecond.
    const sameMs = new Date('2026-12-19T08:00:00.123Z');
    const micro = logEvents(CTX, 'webhook_receipts', [
      {
        provider: 'resend',
        event_id: 'msg_micro',
        event_type: 'email.bounced',
        status: 'failed',
        attempts: 1,
        received_at: sameMs,
        processed_at: null,
        updated_at: sameMs,
        _wm_at: '2026-12-19T08:00:00.123001Z',
      },
      {
        provider: 'resend',
        event_id: 'msg_micro',
        event_type: 'email.bounced',
        status: 'failed',
        attempts: 1,
        received_at: sameMs,
        processed_at: null,
        updated_at: sameMs,
        _wm_at: '2026-12-19T08:00:00.123002Z',
      },
    ]);
    expect(new Set(micro.events.map((e) => e.event_id)).size).toBe(2);
  });

  it('state-diffs cron_jobs silently first, then emits added, modified, activated, deactivated and removed', () => {
    const job = (jobid: string, overrides: Record<string, unknown> = {}) => ({
      jobid,
      jobname: 'cleanup_tokens',
      schedule: '0 3 * * *',
      active: true,
      nodename: 'localhost',
      database: 'postgres',
      username: 'postgres',
      ...overrides,
    });
    const first = stateChanges(CTX, 'cron_jobs', new Map(), [job('1')], false);
    expect(first.events).toEqual([]);
    let state = apply(new Map(), first);

    const second = stateChanges(
      CTX,
      'cron_jobs',
      state,
      [
        job('1', { active: false }),
        job('2', { jobname: null, schedule: '* * * * *', active: true }),
      ],
      true
    );
    expect(second.events.map((e) => [e.action, e.target, e.detail?.change])).toEqual([
      ['cron_job_changed', { kind: 'cron_job', id: 'cleanup_tokens' }, 'deactivated'],
      ['cron_job_changed', { kind: 'cron_job', id: '2' }, 'added'],
    ]);
    state = apply(state, second);

    const third = stateChanges(
      CTX,
      'cron_jobs',
      state,
      [job('1', { active: true, schedule: '*/5 * * * *' })],
      true
    );
    expect(third.events.map((e) => [e.action, e.target, e.detail?.change])).toEqual([
      ['cron_job_changed', { kind: 'cron_job', id: 'cleanup_tokens' }, 'activated'],
      ['cron_job_changed', { kind: 'cron_job', id: '2' }, 'removed'],
    ]);
    valid([...second.events, ...third.events]);
  });

  it('state-diffs catalog_rls_status and catalog_definer_functions on regressions only', () => {
    const rlsFirst = stateChanges(
      CTX,
      'catalog_rls_status',
      new Map(),
      [
        {
          table_schema: 'public',
          table_name: 'invoices',
          rls_enabled: true,
          rls_forced: false,
          policy_count: 2,
        },
        {
          table_schema: 'public',
          table_name: 'legacy_tmp',
          rls_enabled: false,
          rls_forced: false,
          policy_count: 0,
        },
      ],
      false
    );
    expect(rlsFirst.events).toEqual([]);
    let rlsState = apply(new Map(), rlsFirst);

    const rlsSecond = stateChanges(
      CTX,
      'catalog_rls_status',
      rlsState,
      [
        {
          table_schema: 'public',
          table_name: 'invoices',
          rls_enabled: false,
          rls_forced: false,
          policy_count: 2,
        },
        {
          table_schema: 'public',
          table_name: 'legacy_tmp',
          rls_enabled: false,
          rls_forced: false,
          policy_count: 0,
        },
        {
          table_schema: 'public',
          table_name: 'new_open',
          rls_enabled: false,
          rls_forced: false,
          policy_count: 0,
        },
      ],
      true
    );
    expect(rlsSecond.events.map((e) => [e.action, e.target, e.detail?.change])).toEqual([
      ['catalog_rls_disabled', { kind: 'db_table', id: 'public.invoices' }, 'rls_disabled'],
      [
        'catalog_rls_disabled',
        { kind: 'db_table', id: 'public.new_open' },
        'table_added_without_rls',
      ],
    ]);
    rlsState = apply(rlsState, rlsSecond);
    expect(rlsState.size).toBe(3);

    const fnFirst = stateChanges(
      CTX,
      'catalog_definer_functions',
      new Map(),
      [
        {
          function_schema: 'public',
          function_name: 'verify_token',
          identity_args: 'p_token text, p_org uuid',
          has_search_path: true,
          anon_execute: true,
          authenticated_execute: true,
          public_execute: false,
        },
      ],
      false
    );
    expect(fnFirst.events).toEqual([]);
    const fnState = apply(new Map(), fnFirst);

    const fnSecond = stateChanges(
      CTX,
      'catalog_definer_functions',
      fnState,
      [
        {
          function_schema: 'public',
          function_name: 'verify_token',
          identity_args: 'p_token text, p_org uuid',
          has_search_path: false,
          anon_execute: true,
          authenticated_execute: true,
          public_execute: false,
        },
        {
          function_schema: 'public',
          function_name: 'new_unpinned',
          identity_args: 'p_a text, p_b integer',
          has_search_path: false,
          anon_execute: false,
          authenticated_execute: true,
          public_execute: false,
        },
      ],
      true
    );
    expect(fnSecond.events.map((e) => [e.action, e.target, e.detail?.change])).toEqual([
      [
        'catalog_definer_unpinned',
        { kind: 'db_function', id: 'public.verify_token(p_token text, p_org uuid)' },
        'search_path_removed',
      ],
      [
        'catalog_definer_unpinned',
        { kind: 'db_function', id: 'public.new_unpinned(p_a text, p_b integer)' },
        'definer_added_unpinned',
      ],
    ]);
    valid([...rlsSecond.events, ...fnSecond.events]);
  });

  it('bounds >300-char state keys and >250-char target ids deterministically without overload collisions or split surrogates', () => {
    expect(boundedStateKey('public.short_fn(p_id uuid)')).toBe('public.short_fn(p_id uuid)');

    // UTF-16 surrogate pair straddling the 267-char prefix boundary must never leave an unpaired surrogate.
    const surrogateBoundary = `${'a'.repeat(266)}\u{1F600}${'b'.repeat(80)}`;
    const boundedSurrogate = boundedStateKey(surrogateBoundary);
    expect(boundedSurrogate.length).toBeLessThanOrEqual(STATE_KEY_MAX);
    expect(boundedSurrogate.isWellFormed()).toBe(true);
    expect(boundedStateKey(boundedSurrogate)).toBe(boundedSurrogate);

    // Two 600-char catalog_definer_functions overloads sharing the same first 300+ chars.
    const sharedPrefix = Array.from(
      { length: 22 },
      (_, idx) => `p_field_${String(idx).padStart(2, '0')} text`
    ).join(', ');
    const argsOne = `${sharedPrefix}, ${'p_extra_a text, '.repeat(14)}p_tail_a uuid`;
    const argsTwo = `${sharedPrefix}, ${'p_extra_a text, '.repeat(14)}p_tail_b bigint`;
    expect(argsOne.length).toBeGreaterThan(550);
    expect(argsTwo.length).toBeGreaterThan(550);
    expect(argsOne.slice(0, 300)).toBe(argsTwo.slice(0, 300));

    const row = (identityArgs: string, pinned: boolean) => ({
      function_schema: 'public',
      function_name: 'admin_save_blog_post',
      identity_args: identityArgs,
      has_search_path: pinned,
      anon_execute: false,
      authenticated_execute: true,
      public_execute: false,
    });

    const first = stateChanges(
      CTX,
      'catalog_definer_functions',
      new Map(),
      [row(argsOne, true), row(argsTwo, true)],
      false
    );
    expect(first.invalid).toEqual([]);
    expect(first.events).toEqual([]);
    expect(first.upserts.size).toBe(2);
    for (const key of first.upserts.keys()) {
      expect(key.length).toBeLessThanOrEqual(STATE_KEY_MAX);
      expect(key).toMatch(/#[0-9a-f]{32}$/);
    }
    let state = apply(new Map(), first);

    // Unpinning only overload 2 emits one event for overload 2 without confusing it with overload 1.
    const second = stateChanges(
      CTX,
      'catalog_definer_functions',
      state,
      [row(argsOne, true), row(argsTwo, false)],
      true
    );
    expect(second.events).toHaveLength(1);
    const ev2 = second.events[0]!;
    expect(ev2.action).toBe('catalog_definer_unpinned');
    expect(ev2.target?.kind).toBe('db_function');
    expect(ev2.target?.id).toMatch(/#[0-9a-f]{32}$/);
    expect((ev2.target?.id ?? '').length).toBeLessThanOrEqual(TARGET_ID_MAX);
    const subject2 = `${ev2.target?.kind}:${ev2.target?.id}`;
    expect(subject2.length).toBeLessThanOrEqual(300);
    state = apply(state, second);

    // Unpinning overload 1 emits a distinct event and distinct target.id / subject_key.
    const third = stateChanges(
      CTX,
      'catalog_definer_functions',
      state,
      [row(argsOne, false), row(argsTwo, false)],
      true
    );
    expect(third.events).toHaveLength(1);
    const ev1 = third.events[0]!;
    expect(ev1.event_id).not.toBe(ev2.event_id);
    expect(ev1.target?.id).not.toBe(ev2.target?.id);
    expect((ev1.target?.id ?? '').length).toBeLessThanOrEqual(TARGET_ID_MAX);
    valid([...second.events, ...third.events]);

    // Long catalog_rls_status table name and long cron job name also stay within state/target bounds.
    const longTable = 't'.repeat(180);
    const longSchema = 's'.repeat(150);
    const rlsInit = stateChanges(
      CTX,
      'catalog_rls_status',
      new Map(),
      [
        {
          table_schema: longSchema,
          table_name: longTable,
          rls_enabled: true,
          rls_forced: false,
          policy_count: 1,
        },
      ],
      false
    );
    const rlsKey = [...rlsInit.upserts.keys()][0] ?? '';
    expect(rlsKey.length).toBeLessThanOrEqual(STATE_KEY_MAX);
    const rlsDrop = stateChanges(
      CTX,
      'catalog_rls_status',
      apply(new Map(), rlsInit),
      [
        {
          table_schema: longSchema,
          table_name: longTable,
          rls_enabled: false,
          rls_forced: false,
          policy_count: 1,
        },
      ],
      true
    );
    expect(rlsDrop.events).toHaveLength(1);
    expect((rlsDrop.events[0]?.target?.id ?? '').length).toBeLessThanOrEqual(TARGET_ID_MAX);

    const longJobName = `nightly_job_${'x'.repeat(280)}`;
    const cronAdded = stateChanges(
      CTX,
      'cron_jobs',
      new Map(),
      [
        {
          jobid: '99',
          jobname: longJobName,
          schedule: '0 3 * * *',
          active: true,
          nodename: 'localhost',
          database: 'postgres',
          username: 'postgres',
        },
      ],
      true
    );
    expect(cronAdded.events).toHaveLength(1);
    expect((cronAdded.events[0]?.target?.id ?? '').length).toBeLessThanOrEqual(TARGET_ID_MAX);
    expect(cronAdded.events[0]?.target?.id).toMatch(/#[0-9a-f]{32}$/);
    valid([...rlsDrop.events, ...cronAdded.events]);
  });
});
