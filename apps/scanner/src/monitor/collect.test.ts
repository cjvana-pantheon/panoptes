// The collector against a stand-in source: in the test database, a security_monitor schema with a
// table per view (shaped from the synthetic reference migration) and a login that may read only
// that schema. Covers: no source ends not run; a collection's events, identities and records; the
// state and counter diffs across two collections (the first silent); config-driven extra counter
// and log views; a missing view; watermark paging (nothing read twice, nothing skipped when rows
// share a time or differ below the millisecond); the refusals (a role that can write, or read a
// base table; a wrong password; an unreachable host); and that no password or host reaches a
// stored row or an error. Real Postgres.

import { randomBytes } from 'node:crypto';
import { invoke, upsertIdentities } from '@panoptes/capabilities';
import {
  type ExtraMonitorView,
  type MonitorConfig,
  type MonitorView,
  extraMonitorViewSchema,
} from '@panoptes/core';
import { type Sql, withRuntimeTestDb, withScannerTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { collectMonitor, recordSourceState } from './collect.js';
import { readMonitorSettings } from './settings.js';
import { SourceError, checkSession, openSource } from './source.js';
import { insertSql, readMonitorMigrations, standInSchemaSql } from './stand-in.js';

const MIGRATION = readMonitorMigrations();
const MINUTE = 60_000;
const U1 = '11111111-1111-4111-8111-111111111111';
const U2 = '22222222-2222-4222-8222-222222222222';
const ORG = '33333333-3333-4333-8333-333333333333';
const SHARE = '55555555-5555-4555-8555-555555555555';
const id = (n: number) => `a0000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

const EXTRA_SHARE_COUNTER = extraMonitorViewSchema.parse({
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

const EXTRA_EXPORT_LOG = extraMonitorViewSchema.parse({
  view: 'custom_export_events',
  kind: 'log',
  columns: [
    ['id', 'uuid'],
    ['created_at', 'timestamptz'],
    ['actor_id', 'uuid'],
    ['export_kind', 'text'],
  ],
  time_col: 'created_at',
  key_col: 'id',
  action: 'export',
  actor_col: 'actor_id',
  target_kind: 'export_job',
  target_col: 'export_kind',
});

interface StandIn {
  owner: Sql;
  app: Sql;
  role: string;
  password: string;
  url: string;
}

/** Runs `fn` with a stand-in source in a fresh test database; drops the login afterwards. */
function withStandIn(
  fn: (standIn: StandIn) => Promise<void>,
  omit: readonly MonitorView[] = [],
  extraViews: readonly ExtraMonitorView[] = []
): Promise<void> {
  return withRuntimeTestDb(async (app, owner, runtimeUrl) => {
    const role = `panoptes_standin_${randomBytes(6).toString('hex')}`;
    const password = randomBytes(18).toString('hex');
    await owner.unsafe(
      standInSchemaSql({ migration: MIGRATION, role, password, omit, extraViews })
    );
    const url = new URL(runtimeUrl);
    url.username = role;
    url.password = password;
    try {
      await fn({ owner, app, role, password, url: url.toString() });
    } finally {
      await owner.unsafe(`drop owned by ${role}; drop role ${role}`);
    }
  });
}

function settingsFor(url: string) {
  return readMonitorSettings({
    PANOPTES_MONITOR_DATABASE_URL: url,
    PANOPTES_MONITOR_SOURCE_NAME: 'staging',
  });
}

function collect(
  app: Sql,
  url: string,
  extra: { pageSize?: number; pagesPerView?: number; monitorConfig?: MonitorConfig } = {}
) {
  return collectMonitor({
    db: app,
    settings: settingsFor(url),
    now: () => new Date(),
    signal: new AbortController().signal,
    heartbeat: () => Promise.resolve(),
    ...extra,
  });
}

async function fill(
  owner: Sql,
  view: MonitorView | ExtraMonitorView,
  rows: Record<string, unknown>[]
) {
  await owner.unsafe(insertSql(view, rows));
}

const eventRowSchema = z.object({
  action: z.string(),
  actor_kind: z.string(),
  actor_id: z.string().nullable(),
  ip: z.string().nullable(),
  ingest_key: z.string(),
});

async function events(owner: Sql) {
  return (
    await owner`select action, actor_kind, actor_id, host(ip) as ip, ingest_key from events order by id`
  ).map((row) => eventRowSchema.parse(row));
}

describe('monitor.collect', () => {
  it('ends not run, saying why, when no source is configured', () =>
    withRuntimeTestDb(async (app) => {
      const result = await collectMonitor({
        db: app,
        settings: readMonitorSettings({}),
        now: () => new Date(),
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
      });
      expect(result).toMatchObject({ not_run: 1 });
      expect(String(result.not_run_reason)).toMatch(/no monitor source is configured/);
      const catalog = z
        .object({ configured: z.boolean() })
        .parse(
          await invoke(
            { db: app, actor: { kind: 'system' }, now: () => new Date() },
            'sources.catalog',
            {}
          )
        );
      expect(catalog.configured).toBe(false);
    }));

  it('collects events, identities and state, silent on the first read of each state view', () =>
    withStandIn(
      async ({ owner, app, url, password }) => {
        const at = new Date(Date.now() - 30 * MINUTE);
        await fill(owner, 'auth_audit_entries', [
          {
            id: id(1),
            created_at: at,
            ip_address: null,
            action: 'login',
            actor_id: U1,
            log_type: 'account',
          },
          {
            id: id(2),
            created_at: new Date(at.getTime() + MINUTE),
            ip_address: null,
            action: 'token_refreshed',
            actor_id: U1,
            log_type: 'token',
          },
        ]);
        await fill(owner, 'auth_sessions', [
          // Tied to the login entry above: one sign-in, carrying this address.
          {
            id: id(11),
            user_id: U1,
            created_at: new Date(at.getTime() + 300),
            updated_at: at,
            refreshed_at: null,
            not_after: null,
            aal: 'aal1',
            ip_address: '198.51.100.40',
            user_agent: 'Mozilla/5.0 test',
          },
          // No login entry: a sign-in of its own.
          {
            id: id(12),
            user_id: U2,
            created_at: new Date(at.getTime() + 5 * MINUTE),
            updated_at: at,
            refreshed_at: null,
            not_after: null,
            aal: 'aal1',
            ip_address: '203.0.113.41',
            user_agent: 'curl/8',
          },
        ]);
        await fill(owner, 'auth_users', [
          { id: U1, email: 'owner@example.com', created_at: new Date('2025-01-01T00:00:00Z') },
          { id: U2, email: 'staff@example.com', created_at: new Date('2025-06-01T00:00:00Z') },
        ]);
        await fill(owner, 'organizations', [{ id: ORG, created_at: at, owner_user_id: U1 }]);
        await fill(owner, 'subscriptions', [
          {
            id: id(21),
            user_id: null,
            organization_id: ORG,
            tier: 'pro',
            status: 'active',
            created_at: at,
            updated_at: at,
          },
        ]);
        await fill(owner, 'admin_users', [{ user_id: U2, role: 'ops_admin', created_at: at }]);
        await fill(owner, 'organization_members', [
          {
            id: id(31),
            organization_id: ORG,
            user_id: U1,
            role: 'owner',
            created_at: at,
            updated_at: at,
          },
          {
            id: id(32),
            organization_id: ORG,
            user_id: U2,
            role: 'member',
            created_at: at,
            updated_at: at,
          },
        ]);
        await fill(owner, 'app_config_changes', [
          { id: id(41), setting_name: 'billing_enabled', changed_by: U2, created_at: at },
        ]);
        await fill(owner, EXTRA_SHARE_COUNTER, [
          {
            share_id: SHARE,
            visitor_address: '198.51.100.77',
            attempt_count: 2,
            window_start: at,
            updated_at: at,
          },
        ]);
        await fill(owner, EXTRA_EXPORT_LOG, [
          {
            id: id(42),
            created_at: at,
            actor_id: U1,
            export_kind: 'csv',
          },
        ]);

        const monitorConfig: MonitorConfig = {
          extra_views: [EXTRA_SHARE_COUNTER, EXTRA_EXPORT_LOG],
          extra_base_tables: [],
        };
        const first = await collect(app, url, { monitorConfig });
        expect(first).toMatchObject({ views_missing: 1, views_failed: 0, logins_tied: 0 });
        const firstEvents = await events(owner);
        expect(firstEvents.map((e) => [e.action, e.actor_id, e.ip])).toEqual([
          ['sign_in', U1, '198.51.100.40'],
          ['session_refreshed', U1, null],
          ['sign_in', U2, '203.0.113.41'],
          ['admin_action', U2, null],
          ['export', U1, null],
        ]);
        // Memberships, staff admins and counters were read silently the first time.
        expect(firstEvents.some((e) => e.action === 'member_added')).toBe(false);
        const owners = await owner<
          { display_name: string; team_admin: boolean; plan: string | null }[]
        >`
          select display_name, team_admin, plan from identities where external_id = ${U1}`;
        expect(owners[0]).toEqual({
          display_name: 'owner@example.com',
          team_admin: true,
          plan: 'pro',
        });

        // Between collections: a promotion, a custom counter rise, a staff member added.
        await owner`update security_monitor.organization_members set role = 'admin', updated_at = now()
                    where id = ${id(32)}`;
        await owner`update security_monitor.custom_share_password_attempts
                    set attempt_count = 5, updated_at = now() - interval '3 minutes'`;
        await fill(owner, 'admin_users', [
          { user_id: U1, role: 'super_admin', created_at: new Date() },
        ]);
        const second = await collect(app, url, { monitorConfig });
        expect(second.views_failed).toBe(0);
        const added = (await events(owner)).slice(firstEvents.length);
        expect(added.map((e) => [e.action, e.ip])).toEqual([
          ['role_change', null],
          ['role_change', null],
          ['share_verify_failed', '198.51.100.77'],
          ['share_verify_failed', '198.51.100.77'],
          ['share_verify_failed', '198.51.100.77'],
        ]);
        // A third read changes nothing and adds nothing.
        await collect(app, url, { monitorConfig });
        expect(await events(owner)).toHaveLength(firstEvents.length + added.length);

        const catalog = z
          .object({ configured: z.boolean(), source: z.string().nullable() })
          .parse(
            await invoke(
              { db: app, actor: { kind: 'system' }, now: () => new Date() },
              'sources.catalog',
              {}
            )
          );
        expect(catalog).toEqual({ configured: true, source: 'monitor-staging' });
        const [sourceRow] = await app<{ source: string; last_outcome: string }[]>`
          select source, last_outcome from activity_sources where configured`;
        expect(sourceRow).toEqual({ source: 'monitor-staging', last_outcome: 'collected' });
        const viewRows = await app<
          { view: string; missing: boolean; rows_read_total: string | number }[]
        >`
          select view, missing, rows_read_total from activity_views where source = 'monitor-staging'`;
        const byView = new Map(viewRows.map((view) => [view.view, view]));
        expect(byView.get('agent_rate_limit_attempts')?.missing).toBe(true);
        expect(Number(byView.get('auth_audit_entries')?.rows_read_total)).toBe(2);
        expect(Number(byView.get('custom_export_events')?.rows_read_total)).toBe(1);
        expect(byView.get('custom_share_password_attempts')?.missing).toBe(false);

        // The password never reaches a stored row.
        for (const table of [
          'activity_sources',
          'activity_views',
          'activity_state',
          'events',
          'identities',
          'jobs',
          'scan_jobs',
        ]) {
          const rows = await owner.unsafe(`select * from ${table}`);
          expect({ table, leaked: JSON.stringify(rows).includes(password) }).toEqual({
            table,
            leaked: false,
          });
        }
      },
      ['agent_rate_limit_attempts'],
      [EXTRA_SHARE_COUNTER, EXTRA_EXPORT_LOG]
    ));

  it('reads a log forward once: rows sharing a time, or differing below the millisecond', () =>
    withStandIn(async ({ owner, app, url }) => {
      const base = new Date(Date.now() - 20 * MINUTE);
      const rows: Record<string, unknown>[] = [];
      // Five rows at one instant (more than a page), then two a microsecond apart.
      for (let n = 1; n <= 5; n += 1) {
        rows.push({ id: id(100 + n), created_at: base, action: 'logout', actor_id: U1 });
      }
      await fill(owner, 'auth_audit_entries', rows);
      await owner`
        insert into security_monitor.auth_audit_entries (id, created_at, action, actor_id)
        values (${id(201)}, ${base}::timestamptz + interval '1 microsecond', 'logout', ${U1}),
               (${id(202)}, ${base}::timestamptz + interval '2 microseconds', 'logout', ${U1})`;
      // A page of 2, one page per collection: five collections, each resuming at its watermark.
      for (let run = 0; run < 5; run += 1)
        await collect(app, url, { pageSize: 2, pagesPerView: 1 });
      const keys = (await events(owner)).map((e) => e.ingest_key);
      expect(keys).toHaveLength(7);
      expect(new Set(keys).size).toBe(7);
      const duplicates = await owner<{ n: number }[]>`
        select coalesce(sum(rows_read_total), 0)::int as n from activity_views
        where view = 'auth_audit_entries'`;
      expect(duplicates[0]?.n).toBe(7);
    }));

  it('refuses a role that can write in security_monitor or read a base table', () =>
    withStandIn(async ({ owner, url, role, password }) => {
      const connection = settingsFor(url);
      if (!('connection' in connection)) throw new Error('the stand-in setting was refused');
      // As the stand-in is made: allowed.
      await (await openSource(connection.connection)).close();
      await owner.unsafe(`grant insert on security_monitor.auth_users to ${role}`);
      await expect(openSource(connection.connection)).rejects.toMatchObject({
        errorClass: 'role_too_broad',
      });
      await owner.unsafe(`revoke insert on security_monitor.auth_users from ${role}`);
      await owner.unsafe(
        `create table public.organization_members (id uuid); grant select on public.organization_members to ${role}`
      );
      const refused = await openSource(connection.connection).catch((error: unknown) => error);
      expect(refused).toBeInstanceOf(SourceError);
      expect(refused).toMatchObject({ errorClass: 'role_too_broad' });
      expect(String(refused)).not.toContain(password);
      expect(String(refused)).not.toContain(role);
      await owner.unsafe(`revoke select on public.organization_members from ${role}`);
      // A role attribute (here, creating databases) is refused as well.
      await owner.unsafe(`alter role ${role} createdb`);
      await expect(openSource(connection.connection)).rejects.toMatchObject({
        errorClass: 'role_too_broad',
      });
      await owner.unsafe(`alter role ${role} nocreatedb`);
      await (await openSource(connection.connection)).close();
    }));

  it('accepts a role with no usage on the schema of a base table, as the real login has', () =>
    withStandIn(async ({ owner, url, role }) => {
      const connection = settingsFor(url);
      if (!('connection' in connection)) throw new Error('the stand-in setting was refused');
      // The real database has an auth schema the login may not even look into; asking for a
      // table there by name is refused outright, which must not read as a broken source.
      await owner.unsafe(
        `create schema if not exists auth; create table auth.users (id uuid); revoke all on schema auth from public, ${role}`
      );
      await (await openSource(connection.connection)).close();
      // Usage on the schema plus a right on the table is the broad role the guard is for.
      await owner.unsafe(
        `grant usage on schema auth to ${role}; grant select on auth.users to ${role}`
      );
      await expect(openSource(connection.connection)).rejects.toMatchObject({
        errorClass: 'role_too_broad',
      });
      await owner.unsafe(
        `revoke select on auth.users from ${role}; revoke usage on schema auth from ${role}`
      );
      await (await openSource(connection.connection)).close();
    }));

  it('refuses a session that does not read back as read-only with a bounded timeout', () =>
    withRuntimeTestDb(async (app) => {
      // The runtime role's own session: writable, no statement timeout.
      await expect(checkSession(app)).rejects.toMatchObject({ errorClass: 'settings_wrong' });
      const reserved = await app.reserve();
      try {
        await reserved`set default_transaction_read_only = on`;
        await reserved`set statement_timeout = 0`;
        await expect(checkSession(reserved)).rejects.toMatchObject({
          errorClass: 'settings_wrong',
        });
        await reserved`set statement_timeout = '60s'`;
        await expect(checkSession(reserved)).rejects.toMatchObject({
          errorClass: 'settings_wrong',
        });
        await reserved`set statement_timeout = '15s'`;
        await expect(checkSession(reserved)).resolves.toBeUndefined();
      } finally {
        reserved.release();
      }
    }));

  it('tells a refused login apart from a host it cannot reach, naming neither', () =>
    withStandIn(async ({ app, url, password }) => {
      const wrong = new URL(url);
      wrong.password = 'wrong-password-for-the-test';
      await expect(collect(app, wrong.toString())).rejects.toMatchObject({
        errorClass: 'auth_failed',
      });
      // A remote host verifies its certificate by default; reachability is the point here.
      const nowhere = new URL(url);
      nowhere.hostname = 'standin.invalid';
      nowhere.searchParams.set('sslmode', 'require');
      const failure = await collect(app, nowhere.toString()).catch((error: unknown) => error);
      expect(failure).toMatchObject({ errorClass: 'unreachable' });
      expect(String(failure)).not.toMatch(/standin\.invalid|wrong-password/);
      const [sourceRow] = await app<{ last_outcome: string; last_error_class: string }[]>`
        select last_outcome, last_error_class from activity_sources where configured`;
      expect(sourceRow).toEqual({ last_outcome: 'failed', last_error_class: 'unreachable' });
      // An address nothing answers at (the IPv6 discard prefix): unreachable too, by the time it
      // gives up, never a refused login.
      const unroutable = new URL(url);
      unroutable.hostname = '[100::1]';
      unroutable.searchParams.set('sslmode', 'require');
      const silent = await collectMonitor({
        db: app,
        settings: settingsFor(unroutable.toString()),
        now: () => new Date(),
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
        open: (connection) => openSource(connection, { connectTimeoutSeconds: 2 }),
      }).catch((error: unknown) => error);
      expect(silent).toMatchObject({ errorClass: 'unreachable' });
      const stored = JSON.stringify(await app`select * from activity_sources`);
      expect(stored).not.toContain(password);
      expect(stored).not.toContain('standin.invalid');
    }));

  it('runs upsertIdentities and recomputeRisk cleanly under least-privilege panoptes_scanner', () =>
    withScannerTestDb(async (scanner, owner) => {
      const now = new Date();
      const [det] = await owner<{ id: string }[]>`
        insert into detections (key, title, severity, definition, created_by)
        values ('scanner_collect_risk', 'Scanner collect risk', 'critical', '{"threshold":1}'::jsonb, 'system')
        returning id`;
      if (!det) throw new Error('Expected detection fixture');
      await owner`
        insert into alerts (detection_id, severity, actor_kind, actor_id, event_count, first_event_at, last_event_at)
        values (${det.id}, 'critical', 'user', ${U1}, 1, ${now}, ${now})`;

      const result = await scanner.begin((tx) =>
        upsertIdentities(
          tx,
          [{ kind: 'user', external_id: U1, display_name: 'Admin', team_admin: true }],
          now
        )
      );
      expect(result).toEqual({ received: 1, inserted: 1, updated: 0 });
      const risk = await scanner<
        { identity_key: string; score: number; above_threshold: boolean }[]
      >`
        select identity_key, score, above_threshold from identity_risk`;
      expect(risk).toEqual([{ identity_key: `user:${U1}`, score: 50, above_threshold: true }]);
      const crossed = await scanner<{ action: string; actor_id: string }[]>`
        select action, actor_id from events where action = 'risk_score_crossed'`;
      expect(crossed).toEqual([{ action: 'risk_score_crossed', actor_id: U1 }]);
    }));

  it('collects the 5 extended views including in-place webhook_receipts retries and state diffs', () =>
    withStandIn(async ({ owner, app, url }) => {
      const t1 = new Date(Date.now() - 20 * MINUTE);
      const t2 = new Date(Date.now() - 10 * MINUTE);
      await fill(owner, 'share_lookup_events', [
        {
          id: id(501),
          occurred_at: t1,
          share_family: 'budget',
          outcome: 'miss',
          token_hash_prefix: 'aabbccddeeff',
          client_address: null,
        },
      ]);
      await fill(owner, 'webhook_receipts', [
        {
          provider: 'stripe',
          event_id: 'evt_retry_target',
          event_type: 'invoice.payment_failed',
          status: 'processing',
          attempts: 1,
          received_at: t1,
          processed_at: null,
          updated_at: t1,
        },
      ]);
      await fill(owner, 'catalog_rls_status', [
        {
          table_schema: 'public',
          table_name: 'invoices',
          rls_enabled: true,
          rls_forced: false,
          policy_count: 1,
        },
      ]);
      await fill(owner, 'catalog_definer_functions', [
        {
          function_schema: 'public',
          function_name: 'get_secret',
          identity_args: 'p_id uuid',
          has_search_path: true,
          anon_execute: false,
          authenticated_execute: true,
          public_execute: false,
        },
      ]);
      await fill(owner, 'cron_jobs', [
        {
          jobid: 10,
          jobname: 'cleanup',
          schedule: '0 2 * * *',
          active: true,
          nodename: 'localhost',
          database: 'postgres',
          username: 'postgres',
        },
      ]);

      const first = await collect(app, url);
      expect(first.views_failed).toBe(0);
      expect(first.views_missing).toBe(0);
      const firstEvents = await owner<
        { action: string; target_kind: string | null; target_id: string | null }[]
      >`select action, target_kind, target_id from events order by id`;
      expect(firstEvents).toEqual([
        { action: 'share_not_found', target_kind: 'share_family', target_id: 'budget' },
      ]);

      // Mutate Stripe webhook receipt in place (Trap 4), disable RLS, unpin definer, change cron.
      await owner`
        update security_monitor.webhook_receipts
        set status = 'failed', attempts = 3, updated_at = ${t2}
        where provider = 'stripe' and event_id = 'evt_retry_target'`;
      await owner`
        update security_monitor.catalog_rls_status
        set rls_enabled = false where table_schema = 'public' and table_name = 'invoices'`;
      await owner`
        update security_monitor.catalog_definer_functions
        set has_search_path = false where function_name = 'get_secret'`;
      await owner`
        update security_monitor.cron_jobs set schedule = '*/5 * * * *' where jobid = 10`;

      const second = await collect(app, url);
      expect(second.views_failed).toBe(0);
      const added = (
        await owner<{ action: string; target_kind: string | null; target_id: string | null }[]>`
          select action, target_kind, target_id from events order by id`
      ).slice(firstEvents.length);
      expect(added).toEqual([
        { action: 'catalog_rls_disabled', target_kind: 'db_table', target_id: 'public.invoices' },
        {
          action: 'catalog_definer_unpinned',
          target_kind: 'db_function',
          target_id: 'public.get_secret(p_id uuid)',
        },
        { action: 'cron_job_changed', target_kind: 'cron_job', target_id: 'cleanup' },
        { action: 'webhook_failed', target_kind: 'webhook_provider', target_id: 'stripe' },
      ]);
    }));

  it('preserves other configured sources when configuredSources is provided (Trap 3)', () =>
    withRuntimeTestDb(async (app) => {
      const now = new Date('2026-12-19T12:00:00Z');
      const staging = readMonitorSettings({
        PANOPTES_MONITOR_DATABASE_URL: 'postgresql://u:p@127.0.0.1:5432/staging',
        PANOPTES_MONITOR_SOURCE_NAME: 'staging',
      });
      const production = readMonitorSettings({
        PANOPTES_MONITOR_DATABASE_URL: 'postgresql://u:p@127.0.0.1:5432/prod',
        PANOPTES_MONITOR_SOURCE_NAME: 'production',
      });
      const legacy = readMonitorSettings({
        PANOPTES_MONITOR_DATABASE_URL: 'postgresql://u:p@127.0.0.1:5432/legacy',
      });
      await recordSourceState(app, legacy, now);
      await recordSourceState(app, staging, now, ['monitor-staging', 'monitor-production']);
      await recordSourceState(app, production, now, ['monitor-staging', 'monitor-production']);

      const rows = await app<{ source: string; configured: boolean }[]>`
        select source, configured from activity_sources order by source`;
      expect(rows).toEqual([
        { source: 'monitor', configured: false },
        { source: 'monitor-production', configured: true },
        { source: 'monitor-staging', configured: true },
      ]);
    }));

  it('pages duplicate (updated_at, provider:event_id) webhook_receipts ties without dropping rows across page boundaries and aborts cleanly on signal', () =>
    withStandIn(async ({ owner, app, url }) => {
      const t1 = new Date(Date.now() - 20 * MINUTE);
      // 4 rows with identical (updated_at, provider, event_id) split across pageSize = 2:
      // 3 delivered + 1 failed (must NOT be dropped across the page boundary!).
      await fill(owner, 'webhook_receipts', [
        {
          provider: 'resend',
          event_id: 'evt_tie',
          event_type: 'email.delivered',
          status: 'delivered',
          attempts: 1,
          received_at: t1,
          processed_at: t1,
          updated_at: t1,
        },
        {
          provider: 'resend',
          event_id: 'evt_tie',
          event_type: 'email.delivered',
          status: 'delivered',
          attempts: 1,
          received_at: t1,
          processed_at: t1,
          updated_at: t1,
        },
        {
          provider: 'resend',
          event_id: 'evt_tie',
          event_type: 'email.bounced',
          status: 'failed',
          attempts: 1,
          received_at: t1,
          processed_at: t1,
          updated_at: t1,
        },
        {
          provider: 'resend',
          event_id: 'evt_tie',
          event_type: 'email.rejected',
          status: 'rejected',
          attempts: 1,
          received_at: t1,
          processed_at: t1,
          updated_at: t1,
        },
      ]);

      const settings = readMonitorSettings({
        PANOPTES_MONITOR_DATABASE_URL: url,
        PANOPTES_MONITOR_SOURCE_NAME: 'staging',
      });
      const res = await collectMonitor({
        db: app,
        settings,
        signal: new AbortController().signal,
        heartbeat: () => Promise.resolve(),
        now: () => new Date(),
        pageSize: 2,
      });
      expect(res.views_failed).toBe(0);
      const webhookEvents = await owner<{ action: string; outcome: string }[]>`
        select action, outcome from events
        where action = 'webhook_failed'
        order by outcome`;
      expect(webhookEvents).toEqual([
        { action: 'webhook_failed', outcome: 'denied' },
        { action: 'webhook_failed', outcome: 'failure' },
      ]);

      // Aborting during forward pagination throws immediately instead of marking the view read.
      const controller = new AbortController();
      let beats = 0;
      await expect(
        collectMonitor({
          db: app,
          settings,
          signal: controller.signal,
          heartbeat: () => {
            beats += 1;
            if (beats === 1) controller.abort();
            return Promise.resolve();
          },
          now: () => new Date(),
          pageSize: 1,
        })
      ).rejects.toThrow(/stopped/);
    }));

  it('stores and diffs 600-char catalog_definer_functions overloads cleanly against activity_state_key_check', () =>
    withStandIn(async ({ owner, app, url }) => {
      const sharedArgs = Array.from(
        { length: 24 },
        (_, idx) => `p_column_${String(idx).padStart(2, '0')} text`
      ).join(', ');
      const argsA = `${sharedArgs}, ${'p_meta_value text, '.repeat(8)}p_final_a uuid`;
      const argsB = `${sharedArgs}, ${'p_meta_value text, '.repeat(8)}p_final_b integer`;
      expect(argsA.length).toBeGreaterThan(550);
      expect(argsB.length).toBeGreaterThan(550);
      expect(argsA.slice(0, 300)).toBe(argsB.slice(0, 300));

      await fill(owner, 'catalog_definer_functions', [
        {
          function_schema: 'public',
          function_name: 'admin_save_blog_post',
          identity_args: argsA,
          has_search_path: true,
          anon_execute: false,
          authenticated_execute: true,
          public_execute: false,
        },
        {
          function_schema: 'public',
          function_name: 'admin_save_blog_post',
          identity_args: argsB,
          has_search_path: true,
          anon_execute: false,
          authenticated_execute: true,
          public_execute: false,
        },
      ]);

      const first = await collect(app, url);
      expect(first.views_failed).toBe(0);
      expect(first.events_invalid).toBe(0);
      const [viewRow] = await owner<
        { error_class: string | null; rows_read_last: number; initialised: boolean }[]
      >`
        select error_class, rows_read_last, initialised
        from activity_views
        where source = 'monitor-staging' and view = 'catalog_definer_functions'`;
      expect(viewRow).toEqual({ error_class: null, rows_read_last: 2, initialised: true });

      const storedKeys = await owner<{ key: string }[]>`
        select key from activity_state
        where source = 'monitor-staging' and view = 'catalog_definer_functions'
        order by key`;
      expect(storedKeys).toHaveLength(2);
      for (const row of storedKeys) {
        expect(row.key.length).toBeLessThanOrEqual(300);
        expect(row.key).toMatch(/#[0-9a-f]{32}$/);
      }
      expect(storedKeys[0]?.key).not.toBe(storedKeys[1]?.key);

      // Unpin only the second overload and verify one valid event is emitted.
      await owner`
        update security_monitor.catalog_definer_functions
        set has_search_path = false
        where identity_args = ${argsB}`;
      const second = await collect(app, url);
      expect(second.views_failed).toBe(0);
      expect(second.events_invalid).toBe(0);

      const secondEvents = await owner<
        { action: string; target_kind: string | null; target_id: string | null }[]
      >`
        select action, target_kind, target_id
        from events
        where action = 'catalog_definer_unpinned'
        order by id`;
      expect(secondEvents).toHaveLength(1);
      expect(secondEvents[0]?.target_kind).toBe('db_function');
      expect((secondEvents[0]?.target_id ?? '').length).toBeLessThanOrEqual(250);
      expect(secondEvents[0]?.target_id).toMatch(/#[0-9a-f]{32}$/);

      // Unpin the first overload too and verify a second distinct event/target_id is recorded.
      await owner`
        update security_monitor.catalog_definer_functions
        set has_search_path = false
        where identity_args = ${argsA}`;
      const third = await collect(app, url);
      expect(third.views_failed).toBe(0);
      expect(third.events_invalid).toBe(0);

      const allEvents = await owner<{ target_id: string | null }[]>`
        select target_id from events
        where action = 'catalog_definer_unpinned'
        order by id`;
      expect(allEvents).toHaveLength(2);
      expect(allEvents[0]?.target_id).not.toBe(allEvents[1]?.target_id);
      for (const ev of allEvents) {
        expect((ev.target_id ?? '').length).toBeLessThanOrEqual(250);
      }
    }));
});
