// The catalog snapshot against a stand-in source: in the test database, the stand-in's guarded
// login (it may read security_monitor only), a table with row-level security and a restrictive
// policy, an owner-rights function anyone may execute, and a schema the login cannot use. Covers:
// what is read and stored (structure only), checking a tied branch with and without graph/chains
// hooks, filing and closing drift findings, queueCatalog throttling, and unreachable/unset sources.

import { randomBytes } from 'node:crypto';
import type { MonitorView } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { CATALOG_QUERY, catalogTie, runCatalog } from './catalog.js';
import type { DriftNode } from './drift.js';
import { queueCatalog } from './handlers.js';
import { readMonitorSettings } from './settings.js';
import { insertSql, readMonitorMigrations, standInSchemaSql } from './stand-in.js';

const MIGRATION = readMonitorMigrations();
const NOW = new Date('2026-12-11T15:00:00.000Z');

// The client roles the catalog asks about are cluster-wide: made once, without login, and kept.
const CLIENT_ROLES_SQL = `
do $$ begin
  begin create role anon nologin; exception when duplicate_object or unique_violation then null; end;
  begin create role authenticated nologin; exception when duplicate_object or unique_violation then null; end;
end $$;`;

const OBJECTS_SQL = `
create table public.cat_notes (id int);
alter table public.cat_notes enable row level security;
create policy everyone on public.cat_notes for select to authenticated using (true);
create policy platform on public.cat_notes as restrictive for select to authenticated
  using (id > 41);
grant select on public.cat_notes to anon, authenticated;
create function public.cat_cleanup() returns int language sql security definer as 'select 4242';
create schema cat_hidden;
create table cat_hidden.secrets (id int);
revoke all on schema cat_hidden from public;`;

function withSource(
  fn: (app: Sql, url: string, owner: Sql) => Promise<void>,
  omit: readonly MonitorView[] = []
): Promise<void> {
  return withRuntimeTestDb(async (app, owner, runtimeUrl) => {
    const role = `panoptes_standin_${randomBytes(6).toString('hex')}`;
    const secret = randomBytes(18).toString('hex');
    await owner.unsafe(CLIENT_ROLES_SQL);
    await owner.unsafe(standInSchemaSql({ migration: MIGRATION, role, password: secret, omit }));
    await owner.unsafe(OBJECTS_SQL);
    const url = new URL(runtimeUrl);
    url.username = role;
    url.password = secret;
    try {
      await fn(app, url.toString(), owner);
    } finally {
      await owner.unsafe(`drop owned by ${role}; drop role ${role}`);
    }
  });
}

const settingsFor = (url: string) =>
  readMonitorSettings({
    PANOPTES_MONITOR_DATABASE_URL: url,
    PANOPTES_MONITOR_SOURCE_NAME: 'staging',
  });

const MODEL_NODES = (rls: boolean): DriftNode[] => [
  {
    natural: 'table:public.cat_notes',
    kind: 'table',
    attrs: {
      path: 'supabase/migrations/1.sql',
      rls,
      grants: {
        anon: { select: true, write: false },
        authenticated: { select: true, write: false },
      },
      policies: [],
      target: { value: 9, reason: 'holds keys, tokens or secrets' },
    },
  },
  {
    natural: 'function:public.cat_cleanup',
    kind: 'db_function',
    attrs: {
      path: 'supabase/migrations/1.sql',
      definer: true,
      execute: { public: false, anon: false, authenticated: true },
    },
  },
];

describe('monitor.catalog', () => {
  it('reads structure only, past a schema the login cannot use, without regclass', () =>
    withSource(async (app, url) => {
      expect(CATALOG_QUERY).not.toMatch(/regclass|to_regclass/);
      const result = await runCatalog({
        db: app,
        settings: settingsFor(url),
        tie: null,
        now: () => NOW,
      });
      expect(result).toMatchObject({ outcome: 'read', error_class: null, checked: false });
      const [row] = await app<
        { catalog_outcome: string; catalog: unknown; catalog_counts: Record<string, number> }[]
      >`
        select catalog_outcome, catalog, catalog_counts from activity_sources where source = 'monitor-staging'`;
      expect(row?.catalog_outcome).toBe('read');
      const text = JSON.stringify(row?.catalog);
      // Names, flags and hashes: no policy expression, no function body.
      expect(text).not.toContain('id > 41');
      expect(text).not.toContain('4242');
      const catalog = row?.catalog as {
        relations: {
          schema: string;
          name: string;
          rls: boolean;
          select: Record<string, boolean>;
        }[];
        policies: { name: string; permissive: boolean; using_true: boolean }[];
        functions: {
          name: string;
          definer: boolean;
          public_execute: boolean;
          execute: Record<string, boolean>;
        }[];
      };
      expect(
        catalog.relations.find((r) => r.schema === 'cat_hidden' && r.name === 'secrets')
      ).toMatchObject({
        select: { anon: false, authenticated: false },
      });
      expect(catalog.relations.find((r) => r.name === 'cat_notes')).toMatchObject({
        rls: true,
        select: { anon: true, authenticated: true },
      });
      expect(
        catalog.policies.filter((p) => p.name === 'everyone' || p.name === 'platform')
      ).toEqual([
        expect.objectContaining({ name: 'everyone', permissive: true, using_true: true }),
        expect.objectContaining({ name: 'platform', permissive: false, using_true: false }),
      ]);
      expect(catalog.functions.find((f) => f.name === 'cat_cleanup')).toMatchObject({
        definer: true,
        public_execute: true,
        execute: { anon: true },
      });
      expect(row?.catalog_counts.relations).toBeGreaterThan(0);
    }));

  it('skips chains cleanly when unwired, and checks chains and drift when wired', () =>
    withSource(async (app, url) => {
      await app`
        insert into repos (name, url, branches, enabled)
        values ('repo1', 'https://github.com/example/repo1.git', array['main'], true)`;

      // Without graph_nodes or recomputeChains wired, snapshot still stores and does not fail.
      const decoupled = await runCatalog({
        db: app,
        settings: settingsFor(url),
        tie: { repo: 'repo1', branch: 'main' },
        now: () => NOW,
      });
      expect(decoupled).toMatchObject({
        outcome: 'read',
        checked: true,
        chains: null,
        drift: { kinds: {}, findings_filed: 0, findings_closed: 0 },
      });

      // With recomputeChains and graph nodes wired, both chains and drift findings run.
      const result = await runCatalog({
        db: app,
        settings: settingsFor(url),
        tie: { repo: 'repo1', branch: 'main' },
        now: () => NOW,
        recomputeChains: () => Promise.resolve({ paths: 2, combinations: 1, contradicted: 1 }),
        readNodes: () => Promise.resolve(MODEL_NODES(false)),
      });
      expect(result).toMatchObject({
        outcome: 'read',
        checked: true,
        chains: { paths: 2, combinations: 1, contradicted: 1 },
      });
      const findings = await app<{ rule_id: string; severity: string; status: string }[]>`
        select rule_id, severity, status from findings where rule_id like 'drift:%' order by rule_id`;
      const rules = findings.map((f) => f.rule_id);
      expect(rules).toContain('drift:rls_differs');
      expect(rules).toContain('drift:policy_differs');
      expect(findings.find((f) => f.rule_id === 'drift:execute_open_live')).toMatchObject({
        severity: 'low',
        status: 'open',
      });

      // A second run files the same findings once, and closes what is gone.
      await runCatalog({
        db: app,
        settings: settingsFor(url),
        tie: { repo: 'repo1', branch: 'main' },
        now: () => new Date(NOW.getTime() + 60_000),
        readNodes: () => Promise.resolve(MODEL_NODES(true)),
      });
      const after = await app<{ rule_id: string; status: string }[]>`
        select rule_id, status from findings where rule_id = 'drift:rls_differs'`;
      expect(after).toEqual([{ rule_id: 'drift:rls_differs', status: 'fixed' }]);
    }));

  it('records a source it cannot reach, and one whose setting cannot be used', () =>
    withSource(async (app, url) => {
      const unreachable = new URL(url);
      unreachable.port = '1';
      const failed = await runCatalog({
        db: app,
        settings: settingsFor(unreachable.toString()),
        tie: null,
        now: () => NOW,
      });
      expect(failed).toMatchObject({ outcome: 'failed', error_class: 'unreachable' });
      const [row] = await app<{ catalog_outcome: string; catalog_error_class: string }[]>`
        select catalog_outcome, catalog_error_class from activity_sources`;
      expect(row).toEqual({ catalog_outcome: 'failed', catalog_error_class: 'unreachable' });
      const unset = await runCatalog({
        db: app,
        settings: readMonitorSettings({}),
        tie: null,
        now: () => NOW,
      });
      expect(unset).toMatchObject({ outcome: 'not_run', error_class: 'not_configured' });
    }));

  it('queues catalog snapshots at most once per hour in scan_jobs', () =>
    withRuntimeTestDb(async (app) => {
      expect(await queueCatalog(app, NOW)).toBe(true);
      expect(await queueCatalog(app, new Date(NOW.getTime() + 10 * 60_000))).toBe(false);
    }));

  it('ties a source to a repository and branch by settings', () => {
    expect(catalogTie({}, 'staging')).toBeNull();
    expect(catalogTie({}, 'production')).toBeNull();
    expect(catalogTie({ PANOPTES_MONITOR_CATALOG_REPO: 'acme/app' }, 'staging')).toEqual({
      repo: 'acme/app',
      branch: 'staging',
    });
    expect(catalogTie({ PANOPTES_MONITOR_CATALOG_REPO: 'acme/app' }, 'production')).toEqual({
      repo: 'acme/app',
      branch: 'main',
    });
    expect(
      catalogTie(
        { PANOPTES_MONITOR_CATALOG_REPO: 'acme/app', PANOPTES_MONITOR_CATALOG_BRANCH: '' },
        'staging'
      )
    ).toEqual({
      repo: 'acme/app',
      branch: 'staging',
    });
    expect(
      catalogTie(
        { PANOPTES_MONITOR_CATALOG_REPO: 'acme/app', PANOPTES_MONITOR_CATALOG_BRANCH: 'none' },
        'staging'
      )
    ).toBeNull();
    expect(catalogTie({}, null)).toBeNull();
  });

  it('reads live RLS, definer search_path and cron_jobs views, filing and auto-closing posture findings', () =>
    withSource(async (app, url, owner) => {
      await owner.unsafe(
        insertSql('catalog_rls_status', [
          {
            table_schema: 'public',
            table_name: 'open_billing',
            rls_enabled: false,
            rls_forced: false,
            policy_count: 0,
          },
          {
            table_schema: 'public',
            table_name: 'safe_notes',
            rls_enabled: true,
            rls_forced: false,
            policy_count: 1,
          },
        ])
      );
      await owner.unsafe(
        insertSql('catalog_definer_functions', [
          {
            function_schema: 'public',
            function_name: 'unsafe_rpc',
            identity_args: 'p_id uuid',
            has_search_path: false,
            anon_execute: true,
            authenticated_execute: true,
            public_execute: false,
          },
        ])
      );
      await owner.unsafe(
        insertSql('cron_jobs', [
          {
            jobid: 1,
            jobname: 'cleanup',
            schedule: '0 3 * * *',
            active: true,
            nodename: 'localhost',
            database: 'postgres',
            username: 'postgres',
          },
        ])
      );

      const first = await runCatalog({
        db: app,
        settings: settingsFor(url),
        tie: null,
        now: () => NOW,
      });
      expect(first.outcome).toBe('read');
      expect(first.counts).toMatchObject({
        rls_disabled_tables: 1,
        unpinned_definers: 1,
        cron_jobs: 1,
      });

      const firstFindings = await app<{ rule_id: string; severity: string; status: string }[]>`
        select rule_id, severity, status from findings where rule_id like 'drift:%' order by rule_id`;
      expect(firstFindings).toEqual([
        { rule_id: 'drift:definer_unpinned_live', severity: 'high', status: 'open' },
        { rule_id: 'drift:rls_disabled_live', severity: 'high', status: 'open' },
      ]);

      // Add a rogue cron job and keep it across a third run: finding opens and MUST NOT auto-close while present.
      await owner.unsafe(
        insertSql('cron_jobs', [
          {
            jobid: 99,
            jobname: 'rogue_dump',
            schedule: '*/5 * * * *',
            active: true,
            nodename: 'localhost',
            database: 'postgres',
            username: 'postgres',
          },
        ])
      );
      await runCatalog({
        db: app,
        settings: settingsFor(url),
        tie: null,
        now: () => new Date(NOW.getTime() + 60_000),
      });
      await runCatalog({
        db: app,
        settings: settingsFor(url),
        tie: null,
        now: () => new Date(NOW.getTime() + 120_000),
      });
      const stillOpen = await app<{ rule_id: string; severity: string; status: string }[]>`
        select rule_id, severity, status from findings where rule_id = 'drift:cron_changed'`;
      expect(stillOpen).toEqual([
        { rule_id: 'drift:cron_changed', severity: 'medium', status: 'open' },
      ]);

      // Remediate all three: enable RLS, pin search_path, remove rogue cron job -> all 3 auto-close.
      await owner`update security_monitor.catalog_rls_status set rls_enabled = true`;
      await owner`update security_monitor.catalog_definer_functions set has_search_path = true`;
      await owner`delete from security_monitor.cron_jobs where jobid = 99`;
      await runCatalog({
        db: app,
        settings: settingsFor(url),
        tie: null,
        now: () => new Date(NOW.getTime() + 180_000),
      });
      const closed = await app<{ rule_id: string; status: string }[]>`
        select rule_id, status from findings where rule_id like 'drift:%' order by rule_id`;
      expect(closed).toEqual([
        { rule_id: 'drift:cron_changed', status: 'fixed' },
        { rule_id: 'drift:definer_unpinned_live', status: 'fixed' },
        { rule_id: 'drift:rls_disabled_live', status: 'fixed' },
      ]);
    }));

  it('handles older databases missing the 3 live posture views without failing or closing findings', () =>
    withSource(
      async (app, url) => {
        const result = await runCatalog({
          db: app,
          settings: settingsFor(url),
          tie: null,
          now: () => NOW,
        });
        expect(result).toMatchObject({ outcome: 'read', error_class: null });
        expect(result.counts.rls_disabled_tables).toBeUndefined();
        expect(result.counts.unpinned_definers).toBeUndefined();
        expect(result.counts.cron_jobs).toBeUndefined();
      },
      ['catalog_rls_status', 'catalog_definer_functions', 'cron_jobs']
    ));

  it('preserves cron_jobs baseline across transient view errors and rolls back catalog update if recomputeChains throws', () =>
    withSource(async (app, url, owner) => {
      await owner.unsafe(
        insertSql('cron_jobs', [
          {
            jobid: 1,
            jobname: 'cleanup',
            schedule: '0 3 * * *',
            active: true,
            nodename: 'localhost',
            database: 'postgres',
            username: 'postgres',
          },
        ])
      );
      await runCatalog({
        db: app,
        settings: settingsFor(url),
        tie: null,
        now: () => NOW,
      });

      // Simulate transient cron_jobs permission outage while a rogue cron job is inserted.
      const standInRole = new URL(url).username;
      await owner.unsafe(`revoke select on security_monitor.cron_jobs from ${standInRole}`);
      await owner.unsafe(
        insertSql('cron_jobs', [
          {
            jobid: 42,
            jobname: 'exfil_cron',
            schedule: '* * * * *',
            active: true,
            nodename: 'localhost',
            database: 'postgres',
            username: 'postgres',
          },
        ])
      );
      await runCatalog({
        db: app,
        settings: settingsFor(url),
        tie: null,
        now: () => new Date(NOW.getTime() + 60_000),
      });
      // Stored catalog MUST have carried forward previousSnapshot.cron_jobs (jobid 1).
      const [duringOutage] = await app<{ cron_jobs: unknown }[]>`
        select catalog -> 'cron_jobs' as cron_jobs from activity_sources where source = 'monitor-staging'`;
      expect(duringOutage?.cron_jobs).toHaveLength(1);

      // Restore view access: next run compares against preserved baseline and fires drift:cron_changed!
      await owner.unsafe(`grant select on security_monitor.cron_jobs to ${standInRole}`);
      await runCatalog({
        db: app,
        settings: settingsFor(url),
        tie: null,
        now: () => new Date(NOW.getTime() + 120_000),
      });
      const cronFindings = await app<{ rule_id: string; status: string }[]>`
        select rule_id, status from findings where rule_id = 'drift:cron_changed'`;
      expect(cronFindings).toEqual([{ rule_id: 'drift:cron_changed', status: 'open' }]);

      // Atomicity: if recomputeChains throws, activity_sources.catalog MUST NOT commit ahead of fileDrift!
      await app`
        insert into repos (name, url, branches, enabled)
        values ('acme/app', 'https://github.com/acme/app.git', array['staging'], true)`;
      await owner.unsafe(
        insertSql('cron_jobs', [
          {
            jobid: 77,
            jobname: 'crash_test_cron',
            schedule: '*/10 * * * *',
            active: true,
            nodename: 'localhost',
            database: 'postgres',
            username: 'postgres',
          },
        ])
      );
      await expect(
        runCatalog({
          db: app,
          settings: settingsFor(url),
          tie: { repo: 'acme/app', branch: 'staging' },
          now: () => new Date(NOW.getTime() + 180_000),
          recomputeChains: () => Promise.reject(new Error('boom')),
        })
      ).rejects.toThrow('boom');
      const [afterCrash] = await app<{ cron_jobs: { jobid: string }[] }[]>`
        select catalog -> 'cron_jobs' as cron_jobs from activity_sources where source = 'monitor-staging'`;
      // jobid 77 was NOT committed to catalog baseline before fileDrift ran!
      expect(afterCrash?.cron_jobs.map((j) => j.jobid)).not.toContain('77');
    }));
});
