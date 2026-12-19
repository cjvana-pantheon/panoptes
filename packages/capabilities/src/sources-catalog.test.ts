// sources.catalog: reads the live catalog snapshot stored on the configured monitor source
// without breaking existing sources.list behaviour. Real Postgres.

import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { invoke } from './index.js';
import { sourcesMonitor } from './sources.js';
import { ctxFor, expectCode, tokenActor } from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000c1', ['read']);
const RUNNER = tokenActor('00000000-0000-4000-8000-0000000000c2', ['run']);
const NOW = new Date('2026-12-11T15:00:00.000Z');

describe('sources.catalog', () => {
  it('reports unconfigured cleanly and keeps sources.list working', () =>
    withRuntimeTestDb(async (db) => {
      const cat = await invoke(ctxFor(db, READER, NOW), 'sources.catalog', {});
      expect(cat).toEqual({
        configured: false,
        source: null,
        repo: null,
        branch: null,
        taken_at: null,
        run_at: null,
        outcome: null,
        error_class: null,
        counts: {},
        object: null,
      });
      const listed = await invoke(ctxFor(db, READER, NOW), 'sources.list', {});
      expect(listed).toMatchObject({ as_of: NOW, items: [], telemetry: [], more_telemetry: false });
      await expectCode(invoke(ctxFor(db, RUNNER, NOW), 'sources.catalog', {}), 'forbidden');
    }));

  it('reads stored catalog metadata and returns a named object as untrusted JSON', () =>
    withRuntimeTestDb(async (db) => {
      const snapshot = {
        taken_at: NOW.toISOString(),
        as_role: 'security_monitor_reader',
        server_version: '17.6',
        schemas: [{ name: 'public', usage: { anon: true, authenticated: true } }],
        relations: [
          {
            schema: 'public',
            name: 'notes',
            kind: 'r',
            rls: true,
            rls_forced: false,
            options: '',
            select: { anon: false, authenticated: true },
            write: { anon: false, authenticated: true },
          },
        ],
        policies: [
          {
            schema: 'public',
            table: 'notes',
            name: 'own',
            cmd: 'r',
            permissive: true,
            roles: ['authenticated'],
            using_true: false,
            check_true: null,
            has_using: true,
            has_check: false,
            using_md5: 'a',
            check_md5: 'b',
          },
        ],
        functions: [],
      };
      await db`
        insert into activity_sources (source, label, configured, catalog_repo, catalog_branch,
                                      catalog_taken_at, catalog_run_at, catalog_outcome,
                                      catalog_counts, catalog, updated_at)
        values ('monitor-staging', 'staging', true, 'acme/app', 'staging', ${NOW}, ${NOW},
                'read', ${db.json({ schemas: 1, relations: 1, tables: 1, policies: 1 })},
                ${db.json(snapshot)}, ${NOW})`;

      const summary = await invoke(ctxFor(db, READER, NOW), 'sources.catalog', {});
      expect(summary).toMatchObject({
        configured: true,
        source: 'monitor-staging',
        repo: 'acme/app',
        branch: 'staging',
        outcome: 'read',
        error_class: null,
        counts: { schemas: 1, relations: 1, tables: 1, policies: 1 },
        object: null,
      });

      const detail = z
        .object({
          object: z.object({ untrusted: z.literal(true), text: z.string() }),
        })
        .parse(await invoke(ctxFor(db, READER, NOW), 'sources.catalog', { name: 'public.notes' }));
      expect(JSON.parse(detail.object.text)).toMatchObject({
        relation: { schema: 'public', name: 'notes', rls: true },
        policies: [{ name: 'own' }],
        functions: [],
      });

      const missing = await invoke(ctxFor(db, READER, NOW), 'sources.catalog', {
        name: 'public.missing',
      });
      expect(missing).toMatchObject({ object: null });

      await expectCode(
        invoke(ctxFor(db, READER, NOW), 'sources.catalog', { name: 'not-qualified' }),
        'invalid_input'
      );
    }));

  it('lists multi-env monitor sources with core + custom grouped views and filters sources.catalog by source', () =>
    withRuntimeTestDb(async (db) => {
      const earlier = new Date(NOW.getTime() - 60_000);
      await db`
        insert into activity_sources (source, label, configured, last_run_at, last_outcome, tls,
                                      catalog_repo, catalog_branch, catalog_taken_at, catalog_run_at,
                                      catalog_outcome, catalog_counts, catalog, updated_at)
        values
          ('monitor-staging', 'staging', true, ${earlier}, 'collected', 'verify-full',
           'acme/app', 'staging', ${earlier}, ${earlier}, 'read',
           ${db.json({ schemas: 2, tables: 10 })}, ${db.json({})}, ${earlier}),
          ('monitor-production', 'production', true, ${NOW}, 'collected', 'verify-full',
           'acme/app', 'main', ${NOW}, ${NOW}, 'read',
           ${db.json({ schemas: 2, tables: 12 })}, ${db.json({})}, ${NOW})`;
      await db`
        insert into activity_views (source, view, last_collected_at, rows_read_last, rows_read_total,
                                    lag_seconds, missing, initialised)
        values
          ('monitor-staging', 'catalog_rls_status', ${earlier}, 10, 20, 0, false, true),
          ('monitor-staging', 'webhook_receipts', ${earlier}, 4, 8, 2, false, true),
          ('monitor-staging', 'cron_jobs', ${earlier}, 3, 3, 0, false, true),
          ('monitor-staging', 'share_lookup_events', ${earlier}, 12, 42, 5, false, true),
          ('monitor-staging', 'custom_share_attempts', ${earlier}, 2, 7, 0, false, true),
          ('monitor-production', 'auth_audit_entries', ${NOW}, 15, 150, 1, false, true)`;

      // sources.catalog supports explicit source selection.
      const stagingCat = await invoke(ctxFor(db, READER, NOW), 'sources.catalog', {
        source: 'monitor-staging',
      });
      expect(stagingCat).toMatchObject({
        configured: true,
        source: 'monitor-staging',
        branch: 'staging',
      });
      const prodCat = await invoke(ctxFor(db, READER, NOW), 'sources.catalog', {
        source: 'monitor-production',
      });
      expect(prodCat).toMatchObject({
        configured: true,
        source: 'monitor-production',
        branch: 'main',
      });

      // sources.monitor returns both environments side-by-side and all core + custom grouped views.
      const listed = sourcesMonitor.output.parse(
        await invoke(ctxFor(db, READER, NOW), 'sources.monitor', { configured_only: true })
      );
      expect(listed.sources.map((s) => s.source)).toEqual([
        'monitor-production',
        'monitor-staging',
      ]);
      const staging = listed.sources.find((s) => s.source === 'monitor-staging')!;
      // 25 core views + 1 custom extra view recorded in activity_views
      expect(staging.views).toHaveLength(26);
      const groups = new Map<string, number>();
      for (const view of staging.views) {
        groups.set(view.group, (groups.get(view.group) ?? 0) + 1);
      }
      expect(Object.fromEntries(groups)).toEqual({
        telemetry: 20,
        catalog: 2,
        webhooks: 1,
        cron: 1,
        shares: 2,
      });
      expect(staging.views.find((v) => v.view === 'custom_share_attempts')).toMatchObject({
        group: 'shares',
        rows_read_last: 2,
        rows_read_total: '7',
      });
      expect(staging.views.find((v) => v.view === 'share_lookup_events')).toMatchObject({
        group: 'shares',
        rows_read_last: 12,
        rows_read_total: '42',
        lag_seconds: 5,
        missing: false,
      });
      expect(staging.views.find((v) => v.view === 'webhook_receipts')?.group).toBe('webhooks');
      expect(staging.views.find((v) => v.view === 'cron_jobs')?.group).toBe('cron');
      expect(staging.views.find((v) => v.view === 'catalog_rls_status')?.group).toBe('catalog');
      expect(staging.views.find((v) => v.view === 'catalog_definer_functions')?.group).toBe(
        'catalog'
      );

      await expectCode(invoke(ctxFor(db, RUNNER, NOW), 'sources.monitor', {}), 'forbidden');
    }));
});
