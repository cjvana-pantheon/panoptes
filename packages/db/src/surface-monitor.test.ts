import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { migrate, MIGRATIONS_DIR } from './migrate.js';
import { withEmptyTestDb, withRuntimeTestDb } from './testing.js';

const STEP = '0061_scanner_surface_monitor.sql';

async function temporaryDirectory(run: (directory: string) => Promise<void>) {
  const directory = await mkdtemp(join(tmpdir(), 'desk-surface-migrations-'));
  try {
    await run(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

describe('surface, discovery and monitor storage', () => {
  it('enforces table constraints and grants delete only on domains and activity_state', () =>
    withRuntimeTestDb(async (app) => {
      const at = new Date('2026-12-10T12:00:00Z');
      await app`insert into domains (name, added_by_kind, created_at)
        values ('example.com', 'system', ${at})`;
      await expect(
        app`insert into domains (name, added_by_kind) values ('Example.org', 'system')`
      ).rejects.toMatchObject({ code: '23514' });
      await app`delete from domains where name = 'example.com'`;

      await app`insert into discovered_hosts (name, parent, first_seen_at, last_seen_at)
        values ('app.example.com', 'example.com', ${at}, ${at})`;
      await expect(
        app`update discovered_hosts set resolution = 'not_run', not_run_class = null`
      ).rejects.toMatchObject({ code: '23514' });
      await expect(
        app`update discovered_hosts set dismissed_reason = 'internal', dismissed_at = null`
      ).rejects.toMatchObject({ code: '23514' });

      await app`insert into discovered_repos (full_name, owner, name, visibility, seen_at)
        values ('acme/demo', 'acme', 'demo', 'private', ${at})`;
      await app`insert into discovery_runs (kind, scope, checked_at, outcome, seen)
        values ('github_repos', 'acme', ${at}, 'ok', 1)`;
      await expect(
        app`insert into discovery_runs (kind, scope, checked_at, outcome, not_run_class)
          values ('github_repos', 'other', ${at}, 'ok', 'no_token')`
      ).rejects.toMatchObject({ code: '23514' });

      await app`insert into activity_sources (source, label, configured, tls, updated_at)
        values ('monitor-staging', 'staging', true, 'verify-full', ${at})`;
      await app`insert into activity_views (source, view)
        values ('monitor-staging', 'auth_sessions')`;
      await app`insert into activity_state (source, view, key, value, version, seen_at)
        values ('monitor-staging', 'auth_sessions', 'k1', '{"ok":true}'::jsonb, 1, ${at})`;
      await app`delete from activity_state where source = 'monitor-staging' and key = 'k1'`;

      for (const table of [
        'discovered_hosts',
        'discovered_repos',
        'discovery_runs',
        'activity_sources',
        'activity_views',
      ]) {
        await expect(app`delete from ${app(table)} where false`, table).rejects.toMatchObject({
          code: '42501',
        });
      }
    }));

  it('upgrades atomically and rolls back when a subsequent migration fails', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (directory) => {
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0061_')
            await writeFile(join(directory, name), await readFile(join(MIGRATIONS_DIR, name)));
        }
        await migrate(owner, directory);
        await writeFile(join(directory, STEP), await readFile(join(MIGRATIONS_DIR, STEP)));
        const bad = join(directory, '0062_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, directory)).rejects.toThrow(
          'Failed to apply 0062_rollback_test.sql'
        );
        expect(await owner`select to_regclass('public.domains') as t`).toEqual([{ t: null }]);
        expect(await owner`select to_regclass('public.activity_sources') as t`).toEqual([
          { t: null },
        ]);
        await rm(bad);
        expect(await migrate(owner, directory)).toEqual([STEP]);
        expect(await migrate(owner, directory)).toEqual([]);
      });
    }));
});
