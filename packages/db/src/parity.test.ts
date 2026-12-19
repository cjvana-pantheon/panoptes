import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { migrate, MIGRATIONS_DIR } from './migrate.js';
import { withEmptyTestDb, withRuntimeTestDb } from './testing.js';

const STEP = '0063_parity_gaps.sql';

async function temporaryDirectory(run: (directory: string) => Promise<void>) {
  const directory = await mkdtemp(join(tmpdir(), 'desk-parity-migrations-'));
  try {
    await run(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

describe('parity gaps storage (0063)', () => {
  it('enforces least-privilege runtime grants on snapshots, drift history, baselines, mappings and derived rows', () =>
    withRuntimeTestDb(async (app) => {
      const [repo] = await app<{ id: string }[]>`
        insert into repos (name, url, branches) values ('lantern/app', '/srv/git/app.git', ${['main']})
        returning id`;
      const [snap] = await app<{ id: string }[]>`
        insert into ciem_snapshots (repo_id, branch, commit_sha, source, summary)
        values (${repo!.id}, 'main', ${'a'.repeat(40)}, 'repo_sql', '{"tables":1}'::jsonb)
        returning id`;
      // ciem_snapshots is append-only for panoptes_app
      await expect(
        app`update ciem_snapshots set source = 'catalog' where id = ${snap!.id}`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(app`delete from ciem_snapshots where id = ${snap!.id}`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(app`truncate ciem_snapshots`).rejects.toMatchObject({ code: '42501' });

      // ciem_access_entries supports replacement delete, never truncate
      await app`
        insert into ciem_access_entries
          (snapshot_id, repo_id, branch, principal, principal_kind, resource_kind, resource_name,
           privilege, overly_permissive, risk_reason)
        values
          (${snap!.id}, ${repo!.id}, 'main', 'anon', 'role', 'table', 'public.secrets',
           'read', true, 'Missing RLS')`;
      await app`delete from ciem_access_entries where repo_id = ${repo!.id}`;
      await expect(app`truncate ciem_access_entries`).rejects.toMatchObject({ code: '42501' });

      // data_classifications supports replacement delete, never truncate
      await app`
        insert into data_classifications
          (repo_id, resource_kind, resource_key, data_class, exposure, encryption)
        values (${repo!.id}, 'column', 'public.users.email', 'pii', 'public', 'unknown')`;
      await app`delete from data_classifications where repo_id = ${repo!.id}`;
      await expect(app`truncate data_classifications`).rejects.toMatchObject({ code: '42501' });

      // hosted_baselines allows select/insert/update, never delete or truncate
      const [baseline] = await app<{ id: string }[]>`
        insert into hosted_baselines (provider, target_key, target_url, expected)
        values ('netlify_headers', 'ops.example.test', 'https://ops.example.test', '{"require_csp":true}'::jsonb)
        returning id`;
      await app`update hosted_baselines set enabled = false where id = ${baseline!.id}`;
      await expect(
        app`delete from hosted_baselines where id = ${baseline!.id}`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(app`truncate hosted_baselines`).rejects.toMatchObject({ code: '42501' });

      // hosted_drift_checks is append-only
      const [check] = await app<{ id: string }[]>`
        insert into hosted_drift_checks (baseline_id, provider, target_key, status, diffs, observed)
        values (${baseline!.id}, 'netlify_headers', 'ops.example.test', 'drifted', '[]'::jsonb, '{}'::jsonb)
        returning id`;
      await expect(
        app`update hosted_drift_checks set status = 'passed' where id = ${check!.id}`
      ).rejects.toMatchObject({ code: '42501' });
      await expect(
        app`delete from hosted_drift_checks where id = ${check!.id}`
      ).rejects.toMatchObject({ code: '42501' });

      // control_rule_mappings allows select/insert/update, never delete
      const [mapping] = await app<{ id: string }[]>`
        insert into control_rule_mappings
          (framework, control_id, control_title, desk_control_id, rule_prefix, finding_source)
        values ('soc2', 'CC6.1', 'Logical access', 'DE.CM-09', 'ciem:', 'posture')
        returning id`;
      await app`update control_rule_mappings set enabled = false where id = ${mapping!.id}`;
      await expect(
        app`delete from control_rule_mappings where id = ${mapping!.id}`
      ).rejects.toMatchObject({ code: '42501' });
    }));

  it('rejects invalid enums, blank identifiers and non-object JSON shapes', () =>
    withRuntimeTestDb(async (app) => {
      await expect(
        app`insert into ciem_snapshots (source) values ('invalid')`
      ).rejects.toMatchObject({ code: '23514' });
      await expect(
        app`insert into data_classifications (resource_kind, resource_key, data_class)
            values ('column', '   ', 'pii')`
      ).rejects.toMatchObject({ code: '23514' });
      await expect(
        app`insert into hosted_baselines (provider, target_key, expected)
            values ('netlify_headers', 'bad key with space', '{}'::jsonb)`
      ).rejects.toMatchObject({ code: '23514' });
      await expect(
        app`insert into hosted_baselines (provider, target_key, expected)
            values ('netlify_headers', 'ops.example.test', '[]'::jsonb)`
      ).rejects.toMatchObject({ code: '23514' });
      await expect(
        app`insert into control_rule_mappings (framework, control_id, control_title, rule_prefix)
            values ('unknown', 'CC6.1', 'Title', 'ciem:')`
      ).rejects.toMatchObject({ code: '23514' });
    }));

  it('upgrades atomically from pre-0063 and rolls back completely if a subsequent migration fails', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (directory) => {
        for (const name of await readdir(MIGRATIONS_DIR)) {
          if (name.endsWith('.sql') && name < '0063_') {
            await writeFile(join(directory, name), await readFile(join(MIGRATIONS_DIR, name)));
          }
        }
        await migrate(owner, directory);
        expect(await owner`select to_regclass('public.ciem_snapshots') as t`).toEqual([
          { t: null },
        ]);

        await writeFile(join(directory, STEP), await readFile(join(MIGRATIONS_DIR, STEP)));
        const bad = join(directory, '0064_rollback_test.sql');
        await writeFile(bad, 'select 1/0;');
        await expect(migrate(owner, directory)).rejects.toThrow(
          'Failed to apply 0064_rollback_test.sql'
        );
        expect(await owner`select to_regclass('public.ciem_snapshots') as t`).toEqual([
          { t: null },
        ]);
        expect(await owner`select to_regclass('public.hosted_baselines') as t`).toEqual([
          { t: null },
        ]);

        await rm(bad);
        expect(await migrate(owner, directory)).toEqual([STEP]);
        expect(await migrate(owner, directory)).toEqual([]);

        const privs = await owner`
          select
            has_table_privilege('panoptes_app', 'public.ciem_snapshots', 'DELETE') as snap_del,
            has_table_privilege('panoptes_app', 'public.ciem_snapshots', 'UPDATE') as snap_upd,
            has_table_privilege('panoptes_app', 'public.ciem_access_entries', 'DELETE') as entry_del,
            has_table_privilege('panoptes_app', 'public.data_classifications', 'DELETE') as dspm_del,
            has_table_privilege('panoptes_app', 'public.hosted_baselines', 'DELETE') as base_del,
            has_table_privilege('panoptes_app', 'public.hosted_drift_checks', 'DELETE') as check_del,
            has_table_privilege('panoptes_app', 'public.hosted_drift_checks', 'UPDATE') as check_upd,
            has_table_privilege('panoptes_app', 'public.control_rule_mappings', 'DELETE') as map_del`;
        expect(privs).toEqual([
          {
            snap_del: false,
            snap_upd: false,
            entry_del: true,
            dspm_del: true,
            base_del: false,
            check_del: false,
            check_upd: false,
            map_del: false,
          },
        ]);
      });
    }));

  it('registers all six parity tables in scripts/backup.mjs in dependency order', async () => {
    const source = await readFile(join(MIGRATIONS_DIR, '../../../scripts/backup.mjs'), 'utf8');
    const block = source.split('export const tables = [')[1]?.split('];')[0] ?? '';
    const tables = [...block.matchAll(/'([a-z0-9_]+)'/g)].map((m) => m[1]!);
    const idx = (name: string) => tables.indexOf(name);
    for (const table of [
      'ciem_snapshots',
      'ciem_access_entries',
      'data_classifications',
      'hosted_baselines',
      'hosted_drift_checks',
      'control_rule_mappings',
    ]) {
      expect(idx(table), table).toBeGreaterThan(-1);
    }
    expect(idx('repos')).toBeLessThan(idx('ciem_snapshots'));
    expect(idx('ciem_snapshots')).toBeLessThan(idx('ciem_access_entries'));
    expect(idx('assets')).toBeLessThan(idx('data_classifications'));
    expect(idx('hosted_baselines')).toBeLessThan(idx('hosted_drift_checks'));
  });
});
