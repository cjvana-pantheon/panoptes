import { mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { migrate, MIGRATIONS_DIR } from './migrate.js';
import { withEmptyTestDb, withRuntimeTestDb } from './testing.js';

const STEP = '0057_scanner_base.sql';

async function temporaryDirectory(run: (directory: string) => Promise<void>) {
  const directory = await mkdtemp(join(tmpdir(), 'desk-scanner-migrations-'));
  try {
    await run(directory);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

describe('scanner storage', () => {
  it('gives the runtime role the scanner tables with deletion on watched repositories only', () =>
    withRuntimeTestDb(async (app) => {
      const [repo] = await app<{ id: string; enabled: boolean; sync_state: unknown }[]>`
        insert into repos (name, url, branches) values ('lantern/shop', '/srv/git/shop.git', ${['main']})
        returning id, enabled, sync_state`;
      expect(repo).toMatchObject({ enabled: true, sync_state: {} });
      await app`insert into inventory_items
        (repo_id, branch, commit_sha, ecosystem, kind, package, version, source_path, scope)
        values (${repo!.id}, 'main', ${'a'.repeat(40)}, 'npm', 'dependency', 'left-pad', '1.3.0',
          'pnpm-lock.yaml', 'prod')`;
      await app`update repos set enabled = false where id = ${repo!.id}`;
      // A repository's inventory goes with it; the runtime role may remove both directly.
      await app`delete from inventory_items where repo_id = ${repo!.id} and branch = 'gone'`;
      await app`delete from repos where id = ${repo!.id}`;
      expect(await app`select 1 from inventory_items`).toHaveLength(0);

      const [job] = await app<{ id: string; state: string }[]>`
        insert into scan_jobs (kind, dedupe_key) values ('inventory.sync', 'sync:lantern/shop:main')
        returning id, state`;
      expect(job?.state).toBe('queued');
      // One live job per dedupe key, as in the activity queue.
      await expect(
        app`insert into scan_jobs (kind, dedupe_key) values ('inventory.sync', 'sync:lantern/shop:main')`
      ).rejects.toMatchObject({ code: '23505' });
      await app`update scan_jobs set state = 'done' where id = ${job!.id}`;
      await app`insert into scan_jobs (kind, dedupe_key) values ('inventory.sync', 'sync:lantern/shop:main')`;
      // Scan history is kept: the runtime role cannot delete or truncate it.
      await expect(app`delete from scan_jobs where false`).rejects.toMatchObject({ code: '42501' });
      await expect(app`truncate scan_jobs`).rejects.toMatchObject({ code: '42501' });
      await expect(app`truncate repos cascade`).rejects.toMatchObject({ code: '42501' });
    }));

  it('accepts only repository names a report receipt can carry', () =>
    withRuntimeTestDb(async (app) => {
      const add = (name: string) =>
        app`insert into repos (name, url, branches) values (${name}, '/srv/git/x.git', ${['main']})`;
      await add('acme/app');
      await add('lantern/shop');
      for (const name of [
        '',
        'a b',
        'a//b',
        '/a',
        'a/',
        '../a',
        'a/./b',
        'repo:a',
        'x'.repeat(101),
      ])
        await expect(add(name), name).rejects.toMatchObject({ code: '23514' });
      await expect(add('lantern/shop')).rejects.toMatchObject({ code: '23505' });
      await expect(
        app`insert into repos (name, url, branches) values ('b', '/srv/git/b.git', ${[]})`
      ).rejects.toMatchObject({ code: '23514' });
      await expect(app`insert into scan_jobs (kind) values ('not a kind')`).rejects.toMatchObject({
        code: '23514',
      });
    }));

  it('upgrades an installed desk in one step and leaves it unchanged when a later step fails', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (directory) => {
        for (const name of await readdir(MIGRATIONS_DIR))
          if (name.endsWith('.sql') && name < '0057_')
            await writeFile(join(directory, name), await readFile(join(MIGRATIONS_DIR, name)));
        await migrate(owner, directory);
        const at = new Date('2026-12-01T00:00:00Z');
        const [asset] = await owner<{ id: string }[]>`
          insert into assets (kind, key, name, first_seen_at, last_seen_at)
          values ('repo', 'repo:acme/app', 'acme/app', ${at}, ${at}) returning id`;
        await owner`insert into findings
          (asset_id, fingerprint, source, rule_id, title, severity, first_seen_at, last_seen_at)
          values (${asset!.id}, ${'f'.repeat(64)}, 'posture', 'dependabot:alerts_enabled',
            'Dependabot alerts are turned off', 'high', ${at}, ${at})`;
        await owner`insert into jobs (kind) values ('baselines.refresh')`;

        await writeFile(join(directory, STEP), await readFile(join(MIGRATIONS_DIR, STEP)));
        const bad = join(directory, '0058_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, directory)).rejects.toThrow(
          'Failed to apply 0058_rollback_test.sql'
        );
        expect(await owner`select to_regclass('public.repos') as t`).toEqual([{ t: null }]);
        await rm(bad);

        expect(await migrate(owner, directory)).toEqual([STEP]);
        expect(await migrate(owner, directory)).toEqual([]);
        expect(
          await owner`select source, rule_id, status from findings where fingerprint = ${'f'.repeat(64)}`
        ).toEqual([{ source: 'posture', rule_id: 'dependabot:alerts_enabled', status: 'open' }]);
        expect(await owner`select count(*)::int as n from jobs`).toEqual([{ n: 1 }]);
        expect(await owner`select count(*)::int as n from scan_jobs`).toEqual([{ n: 0 }]);
        expect(
          await owner`select has_table_privilege('panoptes_app', 'public.repos', 'DELETE') as repos,
            has_table_privilege('panoptes_app', 'public.inventory_items', 'DELETE') as items,
            has_table_privilege('panoptes_app', 'public.scan_jobs', 'DELETE') as jobs,
            has_table_privilege('panoptes_app', 'public.scan_jobs', 'INSERT') as queue`
        ).toEqual([{ repos: true, items: true, jobs: false, queue: true }]);
      });
    }));

  it('upgrades 0057 with graph, chains, target marks and pull requests atomically', () =>
    withEmptyTestDb(async (owner) => {
      await temporaryDirectory(async (directory) => {
        const nextStep = '0060_scanner_code_graph_pulls.sql';
        for (const name of await readdir(MIGRATIONS_DIR))
          if (name.endsWith('.sql') && name < '0060_')
            await writeFile(join(directory, name), await readFile(join(MIGRATIONS_DIR, name)));
        await migrate(owner, directory);
        await writeFile(join(directory, nextStep), await readFile(join(MIGRATIONS_DIR, nextStep)));
        const bad = join(directory, '0061_rollback_test.sql');
        await writeFile(bad, 'select 1/0');
        await expect(migrate(owner, directory)).rejects.toThrow(
          'Failed to apply 0061_rollback_test.sql'
        );
        expect(await owner`select to_regclass('public.chains') as t`).toEqual([{ t: null }]);
        await rm(bad);
        expect(await migrate(owner, directory)).toEqual([nextStep]);
        expect(await migrate(owner, directory)).toEqual([]);
        expect(
          await owner`select
            has_table_privilege('panoptes_app', 'public.graph_nodes', 'DELETE') as nodes,
            has_table_privilege('panoptes_app', 'public.graph_edges', 'DELETE') as edges,
            has_table_privilege('panoptes_app', 'public.chains', 'DELETE') as chains,
            has_table_privilege('panoptes_app', 'public.graph_target_marks', 'DELETE') as marks,
            has_table_privilege('panoptes_app', 'public.pull_requests', 'DELETE') as pulls,
            has_table_privilege('panoptes_app', 'public.chains', 'INSERT') as chains_ins`
        ).toEqual([
          {
            nodes: false,
            edges: false,
            chains: false,
            marks: true,
            pulls: false,
            chains_ins: true,
          },
        ]);
      });
    }));
});
