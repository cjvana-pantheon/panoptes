// The inventory.sync job end to end against a local git repository made for the test (no network,
// no real repository) and a real database as the runtime role: what it reads, what it stores, the
// receipts it files through report intake, what it leaves on the scratch volume, and what a failed
// or oversized fetch may and may not say.

import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { type Job, jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { JOB_TIMED_OUT, type JobContext, runLoop } from '../loop.js';
import { TokenUnavailable } from '../token.js';
import { GitFailed, TREE_TOO_LARGE, fetchBranch } from './git.js';
import { PARSER_REVISION } from './parse.js';
import {
  TOO_MANY_FILES,
  TOO_MANY_ROWS,
  TOO_MUCH_TEXT,
  type SyncLimits,
  inventorySync,
} from './sync.js';

const FIXTURES = fileURLToPath(new URL('./fixtures/', import.meta.url));
const NOW = new Date('2026-12-14T12:00:00.000Z');
const LATER = new Date('2026-12-15T12:00:00.000Z');
// A stand-in built from parts, not a token of any service.
const TOKEN = ['test', 'only', 'git', 'token', 'Hw5'].join('-');

let work = '';
let origin = '';
let scratch = '';

const GIT_ENV = {
  PATH: process.env.PATH ?? '',
  HOME: '/nonexistent',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_AUTHOR_NAME: 'Test',
  GIT_AUTHOR_EMAIL: 'test@example.test',
  GIT_COMMITTER_NAME: 'Test',
  GIT_COMMITTER_EMAIL: 'test@example.test',
  GIT_AUTHOR_DATE: '2026-12-14T00:00:00Z',
  GIT_COMMITTER_DATE: '2026-12-14T00:00:00Z',
};
function git(...args: string[]): string {
  return execFileSync('git', ['-C', origin, ...args], { env: GIT_ENV, encoding: 'utf8' }).trim();
}
function commit(message: string): string {
  git('add', '--all');
  git('commit', '--quiet', '--message', message);
  return git('rev-parse', 'HEAD');
}

beforeAll(() => {
  work = mkdtempSync(path.join(tmpdir(), 'panoptes-sync-test-'));
  origin = path.join(work, 'origin');
  scratch = path.join(work, 'scratch');
  mkdirSync(origin);
  mkdirSync(scratch);
  execFileSync('git', ['init', '--quiet', '--initial-branch=main', origin], { env: GIT_ENV });
});

afterAll(() => {
  rmSync(work, { recursive: true, force: true });
});

function jobOf(payload: Record<string, unknown>): Job {
  return jobFromRow({
    id: '00000000-0000-4000-8000-0000000000be',
    kind: 'inventory.sync',
    payload,
    state: 'claimed',
    priority: 0,
    run_after: NOW,
    attempts: 1,
    max_attempts: 3,
    lease_seconds: 900,
    claimed_by: null,
    claimed_at: NOW,
    heartbeat_at: NOW,
    result: null,
    error: null,
    dedupe_key: null,
    created_at: NOW,
    finished_at: null,
  });
}

async function sync(
  db: Sql,
  at: Date,
  options: {
    token?: () => Promise<string | undefined>;
    maxBytes?: number;
    limits?: SyncLimits;
  } = {}
): Promise<Record<string, unknown>> {
  const handler = inventorySync({
    scratchDir: scratch,
    token: options.token ?? (() => Promise.resolve(undefined)),
    now: () => at,
    ...(options.maxBytes === undefined ? {} : { checkoutMaxBytes: options.maxBytes }),
    ...(options.limits === undefined ? {} : { limits: options.limits }),
  });
  const ctx: JobContext = {
    db,
    heartbeat: () => Promise.resolve(),
    signal: new AbortController().signal,
  };
  return z
    .record(z.string(), z.unknown())
    .parse(await handler(jobOf({ repo: 'lantern/shop', branch: 'main' }), ctx));
}

async function watch(db: Sql): Promise<void> {
  await db`
    insert into repos (name, url, branches, created_at, updated_at)
    values ('lantern/shop', ${origin}, ${['main']}, ${NOW}, ${NOW})`;
}

const receiptRow = z.object({
  workspace: z.string(),
  commit_sha: z.string(),
  channel: z.string(),
  format: z.string(),
  actor_kind: z.string(),
  count: z.number(),
  chained: z.boolean(),
});
async function receipts(owner: Sql): Promise<z.output<typeof receiptRow>[]> {
  const rows = await owner`
    select workspace, commit_sha, channel, format, actor_kind, count, previous_id is not null as chained
    from intake_reports where repository = 'lantern/shop' order by created_at, workspace`;
  return rows.map((row) => receiptRow.parse(row));
}

describe('inventory.sync', () => {
  it('reads a branch, stores its inventory and files one receipt per workspace as the scanner', () =>
    withRuntimeTestDb(async (db, owner) => {
      cpSync(
        path.join(FIXTURES, 'package-lock.json.fixture'),
        path.join(origin, 'package-lock.json')
      );
      mkdirSync(path.join(origin, 'apps/web'), { recursive: true });
      cpSync(
        path.join(FIXTURES, 'package-lock.json.fixture'),
        path.join(origin, 'apps/web/package-lock.json')
      );
      mkdirSync(path.join(origin, '.github/workflows'), { recursive: true });
      cpSync(
        path.join(FIXTURES, 'workflows/ci.yml.fixture'),
        path.join(origin, '.github/workflows/ci.yml')
      );
      cpSync(path.join(FIXTURES, 'docker-sample.fixture'), path.join(origin, 'Dockerfile'));
      const first = commit('first');
      await watch(db);

      const result = await sync(db, NOW);
      expect(result).toMatchObject({
        files: 4,
        files_skipped: 0,
        lockfiles_seen: 2,
        lockfiles_parsed: 2,
        receipts_filed: 2,
        receipts_reused: 0,
        receipts_refused: 0,
        sbom_workspaces_skipped: 0,
        sbom_too_large: 0,
      });
      // Nothing of the fetch stays on the scratch volume.
      expect(readdirSync(scratch)).toEqual([]);

      const items = await owner<{ source_path: string; n: number }[]>`
        select source_path, count(*)::int as n from inventory_items i
        join repos r on r.id = i.repo_id where r.name = 'lantern/shop' and i.branch = 'main'
          and i.commit_sha = ${first}
        group by source_path order by source_path collate "C"`;
      expect(items.map((row) => row.source_path)).toEqual([
        '.github/workflows/ci.yml',
        'Dockerfile',
        'apps/web/package-lock.json',
        'package-lock.json',
      ]);
      expect(result.items).toBe(items.reduce((sum, row) => sum + row.n, 0));
      const state = await owner<{ commit: string; complete: boolean }[]>`
        select sync_state->'main'->>'commit' as commit,
               (sync_state->'main'->>'complete')::boolean as complete
        from repos where name = 'lantern/shop'`;
      expect(state[0]).toMatchObject({ commit: first, complete: true });

      // One receipt per workspace, through report intake, naming the scanner.
      const filed = await receipts(owner);
      expect(
        filed.map((r) => [r.workspace, r.commit_sha, r.channel, r.format, r.actor_kind])
      ).toEqual([
        ['.', first, 'scanner', 'cyclonedx', 'system'],
        ['apps/web', first, 'scanner', 'cyclonedx', 'system'],
      ]);
      // The left-pad versions of the lockfile are components of each workspace, on the repository.
      const parts = await owner<{ workspace: string; name: string }[]>`
        select r.workspace, e.name from intake_entries e join intake_reports r on r.id = e.report_id
        join assets a on a.id = e.asset_id join assets p on p.id = a.parent_id
        where p.key = 'repo:lantern/shop' and e.name like '%left-pad%'
        order by r.workspace, e.name`;
      expect(parts.map((row) => `${row.workspace} ${row.name}`)).toEqual([
        '. npm / left-pad@1.1.0',
        '. npm / left-pad@1.3.0',
        'apps/web npm / left-pad@1.1.0',
        'apps/web npm / left-pad@1.3.0',
      ]);
      expect(filed[0]?.count).toBe(Number(result.sbom_components) - Number(filed[1]?.count));
      // What intake cannot take (digest pins, a registry with a port) is counted, not lost quietly.
      expect(Number(result.sbom_components_skipped)).toBeGreaterThan(0);

      // The same commit again: when prior sync was complete, inventory_items rows are preserved
      // in place (no delete+reinsert churn) and receipts are reused.
      const beforeIds = await owner<{ id: string; synced_at: Date }[]>`
        select id, synced_at from inventory_items order by id`;
      const again = await sync(db, LATER);
      expect(again).toMatchObject({
        receipts_filed: 0,
        receipts_reused: 2,
        items: result.items,
        items_unchanged: true,
      });
      expect(await receipts(owner)).toHaveLength(2);
      const afterIds = await owner<{ id: string; synced_at: Date }[]>`
        select id, synced_at from inventory_items order by id`;
      expect(afterIds).toEqual(beforeIds);
      const total = await owner<{ n: number }[]>`select count(*)::int as n from inventory_items`;
      expect(total[0]?.n).toBe(result.items);

      // A new commit drops a workspace: the root gets a new receipt chained to its last one, and
      // the workspace that is gone gets an empty one, so its series does not go on naming packages.
      rmSync(path.join(origin, 'apps'), { recursive: true });
      writeFileSync(path.join(origin, 'requirements.txt'), 'requests==2.32.3\n');
      const second = commit('second');
      const moved = await sync(db, LATER);
      expect(moved).toMatchObject({ receipts_filed: 2, receipts_reused: 0 });
      const after = (await receipts(owner)).filter((r) => r.commit_sha === second);
      expect(after.map((r) => [r.workspace, r.chained, r.count > 0])).toEqual([
        ['.', true, true],
        ['apps/web', true, false],
      ]);
      expect(
        await owner`select 1 from findings where rule_id = 'inventory:not_parsed'`
      ).toHaveLength(0);
    }));

  it('writes the rows of an unchanged commit again when an earlier parser read them', () =>
    withRuntimeTestDb(async (db, owner) => {
      await watch(db);
      const ledger = path.join(origin, 'ledger');
      mkdirSync(ledger, { recursive: true });
      writeFileSync(
        path.join(ledger, 'yarn.lock'),
        '# yarn lockfile v1\n\n\n"lodash-old@npm:lodash@4.17.20":\n  version "4.17.20"\n'
      );
      commit('ledger with an alias');
      try {
        const first = await sync(db, NOW);
        const stored = async (): Promise<string[]> => {
          const rows = await owner<{ package: string }[]>`
            select package from inventory_items where source_path = 'ledger/yarn.lock'`;
          return rows.map((row) => row.package);
        };
        expect(await stored()).toEqual(['lodash']);
        const revision = async (): Promise<unknown> =>
          (
            await owner<{ revision: unknown }[]>`
              select sync_state -> 'main' -> 'parser_revision' as revision from repos`
          )[0]?.revision;
        expect(await revision()).toBe(PARSER_REVISION);

        // The rows and state a release before the alias was read left behind: no revision, the
        // same commit and the same number of rows.
        await owner`
          update inventory_items set package = 'lodash-old' where source_path = 'ledger/yarn.lock'`;
        await owner`update repos set sync_state = sync_state #- '{main,parser_revision}'`;
        expect(await sync(db, LATER)).toMatchObject({
          items: first.items,
          items_unchanged: false,
          // The commit is the one already read, so no scan of it is asked for again.
          commit_changed: 0,
        });
        expect(await stored()).toEqual(['lodash']);
        expect(await revision()).toBe(PARSER_REVISION);

        // The same after a release whose parsers read another revision, older or newer.
        await owner`
          update inventory_items set package = 'lodash-old' where source_path = 'ledger/yarn.lock'`;
        await owner`
          update repos set sync_state = jsonb_set(sync_state, '{main,parser_revision}', '0')`;
        expect(await sync(db, LATER)).toMatchObject({ items_unchanged: false, commit_changed: 0 });
        expect(await stored()).toEqual(['lodash']);

        // Read once by these parsers, the rows are kept as they are.
        expect(await sync(db, LATER)).toMatchObject({ items_unchanged: true });
      } finally {
        rmSync(ledger, { recursive: true });
        commit('ledger removed');
      }
    }));

  it('reads no token for a local repository and fails closed when the token file is unusable', () =>
    withRuntimeTestDb(async (db, owner) => {
      await watch(db);
      await owner`update repos set url = 'https://github.com/lantern-example/shop.git'`;
      // The token is read before anything is fetched; a file that cannot be used stops the job.
      await expect(
        sync(db, NOW, { token: () => Promise.reject(new TokenUnavailable()) })
      ).rejects.toThrow('the scanner token file could not be used');
      expect(readdirSync(scratch)).toEqual([]);
      expect(await owner`select 1 from inventory_items`).toHaveLength(0);
    }));

  it('stops a fetch that outgrows its bound and leaves nothing behind', () =>
    withRuntimeTestDb(async (db, owner) => {
      await watch(db);
      writeFileSync(path.join(origin, 'big.bin'), randomBytes(600_000));
      commit('big');
      try {
        await expect(sync(db, NOW, { maxBytes: 64 * 1024 })).rejects.toThrow(
          'the branch is larger than the scanner fetches'
        );
        expect(readdirSync(scratch)).toEqual([]);
        expect(await owner`select 1 from inventory_items`).toHaveLength(0);
        // The same branch fits a larger bound.
        expect(await sync(db, NOW, { maxBytes: 16 * 1024 * 1024 })).toMatchObject({
          files_skipped: 0,
        });
      } finally {
        rmSync(path.join(origin, 'big.bin'));
        commit('small again');
      }
    }));
});

describe('inventory.sync receipts and coverage over later commits', () => {
  it('files an empty receipt only for a workspace that is gone, and only after its own receipts', () =>
    withRuntimeTestDb(async (db, owner) => {
      await watch(db);
      mkdirSync(path.join(origin, 'tools'), { recursive: true });
      writeFileSync(path.join(origin, 'tools/Dockerfile'), 'FROM denoland/deno:2.9.5\n');
      commit('tools image');
      await sync(db, NOW);
      const tools = async (): Promise<number[]> =>
        (await receipts(owner)).filter((r) => r.workspace === 'tools').map((r) => r.count);
      expect(await tools()).toEqual([1]);
      // A person uploads under the same channel name for a folder the scanner never reported.
      await owner`
        insert into intake_reports (digest, repository, workspace, branch, commit_sha, channel,
                                    format, count, duplicates, skipped, actor_kind, actor_id)
        values (${'c'.repeat(64)}, 'lantern/shop', 'ghost', 'main', ${'d'.repeat(40)}, 'scanner',
                'cyclonedx', 3, 0, 0, 'token', '00000000-0000-4000-8000-0000000000aa')`;
      // The folder is still there, but its one image is now a name intake refuses.
      writeFileSync(
        path.join(origin, 'tools/Dockerfile'),
        'FROM registry.example.com:5000/team/base\n'
      );
      commit('tools image by registry port');
      const skipped = await sync(db, LATER);
      expect(Number(skipped.sbom_components_skipped)).toBeGreaterThan(0);
      // No receipt says the folder is empty, and the person's series is left alone.
      expect(await tools()).toEqual([1]);
      expect((await receipts(owner)).filter((r) => r.workspace === 'ghost')).toHaveLength(1);
      // The folder goes: now its series is closed with an empty receipt.
      rmSync(path.join(origin, 'tools'), { recursive: true });
      commit('tools gone');
      await sync(db, LATER);
      expect(await tools()).toEqual([1, 0]);
      expect((await receipts(owner)).filter((r) => r.workspace === 'ghost')).toHaveLength(1);
    }));

  it('files the coverage finding under the first build fingerprint and closes it when fixed', () =>
    withRuntimeTestDb(async (db, owner) => {
      await watch(db);
      mkdirSync(path.join(origin, 'broken'), { recursive: true });
      writeFileSync(path.join(origin, 'broken/package-lock.json'), '{ this is not a lockfile');
      commit('broken lockfile');
      const first = await sync(db, NOW);
      expect(first).toMatchObject({ files_skipped: 1, findings_created: 1, findings_closed: 0 });
      const finding = async () =>
        (
          await owner<{ status: string; fingerprint: string; source: string; key: string }[]>`
            select f.status, f.fingerprint, f.source, a.key from findings f
            join assets a on a.id = f.asset_id where f.rule_id = 'inventory:not_parsed'`
        ).map((row) => ({ ...row }));
      const fixture = JSON.parse(
        readFileSync(new URL('../fixtures/old-fingerprints.json', import.meta.url), 'utf8')
      ) as {
        cases: { rule_id: string; asset_key: string; anchor?: string; fingerprint: string }[];
      };
      const expected = fixture.cases.find(
        (item) =>
          item.rule_id === 'inventory:not_parsed' &&
          item.asset_key === 'repo:lantern/shop' &&
          item.anchor === 'main'
      )?.fingerprint;
      expect(expected).toMatch(/^[0-9a-f]{64}$/);
      expect(await finding()).toEqual([
        { status: 'open', fingerprint: expected, source: 'posture', key: 'repo:lantern/shop' },
      ]);
      const state = await owner<{ complete: boolean }[]>`
        select (sync_state->'main'->>'complete')::boolean as complete from repos`;
      expect(state[0]?.complete).toBe(false);
      // Seen again while incomplete: still rewrites inventory_items (never skips incomplete syncs)
      // and keeps the same finding, not a second one.
      expect(await sync(db, LATER)).toMatchObject({ findings_created: 0, items_unchanged: false });
      expect(await finding()).toHaveLength(1);
      // The file is fixed: the scanner closes its own finding.
      rmSync(path.join(origin, 'broken'), { recursive: true });
      commit('lockfile removed');
      expect(await sync(db, LATER)).toMatchObject({ findings_closed: 1, files_skipped: 0 });
      expect((await finding()).map((row) => row.status)).toEqual(['fixed']);
      const notes = await owner<{ author_kind: string; body: string }[]>`
        select author_kind, body from finding_comments`;
      expect(notes.map((row) => `${row.author_kind}: ${row.body}`)).toEqual([
        'system: fixed - Closed as fixed by the scanner: the sync of main read every lockfile and manifest it saw.',
      ]);
    }));
});

describe('inventory.sync and a file it cannot read', () => {
  const lockOf = (packages: Record<string, string>): string =>
    JSON.stringify({
      lockfileVersion: 3,
      packages: {
        '': { dependencies: packages },
        ...Object.fromEntries(
          Object.entries(packages).map(([name, version]) => [`node_modules/${name}`, { version }])
        ),
      },
    });
  const CONFLICT = '<<<<<<< HEAD\n{ "lockfileVersion": 3 }\n=======\n{}\n>>>>>>> other\n';

  it('keeps the last receipt of a workspace whose lockfile no longer parses', () =>
    withRuntimeTestDb(async (db, owner) => {
      await watch(db);
      // solo holds a lockfile only; pair holds a lockfile and a Dockerfile; zero and gone are the
      // two workspaces that really do end up with nothing.
      for (const folder of ['solo', 'pair', 'zero', 'gone'])
        mkdirSync(path.join(origin, folder), { recursive: true });
      const file = (name: string): string => path.join(origin, name);
      writeFileSync(file('solo/package-lock.json'), lockOf({ 'left-pad': '1.3.0', once: '1.4.0' }));
      writeFileSync(file('pair/package-lock.json'), lockOf({ 'left-pad': '1.3.0', once: '1.4.0' }));
      writeFileSync(file('pair/Dockerfile'), 'FROM denoland/deno:2.9.5\n');
      writeFileSync(file('zero/package-lock.json'), lockOf({ 'left-pad': '1.3.0' }));
      writeFileSync(file('gone/package-lock.json'), lockOf({ 'left-pad': '1.3.0' }));
      commit('four workspaces');
      const counts = async (workspace: string): Promise<number[]> =>
        (await receipts(owner)).filter((r) => r.workspace === workspace).map((r) => r.count);
      try {
        expect(await sync(db, NOW)).toMatchObject({ files_skipped: 0 });
        expect(await counts('solo')).toEqual([2]);
        expect(await counts('pair')).toEqual([3]);

        // Both lockfiles are committed with a merge conflict marker. One workspace is emptied by
        // a lockfile that parses and names nothing; one loses its lockfile altogether.
        writeFileSync(file('solo/package-lock.json'), CONFLICT);
        writeFileSync(file('pair/package-lock.json'), CONFLICT);
        writeFileSync(file('zero/package-lock.json'), lockOf({}));
        rmSync(file('gone'), { recursive: true });
        commit('two broken, one empty, one gone');
        const broken = await sync(db, LATER);
        // No receipt says solo is empty, and none says pair holds only its image.
        expect(await counts('solo')).toEqual([2]);
        expect(await counts('pair')).toEqual([3]);
        expect(broken).toMatchObject({ files_skipped: 2, receipts_held: 2, findings_created: 1 });
        // The two that really hold nothing now are closed with an empty receipt, as before.
        expect(await counts('zero')).toEqual([1, 0]);
        expect(await counts('gone')).toEqual([1, 0]);
        // The person can see why: the branch reads incomplete and the finding names both files.
        const state = await owner<{ complete: boolean }[]>`
          select (sync_state->'main'->>'complete')::boolean as complete from repos`;
        expect(state[0]?.complete).toBe(false);
        const finding = await owner<{ status: string; files: string[] }[]>`
          select status, array(select jsonb_array_elements_text(location->'files')) as files
          from findings where rule_id = 'inventory:not_parsed'`;
        expect(finding).toEqual([
          { status: 'open', files: ['pair/package-lock.json', 'solo/package-lock.json'] },
        ]);

        // The files are fixed: each workspace gets a receipt again, whole.
        writeFileSync(file('solo/package-lock.json'), lockOf({ 'left-pad': '1.3.2' }));
        writeFileSync(
          file('pair/package-lock.json'),
          lockOf({ 'left-pad': '1.3.2', once: '1.4.0' })
        );
        commit('fixed');
        const after = new Date(LATER.getTime() + 3_600_000);
        expect(await sync(db, after)).toMatchObject({
          files_skipped: 0,
          receipts_held: 0,
          findings_closed: 1,
        });
        expect(await counts('solo')).toEqual([2, 1]);
        expect(await counts('pair')).toEqual([3, 3]);
      } finally {
        for (const folder of ['solo', 'pair', 'zero', 'gone'])
          rmSync(file(folder), { recursive: true, force: true });
        commit('workspaces removed');
      }
    }));

  it('stores what a lockfile holds when its paths carry a NUL or half a surrogate pair', () =>
    withRuntimeTestDb(async (db, owner) => {
      await watch(db);
      const nul = String.fromCharCode(0);
      const face = String.fromCodePoint(0x1f600);
      const pad = 'p'.repeat(291);
      mkdirSync(path.join(origin, 'odd/web'), { recursive: true });
      writeFileSync(
        path.join(origin, 'odd/package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { ok: '1.0.0' } },
            [`node_modules/a${nul}b/node_modules/ok`]: { version: '1.0.0' },
            [`node_modules/${pad}${face}${face}${face}/node_modules/ok2`]: { version: '1.0.0' },
          },
        })
      );
      writeFileSync(
        path.join(origin, 'odd/web/pnpm-lock.yaml'),
        [
          "lockfileVersion: '9.0'",
          'importers:',
          '  "apps/x\\0y":',
          '    dependencies:',
          '      ok:',
          '        specifier: 1.0.0',
          '        version: 1.0.0',
          'packages:',
          '  ok@1.0.0: {}',
          'snapshots:',
          '  ok@1.0.0: {}',
          '',
        ].join('\n')
      );
      commit('odd lockfiles');
      try {
        // The whole branch is one transaction: before this was cleaned, one such path failed it.
        expect(await sync(db, NOW)).toMatchObject({ files_skipped: 0 });
        const rows = await owner<{ source_path: string; package: string; attrs: string }[]>`
          select i.source_path, i.package, i.attrs::text as attrs from inventory_items i
          where i.source_path like 'odd/%' order by i.source_path collate "C", i.package`;
        expect(rows.map((row) => `${row.source_path} ${row.package}`)).toEqual([
          'odd/package-lock.json ok',
          'odd/package-lock.json ok2',
          'odd/web/pnpm-lock.yaml ok',
        ]);
        const attrs = rows.map((row) =>
          z.record(z.string(), z.unknown()).parse(JSON.parse(row.attrs))
        );
        expect(attrs[0]?.dep_path).toBe('. > ab > ok');
        expect(attrs[1]?.dep_path).toBe(`. > ${pad}${face}${face}`);
        expect(attrs[2]).toMatchObject({ importers: ['apps/xy'], dep_path: 'apps/xy > ok' });
      } finally {
        rmSync(path.join(origin, 'odd'), { recursive: true, force: true });
        commit('odd lockfiles removed');
      }
    }));

  it('fails with fixed bounds past file, text, row or tree caps and cleans scratch', () =>
    withRuntimeTestDb(async (db) => {
      await watch(db);
      const baseDir = path.join(origin, 'bounded');
      mkdirSync(baseDir, { recursive: true });
      const bigManifest = JSON.stringify({
        name: 'heavy',
        description: 'x'.repeat(2_000),
      });
      for (let i = 0; i < 4; i += 1) {
        const dir = path.join(baseDir, `pkg-${String(i)}`);
        mkdirSync(dir, { recursive: true });
        writeFileSync(path.join(dir, 'package.json'), bigManifest);
      }
      writeFileSync(
        path.join(baseDir, 'package-lock.json'),
        lockOf({
          'pkg-a': '1.0.0',
          'pkg-b': '1.0.0',
          'pkg-c': '1.0.0',
          'pkg-d': '1.0.0',
        })
      );
      commit('bounded fixture');
      try {
        await expect(sync(db, NOW, { limits: { treeFiles: 3 } })).rejects.toThrow(TREE_TOO_LARGE);
        expect(readdirSync(scratch)).toEqual([]);

        await expect(sync(db, NOW, { limits: { files: 3 } })).rejects.toThrow(TOO_MANY_FILES);
        expect(readdirSync(scratch)).toEqual([]);

        await expect(sync(db, NOW, { limits: { readBytes: 4_000 } })).rejects.toThrow(
          TOO_MUCH_TEXT
        );
        expect(readdirSync(scratch)).toEqual([]);

        await expect(sync(db, NOW, { limits: { rows: 3 } })).rejects.toThrow(TOO_MANY_ROWS);
        expect(readdirSync(scratch)).toEqual([]);
      } finally {
        rmSync(baseDir, { recursive: true, force: true });
        commit('bounded fixture removed');
      }
    }));

  it(
    'skips a pathological lockfile past parseTimeoutMs without blocking the loop or emptying its receipt',
    () =>
      withRuntimeTestDb(async (db, owner) => {
        await watch(db);
        const slowDir = path.join(origin, 'slow-ws');
        const goodDir = path.join(origin, 'good-ws');
        mkdirSync(slowDir, { recursive: true });
        mkdirSync(goodDir, { recursive: true });
        writeFileSync(path.join(slowDir, 'package-lock.json'), lockOf({ 'left-pad': '1.3.0' }));
        writeFileSync(path.join(goodDir, 'package-lock.json'), lockOf({ once: '1.4.0' }));
        commit('two good workspaces before slow lockfile');
        const counts = async (workspace: string): Promise<number[]> =>
          (await receipts(owner)).filter((r) => r.workspace === workspace).map((r) => r.count);
        try {
          expect(await sync(db, NOW)).toMatchObject({ files_skipped: 0 });
          expect(await counts('slow-ws')).toEqual([1]);
          expect(await counts('good-ws')).toEqual([1]);

          // Replace slow-ws with a pathological YAML lockfile that takes seconds per megabyte.
          rmSync(path.join(slowDir, 'package-lock.json'));
          writeFileSync(path.join(slowDir, 'pnpm-lock.yaml'), '"'.repeat(3 * 1024 * 1024));
          writeFileSync(
            path.join(goodDir, 'package-lock.json'),
            lockOf({ once: '1.4.0', wrappy: '1.0.2' })
          );
          commit('pathological lockfile in slow-ws');

          let turns = 0;
          const timer = setInterval(() => {
            turns += 1;
          }, 50);
          let result: Record<string, unknown>;
          try {
            result = await sync(db, LATER, { limits: { parseTimeoutMs: 1_500 } });
          } finally {
            clearInterval(timer);
          }
          expect(turns).toBeGreaterThanOrEqual(15);
          expect(result).toMatchObject({ files_skipped: 1, receipts_held: 1, findings_created: 1 });
          // slow-ws kept its last receipt (not emptied), while good-ws still updated cleanly.
          expect(await counts('slow-ws')).toEqual([1]);
          expect(await counts('good-ws')).toEqual([1, 2]);
          expect(readdirSync(scratch)).toEqual([]);
        } finally {
          rmSync(slowDir, { recursive: true, force: true });
          rmSync(goodDir, { recursive: true, force: true });
          commit('slow and good workspaces removed');
        }
      }),
    20_000
  );

  it(
    'cuts off an inventory.sync job at runLoop maxRunMs even during pathological parsing',
    () =>
      withRuntimeTestDb(async (db, owner) => {
        await watch(db);
        const stallDir = path.join(origin, 'stall-ws');
        mkdirSync(stallDir, { recursive: true });
        writeFileSync(path.join(stallDir, 'pnpm-lock.yaml'), '"'.repeat(3 * 1024 * 1024));
        commit('stalling lockfile');
        try {
          const [queued] = await db<{ id: string }[]>`
          insert into scan_jobs (kind, payload, max_attempts, lease_seconds, created_at, run_after)
          values ('inventory.sync', ${db.json({ repo: 'lantern/shop', branch: 'main' })},
                  1, 300, ${NOW}, ${NOW})
          returning id`;
          if (queued === undefined) throw new Error('expected queued job');

          const controller = new AbortController();
          const handler = inventorySync({
            scratchDir: scratch,
            token: () => Promise.resolve(undefined),
            now: () => NOW,
            limits: { parseTimeoutMs: 30_000 },
          });
          const loop = runLoop({
            db,
            worker: 'time-bound-check',
            pollMs: 20,
            maxRunMs: 1_500,
            signal: controller.signal,
            handlers: new Map([['inventory.sync', handler]]),
            now: () => NOW,
            log: () => undefined,
          });
          const started = performance.now();
          let row: { state: string; error: string | null } | undefined;
          try {
            const deadline = Date.now() + 10_000;
            for (;;) {
              const [found] = await owner<{ state: string; error: string | null }[]>`
              select state, error from scan_jobs where id = ${queued.id}`;
              if (found !== undefined && (found.state === 'failed' || found.state === 'done')) {
                row = found;
                break;
              }
              if (Date.now() > deadline) throw new Error('timed out waiting for maxRunMs cutoff');
              await new Promise((resolve) => setTimeout(resolve, 25));
            }
          } finally {
            controller.abort();
            await loop;
          }
          expect(performance.now() - started).toBeLessThan(6_000);
          expect(row).toEqual({ state: 'failed', error: JOB_TIMED_OUT });
          // Give the aborted handler a brief tick to finish cleanup and confirm scratch is clean.
          const cleanupDeadline = Date.now() + 3_000;
          while (readdirSync(scratch).length > 0 && Date.now() < cleanupDeadline) {
            await new Promise((resolve) => setTimeout(resolve, 25));
          }
          expect(readdirSync(scratch)).toEqual([]);

          // After removing the stalling file, the next job succeeds cleanly on the loop.
          rmSync(stallDir, { recursive: true, force: true });
          commit('stalling lockfile removed');
          const [second] = await db<{ id: string }[]>`
          insert into scan_jobs (kind, payload, max_attempts, lease_seconds, created_at, run_after)
          values ('inventory.sync', ${db.json({ repo: 'lantern/shop', branch: 'main' })},
                  1, 300, ${LATER}, ${LATER})
          returning id`;
          if (second === undefined) throw new Error('expected second queued job');
          const secondController = new AbortController();
          const secondLoop = runLoop({
            db,
            worker: 'time-bound-check',
            pollMs: 20,
            maxRunMs: 15_000,
            signal: secondController.signal,
            handlers: new Map([['inventory.sync', handler]]),
            now: () => LATER,
            log: () => undefined,
          });
          let secondRow: { state: string; error: string | null } | undefined;
          try {
            const deadline = Date.now() + 10_000;
            for (;;) {
              const [found] = await owner<{ state: string; error: string | null }[]>`
              select state, error from scan_jobs where id = ${second.id}`;
              if (found !== undefined && (found.state === 'failed' || found.state === 'done')) {
                secondRow = found;
                break;
              }
              if (Date.now() > deadline) throw new Error('timed out waiting for recovery job');
              await new Promise((resolve) => setTimeout(resolve, 25));
            }
          } finally {
            secondController.abort();
            await secondLoop;
          }
          expect(secondRow).toEqual({ state: 'done', error: null });
        } finally {
          rmSync(stallDir, { recursive: true, force: true });
          if (git('status', '--porcelain') !== '') commit('stalling lockfile cleanup');
        }
      }),
    20_000
  );
});

describe('a failing git command', () => {
  it('cannot carry the token, in any form it was sent, into an error', async () => {
    // A stand-in for git that fails and prints everything it was given: its arguments and the
    // header it received through its environment, raw and as the base64 inside it.
    const bin = path.join(work, 'fake-bin');
    mkdirSync(bin);
    const basic = Buffer.from(`x-access-token:${TOKEN}`, 'utf8').toString('base64');
    writeFileSync(
      path.join(bin, 'git'),
      [
        '#!/bin/sh',
        'case "$*" in *init*) exit 0;; esac',
        'echo "fatal: raw=' +
          TOKEN +
          ' again=' +
          basic +
          ' header=$GIT_CONFIG_VALUE_0 args=$*" >&2',
        'exit 128',
      ].join('\n')
    );
    chmodSync(path.join(bin, 'git'), 0o700);
    const saved = process.env.PATH;
    process.env.PATH = `${bin}${path.delimiter}${saved ?? ''}`;
    try {
      const failure = await fetchBranch({
        scratchDir: scratch,
        url: 'https://github.com/lantern-example/shop.git',
        branch: 'main',
        token: TOKEN,
        signal: new AbortController().signal,
      }).then(
        () => undefined,
        (error: unknown) => error
      );
      expect(failure).toBeInstanceOf(GitFailed);
      const message = failure instanceof Error ? failure.message : '';
      expect(message).toContain('git fetch failed (exit 128)');
      expect(message).not.toContain(TOKEN);
      expect(message).not.toContain(basic);
      expect(message).not.toContain(Buffer.from(TOKEN, 'utf8').toString('base64'));
      expect(message).toContain('[redacted]');
      // The token was never an argument: the stand-in printed its arguments too.
      expect(message).not.toMatch(/x-access-token/);
      expect(readdirSync(scratch)).toEqual([]);
    } finally {
      process.env.PATH = saved;
    }
  });
});

describe('commit-driven scanner triggering', () => {
  it('enqueues code.scan on new commits, ciem/dspm only on primary branch, and enforces 10-minute cooldown', () =>
    withRuntimeTestDb(async (db, owner) => {
      // Create a staging branch alongside main so staging is the primary branch.
      git('checkout', '-B', 'staging');
      writeFileSync(path.join(origin, 'trigger.txt'), 'v1\n');
      commit('staging v1');
      git('checkout', 'main');
      writeFileSync(path.join(origin, 'trigger-main.txt'), 'm1\n');
      commit('main m1');

      await db`
        insert into repos (name, url, branches, created_at, updated_at)
        values ('lantern/shop', ${origin}, ${['main', 'staging']}, ${NOW}, ${NOW})`;

      const runSync = async (branch: string, at: Date) => {
        const handler = inventorySync({
          scratchDir: scratch,
          token: () => Promise.resolve(undefined),
          now: () => at,
          queueCodeScan: true,
          queueCiemScan: true,
          queueDspmScan: true,
        });
        return z.record(z.string(), z.unknown()).parse(
          await handler(jobOf({ repo: 'lantern/shop', branch }), {
            db,
            heartbeat: () => Promise.resolve(),
            signal: new AbortController().signal,
          })
        );
      };

      // Primary branch (staging) first sync -> triggers code.scan + ciem.scan + dspm.scan!
      const r1 = await runSync('staging', NOW);
      expect(r1).toMatchObject({ commit_changed: 1, triggered_scans: 3 });
      const jobs1 = await owner<{ kind: string; branch: string | null }[]>`
        select kind, payload ->> 'branch' as branch from scan_jobs order by kind`;
      expect(jobs1).toEqual([
        { kind: 'ciem.scan', branch: 'staging' },
        { kind: 'code.scan', branch: 'staging' },
        { kind: 'dspm.scan', branch: 'staging' },
      ]);

      // Non-primary branch (main) within staging's cooldown -> NOT starved by staging's cooldown!
      // Triggers ONLY code.scan immediately (never ciem/dspm).
      git('checkout', 'main');
      const mainDuringStagingCooldown = await runSync('main', new Date(NOW.getTime() + 2 * 60_000));
      expect(mainDuringStagingCooldown).toMatchObject({ commit_changed: 1, triggered_scans: 1 });
      const queuedMain = await owner<{ kind: string; branch: string | null; run_after: Date }[]>`
        select kind, payload ->> 'branch' as branch, run_after from scan_jobs
        where state = 'queued' and payload ->> 'branch' = 'main'`;
      expect(queuedMain).toEqual([
        { kind: 'code.scan', branch: 'main', run_after: new Date(NOW.getTime() + 2 * 60_000) },
      ]);

      // Unchanged commit after cooldown -> does NOT trigger any scans.
      await owner`update scan_jobs set state = 'done'`;
      const unchanged = await runSync('staging', new Date(NOW.getTime() + 15 * 60_000));
      expect(unchanged).toMatchObject({ commit_changed: 0, triggered_scans: 0 });
      expect(await owner`select 1 from scan_jobs where state = 'queued'`).toHaveLength(0);

      // Rapid commit on staging within 10 minutes -> schedules deferred trailing scan at NOW + 10m
      // instead of permanently dropping the commit; a second merge-train commit coalesces via dedupe_key!
      git('checkout', 'staging');
      writeFileSync(path.join(origin, 'trigger.txt'), 'v2\n');
      commit('staging v2');
      const withinCooldown = await runSync('staging', new Date(NOW.getTime() + 5 * 60_000));
      expect(withinCooldown).toMatchObject({ commit_changed: 1, triggered_scans: 3 });
      const deferred = await owner<{ kind: string; branch: string | null; run_after: Date }[]>`
        select kind, payload ->> 'branch' as branch, run_after from scan_jobs
        where state = 'queued' order by kind`;
      expect(deferred).toEqual([
        { kind: 'ciem.scan', branch: 'staging', run_after: new Date(NOW.getTime() + 10 * 60_000) },
        { kind: 'code.scan', branch: 'staging', run_after: new Date(NOW.getTime() + 10 * 60_000) },
        { kind: 'dspm.scan', branch: 'staging', run_after: new Date(NOW.getTime() + 10 * 60_000) },
      ]);

      writeFileSync(path.join(origin, 'trigger.txt'), 'v2b\n');
      commit('staging v2b');
      const coalesced = await runSync('staging', new Date(NOW.getTime() + 7 * 60_000));
      expect(coalesced).toMatchObject({ commit_changed: 1, triggered_scans: 0 });
      expect(await owner`select 1 from scan_jobs where state = 'queued'`).toHaveLength(3);

      // Another staging commit after 10m cooldown (22m total) -> triggers all 3 immediately!
      await owner`update scan_jobs set state = 'done'`;
      git('checkout', 'staging');
      writeFileSync(path.join(origin, 'trigger.txt'), 'v3\n');
      commit('staging v3');
      git('checkout', 'main');
      const afterCooldown = await runSync('staging', new Date(NOW.getTime() + 22 * 60_000));
      expect(afterCooldown).toMatchObject({ commit_changed: 1, triggered_scans: 3 });
      const queuedStaging = await owner<{ kind: string; branch: string | null; run_after: Date }[]>`
        select kind, payload ->> 'branch' as branch, run_after from scan_jobs
        where state = 'queued' order by kind`;
      expect(queuedStaging).toEqual([
        { kind: 'ciem.scan', branch: 'staging', run_after: new Date(NOW.getTime() + 22 * 60_000) },
        { kind: 'code.scan', branch: 'staging', run_after: new Date(NOW.getTime() + 22 * 60_000) },
        { kind: 'dspm.scan', branch: 'staging', run_after: new Date(NOW.getTime() + 22 * 60_000) },
      ]);
    }));

  it('skips persisting inventory and enqueuing scans when the repository is paused mid-fetch', () =>
    withRuntimeTestDb(async (db, owner) => {
      await db`
        insert into repos (name, url, branches, created_at, updated_at)
        values ('lantern/paused', ${origin}, ${['main']}, ${NOW}, ${NOW})`;

      const handler = inventorySync({
        scratchDir: scratch,
        token: () => Promise.resolve(undefined),
        now: () => NOW,
        queueIntelMatch: true,
        queueCodeScan: true,
        queueCiemScan: true,
        queueDspmScan: true,
      });
      let paused = false;
      const res = await handler(jobOf({ repo: 'lantern/paused', branch: 'main' }), {
        db,
        heartbeat: async () => {
          if (!paused) {
            paused = true;
            await owner`update repos set enabled = false where name = 'lantern/paused'`;
          }
        },
        signal: new AbortController().signal,
      });
      expect(res).toEqual({ skipped: 1 });
      expect(await owner`select 1 from inventory_items`).toHaveLength(0);
      expect(await owner`select 1 from scan_jobs`).toHaveLength(0);
    }));
});
