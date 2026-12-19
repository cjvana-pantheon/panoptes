import { randomUUID } from 'node:crypto';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import type { Actor } from './define.js';
import { repositoryAsset } from './intake.js';
import { invokeWith } from './invoke.js';
import { githubRepoOf, isWatchableBranch, isWatchableUrl, reposCapabilities } from './repos.js';
import { enqueueScanJob } from './scan-queue.js';
import {
  NOW,
  SYSTEM,
  auditRows,
  ctxFor,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

const SHA = 'a'.repeat(40);

async function setup(app: Sql, owner: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read', 'triage', 'run'],
  };
  const call = (
    name: string,
    input: object = {},
    who: Actor = admin,
    now: Date = NOW,
    env?: Readonly<Record<string, string | undefined>>
  ) =>
    invokeWith(
      reposCapabilities,
      { ...ctxFor(app, who, now), ...(env ? { env } : {}) },
      'repos.' + name,
      input
    );
  return { admin, member, call };
}

const item = (repoId: string, branch: string, name: string) => ({
  repo_id: repoId,
  branch,
  commit_sha: SHA,
  ecosystem: 'npm',
  kind: 'dependency',
  package: name,
  version: '1.0.0',
  source_path: 'pnpm-lock.yaml',
  scope: 'prod',
});

describe('watched repositories', () => {
  it('adds, updates and lists a repository, dropping the inventory of a branch no longer watched', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { call } = await setup(app, owner);
      const created = await call('add', {
        name: 'lantern/shop',
        url: 'https://git.example.test/lantern/shop.git',
      });
      expect(created).toMatchObject({
        name: 'lantern/shop',
        url: 'https://git.example.test/lantern/shop.git',
        branches: ['main', 'staging'],
        enabled: true,
        not_shipped_roots: [],
        sync_state: { untrusted: true, text: '{}' },
        scan_state: { untrusted: true, text: '{}' },
        match_state: { untrusted: true, text: '{}' },
        history_state: { untrusted: true, text: '{}' },
        graph_state: { untrusted: true, text: '{}' },
        ai_state: { untrusted: true, text: '{}' },
        created: true,
        created_at: NOW,
      });
      const id = (created as { id: string }).id;
      await app`
        update repos
        set sync_state = ${app.json({ main: { commit: SHA }, staging: { commit: SHA } })},
            match_state = ${app.json({ main: { commit: SHA }, staging: { commit: SHA } })},
            graph_state = ${app.json({ main: { commit: SHA }, staging: { commit: SHA } })},
            ai_state = ${app.json({ main: { commit: SHA }, staging: { commit: SHA } })}
        where id = ${id}`;
      await app`insert into inventory_items ${app([item(id, 'main', 'kept'), item(id, 'staging', 'dropped')])}`;
      const [mainNode] = await app<{ id: string }[]>`
        insert into graph_nodes (key, natural_key, kind, label, source, repo, branch, first_seen_at, last_seen_at)
        values ('lantern/shop:main:table:public.kept', 'table:public.kept', 'table', 'public.kept',
                'scanner', 'lantern/shop', 'main', ${NOW}, ${NOW})
        returning id`;
      const [stgEntry] = await app<{ id: string }[]>`
        insert into graph_nodes (key, natural_key, kind, label, source, repo, branch, first_seen_at, last_seen_at)
        values ('lantern/shop:staging:entry:anon', 'entry:anon', 'entry', 'anon',
                'scanner', 'lantern/shop', 'staging', ${NOW}, ${NOW})
        returning id`;
      const [stgTarget] = await app<{ id: string }[]>`
        insert into graph_nodes (key, natural_key, kind, label, source, repo, branch, first_seen_at, last_seen_at)
        values ('lantern/shop:staging:table:public.secret', 'table:public.secret', 'table', 'public.secret',
                'scanner', 'lantern/shop', 'staging', ${NOW}, ${NOW})
        returning id`;
      await app`
        insert into graph_edges (kind, from_node, to_node, source, repo, branch, evidence, last_seen_at)
        values ('may_read', ${stgEntry!.id}, ${stgTarget!.id}, 'scanner', 'lantern/shop', 'staging', '{}'::jsonb, ${NOW})`;
      await app`
        insert into chains (key, kind, rule, title, severity, score, status, repo, branch,
                            entry_node, target_node, path, steps, first_seen_at, last_seen_at)
        values (${'d'.repeat(64)}, 'path', 'anon_reads_secret', 'Anon reads secret', 'high', 8.0,
                'open', 'lantern/shop', 'staging', ${stgEntry!.id}, ${stgTarget!.id}, '[]'::jsonb,
                '[]'::jsonb, ${NOW}, ${NOW})`;

      const later = new Date(NOW.getTime() + 60_000);
      const updated = await call(
        'add',
        {
          name: 'lantern/shop',
          url: 'https://github.com/lantern-example/shop',
          branches: ['main', 'main'],
          not_shipped_roots: ['tools', 'apps/admin', 'tools'],
        },
        undefined,
        later
      );
      expect(updated).toMatchObject({
        id,
        url: 'https://github.com/lantern-example/shop',
        branches: ['main'],
        not_shipped_roots: ['apps/admin', 'tools'],
        sync_state: { untrusted: true, text: JSON.stringify({ main: { commit: SHA } }) },
        match_state: { untrusted: true, text: JSON.stringify({ main: { commit: SHA } }) },
        graph_state: { untrusted: true, text: JSON.stringify({ main: { commit: SHA } }) },
        ai_state: { untrusted: true, text: JSON.stringify({ main: { commit: SHA } }) },
        created: false,
        created_at: NOW,
        updated_at: later,
      });
      expect(await app`select package from inventory_items order by package`).toEqual([
        { package: 'kept' },
      ]);
      // Dropped branch's graph nodes/edges are marked gone and open chains broken; kept branch intact.
      expect(
        await app`select id, gone_at is not null as gone from graph_nodes order by branch, natural_key`
      ).toEqual([
        { id: mainNode!.id, gone: false },
        { id: stgEntry!.id, gone: true },
        { id: stgTarget!.id, gone: true },
      ]);
      expect(await app`select gone_at is not null as gone from graph_edges`).toEqual([
        { gone: true },
      ]);
      expect(await app`select status, closed_at from chains`).toEqual([
        { status: 'broken', closed_at: later },
      ]);
      // not_shipped_roots is kept when left out, and local paths work only with PANOPTES_ALLOW_LOCAL_REPOS=1.
      expect(
        await call(
          'add',
          { name: 'lantern/shop', url: '/srv/git/shop.git', branches: ['main'] },
          undefined,
          later,
          { PANOPTES_ALLOW_LOCAL_REPOS: '1' }
        )
      ).toMatchObject({ not_shipped_roots: ['apps/admin', 'tools'] });

      await call('add', {
        name: 'acme.example',
        url: 'https://github.com/acme/app.git',
        enabled: false,
      });
      const page = (await call('list', {})) as { items: { name: string }[]; next_cursor: null };
      expect(page.items.map((r) => r.name)).toEqual(['acme.example', 'lantern/shop']);
      expect(page.next_cursor).toBeNull();
      const first = (await call('list', { limit: 1 })) as { next_cursor: string };
      expect(await call('list', { limit: 1, cursor: first.next_cursor })).toMatchObject({
        items: [{ name: 'lantern/shop' }],
        next_cursor: null,
      });
      expect(await call('list', { enabled: false })).toMatchObject({
        items: [{ name: 'acme.example' }],
      });
    }));

  it('refuses names a receipt cannot carry, locations that could hold a credential, and unsafe branches', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { call } = await setup(app, owner);
      const ok = { name: 'lantern/shop', url: 'https://github.com/lantern-example/shop.git' };
      for (const bad of [
        { ...ok, name: 'repo:shop' },
        { ...ok, name: '../shop' },
        { ...ok, name: 'a'.repeat(101) },
        { ...ok, url: 'https://user:pw@github.com/a/b' },
        { ...ok, url: 'https://github.com/a/b?token=x' },
        { ...ok, url: 'https://github.com/a/b#frag' },
        { ...ok, url: 'http://github.com/a/b' },
        { ...ok, url: 'ssh://git@github.com/a/b' },
        { ...ok, url: 'git@github.com:a/b.git' },
        { ...ok, url: 'file:///srv/git/b' },
        { ...ok, url: 'ext::sh -c id' },
        { ...ok, url: '/srv/../etc' },
        { ...ok, url: '/srv/git/shop.git' },
        { ...ok, url: 'relative/path' },
        { ...ok, url: 'https://127.0.0.1/a/b' },
        { ...ok, url: 'https://169.254.169.254/latest/meta-data' },
        { ...ok, url: 'https://[::1]/a/b' },
        { ...ok, url: 'https://localhost/a/b' },
        { ...ok, url: 'https://git.local/a/b' },
        { ...ok, url: 'https://git.internal/a/b' },
        { ...ok, url: 'https://git.home.arpa/a/b' },
        { ...ok, url: 'https://github.com:8443/a/b' },
        { ...ok, branches: [] },
        { ...ok, branches: ['-upload-pack=x'] },
        { ...ok, branches: ['a..b'] },
        { ...ok, branches: ['main.lock'] },
        { ...ok, branches: Array.from({ length: 21 }, (_, i) => 'b' + i) },
        { ...ok, not_shipped_roots: ['../x'] },
        { ...ok, extra: 1 },
      ])
        await expectCode(call('add', bad), 'invalid_input');
      expect(await app`select count(*)::int as n from repos`).toEqual([{ n: 0 }]);
      expect(isWatchableUrl('https://github.com/lantern-example/shop')).toBe(true);
      expect(isWatchableUrl('/srv/git/shop.git')).toBe(true);
      expect(isWatchableUrl('/srv/git/shop.git', { allowLocal: false })).toBe(false);
      expect(isWatchableUrl('https://127.0.0.1/a/b')).toBe(false);
      expect(isWatchableUrl('https://github.com:8443/a/b')).toBe(false);
      expect(isWatchableBranch('release/2026.12')).toBe(true);
      expect(githubRepoOf('https://github.com/lantern-example/shop.git')).toEqual({
        owner: 'lantern-example',
        name: 'shop',
      });
      expect(githubRepoOf('https://example.test/lantern-example/shop')).toBeUndefined();
      expect(githubRepoOf('/srv/git/shop.git')).toBeUndefined();
    }));

  it('keeps changes with a signed-in administrator and audits each one', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member, call } = await setup(app, owner);
      const input = { name: 'lantern/shop', url: 'https://git.example.test/lantern/shop.git' };
      const adminToken = tokenActor(randomUUID(), ['admin'], { ownerAccountId: admin.id });
      for (const who of [member, adminToken, SYSTEM]) {
        await expectCode(call('add', input, who), 'forbidden');
        await expectCode(call('pause', { name: 'lantern/shop', paused: true }, who), 'forbidden');
        await expectCode(call('remove', { name: 'lantern/shop' }, who), 'forbidden');
      }
      // Reading needs read only; a token may read.
      expect(await call('list', {}, tokenActor(randomUUID(), ['read']))).toEqual({
        items: [],
        next_cursor: null,
      });
      await expectCode(call('list', {}, tokenActor(randomUUID(), ['run'])), 'forbidden');

      await call('add', input);
      // Disabled admin is refused inside the transaction for add, pause and remove.
      await owner`update accounts set disabled_at = ${NOW} where id = ${admin.id}`;
      await expectCode(call('add', input), 'forbidden');
      await expectCode(call('pause', { name: 'lantern/shop', paused: true }), 'forbidden');
      await expectCode(call('remove', { name: 'lantern/shop' }), 'forbidden');
      await owner`update accounts set disabled_at = null where id = ${admin.id}`;
      await call('pause', { name: 'lantern/shop', paused: true });
      await call('remove', { name: 'lantern/shop' });
      const ok = (await auditRows(owner)).filter((row) => row.outcome === 'ok');
      expect(ok.map((row) => [row.capability, row.actor_kind, row.actor_id])).toEqual([
        ['repos.add', 'account', admin.id],
        ['repos.pause', 'account', admin.id],
        ['repos.remove', 'account', admin.id],
      ]);
      const denied = (await auditRows(owner)).filter((row) => row.outcome === 'denied');
      // Twelve refused changes (including disabled admin rechecks) and the refused read.
      expect(denied.map((row) => row.capability).sort()).toEqual([
        ...Array.from({ length: 4 }, () => 'repos.add'),
        'repos.list',
        ...Array.from({ length: 4 }, () => 'repos.pause'),
        ...Array.from({ length: 4 }, () => 'repos.remove'),
      ]);
    }));

  it('pauses and resumes a repository, and reports one that is not watched', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { call } = await setup(app, owner);
      await call('add', { name: 'lantern/shop', url: 'https://git.example.test/lantern/shop.git' });
      const later = new Date(NOW.getTime() + 5_000);
      expect(
        await call('pause', { name: 'lantern/shop', paused: true }, undefined, later)
      ).toMatchObject({ name: 'lantern/shop', enabled: false, updated_at: later });
      expect(await call('pause', { name: 'lantern/shop', paused: false })).toMatchObject({
        enabled: true,
      });
      await expectCode(call('pause', { name: 'lantern/other', paused: true }), 'not_found');
      await expectCode(call('remove', { name: 'lantern/other' }), 'not_found');
    }));

  it('removes a repository with its inventory and keeps its findings, asset and scan history', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { call } = await setup(app, owner);
      const repo = (await call('add', {
        name: 'lantern/shop',
        url: 'https://git.example.test/lantern/shop.git',
      })) as {
        id: string;
      };
      await app`insert into inventory_items ${app([item(repo.id, 'main', 'a'), item(repo.id, 'main', 'b')])}`;
      await app.begin(async (tx) => {
        const asset = await repositoryAsset(tx, 'lantern/shop', NOW);
        await tx`insert into findings
          (asset_id, fingerprint, source, rule_id, title, severity, first_seen_at, last_seen_at)
          values (${asset.id}, ${'c'.repeat(64)}, 'posture', 'github:visibility', 'Public', 'low',
            ${NOW}, ${NOW})`;
      });
      await enqueueScanJob(
        { db: app, actor: SYSTEM, now: NOW },
        { kind: 'inventory.sync', payload: { repo: 'lantern/shop', branch: 'main' } }
      );
      expect(await call('remove', { name: 'lantern/shop' })).toEqual({
        name: 'lantern/shop',
        inventory_items: 2,
      });
      expect(await app`select count(*)::int as n from repos`).toEqual([{ n: 0 }]);
      expect(await app`select count(*)::int as n from inventory_items`).toEqual([{ n: 0 }]);
      expect(await app`select status from findings`).toEqual([{ status: 'open' }]);
      expect(await app`select count(*)::int as n from scan_jobs`).toEqual([{ n: 1 }]);
      // A CI report for the same repository still lands on the same, active asset.
      await app.begin(async (tx) => {
        expect((await repositoryAsset(tx, 'lantern/shop', NOW)).key).toBe('repo:lantern/shop');
      });
    }));
});
