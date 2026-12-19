// inventory.search over what a sync wrote, and the scanner's own way into report intake: the same
// code path a CI upload takes, as the system, with a receipt that names the scanner. Real Postgres.

import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import type { Actor } from './define.js';
import { applyReport } from './intake.js';
import { inspectDocument } from './intake-document.js';
import { invoke } from './index.js';
import { NOW, SYSTEM, ctxFor, insertAccount, tokenActor } from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000f7', ['read']);
const COMMIT = 'a'.repeat(40);

async function seed(owner: Sql): Promise<void> {
  const rows: [string, string, string, string, string, string, string][] = [
    ['lantern/shop', 'main', 'npm', 'dependency', 'left-pad', '1.3.0', 'pnpm-lock.yaml'],
    [
      'lantern/shop',
      'main',
      'npm',
      'dependency',
      '@scope/pkg',
      '1.2.3',
      'apps/web/package-lock.json',
    ],
    ['lantern/shop', 'staging', 'npm', 'dependency', 'left-pad', '1.2.0', 'pnpm-lock.yaml'],
    ['lantern/site', 'main', 'npm', 'dependency', 'left-pad', '1.3.0', 'package-lock.json'],
    ['lantern/site', 'main', 'docker', 'image', 'node', '24-slim', 'Dockerfile'],
  ];
  for (const name of ['lantern/shop', 'lantern/site'])
    await owner`
      insert into repos (name, url, branches) values (${name}, ${'/srv/git/' + name}, ${['main', 'staging']})`;
  for (const [repo, branch, ecosystem, kind, pkg, version, source] of rows)
    await owner`
      insert into inventory_items (repo_id, branch, commit_sha, ecosystem, kind, package, version,
                                   source_path, synced_at)
      select id, ${branch}, ${COMMIT}, ${ecosystem}, ${kind}, ${pkg}, ${version}, ${source}, ${NOW}
      from repos where name = ${repo}`;
}

// What a repository names (package, version, file) comes back marked as outside text.
type Outside = { text: string };
type Page = {
  items: {
    repo: string;
    branch: string;
    package: Outside;
    version: Outside;
    source_path: Outside;
  }[];
  next_cursor: string | null;
};
const brief = (page: Page): string[] =>
  page.items.map(
    (i) => `${i.repo} ${i.branch} ${i.package.text}@${i.version.text} ${i.source_path.text}`
  );

describe('inventory.search', () => {
  it('lists what one repository or workspace file holds, and where a package is used', () =>
    withRuntimeTestDb(async (app, owner) => {
      await seed(owner);
      const search = async (input: object): Promise<Page> =>
        (await invoke(ctxFor(app, READER), 'inventory.search', input)) as Page;
      expect(brief(await search({ repo: 'lantern/shop', branch: 'main' }))).toEqual([
        'lantern/shop main @scope/pkg@1.2.3 apps/web/package-lock.json',
        'lantern/shop main left-pad@1.3.0 pnpm-lock.yaml',
      ]);
      // Where one package is used, across repositories and branches.
      expect(brief(await search({ package: 'left-pad' })).sort()).toEqual([
        'lantern/shop main left-pad@1.3.0 pnpm-lock.yaml',
        'lantern/shop staging left-pad@1.2.0 pnpm-lock.yaml',
        'lantern/site main left-pad@1.3.0 package-lock.json',
      ]);
      expect(brief(await search({ q: 'SCOPE' }))).toEqual([
        'lantern/shop main @scope/pkg@1.2.3 apps/web/package-lock.json',
      ]);
      expect(brief(await search({ kind: 'image' }))).toEqual([
        'lantern/site main node@24-slim Dockerfile',
      ]);
      const first = await search({ limit: 2 });
      expect(first.items).toHaveLength(2);
      const rest = await search({ limit: 50, cursor: first.next_cursor });
      expect(first.items.length + rest.items.length).toBe(5);
    }));
});

function bill(components: object[]): string {
  return JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components });
}
const PARTS = [
  { type: 'library', name: 'left-pad', version: '1.3.0', purl: 'pkg:npm/left-pad@1.3.0' },
  { type: 'library', name: '@scope/pkg', version: '1.2.3', purl: 'pkg:npm/%40scope/pkg@1.2.3' },
  { type: 'container', name: 'node', version: '24-slim', purl: 'pkg:docker/node@24-slim' },
];

async function save(app: Sql, actor: Actor, channel: string, report: string, commit = COMMIT) {
  const input = {
    repository: 'lantern/shop',
    workspace: 'apps/web',
    branch: 'main',
    commit_sha: commit,
    channel,
    report,
  };
  const digest = inspectDocument(input).summary.digest;
  return app.begin((tx) => applyReport(tx, actor, NOW, { ...input, digest }));
}

describe('the scanner filing its inventory through report intake', () => {
  it('stores a receipt that names the scanner, as the system, and reuses it for the same commit', () =>
    withRuntimeTestDb(async (app, owner) => {
      const saved = await save(app, SYSTEM, 'scanner', bill(PARTS));
      expect(saved).toMatchObject({ format: 'cyclonedx', count: 3, skipped: 0, reused: false });
      expect(saved.channel.text).toBe('scanner');
      const receipts = await owner`
        select repository, workspace, branch, commit_sha, format, channel, actor_kind, actor_id, count
        from intake_reports`;
      expect(receipts.map((row) => ({ ...row }))).toEqual([
        {
          repository: 'lantern/shop',
          workspace: 'apps/web',
          branch: 'main',
          commit_sha: COMMIT,
          format: 'cyclonedx',
          channel: 'scanner',
          actor_kind: 'system',
          actor_id: null,
          count: 3,
        },
      ]);
      const again = await save(app, SYSTEM, 'scanner', bill(PARTS));
      expect(again).toMatchObject({ id: saved.id, reused: true });
      expect(await owner`select 1 from intake_reports`).toHaveLength(1);
    }));

  it('shares component assets with a CI upload of the same bill instead of doubling them', () =>
    withRuntimeTestDb(async (app, owner) => {
      const person: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['run'] };
      await save(app, SYSTEM, 'scanner', bill(PARTS));
      const components = async (): Promise<number> =>
        (await owner`select 1 from assets where key like 'component:%'`).length;
      expect(await components()).toBe(3);
      // The pipeline uploads the same components under its own channel.
      const ci = await save(app, person, 'cyclonedx-ci', bill(PARTS));
      expect(ci.reused).toBe(false);
      expect(await owner`select 1 from intake_reports`).toHaveLength(2);
      expect(await components()).toBe(3);
      expect(await owner`select 1 from intake_entries`).toHaveLength(6);
      // A later commit with one package gone: a new receipt in the scanner's series, chained to
      // the earlier one, and no asset is removed by it.
      const next = await save(app, SYSTEM, 'scanner', bill(PARTS.slice(0, 2)), 'b'.repeat(40));
      const chain = await owner<{ previous_id: string | null }[]>`
        select previous_id from intake_reports where id = ${next.id}`;
      expect(chain[0]?.previous_id).not.toBeNull();
      expect(await components()).toBe(3);
    }));

  it('is read by the workspace list and the component index like any other inventory stream', () =>
    withRuntimeTestDb(async (app, owner) => {
      const person: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['run'] };
      type Packages = { items: { name: { text: string }; workspaces: number; streams: number }[] };
      const index = async (search: string): Promise<string[]> =>
        (
          (await invoke(ctxFor(app, READER), 'workspaces.packages', { search })) as Packages
        ).items.map(
          (item) => `${item.name.text} workspaces=${item.workspaces} streams=${item.streams}`
        );
      // Only the scanner has reported: the views already list the workspace and its components.
      await save(app, SYSTEM, 'scanner', bill(PARTS));
      const listed = (await invoke(ctxFor(app, READER), 'workspaces.list', {})) as {
        items: { repository: { text: string }; workspace: { text: string } }[];
      };
      expect(listed.items.map((item) => `${item.repository.text} ${item.workspace.text}`)).toEqual([
        'lantern/shop apps/web',
      ]);
      expect(await index('left-pad')).toEqual(['npm / left-pad@1.3.0 workspaces=1 streams=1']);
      // A pipeline uploads the fuller bill under its own channel: one workspace, two streams.
      await save(app, person, 'cyclonedx-ci', bill(PARTS));
      expect(await index('left-pad')).toEqual(['npm / left-pad@1.3.0 workspaces=1 streams=2']);
      // The scanner then files a smaller bill at a later commit. Its own stream stops naming
      // the image; the pipeline's stream still does, so nothing the pipeline reported is hidden.
      await save(app, SYSTEM, 'scanner', bill(PARTS.slice(0, 2)), 'b'.repeat(40));
      expect(await index('node')).toEqual(['docker / node@24-slim workspaces=1 streams=1']);
      expect(await index('left-pad')).toEqual(['npm / left-pad@1.3.0 workspaces=1 streams=2']);
    }));
});
