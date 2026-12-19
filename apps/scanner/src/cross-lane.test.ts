// Cross-lane integration tests proving the wired scanner hooks against a real database:
// 1. lane-a (matchVersions + checkDependenciesSupply) -> lane-b (pullsScan)
// 2. lane-b (recomputeChains) -> lane-c (acme runCatalog live catalog sync)
// 3. lane-c (hostnamesIn + recordDiscoveredHosts) -> lane-b (codeScan)

import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { CODE_SCAN, PULLS_SCAN, recomputeChains, storeGraph } from '@panoptes/capabilities';
import { type Job, untrusted } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { codeScan } from './code/scan.js';
import { runCatalog } from './monitor/catalog.js';
import { readMonitorSettings } from './monitor/settings.js';
import { readMonitorMigrations, standInSchemaSql } from './monitor/stand-in.js';
import type { Fetch } from './intel/feeds.js';
import type { JobContext } from './loop.js';
import { pullAdvisoryMatcher, pullsScan } from './pulls/scan.js';
import { checkDependenciesSupply } from './supply/check.js';
import {
  DEFAULT_REGISTRY_URLS,
  REGISTRY_TIMEOUT_MS,
  type RegistryClient,
  registryUserAgent,
} from './supply/registry.js';

const run = promisify(execFile);
const NOW = new Date('2026-12-12T12:00:00.000Z');
const MIGRATION = readMonitorMigrations();

function fakeJob(kind: string, payload: Record<string, unknown>): Job {
  return {
    id: '00000000-0000-4000-8000-0000000000c1',
    kind,
    payload: untrusted(JSON.stringify(payload)),
    state: 'claimed',
    priority: 100,
    attempts: 1,
    max_attempts: 3,
    lease_seconds: 900,
    run_after: NOW,
    claimed_by: 'test',
    claimed_at: NOW,
    heartbeat_at: NOW,
    finished_at: null,
    dedupe_key: null,
    result: null,
    error: null,
    created_at: NOW,
  };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

async function git(cwd: string, args: string[]): Promise<void> {
  await run('git', args, {
    cwd,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'Test',
      GIT_AUTHOR_EMAIL: 'test@example.org',
      GIT_COMMITTER_NAME: 'Test',
      GIT_COMMITTER_EMAIL: 'test@example.org',
    },
  });
}

describe('cross-lane scanner hooks', () => {
  it('wires lane-a advisory matching and supply checks into lane-b pull request scans', () =>
    withRuntimeTestDb(async (db) => {
      const scratchDir = await mkdtemp(path.join(tmpdir(), 'panoptes-cross-pr-'));
      try {
        await db`
          insert into repos (name, url, branches, enabled)
          values ('o/r', 'https://github.com/o/r', array['main'], true)`;

        const lockText = JSON.stringify({
          name: 'app',
          lockfileVersion: 3,
          packages: {
            '': { name: 'app', dependencies: { 'demo-pkg': '^1.2.3' } },
            'node_modules/demo-pkg': { version: '1.2.3', license: 'MIT' },
          },
        });
        const blobSha = 'a'.repeat(40);
        const headSha = 'b'.repeat(40);

        const mockFetch: Fetch = (input) => {
          const url =
            typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
          if (url === 'https://api.github.test/repos/o/r/pulls?state=open&per_page=100') {
            return Promise.resolve(
              jsonResponse([
                {
                  number: 7,
                  title: 'Add demo-pkg',
                  user: { login: 'dev' },
                  html_url: 'https://github.com/o/r/pull/7',
                  draft: false,
                  created_at: '2026-12-11T10:00:00Z',
                  updated_at: '2026-12-12T10:00:00Z',
                  head: { ref: 'feat/demo', sha: headSha, repo: { full_name: 'o/r' } },
                  base: { ref: 'main', repo: { full_name: 'o/r' } },
                },
              ])
            );
          }
          if (url === 'https://api.github.test/repos/o/r/pulls/7/files?per_page=100') {
            return Promise.resolve(
              jsonResponse([
                {
                  filename: 'package-lock.json',
                  status: 'modified',
                  sha: blobSha,
                  patch: '@@ -1,1 +1,1 @@\n+"demo-pkg": "1.2.3"',
                },
              ])
            );
          }
          if (url === `https://api.github.test/repos/o/r/git/blobs/${blobSha}`) {
            return Promise.resolve(
              jsonResponse({
                content: Buffer.from(lockText).toString('base64'),
                encoding: 'base64',
                size: lockText.length,
              })
            );
          }
          if (url === 'https://osv.test/v1/querybatch') {
            return Promise.resolve(
              jsonResponse({
                results: [
                  { vulns: [{ id: 'GHSA-cross-lane-0001', modified: '2026-12-10T00:00:00Z' }] },
                ],
              })
            );
          }
          if (url === 'https://osv.test/v1/vulns/GHSA-cross-lane-0001') {
            return Promise.resolve(
              jsonResponse({
                id: 'GHSA-cross-lane-0001',
                modified: '2026-12-10T00:00:00Z',
                summary: 'Remote code execution in demo-pkg',
                aliases: ['CVE-2026-99999'],
                database_specific: { severity: 'HIGH' },
                affected: [
                  {
                    package: { ecosystem: 'npm', name: 'demo-pkg' },
                    ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.3.0' }] }],
                  },
                ],
              })
            );
          }
          if (url === 'https://npm.test/demo-pkg/1.2.3') {
            return Promise.resolve(
              jsonResponse({
                name: 'demo-pkg',
                version: '1.2.3',
                deprecated: 'Replaced by safe-pkg',
                license: 'MIT',
                scripts: { postinstall: 'node setup.js' },
                _npmUser: { name: 'new-maintainer' },
              })
            );
          }
          if (url === 'https://npm.test/demo-pkg') {
            return Promise.resolve(
              jsonResponse({
                name: 'demo-pkg',
                time: {
                  '1.2.2': '2025-06-01T00:00:00Z',
                  '1.2.3': '2026-12-11T12:00:00Z',
                },
                versions: {
                  '1.2.2': { version: '1.2.2', _npmUser: { name: 'old-maintainer' } },
                  '1.2.3': {
                    version: '1.2.3',
                    scripts: { postinstall: 'node setup.js' },
                    _npmUser: { name: 'new-maintainer' },
                  },
                },
              })
            );
          }
          return Promise.resolve(new Response('not found', { status: 404 }));
        };

        const registryClient: RegistryClient = {
          fetch: mockFetch,
          urls: { ...DEFAULT_REGISTRY_URLS, npm: 'https://npm.test' },
          userAgent: registryUserAgent(undefined),
          timeoutMs: REGISTRY_TIMEOUT_MS,
          cratesGapMs: 0,
        };

        const handler = pullsScan({
          scratchDir,
          github: { apiUrl: 'https://api.github.test', fetch: mockFetch },
          scan: {},
          matchVersions: pullAdvisoryMatcher('https://osv.test', mockFetch),
          checkSupply: (deps, at, signal) =>
            checkDependenciesSupply(registryClient, deps, at, signal, { newDays: 7 }),
          now: () => NOW,
        });
        const ctx: JobContext = {
          db,
          heartbeat: () => Promise.resolve(),
          signal: new AbortController().signal,
        };

        const out = await handler(fakeJob(PULLS_SCAN, { repo: 'o/r' }), ctx);
        expect(out).toMatchObject({ pulls_open: 1, pulls_scanned: 1 });

        const filed = await db<{ source: string; rule_id: string }[]>`
          select f.source, f.rule_id
          from findings f join assets a on a.id = f.asset_id
          where a.key = 'pull:o/r#7' and f.status = 'open'
          order by f.source, f.rule_id`;
        expect(filed).toEqual([
          { source: 'intel', rule_id: 'GHSA-cross-lane-0001' },
          { source: 'scanner', rule_id: 'supply:deprecated' },
          { source: 'scanner', rule_id: 'supply:install_script_added' },
          { source: 'scanner', rule_id: 'supply:new_release' },
          { source: 'scanner', rule_id: 'supply:publisher_changed' },
        ]);
        const storedIntel = await db<{ key: string }[]>`
          select key from intel_items where key = 'GHSA-cross-lane-0001'`;
        expect(storedIntel).toEqual([{ key: 'GHSA-cross-lane-0001' }]);
      } finally {
        await rm(scratchDir, { recursive: true, force: true });
      }
    }));

  it('wires lane-b recomputeChains into lane-c live catalog sync to mark contradicted chains', () =>
    withRuntimeTestDb(async (app, owner, runtimeUrl) => {
      const role = `panoptes_cross_${randomBytes(6).toString('hex')}`;
      const secret = randomBytes(18).toString('hex');
      await owner.unsafe(`
        do $$ begin
          begin create role anon nologin; exception when duplicate_object or unique_violation then null; end;
          begin create role authenticated nologin; exception when duplicate_object or unique_violation then null; end;
        end $$;`);
      await owner.unsafe(
        standInSchemaSql({ migration: MIGRATION, role, password: secret, omit: [] })
      );
      await owner.unsafe(`
        create table public.cross_keys (id int);
        alter table public.cross_keys enable row level security;
        grant select on public.cross_keys to anon;`);
      const url = new URL(runtimeUrl);
      url.username = role;
      url.password = secret;

      try {
        await app`
          insert into repos (name, url, branches, enabled)
          values ('acme.example', 'https://github.com/example/acme.example', array['staging'], true)`;
        await app.begin(async (tx) => {
          await storeGraph(tx, {
            repo: 'acme.example',
            branch: 'staging',
            commit: 'abc123',
            complete: true,
            nodes: [
              { natural: 'entry:anonymous', kind: 'entry', label: 'Anonymous', attrs: {} },
              { natural: 'role:anon', kind: 'role', label: 'anon', attrs: {} },
              {
                natural: 'table:public.cross_keys',
                kind: 'table',
                label: 'public.cross_keys',
                attrs: { rls: false },
                target: { value: 9, reason: 'holds keys' },
              },
            ],
            edges: [
              {
                kind: 'acts_as',
                from: 'entry:anonymous',
                to: 'role:anon',
                strength: 1,
                inferred: false,
                evidence: { note: 'anon role' },
                attrs: {},
              },
              {
                kind: 'may_read',
                from: 'role:anon',
                to: 'table:public.cross_keys',
                strength: 0.8,
                inferred: true,
                evidence: { path: 'supabase/migrations/1.sql', line: 1, statement: 'create table' },
                attrs: { via: 'no_rls', granted: 'default' },
              },
            ],
            counts: { nodes: {}, edges: {}, not_read: {} },
            at: NOW,
          });
          await recomputeChains(tx, 'acme.example', 'staging', NOW);
        });

        const before = await app<{ status: string; live_state: string }[]>`
          select status, live_state from chains where repo = 'acme.example' and branch = 'staging'`;
        expect(before.length).toBeGreaterThan(0);
        expect(before.every((row) => row.status === 'open')).toBe(true);

        const settings = readMonitorSettings({
          PANOPTES_MONITOR_DATABASE_URL: url.toString(),
          PANOPTES_MONITOR_SOURCE_NAME: 'staging',
        });
        const res = await runCatalog({
          db: app,
          settings,
          tie: { repo: 'acme.example', branch: 'staging' },
          now: () => new Date(NOW.getTime() + 60_000),
          recomputeChains,
        });
        expect(res.outcome).toBe('read');
        expect(res.checked).toBe(true);
        expect(res.chains?.contradicted).toBeGreaterThan(0);

        const after = await app<{ status: string; live_state: string }[]>`
          select status, live_state from chains where repo = 'acme.example' and branch = 'staging'`;
        expect(
          after.every((row) => row.status === 'contradicted' && row.live_state === 'contradicted')
        ).toBe(true);
      } finally {
        await owner.unsafe(`drop owned by ${role}; drop role ${role}`);
      }
    }));

  it('wires lane-c host discovery into lane-b code scans and prunes removed host references', () =>
    withRuntimeTestDb(async (db) => {
      const work = await mkdtemp(path.join(tmpdir(), 'panoptes-cross-hosts-'));
      const repoDir = path.join(work, 'repo');
      const scratchDir = path.join(work, 'scratch');
      try {
        await mkdir(path.join(repoDir, 'docs'), { recursive: true });
        await mkdir(scratchDir, { recursive: true });
        await git(repoDir, ['init', '-b', 'main']);
        await writeFile(
          path.join(repoDir, 'netlify.toml'),
          '[[redirects]]\n  from = "/api/*"\n  to = "https://staging.example.org/:splat"\n'
        );
        await writeFile(
          path.join(repoDir, 'docs', 'guide.md'),
          'See https://api.example.org/health for status.\n'
        );
        await git(repoDir, ['add', '.']);
        await git(repoDir, ['commit', '-m', 'initial']);

        await db`
          insert into repos (name, url, branches, enabled)
          values ('demo/web', ${repoDir}, array['main'], true)`;
        await db`
          insert into domains (name, added_by_kind)
          values ('example.org', 'system')`;

        const handler = codeScan({ scratchDir, now: () => NOW });
        const ctx: JobContext = {
          db,
          heartbeat: () => Promise.resolve(),
          signal: new AbortController().signal,
        };

        const first = await handler(fakeJob(CODE_SCAN, { repo: 'demo/web', branch: 'main' }), ctx);
        expect(first).toMatchObject({ hosts_discovered: 2, hosts_added: 2, hosts_left_out: 0 });

        const rowsAfterFirst = await db<
          {
            name: string;
            parent: string;
            sources: { repo: string; branch: string; kind: string }[];
          }[]
        >`select name, parent, sources from discovered_hosts order by name`;
        expect(rowsAfterFirst.map((r) => [r.name, r.parent, r.sources.map((s) => s.kind)])).toEqual(
          [
            ['api.example.org', 'example.org', ['docs']],
            ['staging.example.org', 'example.org', ['netlify']],
          ]
        );

        // Remove staging.example.org from netlify.toml and rescan: its source list clears.
        await writeFile(path.join(repoDir, 'netlify.toml'), '# no redirect\n');
        await git(repoDir, ['add', '.']);
        await git(repoDir, ['commit', '-m', 'remove staging redirect']);

        const second = await handler(fakeJob(CODE_SCAN, { repo: 'demo/web', branch: 'main' }), ctx);
        expect(second).toMatchObject({ hosts_discovered: 1, hosts_added: 0, hosts_left_out: 0 });

        const rowsAfterSecond = await db<{ name: string; sources: unknown[] }[]>`
          select name, sources from discovered_hosts order by name`;
        expect(rowsAfterSecond.map((r) => [r.name, r.sources.length])).toEqual([
          ['api.example.org', 1],
          ['staging.example.org', 0],
        ]);
      } finally {
        await rm(work, { recursive: true, force: true });
      }
    }));
});
