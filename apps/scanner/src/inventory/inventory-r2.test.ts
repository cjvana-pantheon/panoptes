import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { fileFinding, repositoryAsset } from '@panoptes/capabilities';
import { jobFromRow } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { cleanItems, parsePackageLock, parseUvLock } from './parse.js';
import { fileReader } from './parse-pool.js';
import { NOT_PARSED_RULE, inventorySync } from './sync.js';

const execFileAsync = promisify(execFile);
const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'Test',
  GIT_AUTHOR_EMAIL: 'test@example.com',
  GIT_COMMITTER_NAME: 'Test',
  GIT_COMMITTER_EMAIL: 'test@example.com',
  GIT_TERMINAL_PROMPT: '0',
};
const NOW = new Date('2026-12-19T00:00:00.000Z');

describe('Round 2 inventory hardening', () => {
  it('merges duplicate package-lock.json versions by widest scope (prod > dev)', () => {
    const lock = JSON.stringify({
      name: 'app',
      lockfileVersion: 3,
      packages: {
        '': {
          name: 'app',
          dependencies: { 'prod-pkg': '^1.0.0' },
          devDependencies: { foo: '^1.0.0' },
        },
        // Hoisted alphabetically FIRST as dev: true
        'node_modules/foo': { version: '1.0.0', dev: true },
        'node_modules/prod-pkg': { version: '1.0.0' },
        // Nested AFTER as prod
        'node_modules/prod-pkg/node_modules/foo': { version: '1.0.0' },
      },
    });
    const cleaned = cleanItems(parsePackageLock(lock));
    const foo = cleaned.find((item) => item.package === 'foo' && item.version === '1.0.0');
    expect(foo).toBeDefined();
    expect(foo?.scope).toBe('prod');
    expect(foo?.attrs?.dev).toBeUndefined();
    expect(foo?.attrs?.importers).toEqual(['.']);
  });

  it('handles self-referential cyclic extras in uv.lock without stack overflow', () => {
    const uv = [
      'version = 1',
      '[[package]]',
      'name = "app"',
      'version = "0.1.0"',
      'source = { virtual = "." }',
      'dependencies = [{ name = "cyclic", extra = ["all"] }]',
      '[[package]]',
      'name = "cyclic"',
      'version = "1.0.0"',
      'source = { registry = "https://pypi.org/simple" }',
      '[package.optional-dependencies]',
      'all = [{ name = "cyclic", extra = ["dev"] }]',
      'dev = [{ name = "cyclic", extra = ["all"] }]',
    ].join('\n');
    const items = parseUvLock(uv);
    expect(items.some((item) => item.package === 'cyclic' && item.scope === 'prod')).toBe(true);
  });

  it('does not close inventory:not_parsed when a lockfile is skipped for unstorable path length', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-inv-r2-'));
    const repoDir = path.join(base, 'repo');
    const scratchDir = path.join(base, 'scratch');
    try {
      await mkdir(scratchDir);
      await execFileAsync('git', ['init', '--quiet', '--initial-branch=main', repoDir], {
        env: GIT_ENV,
      });
      // Commit a >1000-char lockfile path directly via git update-index (exceeds macOS PATH_MAX).
      const deepPath = `${Array.from({ length: 22 }, (_, i) => `segment_${String(i).padStart(2, '0')}_${'a'.repeat(40)}`).join('/')}/package-lock.json`;
      const lockContent = JSON.stringify({
        name: 'deep',
        lockfileVersion: 3,
        packages: { '': { name: 'deep' } },
      });
      const blobFile = path.join(base, 'lock.json');
      await writeFile(blobFile, lockContent);
      const { stdout: oidOut } = await execFileAsync(
        'git',
        ['-C', repoDir, 'hash-object', '-w', blobFile],
        { env: GIT_ENV }
      );
      await execFileAsync(
        'git',
        [
          '-C',
          repoDir,
          'update-index',
          '--add',
          '--cacheinfo',
          `100644,${oidOut.trim()},${deepPath}`,
        ],
        { env: GIT_ENV }
      );
      await execFileAsync('git', ['-C', repoDir, 'commit', '-m', 'deep lock'], { env: GIT_ENV });

      await withRuntimeTestDb(async (db) => {
        await db`
          insert into repos (name, url, branches, enabled)
          values ('inv-r2', ${repoDir}, array['main'], true)`;
        await db.begin(async (tx) => {
          await repositoryAsset(tx, 'inv-r2', NOW);
          await fileFinding(tx, NOW, {
            source: 'posture',
            rule_id: NOT_PARSED_RULE,
            asset_key: 'repo:inv-r2',
            anchor: 'main',
            title: 'Dependencies the inventory does not read on main',
            severity: 'medium',
          });
        });

        const handler = inventorySync({
          scratchDir,
          token: () => Promise.resolve(undefined),
          now: () => NOW,
        });
        const res = await handler(
          jobFromRow({
            id: '00000000-0000-4000-8000-0000000000f5',
            kind: 'inventory.sync',
            payload: { repo: 'inv-r2', branch: 'main' },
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
          }),
          { db, heartbeat: () => Promise.resolve(), signal: new AbortController().signal }
        );
        expect(res).toMatchObject({ files_skipped: 1, findings_closed: 0 });
        const [stillOpen] = await db<{ status: string }[]>`
          select status from findings where rule_id = ${NOT_PARSED_RULE}`;
        expect(stillOpen?.status).toBe('open');
      });
    } finally {
      await rm(base, { recursive: true, force: true });
    }
  }, 60_000);

  it('starts parse-pool worker cleanly with restricted source environment', async () => {
    const reader = fileReader({ signal: new AbortController().signal });
    try {
      const items = await reader.items(
        'package-lock.json',
        JSON.stringify({
          name: 'app',
          lockfileVersion: 3,
          packages: {
            '': { name: 'app' },
            'node_modules/a': { version: '1.0.0' },
          },
        })
      );
      expect(items.some((i) => i.package === 'a')).toBe(true);
    } finally {
      await reader.close();
    }
  });
});
