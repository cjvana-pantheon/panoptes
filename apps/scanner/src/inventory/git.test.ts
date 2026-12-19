// What git is given: a small environment of its own, and a GitHub token only as a header for
// https://github.com/, never in an argument, a URL or an error.

import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { GitFailed, TREE_TOO_LARGE, fetchBranch, gitEnvironment } from './git.js';

// A stand-in, not a token of any service.
const TOKEN = 'test-only-token-value-Zq1';

describe('gitEnvironment', () => {
  it('sends a token to github.com as an Authorization header set by environment only', () => {
    const env = gitEnvironment({
      home: '/scratch/x',
      url: 'https://github.com/a/b.git',
      token: TOKEN,
    });
    expect(env.GIT_CONFIG_COUNT).toBe('1');
    expect(env.GIT_CONFIG_KEY_0).toBe('http.https://github.com/.extraheader');
    const basic = Buffer.from(`x-access-token:${TOKEN}`, 'utf8').toString('base64');
    expect(env.GIT_CONFIG_VALUE_0).toBe(`AUTHORIZATION: basic ${basic}`);
    // The plain token is nowhere in the environment, and nothing of the worker's own is either.
    expect(JSON.stringify(env)).not.toContain(TOKEN);
    expect(
      Object.keys(env).filter((key) => key.includes('DATABASE') || key.startsWith('PANOPTES'))
    ).toEqual([]);
    expect(env).toMatchObject({
      GIT_TERMINAL_PROMPT: '0',
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_CONFIG_GLOBAL: '/dev/null',
      GIT_ALLOW_PROTOCOL: 'https',
    });
  });

  it('sends no token to any other host, and names a local repository alone as safe', () => {
    const other = gitEnvironment({ home: '/h', url: 'https://example.com/a/b.git', token: TOKEN });
    expect(other.GIT_CONFIG_COUNT).toBe('0');
    expect(JSON.stringify(other)).not.toContain('x-access-token');
    const local = gitEnvironment({ home: '/h', url: '/repos/one', token: TOKEN });
    expect([local.GIT_CONFIG_KEY_0, local.GIT_CONFIG_VALUE_0, local.GIT_CONFIG_VALUE_1]).toEqual([
      'safe.directory',
      '/repos/one',
      '/repos/one/.git',
    ]);
    expect(local.GIT_CONFIG_COUNT).toBe('2');
    expect(local.GIT_ALLOW_PROTOCOL).toBe('file');
  });
});

describe('fetchBranch tree bounds', () => {
  const GIT_ENV = {
    PATH: process.env.PATH ?? '',
    HOME: '/nonexistent',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Test',
    GIT_AUTHOR_EMAIL: 'test@example.test',
    GIT_COMMITTER_NAME: 'Test',
    GIT_COMMITTER_EMAIL: 'test@example.test',
  };

  it('fails with TREE_TOO_LARGE past maxTreeFiles or maxTreeBytes and cleans scratch', async () => {
    const work = mkdtempSync(path.join(tmpdir(), 'panoptes-git-tree-'));
    const repo = path.join(work, 'origin');
    const scratch = path.join(work, 'scratch');
    mkdirSync(repo);
    mkdirSync(scratch);
    try {
      execFileSync('git', ['init', '--quiet', '--initial-branch=main', repo], { env: GIT_ENV });
      for (let i = 0; i < 6; i += 1) {
        writeFileSync(path.join(repo, `file-${String(i)}.txt`), `body-${String(i)}\n`);
      }
      execFileSync('git', ['-C', repo, 'add', '--all'], { env: GIT_ENV });
      execFileSync('git', ['-C', repo, 'commit', '--quiet', '-m', 'six files'], { env: GIT_ENV });

      await expect(
        fetchBranch({
          scratchDir: scratch,
          url: repo,
          branch: 'main',
          signal: new AbortController().signal,
          maxTreeFiles: 5,
        })
      ).rejects.toThrow(new GitFailed(TREE_TOO_LARGE));
      expect(readdirSync(scratch)).toEqual([]);

      await expect(
        fetchBranch({
          scratchDir: scratch,
          url: repo,
          branch: 'main',
          signal: new AbortController().signal,
          maxTreeBytes: 100,
        })
      ).rejects.toThrow(new GitFailed(TREE_TOO_LARGE));
      expect(readdirSync(scratch)).toEqual([]);

      const ok = await fetchBranch({
        scratchDir: scratch,
        url: repo,
        branch: 'main',
        signal: new AbortController().signal,
        maxTreeFiles: 6,
      });
      try {
        expect(ok.files).toHaveLength(6);
      } finally {
        await ok.cleanup();
      }
      expect(readdirSync(scratch)).toEqual([]);
    } finally {
      rmSync(work, { recursive: true, force: true });
    }
  });
});
