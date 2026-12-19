// Focused security & size-bound tests for read-only git diff fetching.
import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, readdir, rm, symlink, unlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { BRANCH_TOO_LARGE, GitFailed } from '../inventory/git.js';
import { fetchBranchDiff } from './git-diff.js';

const GIT_ENV: NodeJS.ProcessEnv = {
  PATH: process.env.PATH ?? '/usr/local/bin:/usr/bin:/bin',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_AUTHOR_NAME: 'Fixture Author',
  GIT_AUTHOR_EMAIL: 'fixture@example.test',
  GIT_COMMITTER_NAME: 'Fixture Author',
  GIT_COMMITTER_EMAIL: 'fixture@example.test',
};

function git(cwd: string, ...args: string[]): string {
  return execFileSync('git', ['-C', cwd, ...args], { env: GIT_ENV, encoding: 'utf8' }).trim();
}

describe('fetchBranchDiff bounds and cleanup', () => {
  const dirs: string[] = [];

  afterEach(async () => {
    while (dirs.length > 0) {
      const dir = dirs.pop();
      if (dir) await rm(dir, { recursive: true, force: true });
    }
  });

  it('enforces maxBytes on the scratch bare repo and cleans up on failure', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-git-diff-'));
    dirs.push(base);
    const repo = path.join(base, 'repo');
    const scratch = path.join(base, 'scratch');
    await mkdir(repo, { recursive: true });
    await mkdir(scratch, { recursive: true });

    git(repo, 'init', '--quiet', '-b', 'staging');
    await writeFile(path.join(repo, 'a.ts'), 'export const a = 1;\n', 'utf8');
    git(repo, 'add', '.');
    git(repo, 'commit', '--quiet', '-m', 'base');
    git(repo, 'checkout', '--quiet', '-b', 'feat/big');
    await writeFile(path.join(repo, 'big.ts'), 'export const x = "' + 'A'.repeat(20_000) + '";\n');
    git(repo, 'add', '.');
    git(repo, 'commit', '--quiet', '-m', 'add file');

    await expect(
      fetchBranchDiff({
        scratchDir: scratch,
        url: repo,
        baseBranch: 'staging',
        headBranch: 'feat/big',
        maxBytes: 1_024,
        watchMs: 10,
        signal: new AbortController().signal,
      })
    ).rejects.toThrow(new GitFailed(BRANCH_TOO_LARGE));

    // Scratch directory must be removed after the rejected fetch.
    expect(await readdir(scratch)).toEqual([]);
  });

  it('redacts any supplied token from git failure errors', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-git-diff-err-'));
    dirs.push(base);
    const repo = path.join(base, 'repo');
    const scratch = path.join(base, 'scratch');
    await mkdir(repo, { recursive: true });
    await mkdir(scratch, { recursive: true });

    git(repo, 'init', '--quiet', '-b', 'staging');
    await writeFile(path.join(repo, 'a.ts'), 'export const a = 1;\n', 'utf8');
    git(repo, 'add', '.');
    git(repo, 'commit', '--quiet', '-m', 'base');

    const secretToken = 'ghp_DoNotLeakThisToken1234567890';
    let caught: unknown;
    try {
      await fetchBranchDiff({
        scratchDir: scratch,
        url: repo,
        baseBranch: 'staging',
        headBranch: 'nonexistent-branch',
        token: secretToken,
        signal: new AbortController().signal,
      });
    } catch (error) {
      caught = error;
    }
    expect(caught).toBeInstanceOf(GitFailed);
    expect(String(caught)).not.toContain(secretToken);
    expect(await readdir(scratch)).toEqual([]);
  });

  it('classifies before capping >200 non-code files, handles T type-changes, scopes diff, honors GIT_LITERAL_PATHSPECS, supports 1-commit root diffs and validates branch names', async () => {
    const base = await mkdtemp(path.join(tmpdir(), 'panoptes-git-diff-hardening-'));
    dirs.push(base);
    const repo = path.join(base, 'repo');
    const scratch = path.join(base, 'scratch');
    await mkdir(path.join(repo, 'src'), { recursive: true });
    await mkdir(path.join(repo, 'docs'), { recursive: true });
    await mkdir(scratch, { recursive: true });

    // 1. Validate branch names fail closed before invoking git.
    await expect(
      fetchBranchDiff({
        scratchDir: scratch,
        url: repo,
        baseBranch: 'main:evil',
        headBranch: 'staging',
        signal: new AbortController().signal,
      })
    ).rejects.toThrow(new GitFailed('invalid branch name'));

    // 2. 1-commit root repo with baseBranch === headBranch diffs cleanly against empty tree.
    git(repo, 'init', '--quiet', '-b', 'staging');
    await writeFile(path.join(repo, 'src/base.ts'), 'export const v = 1;\n', 'utf8');
    await symlink('/dev/null', path.join(repo, 'src/replaced.ts'));
    git(repo, 'add', '.');
    git(repo, 'commit', '--quiet', '-m', 'root');

    const rootDiff = await fetchBranchDiff({
      scratchDir: scratch,
      url: repo,
      baseBranch: 'staging',
      headBranch: 'staging',
      signal: new AbortController().signal,
    });
    try {
      expect(rootDiff.changedFiles.map((f) => f.path)).toEqual(['src/base.ts']);
      expect(rootDiff.unifiedDiff).toContain('export const v = 1;');
    } finally {
      await rootDiff.cleanup();
    }

    // 3. PR branch with >200 non-reviewable docs sorting before src/, a T type-change
    //    (symlink -> regular file), a lockfile, and a literal `:(top)` pathspec filename.
    git(repo, 'checkout', '--quiet', '-b', 'feat/crowd');
    for (let i = 0; i < 210; i += 1) {
      await writeFile(
        path.join(repo, `docs/doc-${String(i).padStart(3, '0')}.md`),
        `# Doc ${i}\n${'filler '.repeat(40)}\n`,
        'utf8'
      );
    }
    await writeFile(path.join(repo, 'package-lock.json'), '{"lockfileVersion":3}\n', 'utf8');
    await unlink(path.join(repo, 'src/replaced.ts'));
    await writeFile(
      path.join(repo, 'src/replaced.ts'),
      'export const bypass = true; // replaced symlink with code\n',
      'utf8'
    );
    await writeFile(
      path.join(repo, 'src/auth.ts'),
      'export function verify(user: string) { return user === "admin"; }\n',
      'utf8'
    );
    await writeFile(path.join(repo, 'src/:(top)literal.ts'), 'export const lit = 1;\n', 'utf8');
    git(repo, 'add', '.');
    git(repo, 'commit', '--quiet', '-m', 'crowd with non-code files and type-change');

    const diff = await fetchBranchDiff({
      scratchDir: scratch,
      url: repo,
      baseBranch: 'staging',
      headBranch: 'feat/crowd',
      signal: new AbortController().signal,
    });
    try {
      const byPath = new Map(diff.changedFiles.map((f) => [f.path, f]));
      expect(diff.truncated).toBe(false);
      expect(diff.totalReviewableFiles).toBe(3);
      expect(byPath.has('src/auth.ts')).toBe(true);
      expect(byPath.get('src/replaced.ts')?.status).toBe('T');
      expect(byPath.has('src/:(top)literal.ts')).toBe(true);
      // Scoped unified diff excludes all docs and lockfiles and keeps security-critical code!
      expect(diff.unifiedDiff).not.toContain('docs/doc-000.md');
      expect(diff.unifiedDiff).not.toContain('package-lock.json');
      expect(diff.unifiedDiff).toContain('src/auth.ts');
      expect(diff.unifiedDiff).toContain('replaced symlink with code');
      expect(diff.unifiedDiff).toContain('export const lit = 1;');
    } finally {
      await diff.cleanup();
    }
    expect(await readdir(scratch)).toEqual([]);
  });
});
