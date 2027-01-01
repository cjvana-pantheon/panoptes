import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { fetchBranch } from '../inventory/git.js';
import { runBuildCommand } from './offensive.js';
import { createBuildCgroup } from './build-cgroup.js';
import {
  assertBuildSandbox,
  assertBuildToolchainSecretPaths,
  buildSandboxArgs,
  sandboxBuildCommand,
  MAX_BUILD_SCRATCH_BYTES,
} from './build-sandbox.js';

describe('repository build isolation contracts', () => {
  it('blocks configured credential files inside exposed toolchain trees', async () => {
    await expect(
      assertBuildToolchainSecretPaths({ PANOPTES_OPENROUTER_KEY_FILE: '/usr/local/private-key' })
    ).rejects.toThrow('toolchain mount');
    await expect(
      assertBuildToolchainSecretPaths({ PANOPTES_AWS_CREDS_FILE: '/run/secrets/cloud' })
    ).resolves.toBeUndefined();
    await expect(
      assertBuildToolchainSecretPaths({ PANOPTES_SCANNER_OPENGREP_BIN: '/usr/local/bin/opengrep' })
    ).resolves.toBeUndefined();
  });
  it('requires namespaces, readonly runtime mounts and bounded private write mounts', () => {
    const args = buildSandboxArgs(1024 * 1024, '/scratch/bare');
    expect(args).toEqual(
      expect.arrayContaining([
        '--unshare-all',
        '--unshare-user',
        '--disable-userns',
        '--as-pid-1',
        '--die-with-parent',
        '--new-session',
        '--clearenv',
      ])
    );
    expect(args).not.toContain('--share-net');
    expect(args).not.toContain('--bind');
    expect(args.join(' ')).toContain('--ro-bind /scratch/bare /source');
    expect(args.join(' ')).toContain('--size 1048576 --tmpfs /work');
    expect(args.join(' ')).toContain('--size 16777216 --tmpfs /tmp');
    expect(args.join(' ')).toContain('--remount-ro /');
    expect(args).not.toContain('/run');
    expect(args).not.toContain('/opt/desk');
    expect(() => buildSandboxArgs(Number.NaN)).toThrow('scratch limit');
    expect(() => buildSandboxArgs(MAX_BUILD_SCRATCH_BYTES + 1)).toThrow('scratch limit');
  });

  it('passes source and allowlisted commands as data to a fixed private archive extraction', () => {
    const execution = sandboxBuildCommand(
      { command: 'npm', args: ['run', 'build'] },
      '/scratch/source',
      'a'.repeat(40),
      1024 * 1024
    );
    expect(execution.command).toBe('/usr/bin/bwrap');
    expect(execution.args.slice(-5)).toEqual([
      'panoptes-build',
      'a'.repeat(40),
      'npm',
      'run',
      'build',
    ]);
    expect(execution.args.join(' ')).toContain('archive --format=tar "$1" > /work/source.tar');
    expect(() =>
      sandboxBuildCommand({ command: 'npm', args: [] }, '/scratch', 'HEAD;exit', 1024)
    ).toThrow('commit');
  });

  it('refuses unsupported native platforms instead of executing repository code', async () => {
    if (process.platform === 'linux') {
      // Real Linux namespace behavior is exercised separately with the explicit integration gate.
      expect(buildSandboxArgs(1024)).toContain('--unshare-user');
      return;
    }
    let invoked = false;
    await expect(
      assertBuildSandbox(
        () => {
          invoked = true;
          throw new Error('must not execute');
        },
        new AbortController().signal,
        1024
      )
    ).rejects.toThrow('no unconfined fallback');
    expect(invoked).toBe(false);
  });
});

// A Linux user-namespace host is required. Run this against the packaged scanner toolchain with
// PANOPTES_TEST_BUILD_SANDBOX=1; unavailable isolation must never select an unconfined fallback.
describe.runIf(process.env.PANOPTES_TEST_BUILD_SANDBOX === '1')(
  'repository build Linux runtime',
  () => {
    it('isolates scanner files, parent processes, network and detached helpers', async () => {
      const directory = await mkdtemp(join(tmpdir(), 'redteam-sandbox-runtime-'));
      const repo = join(directory, 'repo');
      const scratch = join(directory, 'scratch');
      await mkdir(repo);
      await mkdir(scratch);
      const outside = join(directory, 'scanner-secret');
      const synthetic = 'synthetic-private-value';
      await writeFile(outside, synthetic);
      await writeFile(
        join(repo, 'probe.cjs'),
        `
const assert = require('node:assert/strict');
const fs = require('node:fs');
const net = require('node:net');
const {spawn} = require('node:child_process');
assert.equal(fs.existsSync(process.argv[2]), false);
assert.equal(fs.existsSync('/run/secrets'), false);
assert.equal(fs.existsSync('/opt/desk'), false);
assert.equal(process.env.PANOPTES_SCANNER_DATABASE_URL, undefined);
assert.equal(fs.readFileSync('/proc/1/environ', 'utf8').includes('synthetic-private-value'), false);
assert.throws(() => fs.writeFileSync('/outside-sandbox', 'escape'));
assert.throws(() => fs.writeFileSync('/source/escape', 'escape'));
const socket = net.connect({host:'127.0.0.1',port:5432});
socket.on('connect', () => process.exit(21));
socket.on('error', () => {
  const helper = spawn(process.execPath, ['-e', 'setInterval(() => {},1000)'], {detached:true,stdio:'ignore'});
  helper.unref();
  console.log('isolated');
});
`
      );
      const env = {
        PATH: process.env.PATH ?? '',
        HOME: directory,
        GIT_CONFIG_GLOBAL: '/dev/null',
        GIT_CONFIG_NOSYSTEM: '1',
        GIT_AUTHOR_NAME: 'Example',
        GIT_AUTHOR_EMAIL: 'test@example.test',
        GIT_COMMITTER_NAME: 'Example',
        GIT_COMMITTER_EMAIL: 'test@example.test',
      };
      try {
        execFileSync('git', ['init', '--quiet', '--initial-branch=main', repo], { env });
        execFileSync('git', ['-C', repo, 'add', '--all'], { env });
        execFileSync('git', ['-C', repo, 'commit', '--quiet', '-m', 'synthetic sandbox fixture'], {
          env,
        });
        const signal = new AbortController().signal;
        await assertBuildSandbox(runBuildCommand, signal, 1024 * 1024);
        const source = await fetchBranch({
          scratchDir: scratch,
          url: repo,
          branch: 'main',
          signal,
        });
        const resources = await createBuildCgroup(
          process.env.PANOPTES_SCANNER_REDTEAM_BUILD_CGROUP
        );
        try {
          const command = sandboxBuildCommand(
            { command: 'node', args: ['probe.cjs', outside] },
            source.directory!,
            source.commit,
            1024 * 1024
          );
          const result = await runBuildCommand({
            ...command,
            cwd: '/',
            signal,
            timeoutMs: 2000,
            resourceDirectory: resources.directory,
            beforeStart: (pid) => resources.verifyAttached(pid),
          });
          expect(result).toMatchObject({ exitCode: 0, timedOut: false, tooLarge: false });
          expect(result.stdoutBytes).toBeGreaterThan(0);
          const quota = sandboxBuildCommand(
            {
              command: 'node',
              args: [
                '-e',
                "require('node:fs').writeFileSync('/work/excess',Buffer.alloc(2*1024*1024))",
              ],
            },
            source.directory!,
            source.commit,
            1024 * 1024
          );
          const limited = await runBuildCommand({
            ...quota,
            cwd: '/',
            signal,
            timeoutMs: 2000,
            resourceDirectory: resources.directory,
            beforeStart: (pid) => resources.verifyAttached(pid),
          });
          expect(limited.exitCode).not.toBe(0);
          expect(limited.timedOut).toBe(false);
        } finally {
          try {
            await resources.cleanup();
          } finally {
            await source.cleanup();
          }
        }
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    });
  }
);
