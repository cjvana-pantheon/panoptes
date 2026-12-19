import { spawnSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, delimiter } from 'node:path';
import { expect, it } from 'vitest';

it.runIf(process.platform !== 'win32')(
  'checks installed pnpm outside the checkout and isolates exact version changes',
  async () => {
    const work = await mkdtemp(join(tmpdir(), 'desk-tools-'));
    const bin = join(work, 'bin');
    const link = join(work, 'job-path');
    const log = join(work, 'npm-args');
    try {
      await mkdir(bin);
      const shim =
        '#!/bin/sh\n[ "$PWD" = / ] && [ "$COREPACK_ENABLE_NETWORK" = 0 ] && [ "$1" = --version ] || exit 3\necho 12.3.4\n';
      await writeFile(join(bin, 'pnpm'), shim, { mode: 0o700 });
      await writeFile(
        join(bin, 'npm'),
        [
          '#!/bin/sh',
          'set -eu',
          'printf "%s\\n" "$@" > "$OPS_LOG"',
          'mkdir -p "$RUNNER_TEMP/manager/bin"',
          'sed "s/12.3.4/$OPS_VERSION/" "$OPS_BIN/pnpm" > "$RUNNER_TEMP/manager/bin/pnpm"',
          'chmod 700 "$RUNNER_TEMP/manager/bin/pnpm"',
        ].join('\n'),
        { mode: 0o700 }
      );
      const run = async (pin: unknown, replacement = '12.3.5') => {
        await writeFile(join(work, 'package.json'), JSON.stringify({ packageManager: pin }));
        return spawnSync('bash', [resolve('infra/actions/toolchain.sh')], {
          cwd: work,
          encoding: 'utf8',
          timeout: 5000,
          env: {
            PATH: bin + delimiter + process.env.PATH,
            RUNNER_TEMP: work,
            GITHUB_PATH: link,
            OPS_LOG: log,
            OPS_BIN: bin,
            OPS_VERSION: replacement,
          },
        });
      };
      for (const value of [null, ['pnpm@12.3.4'], 'npm@12.3.4', 'pnpm@^12.3.4', 'pnpm@12.3.4\n']) {
        expect((await run(value)).status).toBe(1);
      }
      expect((await run('pnpm@12.3.4')).stdout.trim()).toBe(process.version + '\n12.3.4');
      await expect(readFile(log, 'utf8')).rejects.toMatchObject({ code: 'ENOENT' });
      await expect(readFile(link, 'utf8')).rejects.toMatchObject({ code: 'ENOENT' });
      expect((await run('pnpm@12.3.5')).status).toBe(0);
      expect((await readFile(log, 'utf8')).trim().split('\n')).toEqual([
        'install',
        '--global',
        '--prefix',
        join(work, 'manager'),
        '--no-fund',
        '--no-audit',
        '--ignore-scripts',
        'pnpm@12.3.5',
      ]);
      expect((await readFile(link, 'utf8')).trim()).toBe(join(work, 'manager', 'bin'));
      expect((await run('pnpm@12.3.6', '12.3.5')).status).toBe(1);
    } finally {
      await rm(work, { recursive: true, force: true });
    }
  }
);
