import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve, delimiter } from 'node:path';
import { expect, it } from 'vitest';

function hostAssetName(): string {
  const os = process.platform === 'darwin' ? 'darwin' : 'linux';
  const arch = process.arch === 'arm64' ? 'arm64' : 'x64';
  return `pnpm-${os}-${arch}.tar.gz`;
}

it.runIf(process.platform !== 'win32')(
  'checks installed pnpm outside the checkout and verifies SHA-256 on exact version changes',
  async () => {
    const work = await mkdtemp(join(tmpdir(), 'desk-tools-'));
    const bin = join(work, 'bin');
    const stage = join(work, 'stage');
    const archive = join(work, 'pnpm-12.3.5.tar.gz');
    const link = join(work, 'job-path');
    const log = join(work, 'curl-args');
    try {
      await mkdir(bin);
      await mkdir(stage);
      const makeShim = (ver: string) =>
        `#!/bin/sh\n[ "$PWD" = / ] && [ "$COREPACK_ENABLE_NETWORK" = 0 ] && [ "$1" = --version ] || exit 3\necho ${ver}\n`;
      await writeFile(join(bin, 'pnpm'), makeShim('12.3.4'), { mode: 0o700 });
      await writeFile(join(stage, 'pnpm'), makeShim('12.3.5'), { mode: 0o755 });
      const pack = spawnSync('tar', ['-czf', archive, '-C', stage, 'pnpm'], { encoding: 'utf8' });
      expect(pack.status).toBe(0);
      const validDigest = createHash('sha256')
        .update(await readFile(archive))
        .digest('hex');

      await writeFile(
        join(bin, 'curl'),
        [
          '#!/bin/sh',
          'set -eu',
          'printf "%s\\n" "$@" >> "$OPS_LOG"',
          'out=""',
          'prev=""',
          'for arg in "$@"; do',
          '  if [ "$prev" = "-o" ]; then out="$arg"; fi',
          '  prev="$arg"',
          'done',
          'if [ -n "$out" ]; then',
          '  cp "$OPS_ARCHIVE" "$out"',
          'else',
          '  printf \'{"assets":[{"name":"%s","digest":"sha256:%s"}]}\' "$OPS_ASSET" "$OPS_DIGEST"',
          'fi',
        ].join('\n'),
        { mode: 0o700 }
      );

      const run = async (pin: unknown, digest = validDigest) => {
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
            OPS_ARCHIVE: archive,
            OPS_ASSET: hostAssetName(),
            OPS_DIGEST: digest,
          },
        });
      };

      for (const value of [null, ['pnpm@12.3.4'], 'npm@12.3.4', 'pnpm@^12.3.4', 'pnpm@12.3.4\n']) {
        expect((await run(value)).status).toBe(1);
      }

      expect((await run('pnpm@12.3.4')).stdout.trim()).toBe(process.version + '\n12.3.4');
      await expect(readFile(log, 'utf8')).rejects.toMatchObject({ code: 'ENOENT' });
      await expect(readFile(link, 'utf8')).rejects.toMatchObject({ code: 'ENOENT' });

      expect((await run('pnpm@12.3.5', '0'.repeat(64))).status).toBe(1);
      await rm(log, { force: true });

      expect((await run('pnpm@12.3.5', validDigest)).status).toBe(0);
      const curlArgs = (await readFile(log, 'utf8')).trim().split('\n');
      expect(curlArgs).toContain('=https');
      expect(curlArgs).toContain('https://api.github.com/repos/pnpm/pnpm/releases/tags/v12.3.5');
      expect(curlArgs).toContain(
        `https://github.com/pnpm/pnpm/releases/download/v12.3.5/${hostAssetName()}`
      );
      expect((await readFile(link, 'utf8')).trim()).toBe(join(work, 'manager', 'bin'));

      expect((await run('pnpm@12.3.6', validDigest)).status).toBe(1);
    } finally {
      await rm(work, { recursive: true, force: true });
    }
  }
);
