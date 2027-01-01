import { spawnSync } from 'node:child_process';
import { mkdtemp, rm, symlink } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { expect, it } from 'vitest';

// Run only usage and argument checks. A skipped entry exits successfully and
// prints nothing, which can look like a successful backup or reference check.
it('runs the same commands when the checkout path contains a symlink', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'desk-commands-'));
  const link = join(dir, 'linked');
  const commands: [string, string[], number, string][] = [
    ['backup.mjs', ['--help'], 0, 'pnpm backup'],
    ['scanner-notices.mjs', [], 1, 'Usage: node scripts/scanner-notices.mjs'],
    ['investigator.ts', [], 2, 'Choose --connect'],
    ['reference.ts', ['--invalid'], 1, 'Use pnpm run docs:generate'],
    ['admin-create.ts', [], 1, 'admin:create:'],
  ];
  try {
    await symlink(resolve('scripts'), link, process.platform === 'win32' ? 'junction' : 'dir');
    for (const [command, args, status, text] of commands) {
      for (const folder of ['scripts', link]) {
        const loader = command.endsWith('.ts') ? ['--import', 'tsx'] : [];
        const result = spawnSync(process.execPath, [...loader, join(folder, command), ...args], {
          encoding: 'utf8',
          timeout: 30000,
        });
        expect.soft(result.status, command).toBe(status);
        expect.soft(result.stdout + result.stderr, command).toContain(text);
      }
    }
    const imports = commands.map(([name]) => "await import('./scripts/" + name + "');").join('\n');
    const check = spawnSync(
      process.execPath,
      ['--import', 'tsx', '--input-type=module', '-e', imports],
      {
        encoding: 'utf8',
        timeout: 30000,
      }
    );
    expect(check.status).toBe(0);
    expect(check.stdout).toBe('');
    expect(check.stderr).not.toMatch(/admin:create|pnpm backup|Choose --connect/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}, 120000);
