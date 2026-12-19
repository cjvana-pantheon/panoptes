import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { existsSync } from 'node:fs';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { expect, it } from 'vitest';

// Model the installed JS launcher and its native child. The child holds the
// stdio pipes open even after its parent is gone. All paths are synthetic.
const native = `
  const fs = require('node:fs');
  const path = require('node:path');
  const file = name => path.join(process.env.HOME, name);
  process.on('SIGTERM', () => {});
  fs.writeFileSync(file('ready'), String(process.pid));
  if (fs.existsSync(file('answer'))) {
    console.log(JSON.stringify({ id: 0, result: {} }));
    console.log(JSON.stringify({ id: 1, result: {rateLimits: {primary: { usedPercent: 12 }}} }));
  }
  setTimeout(() => process.exit(0), fs.existsSync(file('timeout')) ? 23000 : 5000);
`;
const wrapper = `#!${process.execPath}
  const fs = require('node:fs');
  const path = require('node:path');
  if (process.argv[2] === 'login' && !fs.existsSync(path.join(process.env.HOME, 'login'))) {
    console.log('Logged in using ChatGPT');
  } else {
    const child = require('node:child_process').spawn(process.execPath, ['-e', ${JSON.stringify(native)}], {
      stdio: 'inherit'
    });
    child.on('exit', () => process.exit(0));
  }
`;

it.skipIf(process.platform === 'win32').each(['login', 'quota', 'answer', 'timeout'])(
  'releases both paired processes after %s without waiting for inherited pipes',
  async (mode) => {
    const home = await mkdtemp(join(tmpdir(), 'desk-local-'));
    try {
      await writeFile(join(home, 'codex'), wrapper, { mode: 0o700 });
      await writeFile(join(home, mode), 'fixture');
      const command = spawn(
        process.execPath,
        ['--import', 'tsx', 'scripts/investigator.ts', '--check'],
        {
          env: { PATH: home, HOME: home, CODEX_HOME: home },
          stdio: 'pipe',
        }
      );
      let output = '';
      command.stdout.on('data', (text: Buffer) => (output += text.toString()));
      command.stderr.resume();
      const ended = once(command, 'close');
      try {
        // Wait for tsx, the launcher and its child before starting the cleanup check.
        await expect
          .poll(() => existsSync(join(home, 'ready')), { interval: 25, timeout: 6000 })
          .toBe(true);
        const pid = Number(await readFile(join(home, 'ready'), 'utf8'));
        expect(pid).toBeGreaterThan(1);
        if (mode === 'login' || mode === 'quota') command.kill('SIGINT');
        const closed = await ended;
        expect(closed).toEqual([mode === 'timeout' ? 1 : 0, null]);
        if (mode === 'answer') expect(output).toContain('Plan limit check succeeded.');
        else expect(output).not.toContain('verified');
        // Signal 0 only checks whether the exact fixture process still exists.
        await expect
          .poll(
            () => {
              try {
                process.kill(pid, 0);
                return false;
              } catch (error) {
                return error instanceof Error && 'code' in error && error.code === 'ESRCH';
              }
            },
            { interval: 25, timeout: 1500 }
          )
          .toBe(true);
      } finally {
        if (command.exitCode === null && !command.signalCode) command.kill('SIGTERM');
        await ended;
      }
    } finally {
      await rm(home, { recursive: true, force: true });
    }
  },
  27_000
);
