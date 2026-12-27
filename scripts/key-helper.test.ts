import { execFile } from 'node:child_process';
import { chmod, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import { promisify } from 'node:util';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  CliArgumentError,
  parseInvestigatorArgs,
  resolveLocalProviderKey,
} from './investigator.js';
import { KeyHelperError, readKeyFromHelper } from './key-helper.js';

const HELPER_KEY = 'sk-from-the-helper-1234';
const SHELL_KEY = 'sk-from-the-shell-12345';

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'panoptes key helper '));
});
afterEach(() => rm(dir, { recursive: true, force: true }));

let made = 0;
async function helper(body: string, mode = 0o700): Promise<string> {
  const file = join(dir, `helper-${(made += 1)}`);
  await writeFile(file, '#!/bin/sh\n' + body);
  await chmod(file, mode);
  return file;
}

const alive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

describe('the gateway key helper', () => {
  it('gets no other credential of the shell', async () => {
    const seen = join(dir, 'seen');
    const file = await helper(`env > '${seen}'\necho ${HELPER_KEY}`);
    const env = {
      PATH: process.env.PATH,
      HOME: dir,
      CLOUDSDK_CONFIG: join(dir, 'cloud'),
      ANTHROPIC_API_KEY: 'sk-ant-secret',
      LITELLM_API_KEY: SHELL_KEY,
      DATABASE_URL: 'postgres://secret',
      PANOPTES_INVESTIGATOR_ORIGIN: 'http://127.0.0.1:58080',
    };
    expect(await readKeyFromHelper(file, env)).toBe(HELPER_KEY);
    const names = (await readFile(seen, 'utf8')).split('\n').map((line) => line.split('=')[0]);
    expect(names).toEqual(expect.arrayContaining(['HOME', 'PATH', 'CLOUDSDK_CONFIG']));
    for (const name of Object.keys(env).slice(3)) expect(names).not.toContain(name);
  });

  it('follows the link a package manager installs and checks the program behind it', async () => {
    await mkdir(join(dir, 'bin'));
    const program = await helper(`echo ${HELPER_KEY}`);
    const link = join(dir, 'bin', 'gateway-key');
    await symlink(program, link);
    expect(await readKeyFromHelper(link, process.env)).toBe(HELPER_KEY);

    const shared = await helper(`echo ${HELPER_KEY}`, 0o777);
    const sharedLink = join(dir, 'bin', 'shared');
    await symlink(shared, sharedLink);
    await expect(readKeyFromHelper(sharedLink, process.env)).rejects.toThrow('other users');
  });

  it('says what is wrong and never repeats what the program printed', async () => {
    for (const [file, problem] of [
      [join(dir, 'missing'), 'is not a file'],
      [dir, 'is not a file'],
      [await helper('echo x', 0o600), 'is not executable'],
      [await helper('echo leaked-secret; exit 3'), 'failed with exit code 3'],
      [await helper('echo "two words leaked-secret"'), 'printed no usable key'],
      [await helper('yes leaked-secret'), 'printed too much'],
    ] as const) {
      const failure = await readKeyFromHelper(file, process.env).catch((error: unknown) => error);
      expect(failure).toBeInstanceOf(KeyHelperError);
      expect(String(failure)).toContain(problem);
      expect(String(failure)).toContain(file);
      expect(String(failure)).not.toContain('leaked-secret');
    }
  });

  it('stops a program that ignores SIGTERM, with the children it started', async () => {
    const pids = join(dir, 'pids');
    const file = await helper(
      `trap '' TERM\n(trap '' TERM; while :; do sleep 1; done) &\necho $$ $! > '${pids}'\nwait`
    );
    const started = Date.now();
    await expect(readKeyFromHelper(file, process.env, { timeoutMs: 1_000 })).rejects.toThrow(
      'did not finish'
    );
    expect(Date.now() - started).toBeLessThan(5_000);
    const left = (await readFile(pids, 'utf8')).trim().split(' ').map(Number);
    for (let i = 0; i < 50 && left.some(alive); i += 1) await wait(20);
    expect(left.filter(alive)).toEqual([]);

    const leaving = new AbortController();
    const stopped = readKeyFromHelper(await helper('sleep 30'), process.env, {
      signal: leaving.signal,
    });
    const gone = expect(stopped).rejects.toThrow('was stopped');
    await wait(300);
    leaving.abort();
    await gone;
  });
});

describe('the workstation runner and a gateway', () => {
  it('prefers a key file, then the helper that was named, then the shell key', async () => {
    const file = await helper(`echo ${HELPER_KEY}`);
    const env = { ...process.env, LITELLM_API_KEY: SHELL_KEY };
    expect(await resolveLocalProviderKey('litellm', env)).toBe(SHELL_KEY);
    expect(await resolveLocalProviderKey('litellm', env, file)).toBe(HELPER_KEY);
    expect(
      await resolveLocalProviderKey('litellm', { ...env, PANOPTES_LITELLM_KEY_HELPER: file })
    ).toBe(HELPER_KEY);
    const keyFile = join(dir, 'gateway.key');
    await writeFile(keyFile, 'sk-from-the-file-123456', { mode: 0o400 });
    expect(
      await resolveLocalProviderKey('litellm', { ...env, PANOPTES_LITELLM_KEY_FILE: keyFile }, file)
    ).toBe('sk-from-the-file-123456');
  });

  it('names the setting an address needs, and asks for a model instead of inventing one', () => {
    const args = ['--check', '--provider', 'litellm'];
    const url = ['--litellm-url', 'https://gateway.example.com'];
    expect(() => parseInvestigatorArgs([...args, ...url, '--model', 'review'], {})).toThrow(
      'PANOPTES_LITELLM_ALLOWED_HOSTS=gateway.example.com'
    );
    const allowed = { PANOPTES_LITELLM_ALLOWED_HOSTS: 'gateway.example.com' };
    expect(() => parseInvestigatorArgs([...args, ...url], allowed)).toThrow(CliArgumentError);
    expect(
      parseInvestigatorArgs([...args, ...url], {
        ...allowed,
        PANOPTES_LITELLM_MODEL: 'Claude-Opus@default',
      }).model
    ).toBe('litellm/Claude-Opus@default');
  });

  it('checks a gateway through the helper and reports a helper that fails', async () => {
    const keys: (string | undefined)[] = [];
    const server = createServer((req, res) => {
      keys.push(req.headers.authorization);
      res.setHeader('content-type', 'application/json');
      res.end(JSON.stringify({ info: { spend: 1, max_budget: 5 } }));
    });
    await new Promise<void>((ready) => server.listen(0, '127.0.0.1', ready));
    const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    const run = (file: string) =>
      promisify(execFile)(
        process.execPath,
        [
          ...['--import', 'tsx', 'scripts/investigator.ts', '--check', '--provider', 'litellm'],
          ...['--litellm-url', url, '--model', 'review-standard', '--api-key-helper', file],
        ],
        { cwd: resolve(import.meta.dirname, '..'), timeout: 20_000 }
      );
    try {
      const good = await run(await helper(`echo ${HELPER_KEY}`));
      expect(good.stdout).toContain('Provider litellm verified (litellm/review-standard)');
      expect(keys).toEqual(['Bearer ' + HELPER_KEY]);
      const broken = await helper('exit 7');
      const failure = await run(broken).catch((error: unknown) => error);
      expect(failure).toMatchObject({ code: 1 });
      expect((failure as { stderr: string }).stderr).toContain(
        `The key helper ${broken} failed with exit code 7.`
      );
    } finally {
      await new Promise((done) => server.close(done));
    }
  });
});
