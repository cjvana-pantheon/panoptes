import { execFile } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { insertAccount, insertToken } from '../packages/capabilities/src/test-support.js';

type Run = { status: number; out: string; error: string };
function launch(args: string[], env: NodeJS.ProcessEnv = {}): Promise<Run> {
  return new Promise((done, reject) => {
    execFile(
      process.execPath,
      ['--import', 'tsx', 'scripts/import-report.ts', ...args],
      { cwd: resolve(import.meta.dirname, '..'), timeout: 15_000, env },
      (error, stdout, stderr) => {
        if (error && typeof error.code !== 'number') {
          reject(new Error('CLI process failed to start or timed out'));
          return;
        }
        done({
          status: typeof error?.code === 'number' ? error.code : 0,
          out: stdout,
          error: stderr,
        });
      }
    );
  });
}

async function withReport<T>(data: unknown, task: (args: string[]) => Promise<T>) {
  const directory = await mkdtemp(join(tmpdir(), 'report-example-'));
  const path = join(directory, 'report.json');
  try {
    await writeFile(path, data instanceof Uint8Array ? data : JSON.stringify(data), {
      mode: 0o600,
    });
    return await task([
      '--file',
      path,
      '--repo',
      'demo/shop',
      '--branch',
      'main',
      '--commit',
      'f'.repeat(40),
      '--json',
    ]);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

const demo = {
  format: 'issues-v1',
  tool: 'Form audit',
  issues: [{ severity: 'low', line: 4, path: 'src/UserInterface.tsx', rule: 'field-label' }],
};

describe('report CLI', () => {
  it('shows usage and refuses ambiguous or repeated arguments', async () => {
    expect((await launch(['--help'])).out).toContain('--dry-run');
    expect((await launch(['--apply', '--dry-run'])).status).toBe(1);
    expect((await launch(['--unknown'])).status).toBe(1);
    expect((await launch(['--repo', 'one', '--repo', 'two'])).status).toBe(1);
    expect((await launch(['--port', '58080'])).status).toBe(1);
    expect((await launch([])).error).toContain('Required options');
  });
  it('summarizes every supported format without a server or environment', async () => {
    const inputs = [
      { format: 'issues', data: demo },
      {
        format: 'sarif',
        data: {
          version: '2.1.0',
          runs: [
            {
              tool: { driver: { name: 'Form audit' } },
              results: [
                {
                  ruleId: 'label',
                  message: { text: 'Some omitted message' },
                  locations: [
                    { physicalLocation: { artifactLocation: { uri: 'src/UserInterface.tsx' } } },
                  ],
                },
              ],
            },
          ],
        },
      },
      {
        format: 'cyclonedx',
        data: {
          bomFormat: 'CycloneDX',
          specVersion: '1.7',
          version: 1,
          components: [{ type: 'library', name: 'demo-part' }],
        },
      },
    ];
    for (const { format, data } of inputs) {
      const preview = await withReport(data, (args) => launch(args));
      expect(preview.status).toBe(0);
      expect(JSON.parse(preview.out)).toMatchObject({
        state: 'dry-run',
        count: 1,
        duplicates: 0,
        skipped: 0,
        format,
      });
      expect(preview.out + preview.error).not.toMatch(/UserInterface|omitted message|demo-part/);
    }
  });
  it('refuses unreadable, empty and oversized reports with bounded diagnostics', async () => {
    for (const data of [
      Buffer.from([255]),
      Buffer.alloc(0),
      Buffer.alloc(448 * 1024 + 1),
      Buffer.from('invalid document'),
    ]) {
      const result = await withReport(data, (args) => launch(args));
      expect(result.status).toBe(1);
      expect(result.error).toContain('Report import failed.');
      expect(result.error).not.toContain('invalid document');
    }
  });
  it('names the channel kept for the desk scanner, typed or taken from the file', async () => {
    const kept = 'The channel name scanner is kept for the desk scanner.';
    const typed = await withReport(demo, (args) => launch([...args, '--channel', 'Scanner']));
    expect(typed.status).toBe(1);
    expect(typed.error).toContain(kept + ' Use another channel name.');
    // Any other refused channel keeps the general sentence.
    const malformed = await withReport(demo, (args) => launch([...args, '--channel', 'no!']));
    expect(malformed.status).toBe(1);
    expect(malformed.error).toContain('Invalid channel. Check the source fields');
    expect(malformed.error).not.toContain(kept);
    // With no --channel an Issues file is filed under its own tool name.
    const named = await withReport({ ...demo, tool: 'scanner' }, (args) => launch(args));
    expect(named.status).toBe(1);
    expect(named.error).toContain(kept + ' This file names its tool scanner. Add --channel');
    expect(named.out).toBe('');
    // Naming another channel is the way out.
    const renamed = await withReport({ ...demo, tool: 'scanner' }, (args) =>
      launch([...args, '--channel', 'lint'])
    );
    expect(renamed.status).toBe(0);
    expect(JSON.parse(renamed.out)).toMatchObject({ state: 'dry-run', format: 'issues' });
  });
  it('requires explicit opt-ins before submitting empty or partially skipped reports', async () => {
    const empty = { ...demo, issues: [] };
    const partial = {
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'Form audit' } }, results: [{ kind: 'pass' }] }],
    };
    expect((await withReport(empty, (args) => launch([...args, '--apply']))).error).toContain(
      '--allow-empty'
    );
    expect(
      (await withReport(partial, (args) => launch([...args, '--apply', '--allow-empty']))).error
    ).toContain('--allow-skipped');
    expect((await withReport(demo, (args) => launch([...args, '--apply']))).error).toContain(
      'protected job environment'
    );
  });
  it('submits to the local API and reuses the receipt on retry', async () => {
    const { startServer } = await import('../apps/api/src/server.js');
    await withRuntimeTestDb(async (db, owner) => {
      const id = await insertAccount(owner, { role: 'member', email: 'ingest@example.test' });
      const auth = await insertToken(owner, {
        owner: id,
        scopes: ['run'],
        expiresAt: new Date(Date.now() + 60_000),
      });
      const server = await startServer({ db, hostname: '127.0.0.1', port: 0, log: () => {} });
      try {
        const env = { CI_REPORT_TOKEN: auth.token };
        const submit = (args: string[]) =>
          launch(
            [
              ...args,
              '--apply',
              '--port',
              String(server.port),
              '--channel',
              'Validation',
              '--workspace',
              'apps/store',
            ],
            env
          );
        await withReport(demo, async (args) => {
          const first = await submit(args);
          expect(first.status).toBe(0);
          expect(JSON.parse(first.out)).toMatchObject({ count: 1, state: 'imported' });
          const again = await submit(args);
          expect(again.status).toBe(0);
          expect(JSON.parse(again.out)).toMatchObject({ count: 1, state: 'reused' });
        });
        expect(await db`select channel,workspace,actor_kind from intake_reports`).toMatchObject([
          { channel: 'Validation', workspace: 'apps/store', actor_kind: 'token' },
        ]);
        expect(await db`select id from findings`).toHaveLength(1);
        const empty = await withReport({ ...demo, issues: [] }, (args) =>
          submit([...args, '--allow-empty'])
        );
        expect(JSON.parse(empty.out)).toMatchObject({ state: 'imported', count: 0 });
        expect(await db`select status from findings`).toMatchObject([{ status: 'open' }]);
      } finally {
        await server.stop(1000);
      }
    });
  });
});
