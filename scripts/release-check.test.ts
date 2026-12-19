import { execFile } from 'node:child_process';
import { resolve } from 'node:path';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { startServer } from '../apps/api/src/server.js';
import { ctxFor, insertAccount, insertToken } from '../packages/capabilities/src/test-support.js';
import {
  intakeApply,
  intakePreview,
  intakeCapabilities,
} from '../packages/capabilities/src/intake.js';
import { releasesCapabilities } from '../packages/capabilities/src/releases.js';
import { findingsTriage } from '../packages/capabilities/src/findings.js';
import { invokeWith } from '../packages/capabilities/src/invoke.js';

type Reply = { status: number; out: string; error: string };
function launch(args: string[], env: NodeJS.ProcessEnv = {}): Promise<Reply> {
  return new Promise((done, reject) => {
    execFile(
      process.execPath,
      ['--import', 'tsx', 'scripts/release-check.ts', ...args],
      { cwd: resolve(import.meta.dirname, '..'), env, timeout: 15000 },
      (error, out, stderr) => {
        if (error && typeof error.code !== 'number')
          return reject(new Error('The local CLI process did not finish.'));
        done({ status: typeof error?.code === 'number' ? error.code : 0, out, error: stderr });
      }
    );
  });
}
const scope = { repository: 'demo/store', workspace: 'apps/web', branch: 'main' };
const base = 'a'.repeat(40);
const target = 'b'.repeat(40);
const source = [
  '--repo',
  scope.repository,
  '--workspace',
  scope.workspace,
  '--branch',
  scope.branch,
  '--version',
  '1',
];

describe('release CLI', () => {
  it('documents usage and rejects malformed, missing or repeated options without an API', async () => {
    expect((await launch(['--help'])).out).toContain('Exit 2');
    for (const args of [
      [],
      [...source, '--commit', 'short'],
      [...source, '--commit', target, '--port', '99999'],
      [...source, '--version', '2', '--commit', target],
      ['--unsupported', 'not-in-logs'],
    ]) {
      const reply = await launch([...args, '--json']);
      expect(reply.status).toBe(1);
      expect(JSON.parse(reply.out)).toEqual({ outcome: 'error', code: 'usage' });
      expect(reply.out + reply.error).not.toContain('not-in-logs');
    }
    const absent = await launch([...source, '--commit', target]);
    expect(absent.status).toBe(1);
    expect(absent.error).toContain('protected job environment');
  });
  it('uses the local API to distinguish a pass, a block, unavailable evidence, a retired policy and operational errors', async () => {
    await withRuntimeTestDb(async (db, owner) => {
      const id = await insertAccount(owner);
      const actor = ctxFor(db, { kind: 'account', id, scopes: ['admin'] });
      const auth = await insertToken(owner, {
        owner: id,
        scopes: ['run'],
        expiresAt: new Date(Date.now() + 120000),
      });
      const server = await startServer({ db, hostname: '127.0.0.1', port: 0, log: () => {} });
      const args = (sha: string) => [...source, '--commit', sha, '--port', String(server.port)];
      const run = (sha: string, json = true) =>
        launch([...args(sha), ...(json ? ['--json'] : [])], { CI_REPORT_TOKEN: auth.token });
      const submit = async (method: string, payload: unknown) =>
        invokeWith(
          [...intakeCapabilities, ...releasesCapabilities, findingsTriage],
          actor,
          method,
          payload
        );
      async function report(sha: string, items: unknown[]) {
        const input = {
          ...scope,
          commit_sha: sha,
          report: JSON.stringify({ format: 'issues-v1', tool: 'Forms', issues: items }),
        };
        const { digest } = intakePreview.output.parse(await submit(intakePreview.name, input));
        return intakeApply.output.parse(await submit(intakeApply.name, { ...input, digest }));
      }
      try {
        const noPolicy = await run(target);
        expect(noPolicy.status).toBe(3);
        expect(JSON.parse(noPolicy.out)).toMatchObject({
          outcome: 'incomplete',
          code: 'policy_missing',
        });
        await report(base, []);
        const draft = {
          ...scope,
          baseline_branch: 'main',
          baseline_sha: base,
          previous_id: null,
          threshold: 'high',
          streams: [{ format: 'issues', channel: 'Forms' }],
        };
        const [preview, activate, retire] = releasesCapabilities;
        const { digest } = preview.output.parse(await submit(preview.name, draft));
        const policy = activate.output.parse(await submit(activate.name, { ...draft, digest }));
        expect((await run(base)).status).toBe(1);
        const absent = await run(target, false);
        expect(absent.status).toBe(3);
        expect(absent.out).toContain('Required report 1 is missing');
        await report(target, []);
        const green = await run(target);
        expect(green.status).toBe(0);
        expect(JSON.parse(green.out)).toMatchObject({
          outcome: 'pass',
          blocked: 0,
          version: 1,
          commit_sha: target,
          baseline_sha: base,
        });
        const item = { rule: 'field-alignment', path: 'src/Cart.tsx', line: 33 };
        await report('e'.repeat(40), [{ ...item, severity: 'low' }]);
        const [row] = await db<{ id: string }[]>`select id from findings`;
        const review = (expected_severity: string) =>
          submit(findingsTriage.name, {
            id: row?.id,
            status: 'false_positive',
            reason: 'Reviewed this candidate',
            expected_severity,
          });
        await review('low');
        await report(target, [{ ...item, severity: 'high' }]);
        const red = await run(target);
        expect(red.status).toBe(2);
        expect(JSON.parse(red.out)).toMatchObject({ outcome: 'block', blocked: 1, introduced: 1 });
        expect(red.out + red.error).not.toMatch(/field-alignment|Cart|Forms/);
        await review('high');
        expect((await run(target)).status).toBe(0);
        await submit(retire.name, { id: policy.id });
        const old = await run(target);
        expect(old.status).toBe(3);
        expect(JSON.parse(old.out)).toMatchObject({ code: 'policy_changed' });
        expect(await db`select id from release_decisions where actor_kind='token'`).toHaveLength(4);
      } finally {
        await server.stop(1000);
      }
    });
  }, 30000);
});
