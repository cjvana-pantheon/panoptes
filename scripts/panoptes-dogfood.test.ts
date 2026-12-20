import { spawn, spawnSync } from 'node:child_process';
import {
  lstatSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { readReportContainer } from '@panoptes/core/intake';
import { afterEach, describe, expect, it } from 'vitest';
import { inspectDocument, reportInput } from '../packages/capabilities/src/intake-document.js';
import { ptaasReportImport } from '../packages/capabilities/src/ptaas.js';
import { runDogfoodCli } from './panoptes-dogfood.mjs';

const REPO_ROOT = resolve(import.meta.dirname, '..');
const CLI_PATH = resolve(import.meta.dirname, 'panoptes-dogfood.mjs');
const POSIX = process.platform !== 'win32';
const tempDirs: string[] = [];

function makeTempDir(prefix = 'panoptes-dogfood-cli-test-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function runSubprocess(args: string[], cwd: string) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    encoding: 'utf8',
    timeout: 20_000,
  });
}

function captureStream(): { write(chunk: string): void; text(): string } {
  const chunks: string[] = [];
  return {
    write(chunk: string) {
      chunks.push(chunk);
    },
    text() {
      return chunks.join('');
    },
  };
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('panoptes-dogfood standalone CLI', () => {
  it('executes the complete end-to-end defensive dogfooding lifecycle via node scripts/panoptes-dogfood.mjs', () => {
    const workspace = makeTempDir('panoptes-dogfood-e2e-');

    // Create synthetic target app inside workspace
    mkdirSync(join(workspace, 'apps', 'api', 'src'), { recursive: true });
    mkdirSync(join(workspace, 'supabase', 'migrations'), { recursive: true });
    mkdirSync(join(workspace, '.github', 'workflows'), { recursive: true });
    writeFileSync(
      join(workspace, 'apps', 'api', 'src', 'server.ts'),
      "app.delete('/api/v1/workspaces/:workspaceId', requireAuth, deleteWorkspace);\n",
      'utf8'
    );
    writeFileSync(
      join(workspace, 'supabase', 'migrations', '001_workspaces.sql'),
      'ALTER TABLE public.workspaces ENABLE ROW LEVEL SECURITY;\nCREATE POLICY ws_select ON public.workspaces FOR SELECT USING (true);\n',
      'utf8'
    );
    writeFileSync(
      join(workspace, '.github', 'workflows', 'ci.yml'),
      'name: CI\non:\n  push:\njobs:\n  test:\n    runs-on: ubuntu-latest\n',
      'utf8'
    );

    // 1. init
    const initRes = runSubprocess(
      [
        'init',
        '--name',
        'Northwind Workspace Dogfood',
        '--mode',
        'internal-dogfood',
        '--env',
        'local',
        '--repo',
        'demo/northwind-workspaces',
        '--branch',
        'main',
        '--commit',
        'b'.repeat(40),
      ],
      workspace
    );
    expect(initRes.status, initRes.stderr).toBe(0);
    expect(readFileSync(join(workspace, '.panoptes-dogfood', '.gitignore'), 'utf8')).toBe('*\n');
    if (POSIX) {
      expect(lstatSync(join(workspace, '.panoptes-dogfood')).mode & 0o777).toBe(0o700);
      expect(lstatSync(join(workspace, '.panoptes-dogfood', 'engagement.json')).mode & 0o777).toBe(
        0o600
      );
    }

    // 2. scope add / list / check (including out-of-scope refusal)
    expect(runSubprocess(['scope', 'add', 'apps/**'], workspace).status).toBe(0);
    expect(runSubprocess(['scope', 'add', 'supabase/**'], workspace).status).toBe(0);
    expect(runSubprocess(['scope', 'add', '.github/**'], workspace).status).toBe(0);
    expect(runSubprocess(['scope', 'add', 'api.northwind.example:8443'], workspace).status).toBe(0);

    const scopeAllow = runSubprocess(
      ['scope', 'check', 'https://api.northwind.example:8443/v1'],
      workspace
    );
    expect(scopeAllow.status).toBe(0);
    expect(scopeAllow.stdout).toContain('ALLOW');

    const scopeRefuse = runSubprocess(
      ['scope', 'check', 'https://api.northwind.example:443/v1'],
      workspace
    );
    expect(scopeRefuse.status).toBe(1);
    expect(scopeRefuse.stdout).toContain('REFUSE');

    // 3. principal add rejects credential flags & registers clean metadata
    const badPrincipal = runSubprocess(
      [
        'principal',
        'add',
        '--name',
        'alice',
        '--role',
        'admin',
        '--tenant',
        'alpha',
        '--description',
        'Admin',
        '--password',
        'forbidden',
      ],
      workspace
    );
    expect(badPrincipal.status).toBe(2);
    expect(badPrincipal.stderr).toContain('strictly prohibited');

    expect(
      runSubprocess(
        [
          'principal',
          'add',
          '--name',
          'alice-admin',
          '--role',
          'admin',
          '--tenant',
          'tenant-alpha',
          '--description',
          'Tenant Alpha admin fixture',
        ],
        workspace
      ).status
    ).toBe(0);
    expect(
      runSubprocess(
        [
          'principal',
          'add',
          '--name',
          'bob-member',
          '--role',
          'member',
          '--tenant',
          'tenant-alpha',
          '--description',
          'Tenant Alpha member fixture',
        ],
        workspace
      ).status
    ).toBe(0);
    expect(
      runSubprocess(
        [
          'principal',
          'add',
          '--name',
          'carol-member',
          '--role',
          'member',
          '--tenant',
          'tenant-beta',
          '--description',
          'Tenant Beta member fixture',
        ],
        workspace
      ).status
    ).toBe(0);

    // 4. surface scan
    const scanRes = runSubprocess(['surface', 'scan', '.', '--json'], workspace);
    expect(scanRes.status, scanRes.stderr).toBe(0);
    const scanJson = JSON.parse(scanRes.stdout) as { merged: { total: number } };
    expect(scanJson.merged.total).toBeGreaterThanOrEqual(4);

    // 5. plan
    const planRes = runSubprocess(['plan', '--json'], workspace);
    expect(planRes.status, planRes.stderr).toBe(0);
    const planJson = JSON.parse(planRes.stdout) as { totalChecks: number };
    expect(planJson.totalChecks).toBeGreaterThanOrEqual(8);

    // 6. check next
    const nextRes = runSubprocess(['check', 'next', '--json'], workspace);
    expect(nextRes.status, nextRes.stderr).toBe(0);
    const nextJson = JSON.parse(nextRes.stdout) as {
      check: { id: string; surfaceId: string; checkClass: string };
    };
    expect(nextJson.check.id).toContain('::');

    // Find an authz-object check and test single-principal refusal -> dual-principal pass
    const listObjRes = runSubprocess(
      ['check', 'list', '--class', 'authz-object', '--json'],
      workspace
    );
    const listObj = JSON.parse(listObjRes.stdout) as {
      checks: Array<{ id: string; surfaceId: string }>;
    };
    const objCheckId = listObj.checks[0]!.id;
    const targetSurfaceId = listObj.checks[0]!.surfaceId;

    const failSinglePrincipal = runSubprocess(
      [
        'check',
        'set',
        objCheckId,
        '--status',
        'pass',
        '--principals',
        'bob-member',
        '--note',
        'Attempted single principal verification.',
      ],
      workspace
    );
    expect(failSinglePrincipal.status).toBe(1);
    expect(failSinglePrincipal.stderr).toContain('DUAL_PRINCIPAL_REQUIRED');

    const passDualPrincipal = runSubprocess(
      [
        'check',
        'set',
        objCheckId,
        '--status',
        'pass',
        '--principals',
        'bob-member,carol-member',
        '--note',
        'Verified workspaces RLS policy isolates tenant-alpha and tenant-beta in rls.test.sql:24.',
      ],
      workspace
    );
    expect(passDualPrincipal.status, passDualPrincipal.stderr).toBe(0);

    // Mark an authz-role check blocked with explicit unblockReason
    const listRoleRes = runSubprocess(
      ['check', 'list', '--class', 'authz-role', '--json'],
      workspace
    );
    const listRole = JSON.parse(listRoleRes.stdout) as { checks: Array<{ id: string }> };
    const roleCheckId = listRole.checks[0]!.id;
    const blockedRes = runSubprocess(
      [
        'check',
        'set',
        roleCheckId,
        '--status',
        'blocked',
        '--unblock-reason',
        'Waiting for seeded role-matrix integration test fixture in local environment.',
      ],
      workspace
    );
    expect(blockedRes.status, blockedRes.stderr).toBe(0);

    // 7. evidence add + finding add + finding recheck
    const evRes = runSubprocess(
      [
        'evidence',
        'add',
        '--kind',
        'source-line',
        '--title',
        'Missing audit log on workspace delete',
        '--summary',
        'apps/api/src/server.ts:1 deletes workspace without emitting an audit event.',
        '--file',
        'apps/api/src/server.ts',
        '--line',
        '1',
        '--json',
      ],
      workspace
    );
    expect(evRes.status, evRes.stderr).toBe(0);
    const evId = (JSON.parse(evRes.stdout) as { evidence: { id: string } }).evidence.id;

    const findRes = runSubprocess(
      [
        'finding',
        'add',
        '--surface',
        targetSurfaceId,
        '--class',
        'audit-logging',
        '--severity',
        'medium',
        '--title',
        'Workspace deletion omits security audit event',
        '--summary',
        'Reviewed apps/api/src/server.ts:1 and confirmed deleteWorkspace performs no audit_log insert.',
        '--remediation',
        'Write an immutable audit_log record inside the workspace deletion transaction and test emission.',
        '--evidence',
        evId,
        '--json',
      ],
      workspace
    );
    expect(findRes.status, findRes.stderr).toBe(0);
    const findingId = (JSON.parse(findRes.stdout) as { finding: { id: string } }).finding.id;

    const recheckRes = runSubprocess(
      [
        'finding',
        'recheck',
        findingId,
        '--note',
        'Confirmed gap across both handler and service layer tests.',
        '--confidence',
        'confirmed',
      ],
      workspace
    );
    expect(recheckRes.status, recheckRes.stderr).toBe(0);

    // 8. coverage + status
    const covRes = runSubprocess(['coverage', '--json'], workspace);
    expect(covRes.status, covRes.stderr).toBe(0);
    const covJson = JSON.parse(covRes.stdout) as {
      summary: {
        byStatus: { pass: number; finding: number; blocked: number; open: number };
        scopeRefusalCount: number;
      };
    };
    expect(covJson.summary.byStatus.pass).toBe(1);
    expect(covJson.summary.byStatus.finding).toBe(1);
    expect(covJson.summary.byStatus.blocked).toBe(1);
    expect(covJson.summary.scopeRefusalCount).toBe(1);

    expect(runSubprocess(['status'], workspace).status).toBe(0);

    // 9. report exports: markdown, json, sarif, ptaas
    const mdOut = join(workspace, 'out', 'dogfood.md');
    const sarifOut = join(workspace, 'out', 'dogfood.sarif');
    const ptaasOut = join(workspace, 'out', 'dogfood.ptaas.json');

    expect(
      runSubprocess(['report', '--format', 'markdown', '--out', mdOut], workspace).status
    ).toBe(0);
    expect(
      runSubprocess(['report', '--format', 'sarif', '--out', sarifOut], workspace).status
    ).toBe(0);
    expect(
      runSubprocess(['report', '--format', 'ptaas', '--out', ptaasOut], workspace).status
    ).toBe(0);

    const mdContent = readFileSync(mdOut, 'utf8');
    expect(mdContent).toContain('## Not Checked & Blocked Coverage');
    expect(mdContent).toContain('Waiting for seeded role-matrix integration test fixture');
    expect(
      [...mdContent].every((ch) => {
        const c = ch.charCodeAt(0);
        return c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126);
      })
    ).toBe(true);

    const sarifContent = readFileSync(sarifOut, 'utf8');
    const container = readReportContainer(sarifContent);
    expect('error' in container).toBe(false);
    if (!('error' in container)) expect(container.format).toBe('sarif');
    const inspected = inspectDocument(
      reportInput.parse({
        repository: 'demo/northwind-workspaces',
        workspace: '.',
        branch: 'main',
        commit_sha: 'b'.repeat(40),
        channel: 'panoptes-dogfood',
        report: sarifContent,
      })
    );
    expect(inspected.summary.format).toBe('sarif');
    expect(inspected.summary.count).toBe(1);
    expect(inspected.summary.skipped).toBe(0);

    const ptaasContent = JSON.parse(readFileSync(ptaasOut, 'utf8')) as {
      schema: string;
      findings: unknown[];
      not_checked_and_blocked: unknown[];
      report_import_template: Record<string, unknown>;
    };
    expect(ptaasContent.schema).toBe('panoptes-ptaas-dogfood-v1');
    expect(ptaasContent.findings).toHaveLength(1);
    expect(ptaasContent.not_checked_and_blocked.length).toBeGreaterThan(0);
    expect('format' in ptaasContent.report_import_template).toBe(false);
    expect(typeof ptaasContent.report_import_template.report).toBe('string');
    const validatedImport = ptaasReportImport.input.safeParse({
      engagement_id: '33333333-3333-4333-8333-333333333333',
      ...ptaasContent.report_import_template,
    });
    expect(validatedImport.success).toBe(true);
    const inspectedTemplate = inspectDocument(
      reportInput.parse(ptaasContent.report_import_template)
    );
    expect(inspectedTemplate.summary.format).toBe('sarif');
    expect(inspectedTemplate.summary.count).toBe(1);
  });

  it('works via runDogfoodCli in-process with stdin bulk JSONL and enforces pure-ASCII skill/doc hygiene', async () => {
    const dir = makeTempDir('panoptes-dogfood-inproc-');
    const run = async (args: string[], stdinText?: string) => {
      const stdout = captureStream();
      const stderr = captureStream();
      const code = await runDogfoodCli(args, {
        cwd: dir,
        stdout,
        stderr,
        ...(stdinText === undefined ? {} : { stdinText }),
      });
      return { code, stdout: stdout.text(), stderr: stderr.text() };
    };

    expect((await run(['init', '--name', 'In-Process Check'])).code).toBe(0);
    expect(
      (
        await run([
          'surface',
          'add',
          '--kind',
          'cli',
          '--id',
          'cli:tool',
          '--reach',
          'local-process',
          '--file',
          'scripts/tool.mjs',
          '--line',
          '1',
        ])
      ).code
    ).toBe(0);
    expect((await run(['plan'])).code).toBe(0);
    const listRes = await run(['check', 'list', '--json']);
    const checks = (JSON.parse(listRes.stdout) as { checks: Array<{ id: string }> }).checks;
    expect(checks.length).toBeGreaterThanOrEqual(2);

    const bulkJsonl = checks
      .slice(0, 2)
      .map((c) =>
        JSON.stringify({
          checkId: c.id,
          status: 'pass',
          note: 'Verified scripts/tool.mjs via unit tests and static review.',
        })
      )
      .join('\n');
    const bulkRes = await run(['check', 'bulk', '-'], bulkJsonl);
    expect(bulkRes.code, bulkRes.stderr).toBe(0);
    expect(bulkRes.stdout).toContain('Bulk updated 2 check(s)');

    // Verify symlinked script execution works cleanly (entrypoint check)
    const linkParent = makeTempDir('panoptes-dogfood-symlink-');
    const linkDir = join(linkParent, 'linked-scripts');
    symlinkSync(resolve(REPO_ROOT, 'scripts'), linkDir, POSIX ? 'dir' : 'junction');
    const linked = spawnSync(
      process.execPath,
      [join(linkDir, 'panoptes-dogfood.mjs'), '--version'],
      {
        encoding: 'utf8',
        timeout: 15_000,
      }
    );
    expect(linked.status).toBe(0);
    expect(linked.stdout).toContain('panoptes-dogfood');

    // Verify skill points directly to dogfood-ptaas.json and remains strictly pure ASCII
    const skillText = readFileSync(
      resolve(REPO_ROOT, '.agents', 'skills', 'panoptes-dogfood', 'SKILL.md'),
      'utf8'
    );
    expect(skillText).toContain('Import `dogfood-ptaas.json` into Panoptes');
    const guideText = readFileSync(resolve(REPO_ROOT, 'docs', 'security-dogfooding.md'), 'utf8');
    for (const text of [skillText, guideText]) {
      expect(
        [...text].every((ch) => {
          const c = ch.charCodeAt(0);
          return c === 9 || c === 10 || c === 13 || (c >= 32 && c <= 126);
        })
      ).toBe(true);
    }
  });

  it('redacts credentialed scope refusals, blocks expanded credential flags without echoing secrets, enforces scope on surface add, refuses symlinked report dirs, and bounds stdin', async () => {
    const dir = makeTempDir('panoptes-dogfood-cli-hardening-');
    const run = async (args: string[], stdinText?: string) => {
      const stdout = captureStream();
      const stderr = captureStream();
      const code = await runDogfoodCli(args, {
        cwd: dir,
        stdout,
        stderr,
        ...(stdinText === undefined ? {} : { stdinText }),
      });
      return { code, stdout: stdout.text(), stderr: stderr.text() };
    };

    expect((await run(['init', '--name', 'CLI Hardening'])).code).toBe(0);
    expect((await run(['scope', 'add', 'apps/**'])).code).toBe(0);
    expect((await run(['scope', 'add', 'api.northwind.example:8443'])).code).toBe(0);

    // 1. Credentialed URL refused by `scope check` must NOT leak secret into stdout, state, or report
    const secretPass = 'supersecretpass999';
    const credCheck = await run([
      'scope',
      'check',
      `https://user:${secretPass}@evil.example/admin?token=querysecret123`,
    ]);
    expect(credCheck.code).toBe(1);
    expect(credCheck.stdout).not.toContain(secretPass);
    expect(credCheck.stdout).not.toContain('querysecret123');
    const stateRaw = readFileSync(join(dir, '.panoptes-dogfood', 'engagement.json'), 'utf8');
    expect(stateRaw).not.toContain(secretPass);
    expect(stateRaw).not.toContain('querysecret123');

    const mdReport = await run(['report', '--format', 'markdown']);
    expect(mdReport.code).toBe(0);
    expect(mdReport.stdout).not.toContain(secretPass);

    // 2. Expanded forbidden credential flags rejected without echoing inline secret values
    for (const flag of [
      '--access-token',
      '--refresh-token',
      '--id-token',
      '--passphrase',
      '--session-id',
      '--session-cookie',
      '--auth-header',
      '--secrets',
      '--credentials',
    ]) {
      const secretVal = 'inline-secret-value-xyz';
      const res = await run(['status', `${flag}=${secretVal}`]);
      expect(res.code, `expected exit 2 for ${flag}`).toBe(2);
      expect(res.stderr).toContain('strictly prohibited');
      expect(res.stderr).not.toContain(secretVal);
    }

    // 3. Unknown option with '=value' prints ONLY flagName (never '=value') to stderr
    const unknownRes = await run(['status', '--unknown-opt=do-not-echo-this-secret']);
    expect(unknownRes.code).toBe(2);
    expect(unknownRes.stderr).toContain("Unknown option '--unknown-opt'");
    expect(unknownRes.stderr).not.toContain('do-not-echo-this-secret');

    // 4. `surface add` enforces engagement.scope and logs refusals on denial
    const deniedFile = await run([
      'surface',
      'add',
      '--kind',
      'http',
      '--id',
      'GET /secret',
      '--file',
      'packages/private/secret.ts',
    ]);
    expect(deniedFile.code).toBe(1);
    expect(deniedFile.stderr).toContain('INVALID_SCOPE');

    const deniedHost = await run([
      'surface',
      'add',
      '--kind',
      'http',
      '--id',
      'GET /meta',
      '--host',
      '169.254.169.254',
      '--port',
      '80',
    ]);
    expect(deniedHost.code).toBe(1);
    expect(deniedHost.stderr).toContain('INVALID_SCOPE');

    const allowedSurface = await run([
      'surface',
      'add',
      '--kind',
      'http',
      '--id',
      'GET /v1/items',
      '--host',
      'api.northwind.example',
      '--port',
      '8443',
      '--file',
      'apps/api/items.ts',
    ]);
    expect(allowedSurface.code, allowedSurface.stderr).toBe(0);

    const engAfter = JSON.parse(
      readFileSync(join(dir, '.panoptes-dogfood', 'engagement.json'), 'utf8')
    ) as { surfaces: unknown[]; scopeRefusals: Array<{ source: string }> };
    expect(engAfter.surfaces).toHaveLength(1);
    expect(engAfter.scopeRefusals.filter((r) => r.source === 'surface-add').length).toBe(2);

    // 5. `report --out` refuses writing through a symlinked parent directory
    const outsideDir = makeTempDir('panoptes-dogfood-outside-report-');
    const symlinkedParent = join(dir, 'linked-out');
    symlinkSync(outsideDir, symlinkedParent, POSIX ? 'dir' : 'junction');
    const symReportRes = await run([
      'report',
      '--format',
      'markdown',
      '--out',
      join(symlinkedParent, 'nested', 'leak.md'),
    ]);
    expect(symReportRes.code).toBe(2);
    expect(symReportRes.stderr).toContain('symlink');

    // 6. Oversized stdin rejected with FILE_TOO_LARGE
    const oversizedStdin = 'a'.repeat(4 * 1024 * 1024 + 64);
    const stdinCapRes = await run(['surface', 'import-jsonl', '-'], oversizedStdin);
    expect(stdinCapRes.code).toBe(1);
    expect(stdinCapRes.stderr).toContain('FILE_TOO_LARGE');
  });

  it('serializes concurrent CLI mutations without losing updates via engagement.lock', async () => {
    const dir = makeTempDir('panoptes-dogfood-concurrent-');
    expect(runSubprocess(['init', '--name', 'Concurrency Lock Check'], dir).status).toBe(0);

    const spawnAsync = (args: string[]) =>
      new Promise<{ code: number | null; stderr: string }>((resolvePromise) => {
        const child = spawn(process.execPath, [CLI_PATH, ...args], {
          cwd: dir,
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        let err = '';
        child.stderr.on('data', (chunk: Buffer) => {
          err += chunk.toString('utf8');
        });
        child.on('close', (code) => resolvePromise({ code, stderr: err }));
      });

    const workers = ['alpha', 'beta', 'gamma', 'delta', 'epsilon'];
    const results = await Promise.all(
      workers.map((name) =>
        spawnAsync([
          'principal',
          'add',
          '--name',
          `user-${name}`,
          '--role',
          'member',
          '--tenant',
          `tenant-${name}`,
          '--description',
          `Concurrent fixture ${name}`,
        ])
      )
    );
    for (const res of results) {
      expect(res.code, res.stderr).toBe(0);
    }

    const state = JSON.parse(
      readFileSync(join(dir, '.panoptes-dogfood', 'engagement.json'), 'utf8')
    ) as { principals: Array<{ name: string }> };
    expect(state.principals.map((p) => p.name)).toEqual(workers.map((w) => `user-${w}`).sort());
  });
});
