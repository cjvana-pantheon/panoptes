import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { inspectDocument, reportInput } from '../packages/capabilities/src/intake-document.js';
import { loadScanRunner, runScanCli, runUnifiedScan } from './panoptes-scan.mjs';

const REPO_ROOT = resolve(import.meta.dirname, '..');
const SCAN_CLI_PATH = resolve(import.meta.dirname, 'panoptes-scan.mjs');
const tempDirs: string[] = [];

function makeTempDir(prefix = 'panoptes-scan-test-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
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

function git(cwd: string, args: string[]): void {
  const res = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    shell: false,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: 'Panoptes Test',
      GIT_AUTHOR_EMAIL: 'test@northwind.example',
      GIT_COMMITTER_NAME: 'Panoptes Test',
      GIT_COMMITTER_EMAIL: 'test@northwind.example',
    },
  });
  if (res.status !== 0) {
    throw new Error(`git ${args.join(' ')} failed: ${res.stderr || res.stdout}`);
  }
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('Panoptes unified novel scanner CLI (panoptes scan)', () => {
  it('parses flags cleanly and rejects unsafe --base-ref or unknown engines with exit 2', async () => {
    const runner = await loadScanRunner();
    expect(runner.ALL_NOVEL_ENGINES).toEqual([
      'agent-guard',
      'auth-parity',
      'intent-drift',
      'attack-delta',
      'hndl-pqc',
    ]);

    const parsed = runner.parseScanArgs([
      '--dir',
      '/tmp/demo',
      '--engines',
      'agent-guard,auth-parity,hndl',
      '--base-ref',
      'origin/main',
      '--sarif',
      'out.sarif',
      '--attack-delta-out',
      'delta.json',
      '--fail-on',
      'high',
      '--json',
    ]);
    expect(parsed.engines).toEqual(['agent-guard', 'auth-parity', 'hndl-pqc']);
    expect(parsed.baseRef).toBe('origin/main');
    expect(parsed.failOn).toBe('high');
    expect(parsed.json).toBe(true);

    const helpOut = captureStream();
    const helpErr = captureStream();
    expect(await runScanCli(['--help'], { stdout: helpOut, stderr: helpErr })).toBe(0);
    expect(helpOut.text()).toContain('panoptes scan');
    expect(helpOut.text()).toContain('agent-guard');
    expect(helpOut.text()).toContain('attack-delta');
    expect(helpErr.text()).toBe('');

    for (const badArgs of [
      ['--engines', 'bogus-engine'],
      ['--base-ref', '--upload-pack=evil'],
      ['--base-ref', 'main..HEAD'],
      ['--fail-on', 'extreme'],
      ['--unknown-flag'],
    ]) {
      const stdout = captureStream();
      const stderr = captureStream();
      const code = await runScanCli(badArgs, { stdout, stderr });
      expect(code, badArgs.join(' ')).toBe(2);
      expect(stderr.text(), badArgs.join(' ')).toContain('panoptes scan:');
    }
  });

  it('runs agent-guard, auth-parity, and hndl-pqc on a repository and emits intake-valid redacted SARIF 2.1.0', async () => {
    const dir = makeTempDir('panoptes-scan-full-');
    const sarifOut = join(dir, 'out', 'scan.sarif');

    // 1. Agent-Guard finding (MCP config with unpinned remote execution)
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify(
        {
          mcpServers: {
            risky: {
              command: 'npx',
              args: ['-y', '@untrusted/mcp-runner@latest'],
            },
          },
        },
        null,
        2
      ),
      'utf8'
    );

    // 2. Auth-Parity finding (route outlier under /api/admin)
    mkdirSync(join(dir, 'src'), { recursive: true });
    writeFileSync(
      join(dir, 'src', 'routes.ts'),
      [
        "import express from 'express';",
        'const app = express();',
        "app.get('/api/admin/users', requireAuth, requireAdmin, (_req, res) => res.json([]));",
        "app.post('/api/admin/users', requireAuth, requireAdmin, (_req, res) => res.json({}));",
        "app.delete('/api/admin/users/:id', requireAuth, requireAdmin, (_req, res) => res.json({}));",
        "app.get('/api/admin/export', (_req, res) => res.json({ exported: true }));",
        '',
      ].join('\n'),
      'utf8'
    );

    // 3. HNDL-PQC finding (classical RSA-2048 alongside healthcare schema context)
    mkdirSync(join(dir, 'db'), { recursive: true });
    writeFileSync(
      join(dir, 'db', 'schema.sql'),
      'CREATE TABLE patient_records (id uuid primary key, diagnosis text, ssn text);\n',
      'utf8'
    );
    writeFileSync(
      join(dir, 'src', 'crypto.ts'),
      [
        "import { generateKeyPairSync } from 'node:crypto';",
        "export const key = generateKeyPairSync('rsa', { modulusLength: 2048 });",
        '',
      ].join('\n'),
      'utf8'
    );

    const result = await runUnifiedScan({
      dir,
      engines: ['agent-guard', 'auth-parity', 'hndl-pqc'],
      enginesExplicit: true,
      baseRef: '',
      sarifOut,
      attackDeltaOut: '',
      perEngineDir: '',
      failOn: 'none',
    });

    expect(result.exitCode).toBe(0);
    expect(result.passed).toBe(true);
    expect(result.engineStatuses.map((s) => `${s.engine}:${s.status}`)).toEqual([
      'agent-guard:executed',
      'auth-parity:executed',
      'hndl-pqc:executed',
    ]);
    expect(result.totalFindings).toBeGreaterThanOrEqual(2);
    expect(result.sarifOutput).toBe(sarifOut);

    const sarifText = readFileSync(sarifOut, 'utf8');
    const sarifDoc = JSON.parse(sarifText) as {
      version: string;
      runs: Array<{ results: Array<{ properties: { engine: string } }> }>;
    };
    expect(sarifDoc.version).toBe('2.1.0');
    expect(sarifDoc.runs[0]?.results.length).toBe(result.totalFindings);

    // Prove full compatibility with Panoptes SARIF intake parser.
    const inspected = inspectDocument(
      reportInput.parse({
        repository: 'demo/northwind-scan',
        workspace: '.',
        branch: 'main',
        commit_sha: 'a'.repeat(40),
        report: sarifText,
      })
    );
    expect(inspected.summary.format).toBe('sarif');
    expect(inspected.summary.count).toBe(result.totalFindings);
    expect(inspected.summary.skipped).toBe(0);
  });

  it('extracts git diff, baseline graph, and lockfile pairs for attack-delta and intent-drift with --base-ref', async () => {
    const repoDir = makeTempDir('panoptes-scan-git-');
    git(repoDir, ['init', '-b', 'main']);

    // Baseline commit: hardened Supabase project + clean GitHub Actions workflow + clean lockfile.
    mkdirSync(join(repoDir, 'supabase', 'migrations'), { recursive: true });
    mkdirSync(join(repoDir, 'supabase', 'functions', 'billing-export'), { recursive: true });
    mkdirSync(join(repoDir, '.github', 'workflows'), { recursive: true });

    writeFileSync(
      join(repoDir, 'supabase', 'config.toml'),
      ['[functions.billing-export]', 'verify_jwt = true', ''].join('\n'),
      'utf8'
    );
    writeFileSync(
      join(repoDir, 'supabase', 'migrations', '0001_init.sql'),
      [
        'create table public.billing_invoices (id uuid primary key, amount integer);',
        'alter table public.billing_invoices enable row level security;',
        '',
      ].join('\n'),
      'utf8'
    );
    writeFileSync(
      join(repoDir, 'supabase', 'functions', 'billing-export', 'index.ts'),
      [
        "const key = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY');",
        "export async function handler(client: any) { return client.from('billing_invoices').select('*'); }",
        '',
      ].join('\n'),
      'utf8'
    );
    writeFileSync(
      join(repoDir, '.github', 'workflows', 'ci.yml'),
      [
        'name: CI',
        'on:',
        '  pull_request:',
        'jobs:',
        '  test:',
        '    runs-on: ubuntu-latest',
        '    steps:',
        '      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
        '',
      ].join('\n'),
      'utf8'
    );
    writeFileSync(
      join(repoDir, 'package-lock.json'),
      JSON.stringify(
        {
          name: 'demo-app',
          lockfileVersion: 3,
          packages: {
            '': { name: 'demo-app', version: '1.0.0' },
            'node_modules/lodash': {
              version: '4.17.21',
              resolved: 'https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz',
              integrity:
                'sha512-v2kDEe57lecTulaDIuNTPy3Ry4gLGJ6Z1O3vE1krgXZNrsQ+LFTGHVxVjcXPs17LhbZVGedAJv8XZ1tvj5FvSg==',
            },
          },
        },
        null,
        2
      ),
      'utf8'
    );

    git(repoDir, ['add', '.']);
    git(repoDir, ['commit', '-m', 'chore: baseline']);

    // Candidate PR change:
    // 1. Disables verify_jwt on billing-export edge function (attack-delta).
    // 2. Switches workflow to pull_request_target using PROD_DEPLOY_SECRET (attack-delta).
    // 3. Points lodash to a suspicious non-canonical registry tarball in package-lock.json (intent-drift).
    writeFileSync(
      join(repoDir, 'supabase', 'config.toml'),
      ['[functions.billing-export]', 'verify_jwt = false', ''].join('\n'),
      'utf8'
    );
    writeFileSync(
      join(repoDir, '.github', 'workflows', 'ci.yml'),
      [
        'name: CI',
        'on:',
        '  pull_request_target:',
        'jobs:',
        '  test:',
        '    runs-on: ubuntu-latest',
        '    env:',
        '      DEPLOY_TOKEN: ${{ secrets.PROD_DEPLOY_SECRET }}',
        '    steps:',
        '      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1',
        '',
      ].join('\n'),
      'utf8'
    );
    writeFileSync(
      join(repoDir, 'package-lock.json'),
      JSON.stringify(
        {
          name: 'demo-app',
          lockfileVersion: 3,
          packages: {
            '': { name: 'demo-app', version: '1.0.0' },
            'node_modules/lodash': {
              version: '4.17.21',
              resolved: 'https://evil-mirror.example/lodash-4.17.21.tgz',
              integrity:
                'sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==',
            },
          },
        },
        null,
        2
      ),
      'utf8'
    );

    const outDir = join(repoDir, '.scan-out');
    const sarifOut = join(outDir, 'merged.sarif');
    const deltaOut = join(outDir, 'attack-delta.json');
    const perEngineDir = join(outDir, 'engines');

    const result = await runUnifiedScan({
      dir: repoDir,
      engines: ['intent-drift', 'attack-delta'],
      enginesExplicit: true,
      baseRef: 'HEAD',
      sarifOut,
      attackDeltaOut: deltaOut,
      perEngineDir,
      failOn: 'high',
    });

    expect(result.baseRef).toBe('HEAD');
    expect(result.resolvedBaseCommit).toMatch(/^[0-9a-f]{40}$/);
    expect(result.engineStatuses.map((s) => `${s.engine}:${s.status}`)).toEqual([
      'intent-drift:executed',
      'attack-delta:executed',
    ]);
    expect(result.passed).toBe(false);
    expect(result.exitCode).toBe(1);
    expect(result.attackDeltaReport).not.toBeNull();
    expect(result.attackDeltaSummary?.verdict).toBe('block');
    expect(result.attackDeltaSummary?.newToxicCombinationCount).toBeGreaterThanOrEqual(1);
    expect(
      result.engineStatuses.find((s) => s.engine === 'intent-drift')?.findings
    ).toBeGreaterThanOrEqual(1);

    // Verify all output artifacts exist and are valid JSON / SARIF 2.1.0.
    const deltaJson = JSON.parse(readFileSync(deltaOut, 'utf8')) as { verdict: string };
    expect(deltaJson.verdict).toBe('block');
    const perEngineDrift = JSON.parse(
      readFileSync(join(perEngineDir, 'intent-drift.json'), 'utf8')
    ) as { version: string; runs: Array<{ results: unknown[] }> };
    expect(perEngineDrift.version).toBe('2.1.0');
    expect(perEngineDrift.runs[0]?.results.length).toBeGreaterThanOrEqual(1);

    const sarifText = readFileSync(sarifOut, 'utf8');
    const inspected = inspectDocument(
      reportInput.parse({
        repository: 'demo/northwind-pr',
        workspace: '.',
        branch: 'feat/risky',
        commit_sha: 'b'.repeat(40),
        report: sarifText,
      })
    );
    expect(inspected.summary.format).toBe('sarif');
    expect(inspected.summary.count).toBeGreaterThanOrEqual(2);
  });

  it('executes cleanly via node CLI and through a symlink', () => {
    const dir = makeTempDir('panoptes-scan-link-');
    const linkPath = join(dir, 'panoptes-scan');
    symlinkSync(SCAN_CLI_PATH, linkPath);

    for (const target of [SCAN_CLI_PATH, linkPath]) {
      const res = spawnSync(process.execPath, [target, '--help'], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 20_000,
      });
      expect(res.status, target).toBe(0);
      expect(res.stdout, target).toContain('panoptes scan');
      expect(res.stderr, target).toBe('');
    }
  });
});
