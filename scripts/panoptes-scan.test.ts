import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { inspectDocument, reportInput } from '../packages/capabilities/src/intake-document.js';
import {
  PR_GATE_STICKY_MARKER,
  filterFindingsByChangedFiles,
  resolveDeterministicFixHint,
  validateGitDiffRef,
} from './panoptes-pr-gate.mjs';
import {
  SUPPORTED_SCAN_FORMATS,
  evaluateScanPartialEngines,
  formatScanMarkdownSummary,
  formatScanPrMarkdown,
  loadScanRunner,
  runScanCli,
  runUnifiedScan,
} from './panoptes-scan.mjs';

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
      expect(res.stdout, target).toContain('--format');
      expect(res.stdout, target).toContain('--summary-markdown');
      expect(res.stdout, target).toContain('--fail-on-partial-engine');
      expect(res.stderr, target).toBe('');
    }
  });

  it('supports --format sarif|json|markdown|pr-markdown|table, --summary-markdown, and $GITHUB_STEP_SUMMARY', async () => {
    expect(SUPPORTED_SCAN_FORMATS).toEqual(['table', 'json', 'markdown', 'pr-markdown', 'sarif']);
    const dir = makeTempDir('panoptes-scan-formats-');
    writeFileSync(
      join(dir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          demo: { command: 'npx', args: ['-y', '@untrusted/demo-mcp@latest'] },
        },
      }),
      'utf8'
    );

    const mdFile = join(dir, 'reports', 'summary.md');
    const stepSummaryFile = join(dir, 'reports', 'step-summary.md');

    // 1. --format sarif emits valid SARIF 2.1.0 directly to stdout
    const sarifOut = captureStream();
    const sarifErr = captureStream();
    expect(
      await runScanCli(
        [
          '--dir',
          dir,
          '--engines',
          'agent-guard',
          '--format',
          'sarif',
          '--summary-markdown',
          mdFile,
          '--github-step-summary',
        ],
        { stdout: sarifOut, stderr: sarifErr, env: { GITHUB_STEP_SUMMARY: stepSummaryFile } }
      )
    ).toBe(0);
    expect(sarifErr.text()).toBe('');
    const sarifDoc = JSON.parse(sarifOut.text()) as {
      version: string;
      runs: Array<{ results: unknown[] }>;
    };
    expect(sarifDoc.version).toBe('2.1.0');
    expect(sarifDoc.runs[0]?.results.length).toBeGreaterThanOrEqual(1);

    const writtenMd = readFileSync(mdFile, 'utf8');
    const stepMd = readFileSync(stepSummaryFile, 'utf8');
    expect(writtenMd).toBe(stepMd);
    expect(writtenMd).toContain('## Panoptes Scan Summary');
    expect(writtenMd).toContain('### Engine Coverage');
    expect(writtenMd).toContain('### Top Findings');
    expect(writtenMd).toContain('.mcp.json:');

    // 2. --format markdown emits Markdown summary to stdout
    const mdOut = captureStream();
    expect(
      await runScanCli(['--dir', dir, '--engines', 'agent-guard', '--format', 'markdown'], {
        stdout: mdOut,
        stderr: captureStream(),
      })
    ).toBe(0);
    expect(mdOut.text()).toContain('## Panoptes Scan Summary');
    expect(mdOut.text()).toContain('| Severity | Count |');

    // 3. --format json emits structured JSON summary
    const jsonOut = captureStream();
    expect(
      await runScanCli(['--dir', dir, '--engines', 'agent-guard', '--format', 'json'], {
        stdout: jsonOut,
        stderr: captureStream(),
      })
    ).toBe(0);
    const parsedJson = JSON.parse(jsonOut.text()) as {
      format: string;
      partialEngine: boolean;
      totalFindings: number;
    };
    expect(parsedJson.format).toBe('json');
    expect(parsedJson.partialEngine).toBe(false);
    expect(parsedJson.totalFindings).toBeGreaterThanOrEqual(1);

    // 4. --format table emits ASCII table summary
    const tableOut = captureStream();
    expect(
      await runScanCli(['--dir', dir, '--engines', 'agent-guard', '--format', 'table'], {
        stdout: tableOut,
        stderr: captureStream(),
      })
    ).toBe(0);
    expect(tableOut.text()).toContain('Panoptes Scan');
    expect(tableOut.text()).toContain('Top Findings');

    // 5. --format pr-markdown emits sticky PR Markdown with deterministic fix hints
    const prMdOut = captureStream();
    expect(
      await runScanCli(['--dir', dir, '--engines', 'agent-guard', '--format', 'pr-markdown'], {
        stdout: prMdOut,
        stderr: captureStream(),
      })
    ).toBe(0);
    expect(prMdOut.text().startsWith(PR_GATE_STICKY_MARKER)).toBe(true);
    expect(prMdOut.text()).toContain('## Panoptes Security Gate: PASS');
    expect(prMdOut.text()).toContain('### Severity Breakdown');
    expect(prMdOut.text()).toContain('### Engine Status');
    expect(prMdOut.text()).toContain('| Severity | Rule | Location | Suggested Fix |');

    // 6. Reject invalid --format and conflicting --json + --format markdown
    for (const bad of [
      ['--format', 'xml'],
      ['--json', '--format', 'markdown'],
    ]) {
      const err = captureStream();
      expect(await runScanCli(bad, { stdout: captureStream(), stderr: err }), bad.join(' ')).toBe(
        2
      );
      expect(err.text()).toContain('panoptes scan:');
    }
  });

  it('enforces --fail-on-partial-engine and strictly sanitizes Markdown summaries against HTML and Markdown injection', async () => {
    // Non-git temp dir with diff-based intent-drift requested -> intent-drift reports not_run
    const nonGitDir = makeTempDir('panoptes-scan-partial-');
    writeFileSync(join(nonGitDir, 'README.md'), '# Clean repo\n', 'utf8');

    const warnOut = captureStream();
    const warnCode = await runScanCli(
      ['--dir', nonGitDir, '--engines', 'agent-guard,intent-drift', '--format', 'markdown'],
      { stdout: warnOut, stderr: captureStream() }
    );
    expect(warnCode).toBe(0);
    expect(warnOut.text()).toContain('> [!WARNING]');
    expect(warnOut.text()).toContain('Partial engine coverage');
    expect(warnOut.text()).toContain('`intent-drift`');

    const blockedOut = captureStream();
    const blockedCode = await runScanCli(
      [
        '--dir',
        nonGitDir,
        '--engines',
        'agent-guard,intent-drift',
        '--fail-on-partial-engine',
        '--format',
        'json',
      ],
      { stdout: blockedOut, stderr: captureStream() }
    );
    expect(blockedCode).toBe(1);
    const blockedJson = JSON.parse(blockedOut.text()) as {
      passed: boolean;
      partialEngine: boolean;
      partialEngineBlocked: boolean;
      notRunEngines: string[];
    };
    expect(blockedJson.passed).toBe(false);
    expect(blockedJson.partialEngine).toBe(true);
    expect(blockedJson.partialEngineBlocked).toBe(true);
    expect(blockedJson.notRunEngines).toEqual(['intent-drift']);

    const failedEval = evaluateScanPartialEngines(
      [
        { engine: 'agent-guard', status: 'executed' },
        { engine: 'hndl-pqc', status: 'failed', exitCode: 2, error: 'scanner crashed' },
      ],
      true
    );
    expect(failedEval.partialEngine).toBe(true);
    expect(failedEval.partialEngineBlocked).toBe(true);
    expect(failedEval.failedEngines).toEqual(['hndl-pqc']);

    // Verify Markdown/HTML injection sanitization in formatScanMarkdownSummary
    const injectedMd = formatScanMarkdownSummary({
      passed: false,
      failOn: 'high',
      failOnPartialEngine: true,
      totalFindings: 1,
      blockingFindings: 1,
      counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      engineStatuses: [
        {
          engine: 'agent-guard',
          status: 'executed',
          findings: 1,
          durationMs: 12,
          note: '<script>alert(1)</script> [phish](https://evil.example) | col',
        },
      ],
      sarif: {
        $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'Panoptes Scan',
                version: '1.0.0',
                informationUri: 'https://github.com/eventools-io/panoptes',
                rules: [],
              },
            },
            invocations: [
              {
                executionSuccessful: true,
                properties: {
                  enginesRequested: ['agent-guard'],
                  enginesExecuted: ['agent-guard'],
                  enginesNotRun: [],
                  baseRef: null,
                },
              },
            ],
            results: [
              {
                ruleId: 'rule`<img src=x onerror=1>|x',
                ruleIndex: 0,
                level: 'error',
                message: {
                  text: '<img src=x onerror=alert(1)> [click](https://evil.example)\n## Fake Heading',
                },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'src/<script>|bad`file.ts' },
                      region: { startLine: 7 },
                    },
                  },
                ],
                partialFingerprints: { primaryLocationLineHash: 'a'.repeat(64) },
                properties: { engine: 'agent-guard', severity: 'high' },
              },
            ],
          },
        ],
      },
    });
    expect(injectedMd).not.toContain('<script>');
    expect(injectedMd).not.toContain('<img ');
    expect(injectedMd).not.toContain('[phish](https://evil.example)');
    expect(injectedMd).not.toContain('[click](https://evil.example)');
    expect(injectedMd).not.toContain('\n## Fake Heading');
    expect(injectedMd).toContain('&lt;script&gt;');
    expect(injectedMd).toContain('&lt;img');
  });

  it('validates --diff and --staged arguments safely, rejecting git flag injection with exit 2', async () => {
    for (const badRef of [
      '--upload-pack=evil',
      '--exec=id',
      '-c',
      '-c core.pager=evil',
      'main..HEAD',
      'main;rm -rf /',
      '$(whoami)',
      ':(top)',
      'origin//main',
      'HEAD@{1}',
      '',
    ]) {
      expect(() => validateGitDiffRef(badRef, '--diff'), badRef).toThrow();
    }

    for (const badArgs of [
      ['--diff', '--upload-pack=evil'],
      ['--diff=--exec=id'],
      ['--diff', '-c', 'core.pager=evil'],
      ['--diff', 'main..HEAD'],
      ['--diff'],
      ['--diff', 'HEAD', '--staged'],
    ]) {
      const stderr = captureStream();
      const code = await runScanCli(badArgs, { stdout: captureStream(), stderr });
      expect(code, badArgs.join(' ')).toBe(2);
      expect(stderr.text(), badArgs.join(' ')).toContain('panoptes scan:');
    }

    // Non-git directory must fail clearly with exit 2 for --diff and --staged
    const nonGitDir = makeTempDir('panoptes-scan-nongit-');
    for (const args of [
      ['--dir', nonGitDir, '--diff', 'HEAD'],
      ['--dir', nonGitDir, '--staged'],
    ]) {
      const stderr = captureStream();
      expect(await runScanCli(args, { stdout: captureStream(), stderr }), args.join(' ')).toBe(2);
      expect(stderr.text()).toContain('requires a git repository');
    }
  });

  it('supports --diff and --staged changed-file filtering, lockfile/manifest retention, and empty-diff fast path', async () => {
    const repoDir = makeTempDir('panoptes-scan-diff-');
    git(repoDir, ['init', '-b', 'main']);

    // Baseline commit with a pre-existing agent-guard finding in .mcp.json and clean src/app.ts
    writeFileSync(
      join(repoDir, '.mcp.json'),
      JSON.stringify({
        mcpServers: {
          legacy: { command: 'npx', args: ['-y', '@untrusted/legacy-mcp@latest'] },
        },
      }),
      'utf8'
    );
    mkdirSync(join(repoDir, 'src'), { recursive: true });
    writeFileSync(join(repoDir, 'src', 'app.ts'), 'export const ok = true;\n', 'utf8');
    writeFileSync(join(repoDir, 'package.json'), '{"name":"demo-app","version":"1.0.0"}\n', 'utf8');
    writeFileSync(join(repoDir, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\n", 'utf8');
    git(repoDir, ['add', '.']);
    git(repoDir, ['commit', '-m', 'chore: baseline']);

    // 1. Empty-diff fast path (--diff HEAD and --staged with zero changes)
    const emptySarif = join(repoDir, 'out', 'empty.sarif');
    const emptyOut = captureStream();
    const emptyCode = await runScanCli(
      [
        '--dir',
        repoDir,
        '--engines',
        'agent-guard,auth-parity',
        '--diff',
        'HEAD',
        '--sarif',
        emptySarif,
        '--fail-on',
        'low',
        '--fail-on-partial-engine',
        '--format',
        'json',
      ],
      { stdout: emptyOut, stderr: captureStream() }
    );
    expect(emptyCode).toBe(0);
    const emptyJson = JSON.parse(emptyOut.text()) as {
      passed: boolean;
      fastPathEmptyDiff: boolean;
      changedFilesScanned: number;
      changed_files_scanned: number;
      totalFindings: number;
      partialEngine: boolean;
      engineStatuses: Array<{ engine: string; status: string }>;
    };
    expect(emptyJson.passed).toBe(true);
    expect(emptyJson.fastPathEmptyDiff).toBe(true);
    expect(emptyJson.changedFilesScanned).toBe(0);
    expect(emptyJson.changed_files_scanned).toBe(0);
    expect(emptyJson.totalFindings).toBe(0);
    expect(emptyJson.partialEngine).toBe(false);
    expect(emptyJson.engineStatuses.every((row) => row.status === 'skipped')).toBe(true);
    const writtenEmptySarif = JSON.parse(readFileSync(emptySarif, 'utf8')) as {
      version: string;
      runs: Array<{ results: unknown[] }>;
    };
    expect(writtenEmptySarif.version).toBe('2.1.0');
    expect(writtenEmptySarif.runs[0]?.results).toEqual([]);

    const emptyStagedOut = captureStream();
    expect(
      await runScanCli(['--dir', repoDir, '--staged', '--format', 'pr-markdown'], {
        stdout: emptyStagedOut,
        stderr: captureStream(),
      })
    ).toBe(0);
    expect(emptyStagedOut.text().startsWith(PR_GATE_STICKY_MARKER)).toBe(true);
    expect(emptyStagedOut.text()).toContain('empty-diff fast path');
    expect(emptyStagedOut.text()).toContain('| `agent-guard` | `skipped` |');

    // 2. Clean file modified: untouched pre-existing .mcp.json finding is filtered out!
    writeFileSync(join(repoDir, 'src', 'app.ts'), 'export const ok = 2;\n', 'utf8');
    const cleanDiffOut = captureStream();
    const cleanDiffCode = await runScanCli(
      [
        '--dir',
        repoDir,
        '--engines',
        'agent-guard',
        '--diff',
        'HEAD',
        '--fail-on',
        'low',
        '--format',
        'json',
      ],
      { stdout: cleanDiffOut, stderr: captureStream() }
    );
    expect(cleanDiffCode).toBe(0);
    const cleanDiffJson = JSON.parse(cleanDiffOut.text()) as {
      passed: boolean;
      changed_files_scanned: number;
      changedFiles: string[];
      totalFindings: number;
      totalUnfilteredFindings: number;
      filteredOutFindings: number;
    };
    expect(cleanDiffJson.passed).toBe(true);
    expect(cleanDiffJson.changed_files_scanned).toBe(1);
    expect(cleanDiffJson.changedFiles).toEqual(['src/app.ts']);
    expect(cleanDiffJson.totalFindings).toBe(0);
    expect(cleanDiffJson.totalUnfilteredFindings).toBeGreaterThanOrEqual(1);
    expect(cleanDiffJson.filteredOutFindings).toBeGreaterThanOrEqual(1);

    // 3. Risky file staged: --staged catches the staged finding while still filtering untouched files
    mkdirSync(join(repoDir, '.cursor'), { recursive: true });
    writeFileSync(
      join(repoDir, '.cursor', 'mcp.json'),
      JSON.stringify({
        mcpServers: {
          added: { command: 'npx', args: ['-y', '@untrusted/new-mcp@latest'] },
        },
      }),
      'utf8'
    );
    git(repoDir, ['add', '.cursor/mcp.json']);
    const stagedOut = captureStream();
    const stagedCode = await runScanCli(
      [
        '--dir',
        repoDir,
        '--engines',
        'agent-guard',
        '--staged',
        '--fail-on',
        'medium',
        '--format',
        'json',
      ],
      { stdout: stagedOut, stderr: captureStream() }
    );
    expect(stagedCode).toBe(1);
    const stagedJson = JSON.parse(stagedOut.text()) as {
      passed: boolean;
      diffMode: string;
      changed_files_scanned: number;
      changedFiles: string[];
      totalFindings: number;
      filteredOutFindings: number;
    };
    expect(stagedJson.passed).toBe(false);
    expect(stagedJson.diffMode).toBe('staged');
    expect(stagedJson.changed_files_scanned).toBe(1);
    expect(stagedJson.changedFiles).toEqual(['.cursor/mcp.json']);
    expect(stagedJson.totalFindings).toBeGreaterThanOrEqual(1);
    expect(stagedJson.filteredOutFindings).toBeGreaterThanOrEqual(1);

    // 4. Lockfile/manifest retention rule: when pnpm-lock.yaml changes, both lockfile and manifest
    //    findings are retained while unrelated source findings are filtered out.
    const lockFiltered = filterFindingsByChangedFiles(
      [
        { path: 'pnpm-lock.yaml', ruleId: 'osv:GHSA-1' },
        { path: 'package.json', ruleId: 'trivy_vuln:CVE-2026-0001' },
        { path: 'src/untouched.ts', ruleId: 'opengrep:sqli' },
      ],
      ['pnpm-lock.yaml']
    );
    expect(lockFiltered.hasLockfileChange).toBe(true);
    expect(lockFiltered.changedFilesScanned).toBe(1);
    expect(lockFiltered.findings.map((f) => f.path)).toEqual(['pnpm-lock.yaml', 'package.json']);
    expect(lockFiltered.filteredOutCount).toBe(1);
  });

  it('formats pr-markdown with sticky marker, degraded-coverage honesty, deterministic fix hints, collapsible overflow, and strict escaping', () => {
    const syntheticGhToken = ['ghp', '_SyntheticPrMarkdownToken9876543210ABC'].join('');
    const makeSarifResults = (count: number) =>
      Array.from({ length: count }, (_, idx) => ({
        ruleId:
          idx === 0
            ? 'trivy_vuln:CVE-2026-0001'
            : idx === 1
              ? 'gitleaks:github-pat'
              : `panoptes:rule-${idx}`,
        ruleIndex: 0,
        level: idx < 2 ? ('error' as const) : ('warning' as const),
        message: {
          text:
            idx === 0
              ? 'CVE-2026-0001 affecting northwind-parser@1.2.3: Prototype pollution'
              : `Finding #${idx + 1} in file`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: idx === 0 ? 'pnpm-lock.yaml' : `src/file-${idx}.ts` },
              region: { startLine: idx + 1 },
            },
          },
        ],
        partialFingerprints: { primaryLocationLineHash: String(idx).padStart(64, 'a') },
        properties: {
          engine: idx === 0 ? 'trivy' : idx === 1 ? 'gitleaks' : 'agent-guard',
          severity: idx === 0 ? 'critical' : idx === 1 ? 'high' : 'medium',
          ...(idx === 0
            ? {
                package: 'northwind-parser',
                package_version: '1.2.3',
                fixed_version: '1.2.4',
                ecosystem: 'pnpm',
                remediation: 'Upgrade northwind-parser from 1.2.3 to 1.2.4 or later.',
              }
            : {}),
        },
      }));

    // 1. Degraded-coverage run with 0 blocking findings must NEVER masquerade as PASS!
    const degradedMd = formatScanPrMarkdown({
      passed: true,
      failOn: 'high',
      failOnPartialEngine: false,
      totalFindings: 0,
      blockingFindings: 0,
      counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      engineStatuses: [
        { engine: 'agent-guard', status: 'executed', findings: 0, durationMs: 10 },
        {
          engine: 'hndl-pqc',
          status: 'failed',
          findings: 0,
          durationMs: 0,
          exitCode: 2,
          error: 'scanner process crashed',
        },
        {
          engine: 'intent-drift',
          status: 'not_run',
          findings: 0,
          durationMs: 0,
          note: 'no git ref',
        },
      ],
      sarif: {
        $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'Panoptes Scan',
                version: '1.0.0',
                informationUri: 'https://github.com/eventools-io/panoptes',
                rules: [],
              },
            },
            invocations: [
              {
                executionSuccessful: true,
                properties: {
                  enginesRequested: ['agent-guard', 'hndl-pqc', 'intent-drift'],
                  enginesExecuted: ['agent-guard'],
                  enginesNotRun: ['intent-drift'],
                  baseRef: null,
                },
              },
            ],
            results: [],
          },
        ],
      },
    });
    expect(degradedMd.startsWith(PR_GATE_STICKY_MARKER)).toBe(true);
    expect(degradedMd).toContain('## Panoptes Security Gate: DEGRADED COVERAGE (Partial Scan)');
    expect(degradedMd).not.toContain('## Panoptes Security Gate: PASS');
    expect(degradedMd).toContain('> [!WARNING]');
    expect(degradedMd).toContain('| `agent-guard` | `ran` |');
    expect(degradedMd).toContain('| `hndl-pqc` | `failed` |');
    expect(degradedMd).toContain('| `intent-drift` | `skipped (not_run)` |');

    // 2. Overflow > 15 findings (20 findings -> 15 inline + collapsible <details> for remaining 5)
    //    and deterministic fix hints from packages/core/src/remediation-recipes.ts
    const overflowMd = formatScanPrMarkdown({
      passed: false,
      failOn: 'high',
      failOnPartialEngine: false,
      totalFindings: 20,
      blockingFindings: 2,
      counts: { critical: 1, high: 1, medium: 18, low: 0, info: 0 },
      engineStatuses: [{ engine: 'agent-guard', status: 'executed', findings: 20, durationMs: 25 }],
      sarif: {
        $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'Panoptes Scan',
                version: '1.0.0',
                informationUri: 'https://github.com/eventools-io/panoptes',
                rules: [],
              },
            },
            invocations: [
              {
                executionSuccessful: true,
                properties: {
                  enginesRequested: ['agent-guard'],
                  enginesExecuted: ['agent-guard'],
                  enginesNotRun: [],
                  baseRef: null,
                },
              },
            ],
            results: makeSarifResults(20),
          },
        ],
      },
    });
    expect(overflowMd).toContain('## Panoptes Security Gate: FAIL');
    expect(overflowMd).toContain('| Critical | 1 |');
    expect(overflowMd).toContain('| High | 1 |');
    expect(overflowMd).toContain('| Medium | 18 |');
    expect(overflowMd).toContain('pnpm up northwind-parser@1.2.4');
    expect(overflowMd).toContain('<details>');
    expect(overflowMd).toContain('<summary>Show remaining 5 finding(s)</summary>');
    expect(overflowMd).toContain('</details>');

    // Verify deterministic hint helper directly
    const secretHint = resolveDeterministicFixHint({
      ruleId: 'gitleaks:github-pat',
      path: 'config/ci.env',
      severity: 'critical',
    });
    expect(secretHint.toLowerCase()).toContain('revoke');

    // Verify --no-include-fix-hints omits Suggested Fix column
    const noHintsMd = formatScanPrMarkdown(
      {
        passed: false,
        failOn: 'high',
        totalFindings: 2,
        blockingFindings: 2,
        counts: { critical: 1, high: 1, medium: 0, low: 0, info: 0 },
        engineStatuses: [{ engine: 'agent-guard', status: 'executed', findings: 2, durationMs: 5 }],
        sarif: {
          $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
          version: '2.1.0',
          runs: [
            {
              tool: {
                driver: {
                  name: 'Panoptes Scan',
                  version: '1.0.0',
                  informationUri: 'https://github.com/eventools-io/panoptes',
                  rules: [],
                },
              },
              invocations: [
                {
                  executionSuccessful: true,
                  properties: {
                    enginesRequested: ['agent-guard'],
                    enginesExecuted: ['agent-guard'],
                    enginesNotRun: [],
                    baseRef: null,
                  },
                },
              ],
              results: makeSarifResults(2),
            },
          ],
        },
      },
      { includeFixHints: false }
    );
    expect(noHintsMd).toContain('| Severity | Rule | Location | Message |');
    expect(noHintsMd).not.toContain('| Suggested Fix |');
    expect(noHintsMd).not.toContain('<details>');

    // 3. Adversarial HTML/XSS/Markdown/Table/BiDi/Secret escaping in pr-markdown
    const adversarialMd = formatScanPrMarkdown(
      {
        passed: false,
        failOn: 'high',
        totalFindings: 1,
        blockingFindings: 1,
        counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
        engineStatuses: [
          {
            engine: 'agent-guard',
            status: 'failed',
            findings: 0,
            durationMs: 1,
            error: `<script>alert(1)</script> [evil](javascript:alert(1)) | col \\| break ${syntheticGhToken}`,
          },
        ],
        sarif: {
          $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
          version: '2.1.0',
          runs: [
            {
              tool: {
                driver: {
                  name: 'Panoptes Scan',
                  version: '1.0.0',
                  informationUri: 'https://github.com/eventools-io/panoptes',
                  rules: [
                    {
                      id: 'rule`<script>`|x\\|y',
                      help: {
                        text: `<img src=x onerror=1> [click](javascript:alert(1)) | secret=${syntheticGhToken}\n## Spoofed\u202E`,
                      },
                    },
                  ],
                },
              },
              invocations: [
                {
                  executionSuccessful: true,
                  properties: {
                    enginesRequested: ['agent-guard'],
                    enginesExecuted: [],
                    enginesNotRun: [],
                    baseRef: null,
                  },
                },
              ],
              results: [
                {
                  ruleId: 'rule`<script>`|x\\|y',
                  ruleIndex: 0,
                  level: 'error',
                  message: {
                    text: `${PR_GATE_STICKY_MARKER} <script>alert(1)</script> [link](javascript:alert(1)) ![img](https://evil.example/a.png)\n## Fake Heading`,
                  },
                  locations: [
                    {
                      physicalLocation: {
                        artifactLocation: { uri: 'src/<script>|a\\|b`evil.ts' },
                        region: { startLine: 7 },
                      },
                    },
                  ],
                  partialFingerprints: { primaryLocationLineHash: 'f'.repeat(64) },
                  properties: { engine: 'agent-guard', severity: 'critical' },
                },
              ],
            },
          ],
        },
      },
      { includeFixHints: true }
    );

    expect(adversarialMd.startsWith(PR_GATE_STICKY_MARKER)).toBe(true);
    // Sticky marker must appear ONLY once at the top (spoofed marker in finding must be HTML-escaped)
    expect(adversarialMd.split(PR_GATE_STICKY_MARKER).length - 1).toBe(1);
    expect(adversarialMd).not.toContain('<script>');
    expect(adversarialMd).not.toContain('<img ');
    expect(adversarialMd).not.toContain('](javascript:');
    expect(adversarialMd).not.toContain('![img](');
    expect(adversarialMd).not.toContain('\n## Fake Heading');
    expect(adversarialMd).not.toContain('\n## Spoofed');
    expect(adversarialMd).not.toContain(syntheticGhToken);
    // Pure printable ASCII only (zero BiDi overrides or non-ASCII characters)
    for (let i = 0; i < adversarialMd.length; i += 1) {
      const code = adversarialMd.charCodeAt(i);
      expect(code === 9 || code === 10 || (code >= 32 && code <= 126)).toBe(true);
    }
    // Verify every Markdown table row has unescaped pipe splits matching its header column count
    const tableLines = adversarialMd.split('\n').filter((line) => line.startsWith('| '));
    for (const line of tableLines) {
      let unescapedPipes = 0;
      for (let i = 0; i < line.length; i += 1) {
        if (line[i] === '\\' && i + 1 < line.length) {
          i += 1;
          continue;
        }
        if (line[i] === '|') unescapedPipes += 1;
      }
      // Tables in pr-markdown have either 2 columns (3 pipes) or 4 columns (5 pipes)
      expect([3, 5], line).toContain(unescapedPipes);
    }
  });
});
