// The engine wrappers: the flags each engine is run with, and the parsers over reports the pinned
// binaries wrote (fixtures/opengrep-report.json and fixtures/gitleaks-report.json, captured from
// opengrep 2.1.0 and gitleaks 8.30.1 in the worker image over a small tree), and the runner's
// time limit and abort (a stand-in that sleeps, with a child of its own).

import { readFile, mkdtemp, rm, writeFile, chmod, readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { readReport, runEngine } from './engine.js';
import { gitleaksArgs, parseGitleaksReport, redactedPrefix } from './gitleaks.js';
import { opengrepArgs, parseOpengrepReport } from './opengrep.js';

const FIXTURES = path.join(import.meta.dirname, 'fixtures');

async function fixture(name: string): Promise<unknown> {
  const value: unknown = JSON.parse(await readFile(path.join(FIXTURES, name), 'utf8'));
  return value;
}

describe('opengrep', () => {
  it('runs only the platform rules, obeys no suppression comment and writes a JSON report', () => {
    const args = opengrepArgs({ rulesDir: '/app/rules/opengrep', reportPath: '/s/out/og.json' });
    expect(args.slice(0, 1)).toEqual(['scan']);
    expect(args).toEqual(
      expect.arrayContaining([
        '--json',
        '--no-rewrite-rule-ids',
        '--disable-nosem',
        '--no-git-ignore',
        '--quiet',
      ])
    );
    expect(args[args.indexOf('--config') + 1]).toBe('/app/rules/opengrep');
    expect(args[args.indexOf('--output') + 1]).toBe('/s/out/og.json');
    expect(args[args.indexOf('--semgrepignore-filename') + 1]).toBe('.panoptes-opengrep-ignore');
    expect(args.filter((arg) => arg === '--config')).toHaveLength(1);
    expect(args.at(-1)).toBe('.');
  });

  it('reads every result of a real report, with its rule, path, lines, offsets and severity', async () => {
    const report = parseOpengrepReport(await fixture('opengrep-report.json'));
    expect(report.malformed).toBe(0);
    expect(report.errors).toBe(0);
    expect(report.hits.map((hit) => `${hit.rule} ${hit.path}:${hit.startLine}`)).toEqual([
      'panoptes-gha-pull-request-target .github/workflows/ci.yml:1',
      'panoptes-gha-permissions-write-all .github/workflows/ci.yml:2',
      'panoptes-gha-event-text-in-expression .github/workflows/ci.yml:7',
      'panoptes-sql-execute-concatenated db/schema.sql:3',
      'panoptes-sql-grant-to-public db/schema.sql:5',
      'panoptes-sql-disable-rls db/schema.sql:6',
      'panoptes-ts-eval src/app.ts:5',
      'panoptes-ts-eval src/app.ts:7',
      'panoptes-ts-exec-interpolated src/app.ts:8',
      'panoptes-ts-spawn-shell-true src/app.ts:9',
      'panoptes-ts-tls-verification-off src/app.ts:10',
      'panoptes-ts-inner-html-variable src/app.ts:11',
      // Found although the line carries `// nosemgrep`: the report was made with --disable-nosem.
      'panoptes-ts-eval src/app.ts:12',
      'panoptes-ts-eval tests/t.ts:1',
    ]);
    const first = report.hits[6];
    expect(first).toMatchObject({
      rule: 'panoptes-ts-eval',
      startOffset: 149,
      endOffset: 160,
      severity: 'high',
      cwe: 'CWE-95',
    });
    expect(first?.remediation).toContain('JSON.parse');
    expect(
      report.hits.find((hit) => hit.rule === 'panoptes-gha-pull-request-target')?.severity
    ).toBe('medium');
  });

  it('drops a result with a rule that is not the platform own or a path outside the tree', () => {
    const base = {
      start: { line: 1, col: 1, offset: 0 },
      end: { line: 1, col: 2, offset: 1 },
      extra: { message: 'm', severity: 'ERROR' },
    };
    const report = parseOpengrepReport({
      results: [
        { ...base, check_id: 'panoptes-ts-eval', path: 'a.ts' },
        { ...base, check_id: 'repo.rules.injected', path: 'a.ts' },
        { ...base, check_id: 'panoptes-ts-eval', path: '../outside.ts' },
        { ...base, check_id: 'panoptes-ts-eval', path: '/etc/passwd' },
        { check_id: 'panoptes-ts-eval' },
      ],
      errors: [{ path: 'broken.ts', type: 'Syntax error' }, { path: '/app/rules/x.yaml' }],
    });
    expect(report.hits.map((hit) => hit.path)).toEqual(['a.ts']);
    expect(report.malformed).toBe(4);
    expect([...report.errorPaths]).toEqual(['broken.ts']);
    expect(() => parseOpengrepReport({ nothing: true })).toThrow(/expected shape/);
  });
});

describe('gitleaks', () => {
  it('scans the directory with no config, ignore file or allow comment of the repository', () => {
    const args = gitleaksArgs({
      treeDir: '/s/tree',
      reportPath: '/s/out/gl.json',
      ignoreDir: '/s/i',
    });
    expect(args.slice(0, 2)).toEqual(['dir', '/s/tree']);
    expect(args[args.indexOf('--gitleaks-ignore-path') + 1]).toBe('/s/i');
    expect(args[args.indexOf('--report-format') + 1]).toBe('json');
    expect(args[args.indexOf('--report-path') + 1]).toBe('/s/out/gl.json');
    expect(args[args.indexOf('--exit-code') + 1]).toBe('0');
    expect(args).toContain('--ignore-gitleaks-allow');
    expect(args).not.toContain('--config');
    expect(args).not.toContain('-c');
  });

  it('keeps the rule, file, lines and a redacted form of a real report, never the secret', async () => {
    const raw = await fixture('gitleaks-report.json');
    const secret = z.array(z.object({ Secret: z.string() })).parse(raw)[0]?.Secret ?? '';
    expect(secret.length).toBeGreaterThan(16);
    const report = parseGitleaksReport(raw, '/fixture');
    expect(report).toEqual({
      hits: [
        {
          rule: 'generic-api-key',
          description:
            'Detected a Generic API Key, potentially exposing access to various services and sensitive operations.',
          path: 'config/settings.py',
          startLine: 2,
          endLine: 2,
          prefix: secret.slice(0, 4),
          length: secret.length,
          entropy: 4.95,
          format: null,
          publicKind: null,
          variable: null,
        },
      ],
      malformed: 0,
    });
    expect(JSON.stringify(report)).not.toContain(secret);
    expect(JSON.stringify(report)).not.toContain(secret.slice(0, 8));
  });

  it('shows at most a quarter of a short secret', () => {
    expect(redactedPrefix('abcdefghijklmnop')).toBe('abcd');
    expect(redactedPrefix('abcdefgh')).toBe('ab');
    expect(redactedPrefix('abc')).toBe('');
  });

  it('drops a leak outside the tree or of another shape', () => {
    const leak = { RuleID: 'r', StartLine: 1, EndLine: 1, Secret: 'x', File: '/fixture/a' };
    const report = parseGitleaksReport(
      [
        leak,
        { ...leak, File: '/elsewhere/a' },
        { ...leak, File: '/fixture/../a' },
        { RuleID: 'r' },
      ],
      '/fixture'
    );
    expect(report.hits.map((hit) => hit.path)).toEqual(['a']);
    expect(report.malformed).toBe(3);
    expect(() => parseGitleaksReport({}, '/fixture')).toThrow(/not a list/);
  });

  it('keeps the upper-case name a secret is assigned to, never any part of a value', () => {
    const leak = (match: string, secret: string) => ({
      RuleID: 'r',
      StartLine: 1,
      EndLine: 1,
      File: '/fixture/a',
      Match: match,
      Secret: secret,
    });
    const cases: [string, string, string | null][] = [
      ['NETLIFY_AUTH_TOKEN: abcdefghijkl1234', 'abcdefghijkl1234', 'NETLIFY_AUTH_TOKEN'],
      ['DEPLOY_KEY="s3cr3tvalue123"', 's3cr3tvalue123', 'DEPLOY_KEY'],
      ['"STRIPE_SECRET_KEY": "sk_x_1234567890"', 'sk_x_1234567890', 'STRIPE_SECRET_KEY'],
      // A lower-case name, or none: nothing, whatever the value looks like.
      ['totp_seed: JBSWY3DPEHPK3PXP====', 'JBSWY3DPEHPK3PXP====', null],
      ['"secret": "ABCDEF123456=="', 'ABCDEF123456==', null],
      ['key = abc/QUJDRE==', 'QUJDRE==', null],
      ['TOKEN_VALUE ABCDEF_GHIJKL=', 'GHIJKL=', null],
      // An upper-case run inside a URL is a value, not a name.
      ['https://AKIA_ABCDEFGHIJKL:pw0123456789@host', 'pw0123456789', null],
      // The secret is not in the match: nothing.
      ['API_TOKEN=elsewhere', 'abcdefghijkl1234', null],
    ];
    const report = parseGitleaksReport(
      cases.map(([match, secret]) => leak(match, secret)),
      '/fixture'
    );
    expect(report.hits.map((hit) => hit.variable)).toEqual(cases.map(([, , name]) => name));
    const text = JSON.stringify(report);
    for (const [, secret] of cases) expect(text).not.toContain(secret);
    expect(text).not.toContain('AKIA');
    expect(text).not.toContain('JBSWY');
  });
});

describe('the engine runner', () => {
  it('kills the engine and the processes it started at the time limit, and on abort', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-engine-'));
    try {
      // A stand-in engine that starts a child of its own, which writes a file after 3 s, and
      // then sleeps. Killing only the engine would leave the child to write.
      const script = path.join(dir, 'stand-in.mjs');
      await writeFile(
        script,
        [
          '#!/usr/bin/env node',
          "import { spawn } from 'node:child_process';",
          "const later = \"setTimeout(() => require('node:fs').writeFileSync(process.argv[1], 'x'), 3000)\";",
          "spawn(process.execPath, ['-e', later, process.argv[2]], { stdio: 'ignore' });",
          'setInterval(() => undefined, 1000);',
          '',
        ].join('\n')
      );
      await chmod(script, 0o755);
      const late = path.join(dir, 'late');
      const timed = await runEngine({
        command: script,
        args: [late],
        cwd: dir,
        home: dir,
        timeoutMs: 300,
        signal: new AbortController().signal,
      });
      expect(timed).toEqual({ kind: 'timed_out' });
      const controller = new AbortController();
      setTimeout(() => controller.abort(), 300);
      const aborted = await runEngine({
        command: script,
        args: [`${late}-2`],
        cwd: dir,
        home: dir,
        timeoutMs: 60_000,
        signal: controller.signal,
      });
      expect(aborted).toEqual({ kind: 'aborted' });
      await new Promise((resolve) => setTimeout(resolve, 3_500));
      expect((await readdir(dir)).sort()).toEqual(['stand-in.mjs']);

      const missing = await runEngine({
        command: path.join(dir, 'no-such-engine'),
        args: [],
        cwd: dir,
        home: dir,
        timeoutMs: 1_000,
        signal: new AbortController().signal,
      });
      expect(missing).toEqual({ kind: 'missing' });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  }, 15_000);

  it('reads a report only up to its size limit, and never quotes one that is not JSON', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-report-'));
    try {
      const file = path.join(dir, 'r.json');
      await writeFile(file, '{"results": []}');
      expect(await readReport(file)).toEqual({ results: [] });
      await expect(readReport(file, 4)).rejects.toThrow('the engine report is over the size limit');
      await writeFile(file, 'not json: SECRET-VALUE');
      await expect(readReport(file)).rejects.toThrow(/^the engine report is not JSON$/);
      await expect(readReport(path.join(dir, 'none.json'))).rejects.toThrow('wrote no report');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
