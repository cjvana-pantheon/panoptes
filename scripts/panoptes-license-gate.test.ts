// How the dependency-free gate scripts carry the desk's license policy to the scanner image and
// turn the report it writes back into a verdict. They classify nothing themselves.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { inspectDocument, reportInput } from '../packages/capabilities/src/intake-document.js';
import { fetchRemoteCiPolicy, runCiGateCli } from './panoptes-ci-gate.mjs';
import { describeLicenseGate } from './panoptes-pr-gate.mjs';
import { parseCliArgs, parseLicenseReport, runSarifGate } from './panoptes-sarif-gate.mjs';

let dir = '';
beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'panoptes-license-gate-'));
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

const file = (name: string, content: unknown): string => {
  const path = join(dir, name);
  writeFileSync(path, typeof content === 'string' ? content : JSON.stringify(content));
  return path;
};
const denied = (name = 'copyleft-lib', path = 'package-lock.json') => ({
  action: 'deny',
  tier: 'network_copyleft',
  license: 'AGPL-3.0-only',
  package: name,
  version: '1.0.0',
  ecosystem: 'npm',
  path,
});
const licenseReport = (findings: object[] = [], extra: object = {}) => ({
  version: 1,
  status: 'evaluated',
  reason: null,
  policy_source: 'repo',
  distribution_context: 'saas_internal',
  packages: 9,
  development_only: 0,
  without_license: 1,
  ecosystems_without_licenses: [],
  counts: {
    allow: 9 - findings.length,
    warn: findings.filter((f) => (f as { action: string }).action === 'warn').length,
    deny: findings.filter((f) => (f as { action: string }).action === 'deny').length,
    ignored: 0,
  },
  findings,
  findings_truncated: false,
  ...extra,
});
async function gate(report: unknown, extra: string[] = []) {
  const osv = file('osv.json', { results: [] });
  return runSarifGate(
    parseCliArgs([
      '--input',
      `osv-scanner=${osv}`,
      '--fail-on-license-violation',
      '--license-report',
      report === undefined ? join(dir, 'absent.json') : file('license-report.json', report),
      '--output',
      join(dir, 'out.sarif'),
      '--summary-json',
      join(dir, 'summary.json'),
      ...extra,
    ]),
    {}
  );
}

describe('license report in the SARIF gate', () => {
  it('blocks on a denied license below the severity threshold, and not on one to review', async () => {
    const review = { ...denied('odd'), action: 'warn', tier: 'unknown', license: 'non-standard' };
    const result = await gate(licenseReport([denied(), review]));
    expect(result.summary).toMatchObject({
      gateResult: 'fail',
      failOn: 'high',
      blockingCount: 1,
      totalCount: 2,
      licenseGate: { enabled: true, status: 'evaluated', denyCount: 1, warnCount: 1 },
    });
    expect(
      result.sarif.runs[0]?.results.map((item) => [
        item.ruleId,
        item.properties.severity,
        item.properties.licenseAction,
      ])
    ).toEqual([
      ['osv:license_AGPL-3.0-only', 'medium', 'deny'],
      ['osv:license_non-standard', 'low', 'warn'],
    ]);
    expect(result.table).toContain('Licenses   : FAIL (1 denied, 1 to review');
    expect(result.prCommentMarkdown).toContain('**License gate:** FAIL');
    expect(result.prCommentMarkdown).toContain('on npm package copyleft-lib@1.0.0');
    expect(result.prCommentMarkdown).toContain('Read its license, then allow it or replace it.');
    const intake = inspectDocument(
      reportInput.parse({
        repository: 'demo/api-service',
        workspace: '.',
        branch: 'main',
        commit_sha: 'a'.repeat(40),
        channel: 'Panoptes Action',
        report: readFileSync(join(dir, 'out.sarif'), 'utf8'),
      })
    );
    expect(intake.summary.format).toBe('sarif');

    expect((await gate(licenseReport([review]))).summary.gateResult).toBe('pass');
    // A license that also meets the severity threshold is one blocker, not two.
    const medium = await gate(licenseReport([denied()]), ['--fail-on', 'medium']);
    expect(medium.summary.blockingCount).toBe(1);
  });

  it.each([
    ['is absent', undefined, 'not_run', 'missing_report'],
    ['is cut short', '{"version": 1, "sta', 'not_run', 'invalid_report'],
    ['is from another version', licenseReport([], { version: 2 }), 'not_run', 'invalid_report'],
    [
      'lists fewer denied packages than it counts',
      licenseReport([], { counts: { allow: 0, warn: 0, deny: 3, ignored: 0 } }),
      'not_run',
      'invalid_report',
    ],
    [
      'says nothing was read',
      licenseReport([], { status: 'not_run', reason: 'no_packages' }),
      'not_run',
      'no_packages',
    ],
    [
      'says packages are missing',
      licenseReport([], { status: 'incomplete', reason: 'partial_report' }),
      'incomplete',
      'partial_report',
    ],
  ])('does not pass when the report %s', async (_name, report, status, reason) => {
    const result = await gate(report);
    expect(result.summary).toMatchObject({
      gateResult: 'fail',
      blockingCount: 1,
      licenseGate: { status, reason, passed: false },
    });
    expect(result.markdownSummary).toContain('does not pass');
  });

  it('names the ecosystems no license was read for', async () => {
    const result = await gate(
      licenseReport([], {
        status: 'incomplete',
        reason: 'ecosystem_without_licenses',
        ecosystems_without_licenses: ['composer', 'x`|<b>'],
      })
    );
    expect(result.summary).toMatchObject({ gateResult: 'fail', blockingCount: 1 });
    expect(result.table).toContain('INCOMPLETE (no license was read for any composer or x');
    expect(result.prCommentMarkdown).not.toContain('<b>');
  });

  it('counts every license to review when the report lists only some', async () => {
    const review = (index: number) => ({
      ...denied(`mpl-${String(index)}`),
      action: 'warn',
      tier: 'weak_copyleft',
      license: 'MPL-2.0',
    });
    const cut = licenseReport([review(1), review(2)], {
      packages: 900,
      counts: { allow: 0, warn: 900, deny: 0, ignored: 0 },
      findings_truncated: true,
    });
    const result = await gate(cut);
    expect(result.summary).toMatchObject({
      gateResult: 'pass',
      licenseGate: { warnCount: 900, warnListed: 2 },
    });
    expect(result.table).toContain('900 to review (2 of them listed)');
    // A list that is short without saying so is not a whole report.
    expect((await gate({ ...cut, findings_truncated: false })).summary.licenseGate).toMatchObject({
      status: 'not_run',
      reason: 'invalid_report',
    });
  });

  it('judges only the lockfiles a diff-scoped run looks at', async () => {
    const repo = join(dir, 'repo');
    const git = (...args: string[]) =>
      execFileSync('git', ['-C', repo, ...args], {
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: 'Panoptes Test',
          GIT_AUTHOR_EMAIL: 'test@northwind.example',
          GIT_COMMITTER_NAME: 'Panoptes Test',
          GIT_COMMITTER_EMAIL: 'test@northwind.example',
        },
        stdio: 'pipe',
      });
    execFileSync('git', ['init', '-q', '-b', 'main', repo]);
    writeFileSync(join(repo, 'package-lock.json'), '{}');
    git('add', 'package-lock.json');
    git('commit', '-q', '-m', 'base');
    const base = git('rev-parse', 'HEAD').toString().trim();
    writeFileSync(join(repo, 'README.md'), 'docs');
    git('add', 'README.md');
    git('commit', '-q', '-m', 'docs');
    const scope = ['--diff-base', base, '--git-root', repo];
    expect((await gate(licenseReport([denied()]), scope)).summary.gateResult).toBe('pass');
    writeFileSync(join(repo, 'package-lock.json'), '{"name":"app"}');
    git('add', 'package-lock.json');
    git('commit', '-q', '-m', 'lockfile');
    expect((await gate(licenseReport([denied()]), scope)).summary).toMatchObject({
      gateResult: 'fail',
      licenseGate: { denyCount: 1 },
    });
  });

  it('says nothing about licenses when the gate is off', async () => {
    expect(describeLicenseGate({ enabled: false })).toBe('');
    const result = await runSarifGate(
      parseCliArgs(['--input', `osv-scanner=${file('osv.json', { results: [] })}`, '--output', '']),
      {}
    );
    expect(result.summary.licenseGate.enabled).toBe(false);
    expect(result.markdownSummary).not.toContain('License gate');
    expect(result.summary.gateResult).toBe('pass');
  });

  it('keeps text from the report from forming Markdown or a path outside the workspace', () => {
    const [finding] = parseLicenseReport(
      JSON.stringify(licenseReport([{ ...denied('x`|<b>', '../../etc/passwd'), license: 'A\nB' }]))
    ).findings;
    expect(finding?.path).toBe('repository');
    expect(finding?.ruleId).toBe('osv:license_A-B');
  });
});

describe('license gate in action-finalize', () => {
  async function finalize(options: {
    report: unknown;
    remote?: object;
    sarif?: string;
    enabled?: boolean;
  }): Promise<Record<string, unknown>> {
    if (options.enabled === false) {
      await runSarifGate(
        parseCliArgs([
          '--input',
          `osv-scanner=${file('osv.json', { results: [] })}`,
          '--output',
          join(dir, 'out.sarif'),
          '--summary-json',
          join(dir, 'summary.json'),
        ]),
        {}
      );
    } else {
      await gate(options.report);
    }
    const out = join(dir, 'final.json');
    const code = await runCiGateCli(
      [
        'action-finalize',
        '--summary-json',
        join(dir, 'summary.json'),
        '--sarif',
        options.sarif ?? join(dir, 'out.sarif'),
        '--out',
        out,
        '--llm-audit',
        'off',
        ...(options.remote === undefined
          ? []
          : [
              '--policy-source',
              'remote',
              '--remote-policy-json',
              file('remote.json', options.remote),
            ]),
      ],
      { env: {}, now: () => new Date('2026-12-20T00:00:00.000Z') }
    );
    expect(code).toBe(0);
    return JSON.parse(readFileSync(out, 'utf8')) as Record<string, unknown>;
  }

  it('keeps a gate the workflow turned on when the policy is local', async () => {
    expect(await finalize({ report: licenseReport([denied()]) })).toMatchObject({
      gateResult: 'fail',
      blockingCount: 1,
      licenseGate: { status: 'evaluated', passed: false, denyCount: 1 },
    });
    expect(await finalize({ report: licenseReport() })).toMatchObject({
      gateResult: 'pass',
      licenseGate: { status: 'evaluated', reason: null, passed: true },
    });
    expect(await finalize({ report: undefined })).toMatchObject({
      gateResult: 'fail',
      blockingCount: 1,
      licenseGate: { status: 'not_run' },
    });
  });

  it('honors an approved risk exception for the license', async () => {
    const remote = {
      policy: { fail_on: 'high', fail_on_license_violation: true },
      active_exceptions: [
        {
          rule_id: 'osv:license_AGPL-3.0-only',
          path: 'package-lock.json',
          expires_at: '2027-01-01T00:00:00.000Z',
        },
      ],
    };
    expect(await finalize({ report: licenseReport([denied()]), remote })).toMatchObject({
      gateResult: 'pass',
      acceptedExceptionCount: 1,
      licenseGate: { denyCount: 0, passed: true },
    });
  });

  it('does not pass when the desk wants the gate and no license step ran', async () => {
    const remote = { policy: { fail_on: 'high', fail_on_license_violation: true } };
    expect(await finalize({ report: undefined, remote, enabled: false })).toMatchObject({
      gateResult: 'fail',
      licenseGate: { status: 'not_run' },
    });
  });

  it('does not pass when the SARIF report lost the denied licenses', async () => {
    expect(
      await finalize({ report: licenseReport([denied()]), sarif: join(dir, 'gone.sarif') })
    ).toMatchObject({
      gateResult: 'fail',
      licenseGate: { status: 'incomplete', reason: 'findings_lost' },
    });
  });

  it.each([
    ['missing', undefined],
    ['cut short', '{"version": "2.1.0", "runs": ['],
    ['of another shape', '{"version": "2.1.0"}'],
  ])('does not read a SARIF report that is %s as no findings', async (_name, content) => {
    const sarif = content === undefined ? join(dir, 'gone.sarif') : file('broken.sarif', content);
    expect(await finalize({ report: undefined, enabled: false, sarif })).toMatchObject({
      gateResult: 'fail',
      blockingCount: 1,
      counts: { critical: 1 },
      licenseGate: { enabled: false },
    });
    expect(await finalize({ report: undefined, enabled: false })).toMatchObject({
      gateResult: 'pass',
      totalCount: 0,
    });
  });
});

describe('license policy from the desk', () => {
  const policy = {
    source: 'org',
    policy_id: '6f1c2b7e-3a51-4c55-9f0e-0d3b8f6a1c11',
    distribution_context: 'saas_internal',
    tier_actions: {
      permissive: 'allow',
      weak_copyleft: 'allow',
      strong_copyleft: 'allow',
      network_copyleft: 'deny',
      prohibited: 'deny',
      unknown: 'warn',
    },
    allow_licenses: ['MIT', 'Lizenz f\u00fcr alles'],
    deny_licenses: ['GPL-*'],
    first_party_packages: ['@northwind/*'],
  };
  const rule = {
    id: '0a4f7f2e-0f5e-4b63-8a3c-2f1b7a9d4e21',
    repo_pattern: null,
    package_pattern: 'k6-runner',
    ecosystem: null,
    license_pattern: null,
    path_pattern: null,
    target_stage: 'all',
    expires_at: '2099-01-01T00:00:00.000Z',
  };
  const fetchPolicy = (extra: object) =>
    fetchRemoteCiPolicy(
      { url: 'http://127.0.0.1:9', token: 'synthetic-run-token', repo: 'demo/api-service' },
      {
        fetch: () =>
          Promise.resolve(
            new Response(JSON.stringify({ result: { policy: { enabled: true }, ...extra } }))
          ),
      }
    );

  it('carries the policy and rules exactly, and drops what it would have to change', async () => {
    const { license } = await fetchPolicy({
      license_policy: policy,
      license_ignore_rules: [
        rule,
        { ...rule, package_pattern: 'f\u00f6*' },
        { ...rule, expires_at: '2020-01-01T00:00:00.000Z' },
      ],
    });
    expect(license?.license_policy).toEqual({ ...policy, allow_licenses: ['MIT'] });
    expect(license?.license_ignore_rules).toEqual([rule]);
  });

  it('gives no license policy rather than lose a deny entry or an action, and the run goes on', async () => {
    for (const [broken, problem] of [
      [{ ...policy, deny_licenses: ['Lizenz f\u00fcr nichts'] }, 'unusable deny list entry'],
      [
        { ...policy, tier_actions: { ...policy.tier_actions, unknown: 'ignore' } },
        'unusable unknown action',
      ],
      [{ ...policy, distribution_context: 'elsewhere' }, 'unusable context'],
    ] as const) {
      expect(await fetchPolicy({ license_policy: broken })).toMatchObject({
        policy: { enabled: true },
        license: null,
        license_problem: problem,
      });
    }
  });

  it('reduces a disabled policy to the license gate only when the workflow asked for it', async () => {
    const out = join(dir, 'policy.json');
    const run = async (asked: string) => {
      const code = await runCiGateCli(
        ['action-policy', '--repo', 'demo/api-service', '--out', out].concat(
          '--workflow-license-gate',
          asked
        ),
        {
          env: { PANOPTES_URL: 'http://127.0.0.1:9', PANOPTES_TOKEN: 'synthetic-run-token' },
          fetch: () =>
            Promise.resolve(
              new Response(
                JSON.stringify({
                  policy: { enabled: false, engines: ['trivy'], llm_audit_mode: 'always' },
                })
              )
            ),
        }
      );
      expect(code).toBe(0);
      return JSON.parse(readFileSync(out, 'utf8')) as Record<string, unknown>;
    };
    const skipped = await run('false');
    expect(skipped).toMatchObject({ policy: { enabled: false } });
    expect(skipped).not.toHaveProperty('license_gate_only');
    expect(await run('true')).toMatchObject({
      license_gate_only: true,
      policy: {
        enabled: true,
        engines: ['osv-scanner'],
        fail_on: 'none',
        fail_on_license_violation: true,
        fail_on_partial_engine: false,
        llm_audit_mode: 'off',
      },
    });
  });

  it('writes no policy file when the desk sent none', async () => {
    expect((await fetchPolicy({})).license).toBeNull();
    const out = join(dir, 'license-policy.json');
    const messages: string[] = [];
    const run = (extra: object) =>
      runCiGateCli(['action-policy', '--repo', 'demo/api-service', '--license-policy-out', out], {
        env: { PANOPTES_URL: 'http://127.0.0.1:9', PANOPTES_TOKEN: 'synthetic-run-token' },
        stdout: {
          write: (text: string) => {
            messages.push(text);
            return true;
          },
        },
        fetch: () =>
          Promise.resolve(new Response(JSON.stringify({ policy: { enabled: true }, ...extra }))),
      });
    expect(await run({})).toBe(0);
    expect(existsSync(out)).toBe(false);
    expect(await run({ license_policy: policy, license_ignore_rules: [rule] })).toBe(0);
    expect(JSON.parse(readFileSync(out, 'utf8'))).toMatchObject({
      license_policy: { source: 'org' },
      license_ignore_rules: [{ package_pattern: 'k6-runner' }],
    });
    expect(messages).toEqual([]);
    // The image takes this as a policy it can't judge by, not as the built-in one.
    expect(await run({ license_policy: { ...policy, deny_licenses: ['\u2018GPL\u2019'] } })).toBe(
      0
    );
    expect(JSON.parse(readFileSync(out, 'utf8'))).toEqual({ problem: 'unusable deny list entry' });
    expect(messages).toEqual([
      "::warning::The Panoptes desk returned a license policy with an unusable deny list entry. The license gate can't judge by it.\n",
    ]);
  });
});
