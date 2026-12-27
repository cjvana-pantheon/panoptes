// The CI license gate's evaluation of an OSV-Scanner report, with the policy the desk hands over.

import { describe, expect, it } from 'vitest';
import { LICENSE_GATE_MAX_WARNINGS, licenseGateReport } from './license-gate.js';

const NOW = new Date('2026-12-20T00:00:00.000Z');
const pkg = (name: string, licenses?: string[], extra: object = {}) => ({
  package: { name, version: '1.0.0', ecosystem: 'npm' },
  ...(licenses === undefined ? {} : { licenses }),
  ...extra,
});
const report = (packages: object[], extra: object = {}) => ({
  results: [{ source: { path: '/work/apps/web/package-lock.json', type: 'lockfile' }, packages }],
  ...extra,
});
const bundle = (policy: object = {}, rules: object[] = []) => ({
  license_policy: {
    source: 'org',
    policy_id: null,
    distribution_context: 'saas_internal',
    tier_actions: {
      permissive: 'allow',
      weak_copyleft: 'allow',
      strong_copyleft: 'allow',
      network_copyleft: 'deny',
      prohibited: 'deny',
      unknown: 'deny',
    },
    allow_licenses: [],
    deny_licenses: [],
    first_party_packages: [],
    ...policy,
  },
  license_ignore_rules: rules,
});
const gate = (input: { report?: unknown; policy?: unknown; repo?: string; workspace?: string }) =>
  licenseGateReport({
    report: input.report,
    policy: input.policy,
    repo: input.repo ?? 'demo/api-service',
    rootDir: '/work',
    ...(input.workspace === undefined ? {} : { workspace: input.workspace }),
    now: NOW,
  });

describe('licenseGateReport', () => {
  it('judges by the built-in policy when the desk handed over none', () => {
    const result = gate({
      report: report([
        pkg('left', ['MIT']),
        pkg('dual', ['MIT', 'GPL-3.0-only']),
        pkg('odd', ['non-standard']),
      ]),
    });
    expect(result).toMatchObject({
      status: 'evaluated',
      reason: null,
      policy_source: 'built_in',
      packages: 3,
      counts: { allow: 1, warn: 1, deny: 1, ignored: 0 },
    });
    expect(result.findings).toEqual([
      {
        action: 'deny',
        tier: 'strong_copyleft',
        license: 'GPL-3.0-only',
        package: 'dual',
        version: '1.0.0',
        ecosystem: 'npm',
        path: 'apps/web/package-lock.json',
      },
      expect.objectContaining({ action: 'warn', package: 'odd', tier: 'unknown' }),
    ]);
  });

  it("applies the desk's policy and its ignore rules", () => {
    const rule = {
      id: '0a4f7f2e-0f5e-4b63-8a3c-2f1b7a9d4e21',
      repo_pattern: null,
      package_pattern: 'load-tester',
      ecosystem: null,
      license_pattern: 'AGPL-*',
      path_pattern: 'apps/web/*',
      target_stage: 'code',
      expires_at: '2027-01-01T00:00:00.000Z',
    };
    const packages = report([
      pkg('gpl-lib', ['GPL-3.0-only']),
      pkg('load-tester', ['AGPL-3.0-only']),
      pkg('odd', ['non-standard']),
    ]);
    expect(gate({ report: packages, policy: bundle({}, [rule]) })).toMatchObject({
      policy_source: 'org',
      distribution_context: 'saas_internal',
      counts: { allow: 1, ignored: 1, deny: 1 },
      findings: [{ package: 'odd' }],
    });
    const ended = { ...rule, expires_at: '2026-12-19T00:00:00.000Z' };
    expect(gate({ report: packages, policy: bundle({}, [ended]) }).counts.deny).toBe(2);
  });

  it('matches a path rule against the path in the repository, and reports the scanned one', () => {
    const waivedBy = (path_pattern: string, workspace?: string) => {
      const rule = {
        id: '0a4f7f2e-0f5e-4b63-8a3c-2f1b7a9d4e21',
        repo_pattern: null,
        package_pattern: null,
        ecosystem: null,
        license_pattern: null,
        path_pattern,
        target_stage: 'all',
        expires_at: '2027-01-01T00:00:00.000Z',
      };
      const result = gate({
        report: report([pkg('copyleft-lib', ['AGPL-3.0-only'])]),
        policy: bundle({}, [rule]),
        ...(workspace === undefined ? {} : { workspace }),
      });
      for (const finding of result.findings)
        expect(finding.path).toBe('apps/web/package-lock.json');
      return result.counts.ignored === 1;
    };
    expect(waivedBy('apps/web/*')).toBe(true);
    expect(waivedBy('apps/web/*', '.')).toBe(true);
    for (const workspace of ['services/api', './services/api/', 'services//api']) {
      expect(waivedBy('services/api/*', workspace), workspace).toBe(true);
      expect(waivedBy('apps/web/*', workspace), workspace).toBe(false);
    }
  });

  it('is incomplete when the source covers one ecosystem and not another, or few packages', () => {
    const php = Array.from({ length: 5 }, (_, i) => ({
      package: { name: `acme/p${String(i)}`, version: '1.0.0', ecosystem: 'Packagist' },
      licenses: ['UNKNOWN'],
    }));
    const npm = Array.from({ length: 10 }, (_, i) => pkg(`p${String(i)}`, ['MIT']));
    expect(gate({ report: report([...npm, ...php]) })).toMatchObject({
      status: 'incomplete',
      reason: 'ecosystem_without_licenses',
      ecosystems_without_licenses: ['composer'],
      without_license: 5,
    });
    expect(
      gate({
        report: report([
          pkg('one', ['MIT']),
          ...npm.map((entry) => ({ ...entry, licenses: undefined })),
        ]),
      })
    ).toMatchObject({ status: 'incomplete', reason: 'mostly_without_license' });
    expect(gate({ report: report([...npm, pkg('private')]) })).toMatchObject({
      status: 'evaluated',
      reason: null,
      without_license: 1,
      counts: { warn: 1 },
    });
  });

  it('leaves out packages only development uses, and says how many', () => {
    const result = gate({
      report: report([
        pkg('left', ['MIT']),
        pkg('linter', ['GPL-3.0-only'], { dependency_groups: ['dev'] }),
        pkg('both', ['GPL-3.0-only'], { dependency_groups: ['dev', 'optional'] }),
        pkg('native', ['GPL-3.0-only'], { dependency_groups: ['optional'] }),
      ]),
    });
    expect(result).toMatchObject({ development_only: 2, counts: { deny: 1 } });
    expect(result.findings.map((finding) => finding.package)).toEqual(['native']);
  });

  it.each([
    ['no report', { report: undefined }, 'no_report'],
    ['another shape', { report: { results: 'none' } }, 'unreadable_report'],
    ['no packages', { report: { results: [] } }, 'no_packages'],
    ['null results', { report: { results: null } }, 'no_packages'],
    [
      'no license on any package',
      { report: report([pkg('left'), pkg('right')]) },
      'no_license_data',
    ],
    ['only UNKNOWN licenses', { report: report([pkg('left', ['UNKNOWN'])]) }, 'no_license_data'],
    [
      'a policy it cannot read',
      { report: report([pkg('left', ['MIT'])]), policy: { license_policy: {} } },
      'invalid_policy',
    ],
    [
      'an unreadable policy file',
      { report: report([pkg('left', ['MIT'])]), policy: null },
      'invalid_policy',
    ],
  ])('did not run with %s', (_name, input, reason) => {
    expect(gate(input)).toMatchObject({ status: 'not_run', reason });
  });

  it('is incomplete when the report leaves packages out', () => {
    expect(gate({ report: report([pkg('left', ['MIT']), { package: {} }]) })).toMatchObject({
      status: 'incomplete',
      reason: 'partial_report',
    });
    // OSV-Scanner without --all-packages lists only vulnerable packages, and counts them all.
    expect(
      gate({
        report: report([pkg('left', ['MIT'])], {
          license_summary: [
            { name: 'MIT', count: 1 },
            { name: 'AGPL-3.0-only', count: 4 },
          ],
        }),
      })
    ).toMatchObject({ status: 'incomplete', reason: 'partial_report' });
  });

  it('lists every denied package and says when the review list was cut', () => {
    const result = gate({
      report: report([
        ...Array.from({ length: LICENSE_GATE_MAX_WARNINGS + 5 }, (_, i) =>
          pkg(`odd-${String(i)}`, ['non-standard'])
        ),
        ...Array.from({ length: 700 }, (_, i) => pkg(`gpl-${String(i)}`, ['GPL-3.0-only'])),
      ]),
    });
    expect(result.findings_truncated).toBe(true);
    expect(result.findings.filter((finding) => finding.action === 'deny')).toHaveLength(700);
    expect(result.findings).toHaveLength(700 + LICENSE_GATE_MAX_WARNINGS);
  });
});
