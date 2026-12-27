import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  BUILT_IN_LICENSE_POLICY,
  DEFAULT_LICENSE_ACTIONS_BY_CONTEXT,
  type LicenseComponentInput,
  type LicenseIgnoreRuleInput,
  type LicensePolicyInput,
  classifySpdxExpression,
  evaluateLicensePolicy,
  extractSbomLicenseComponents,
  licenseLeaves,
  licenseListEntryProblem,
  licensesMentioned,
  matchLicenseGlob,
  parseSpdxExpression,
  readSbomLicenses,
  spdxExpressionRequiresCopyleft,
} from './licenses.js';

describe('SPDX recursive-descent AST parser and 6-tier classifier', () => {
  it('parses nested boolean precedence (WITH > AND > OR) accurately', () => {
    // (MIT AND GPL-3.0-only) OR Apache-2.0 -> Apache-2.0 branch is permissive.
    expect(classifySpdxExpression('(MIT AND GPL-3.0-only) OR Apache-2.0').tier).toBe('permissive');
    // MIT AND (GPL-3.0-only OR BSD-3-Clause) -> BSD-3-Clause branch is permissive.
    expect(classifySpdxExpression('MIT AND (GPL-3.0-only OR BSD-3-Clause)').tier).toBe(
      'permissive'
    );
    // (MIT OR BSD-3-Clause) AND AGPL-3.0-only -> strictest AND branch is network_copyleft.
    expect(classifySpdxExpression('(MIT OR BSD-3-Clause) AND AGPL-3.0-only').tier).toBe(
      'network_copyleft'
    );
    // GPL-2.0-only WITH Classpath-exception-2.0 downgrades to weak_copyleft.
    expect(classifySpdxExpression('GPL-2.0-only WITH Classpath-exception-2.0').tier).toBe(
      'weak_copyleft'
    );
    // Prohibited source-available licenses.
    expect(classifySpdxExpression('SSPL-1.0').tier).toBe('prohibited');
    expect(classifySpdxExpression('Elastic-2.0').tier).toBe('prohibited');
    expect(classifySpdxExpression('BUSL-1.1').tier).toBe('prohibited');
    // Unknown / missing / malformed expressions fail closed to unknown.
    for (const raw of [
      '',
      'NOASSERTION',
      'NONE',
      'SEE LICENSE IN LICENSE.md',
      '((MIT',
      'MIT AND',
    ]) {
      expect(classifySpdxExpression(raw).tier, raw).toBe('unknown');
    }
  });

  it('never crashes or hangs on arbitrary fuzzed expressions', async () => {
    await fc.assert(
      fc.property(fc.string({ maxLength: 200 }), (expr) => {
        const ast = parseSpdxExpression(expr);
        const cls = classifySpdxExpression(expr);
        expect(cls.tier).toBeTruthy();
        if (ast !== null) {
          expect(cls.parsed).toBe(licenseLeaves(ast).every((leaf) => leaf.kind === 'id'));
        }
      }),
      { numRuns: 300 }
    );
  });
});

describe('distribution-aware license policy evaluation and ignore rules', () => {
  const sampleComponents = [
    {
      name: 'express',
      version: '5.0.0',
      ecosystem: 'npm',
      license: 'MIT',
      path: 'package-lock.json',
    },
    {
      name: 'mysqlclient',
      version: '2.2.0',
      ecosystem: 'pypi',
      license: 'GPL-2.0-only',
      path: 'requirements.txt',
    },
    {
      name: 'loki-agent',
      version: '3.1.0',
      ecosystem: 'golang',
      license: 'AGPL-3.0-only',
      path: 'go.mod',
    },
    {
      name: 'search-client',
      version: '1.0.0',
      ecosystem: 'npm',
      license: 'Elastic-2.0',
      path: 'package-lock.json',
    },
    {
      name: 'nix-pkg',
      version: '1.2.3',
      ecosystem: 'nix',
      license: 'AGPL-3.0-only',
      path: '/nixpkgs/pkgs/tool',
    },
  ];

  it('allows strong copyleft for SaaS internal deployments but denies it for distributed software', () => {
    const saas = evaluateLicensePolicy(sampleComponents, {
      distribution_context: 'saas_internal',
      tier_actions: {},
      allow_licenses: [],
      deny_licenses: [],
    });
    expect(saas.components.find((c) => c.name === 'mysqlclient')?.action).toBe('allow');
    expect(saas.components.find((c) => c.name === 'loki-agent')?.action).toBe('deny');
    expect(saas.components.find((c) => c.name === 'search-client')?.action).toBe('deny');
    expect(saas.passed).toBe(false);

    const distributed = evaluateLicensePolicy(sampleComponents, {
      distribution_context: 'distributed_customer',
      tier_actions: {},
      allow_licenses: [],
      deny_licenses: [],
    });
    expect(distributed.components.find((c) => c.name === 'mysqlclient')?.action).toBe('deny');
  });

  it('applies scoped ignore rules, honors expiry/revocation, and reports zero-match active rules', () => {
    const now = new Date('2026-12-20T00:00:00.000Z');
    const result = evaluateLicensePolicy(
      sampleComponents,
      {
        distribution_context: 'saas_internal',
        tier_actions: {},
        allow_licenses: [],
        deny_licenses: [],
      },
      [
        {
          id: 'rule-nix',
          repo_pattern: 'demo/*',
          package_pattern: null,
          ecosystem: 'nix',
          license_pattern: 'AGPL-*',
          path_pattern: '*/nixpkgs/pkgs/*',
          target_stage: 'code',
          expires_at: new Date('2027-06-01T00:00:00.000Z'),
          revoked_at: null,
        },
        {
          id: 'rule-expired',
          repo_pattern: null,
          package_pattern: 'search-client',
          ecosystem: null,
          license_pattern: null,
          path_pattern: null,
          target_stage: 'all',
          expires_at: new Date('2026-12-01T00:00:00.000Z'),
          revoked_at: null,
        },
        {
          id: 'rule-unmatched',
          repo_pattern: 'demo/*',
          package_pattern: 'nonexistent-pkg',
          ecosystem: null,
          license_pattern: null,
          path_pattern: null,
          target_stage: 'all',
          expires_at: null,
          revoked_at: null,
        },
      ],
      { repo: 'demo/api-service', now }
    );

    expect(result.components.find((c) => c.name === 'nix-pkg')?.action).toBe('ignored');
    expect(result.components.find((c) => c.name === 'search-client')?.action).toBe('deny');
    expect(result.matched_ignore_rule_ids).toEqual(['rule-nix']);
    expect(result.unmatched_active_ignore_rule_ids).toEqual(['rule-unmatched']);
    expect(matchLicenseGlob('*/nixpkgs/pkgs/*', '/var/nixpkgs/pkgs/foo')).toBe(true);
  });

  it('extracts components from both CycloneDX and SPDX JSON SBOMs', () => {
    const cdx = extractSbomLicenseComponents({
      bomFormat: 'CycloneDX',
      components: [
        {
          name: 'openssl',
          version: '3.2.1',
          purl: 'pkg:deb/debian/openssl@3.2.1',
          licenses: [{ license: { id: 'Apache-2.0' } }],
        },
      ],
    });
    expect(cdx).toEqual([
      {
        name: 'openssl',
        version: '3.2.1',
        ecosystem: 'deb',
        license: 'Apache-2.0',
        path: 'pkg:deb/debian/openssl@3.2.1',
        stage: 'code',
      },
    ]);

    const spdx = extractSbomLicenseComponents({
      spdxVersion: 'SPDX-2.3',
      packages: [
        {
          name: 'zlib',
          versionInfo: '1.3.1',
          licenseConcluded: 'NOASSERTION',
          licenseDeclared: 'Zlib',
        },
      ],
    });
    expect(spdx[0]).toMatchObject({ name: 'zlib', version: '1.3.1', license: 'Zlib' });
  });

  it('closes license bypasses: Commons-Clause WITH exception, parenthesized CycloneDX AND, AST copyleft, and non-empty globs', () => {
    expect(classifySpdxExpression('Apache-2.0 WITH Commons-Clause').tier).toBe('prohibited');
    expect(classifySpdxExpression('MIT WITH Commons-Clause').tier).toBe('prohibited');

    const cdxCompound = extractSbomLicenseComponents({
      bomFormat: 'CycloneDX',
      components: [
        {
          name: 'dual-copyleft',
          version: '1.0.0',
          licenses: [{ expression: 'GPL-3.0-only' }, { expression: 'AGPL-3.0-only OR MIT' }],
        },
      ],
    });
    expect(cdxCompound[0]?.license).toBe('(GPL-3.0-only) AND (AGPL-3.0-only OR MIT)');
    expect(classifySpdxExpression(cdxCompound[0]?.license).tier).toBe('strong_copyleft');

    expect(spdxExpressionRequiresCopyleft('GPL-3.0-only AND LicenseRef-custom')).toBe(true);
    expect(spdxExpressionRequiresCopyleft('AGPL-3.0-only AND Elastic-2.0')).toBe(true);
    expect(spdxExpressionRequiresCopyleft('Apache-2.0 WITH Commons-Clause')).toBe(true);
    expect(spdxExpressionRequiresCopyleft('MIT OR GPL-3.0-only')).toBe(false);

    expect(matchLicenseGlob('', 'anything')).toBe(false);
    expect(matchLicenseGlob('   ', 'anything')).toBe(false);
    expect(matchLicenseGlob('*', 'anything')).toBe(true);
  });
});

// The scanner's check before the policy engine existed (v1.4.0, supply/judge.ts), kept to compare
// with: a license it flagged must not come back permissive, or as one nobody recognises.
function flaggedBefore(licence: string): boolean {
  const COPYLEFT = /^(A?GPL|LGPL|SSPL|EUPL|OSL|CPAL|MPL|EPL|CDDL)-/i;
  const byId = licence
    .replace(/[()]/g, ' ')
    .split(/\s+OR\s+/i)
    .every((alternative) =>
      alternative.split(/\s+(?:AND|WITH)\s+/i).some((id) => COPYLEFT.test(id.trim()))
    );
  if (byId) return true;
  if (/\bOR\b/.test(licence)) return false;
  return /General Public Licen[cs]e|\bA?GPLv?\d|Affero|Mozilla Public Licen[cs]e|Eclipse Public Licen[cs]e|European Union Public Licen[cs]e/i.test(
    licence
  );
}

const CORPUS: Record<string, readonly string[]> = {
  permissive: [
    'MIT',
    'MIT License',
    'The MIT License',
    'The Unlicense',
    'Zlib License',
    'BSD-3-Clause License',
    'Expat',
    'MIT-CMU',
    'MIT/X11',
    'MIT/Apache-2.0',
    'MIT OR Apache-2.0',
    'MIT + file LICENSE',
    'BSD',
    'BSD License',
    'New BSD License',
    'BSD-3-Clause-Clear',
    'Apache 2.0',
    'Apache-2',
    'Apache License, Version 2.0',
    'Apache Software License',
    'Apache-2.0+',
    'Apache-2.0 WITH LLVM-exception',
    'ISC License (ISCL)',
    'Python Software Foundation License',
    'Fair',
    'BSL-1.0',
    'CeCILL-B Free Software License Agreement (CECILL-B)',
    'https://opensource.org/licenses/MIT',
    'https://opensource.org/licenses/mit-license.php',
    'https://www.apache.org/licenses/LICENSE-2.0.txt',
    '(MIT OR GPL-3.0-only)',
  ],
  weak_copyleft: [
    'LGPL-3',
    'LGPLv3',
    'LGPLv2+',
    'LGPL-2.1+',
    'GNU Lesser General Public License v2 or later (LGPLv2+)',
    'GNU Library or Lesser General Public License (LGPL)',
    'GNU Lesser GPL v3',
    'LGPLv3-with-static-linking',
    'MPL-1.0',
    'MPL 2.0',
    'MPL-2.0+',
    'Mozilla Public License 2.0 (MPL 2.0)',
    'Eclipse Public License - v 2.0',
    'CDDL-1.0',
    'GPL-2.0-with-classpath-exception',
    'GPL-2.0-only WITH Classpath-exception-2.0',
  ],
  strong_copyleft: [
    'GPL',
    'GPL-2',
    'GPL-3',
    'GPLv2',
    'GPLv3',
    'GPLv3+',
    'GPLv3 or later',
    'GPL v3',
    'GPL (>= 2)',
    'GNU GPL',
    'GNU General Public License v3 (GPLv3)',
    'GPL-3.0/MIT',
    'MIT, GPL-3.0',
    'MIT or GPLv2',
    'GPL-3.0-only AND MIT License',
    'GPL-2.0-only WITH Universal-FOSS-exception-1.0',
    'EUPL-1.0',
    'EUPL-1.2+',
    'OSL-1.1',
    'LicenseRef-GPLv3',
    'LicenseRef-GPL-3.0-LGPL-3.0',
    'GPLv3, LGPLv3',
    'GPLv2+, LGPLv2+',
    'LGPLv3, GPLv3',
    'GPL LGPL',
    'GPL-3.0:LGPL-3.0',
    'GPL-3.0 + LGPL-3.0',
    'LGPL-2.1 (GPL-2.1)',
    'GNU General Public License, Lesser General Public License',
    'GNU General Public License v3 (GPLv3), GNU Lesser General Public License v3 (LGPLv3)',
    'GPLv3-with-linking-exception',
    'GPLv2-with-foss-exception',
    'GPL3-custom',
    'https://www.gnu.org/licenses/gpl-3.0.html',
  ],
  network_copyleft: [
    'AGPL-3',
    'AGPLv3',
    'AGPLv3+',
    'AGPLv3 or later',
    'GNU Affero General Public License v3',
    'RPSL-1.0',
    'SEE LICENSE IN AGPL.txt',
    'GPLv3, AGPLv3',
    'AGPLv3-or-commercial',
    'AGPLv3-Commercial',
    'AGPLv3_or_commercial',
    'AfferoGPL',
    'GNU-Affero',
  ],
  prohibited: [
    'SSPL',
    'SSPL-1.0 AND MIT License',
    'BSL-1.1',
    'Business Source License 1.1',
    'Elastic License 2.0',
    'ELv2',
    'CC-BY-NC-2.5',
    'MIT + Commons Clause',
    'MIT License with Commons Clause',
    'LicenseRef-Commons-Clause',
    'PolyForm-Shield-1.0.0',
    'UNLICENSED',
    'Other/Proprietary License',
  ],
  unknown: [
    'LicenseRef-MIT',
    'LicenseRef-foo',
    'Some License',
    'MIT License, see LICENSE',
    'Apache-2.0 WITH Extra-Restriction',
    'non-standard',
    'MIT OR',
    'MIT AND ',
    '(MIT',
  ],
};

const component = (license: string | null, name = 'pkg'): LicenseComponentInput => ({
  name,
  version: '1.0.0',
  ecosystem: 'npm',
  license,
});
const policyOf = (extra: Partial<LicensePolicyInput> = {}): LicensePolicyInput => ({
  ...BUILT_IN_LICENSE_POLICY,
  ...extra,
});
const ruleOf = (id: string, extra: Partial<LicenseIgnoreRuleInput>): LicenseIgnoreRuleInput => ({
  id,
  repo_pattern: null,
  package_pattern: null,
  ecosystem: null,
  license_pattern: null,
  path_pattern: null,
  target_stage: 'all',
  expires_at: null,
  revoked_at: null,
  ...extra,
});
const actionOf = (license: string | null, policy: LicensePolicyInput): string =>
  evaluateLicensePolicy([component(license)], policy).components[0]!.action;

describe('license names', () => {
  it.each(Object.entries(CORPUS).flatMap(([tier, names]) => names.map((name) => [name, tier])))(
    'reads %s as %s',
    (name, tier) => {
      expect(classifySpdxExpression(name).tier).toBe(tier);
    }
  );

  it('never calls permissive or unknown a license the old scanner check flagged', async () => {
    const silent = ['permissive', 'unknown'];
    const judged = (name: string) =>
      evaluateLicensePolicy([component(name)], policyOf()).components[0]!.tier;
    for (const name of Object.values(CORPUS).flat()) {
      if (flaggedBefore(name)) expect(silent, name).not.toContain(judged(name));
    }
    const names = fc.constantFrom(
      ...Object.values(CORPUS).flat(),
      'GPL-9.0-only',
      'MPL-3.0',
      'the',
      'or later',
      'dual',
      '(',
      ')'
    );
    const joints = fc.constantFrom(' AND ', ' OR ', ' or ', ' and ', '/', ', ', ' ', ' WITH ', '');
    await fc.assert(
      fc.property(fc.array(fc.tuple(names, joints), { minLength: 1, maxLength: 5 }), (parts) => {
        const name = parts.flat().slice(0, -1).join('');
        fc.pre(flaggedBefore(name));
        expect(silent, name).not.toContain(judged(name));
      }),
      { numRuns: 20_000 }
    );
  });

  it.each([
    ['GPL-3.0 with SSPL-1.0', 'prohibited'],
    ['MPL-2.0-with-Commons-Clause', 'prohibited'],
    ['LGPL-3.0-Elastic-2.0', 'prohibited'],
    ['LGPL-3.0-CC-BY-NC-4.0', 'prohibited'],
    ['GPL-3.0-FSL-1.1', 'prohibited'],
    ['LGPL-3.0-JSON', 'prohibited'],
    ['LGPL-3.0-AGPL-3.0', 'network_copyleft'],
    ['LGPL-3.0-and-AGPL-3.0', 'network_copyleft'],
    ['LicenseRef-LGPL-3.0-AGPL-3.0', 'network_copyleft'],
    ['LGPL-3.0-GPL-3.0', 'strong_copyleft'],
    ['LGPL-3.0_GPL-3.0', 'strong_copyleft'],
    ['LGPL-3.0+GPL-3.0', 'strong_copyleft'],
    ['LicenseRef-LGPL-3.0-GPL-3.0', 'strong_copyleft'],
    ['LicenseRef-GPL-3.0-LGPL-3.0', 'strong_copyleft'],
    ['LGPL WITH GPL-3.0', 'strong_copyleft'],
    ['LGPL-3.0-only WITH GPL-3.0-linking-exception', 'weak_copyleft'],
    ['Apache-2.0 WITH LLVM-exception', 'permissive'],
  ])('reads %s as the strictest license it names', (name, tier) => {
    expect(classifySpdxExpression(name).tier).toBe(tier);
    if (['prohibited', 'network_copyleft'].includes(tier)) {
      const internal = policyOf({
        distribution_context: 'saas_internal',
        tier_actions: DEFAULT_LICENSE_ACTIONS_BY_CONTEXT.saas_internal,
      });
      expect(actionOf(name, internal)).not.toBe('allow');
    }
  });

  it('does not let a glob for one license waive a stricter one in the same name', () => {
    const waive = [ruleOf('gpl', { license_pattern: 'GPL-*' })];
    const actionWith = (name: string) =>
      evaluateLicensePolicy([component(name)], policyOf(), waive).components[0]!.action;
    expect(actionWith('GPL-3.0-SSPL-1.0')).toBe('deny');
    expect(actionWith('GPL-3.0-only')).toBe('ignored');
  });

  it('never calls text permissive because it is too long or too deep to read', () => {
    expect(classifySpdxExpression('MIT AND '.repeat(3_000) + 'MIT').tier).toBe('unknown');
    expect(classifySpdxExpression(`${'('.repeat(200)}MIT${')'.repeat(200)}`).tier).toBe('unknown');
    expect(classifySpdxExpression(`${'x '.repeat(20_000)} GNU Affero`).tier).toBe(
      'network_copyleft'
    );
  });

  it('reads hostile text in linear time', () => {
    const started = performance.now();
    for (const text of [
      ' '.repeat(60_000),
      'GNU '.repeat(60_000),
      '('.repeat(60_000),
      'a/'.repeat(8_000),
      'lesser or '.repeat(6_000),
      'lesser general '.repeat(4_000),
      `a${'-'.repeat(60_000)}x`,
      `a${'-'.repeat(60_000)}`,
      'GPL 1 '.repeat(10_000),
    ]) {
      classifySpdxExpression(text);
      classifySpdxExpression(`MIT${text}OR GPL-3.0-only`);
      licensesMentioned(text);
      evaluateLicensePolicy(
        [component(`LicenseRef-${text}`)],
        policyOf({ allow_licenses: [`MIT${'\t'.repeat(60_000)}${text}`] })
      );
    }
    expect(performance.now() - started).toBeLessThan(2_000);
  });
});

describe('license policy decisions', () => {
  it('judges a list of licenses by its strictest entry, however the others are written', () => {
    const [mixed, long] = extractSbomLicenseComponents({
      bomFormat: 'CycloneDX',
      components: [
        {
          name: 'mixed',
          version: '1',
          licenses: [{ license: { id: 'GPL-3.0-only' } }, { license: { name: 'MIT License' } }],
        },
        {
          name: 'long',
          version: '1',
          licenses: [
            ...Array.from({ length: 40 }, (_, i) => ({
              license: { name: `HSIEH-NOTICE-${String(i)}` },
            })),
            { license: { id: 'GPL-3.0-only' } },
          ],
        },
      ],
    });
    for (const found of [mixed!, long!]) {
      const row = evaluateLicensePolicy([found], policyOf()).components[0]!;
      expect(row).toMatchObject({
        action: 'deny',
        tier: 'strong_copyleft',
        deciding_license: 'GPL-3.0-only',
      });
    }
  });

  it('matches an allow entry on the id and its exception, under any name of the license', () => {
    const allow = policyOf({ allow_licenses: ['Apache-2.0', 'MIT', 'GPLv3'] });
    expect(actionOf('Apache-2.0 WITH Commons-Clause', allow)).toBe('deny');
    expect(actionOf('MIT WITH Commons-Clause', allow)).toBe('deny');
    expect(actionOf('GPL-3.0-only', allow)).toBe('allow');
    expect(actionOf('GNU General Public License v3 (GPLv3)', allow)).toBe('allow');
    expect(actionOf('GPL-3.0-or-later', allow)).toBe('deny');
    expect(
      actionOf(
        'GPL-2.0-only WITH Classpath-exception-2.0',
        policyOf({ allow_licenses: ['GPL-2.0-only WITH Classpath-exception-2.0'] })
      )
    ).toBe('allow');
  });

  it.each([
    ['AGPL-3.0-only', ['AGPL-3.0', 'AGPLv3', 'AGPL-3.0-or-later', 'AGPL-3.0+', 'AGPL']],
    ['GPL-3.0-only', ['GPL-3.0', 'GPL-3.0+', 'GPLv3+', 'GPL-3.0-only WITH GCC-exception-3.1']],
    ['GPLv2', ['GPL-2.0-only', 'GPL-2', 'LicenseRef-GPL-2']],
    ['GPL-*', ['GPL-2.0-only', 'GPLv3', 'GNU GPL']],
    ['Commons Clause', ['Apache-2.0 WITH Commons-Clause', 'MIT + Commons Clause']],
    ['Some Vendor License', ['Some Vendor License']],
    ['MIT', ['MIT License', 'Expat', 'MIT AND BSD-3-Clause']],
    [
      'GPL-3.0-only',
      [
        'GPLv3, LGPLv3',
        'LGPLv3, GPLv3',
        'AGPLv3, GPLv3',
        'Licensed under the GPLv3',
        'GNU GPL v3 - see COPYING',
        'GPLv3 license with additional terms',
        'BSD or GPLv3',
        'Dual licensed: GPLv3 or commercial',
        'released under GPL',
        'GNU General Public License, either version 2 or version 3',
        'GPL-3.0-linking-exception',
        'GPLv3-with-linking-exception',
        'LicenseRef-GPLv3-custom',
        'MIT WITH GPLv3',
      ],
    ],
    ['GPL-*', ['released under GPL', 'Licensed under the GPLv2 or later']],
    [
      'Apache-2.0',
      ['Licensed under the Apache License, Version 2.0 or BSD', 'Apache 2.0 + notice'],
    ],
    ['QPL-1.0', ['MIT and QPL-1.0 for the toolkit']],
    ['Business Source License 1.1', ['Business Source License 1.1, converts in 4 years']],
  ])('denies %s in every form it is written in', (entry, forms) => {
    const permitted = Object.fromEntries(
      Object.keys(DEFAULT_LICENSE_ACTIONS_BY_CONTEXT.saas_internal).map((tier) => [tier, 'allow'])
    ) as LicensePolicyInput['tier_actions'];
    const deny = policyOf({ tier_actions: permitted, deny_licenses: [entry] });
    for (const form of forms) expect(actionOf(form, deny), form).toBe('deny');
    expect(actionOf('MIT-0', deny)).toBe('allow');
    expect(actionOf('LGPL-3.0-only', deny)).toBe('allow');
  });

  it('does not deny a text for another license than the one it names', () => {
    const denied = policyOf({
      distribution_context: 'saas_internal',
      deny_licenses: ['GPL-3.0-only', 'MPL-2.0'],
    });
    for (const text of [
      'Licensed under the GPL version 2 only',
      'GNU Lesser General Public License v3 - see COPYING',
      'Mozilla Public License 1.1 with changes',
      'LGPLv3-with-static-linking',
    ]) {
      expect(actionOf(text, denied), text).toBe('allow');
    }
    expect(actionOf('GNU Affero General Public License v3 text', denied)).toBe('deny');
    expect(actionOf('Some License', denied)).toBe('warn');
  });

  it('refuses list entries that could never match', () => {
    expect(licenseListEntryProblem('MIT OR GPL-3.0-only', 'deny')).not.toBeNull();
    expect(licenseListEntryProblem('GPL-*', 'allow')).not.toBeNull();
    expect(licenseListEntryProblem('*', 'deny')).not.toBeNull();
    expect(licenseListEntryProblem('NOASSERTION', 'deny')).not.toBeNull();
    for (const entry of ['Licence Libre du Qu\u00e9bec', 'GPL-3.0-only\n', '\u201cGPL\u201d']) {
      expect(licenseListEntryProblem(entry, 'deny'), entry).toContain('printable ASCII');
      expect(licenseListEntryProblem(entry, 'allow'), entry).toContain('printable ASCII');
    }
    expect(licenseListEntryProblem('Licence Libre du Qu?bec', 'deny')).toBeNull();
    for (const entry of ['GPL-*', 'GPLv3', 'LicenseRef-acme', 'Some Vendor License']) {
      expect(licenseListEntryProblem(entry, 'deny'), entry).toBeNull();
    }
  });

  it('waives only the license a rule names', () => {
    const rules = [ruleOf('gpl', { license_pattern: 'GPL-*' })];
    const both = evaluateLicensePolicy([component('GPL-2.0-only AND SSPL-1.0')], policyOf(), rules);
    expect(both.components[0]).toMatchObject({ action: 'deny', deciding_license: 'SSPL-1.0' });
    const one = evaluateLicensePolicy([component('GPL-2.0-only AND MIT')], policyOf(), rules);
    expect(one.components[0]).toMatchObject({ action: 'ignored', matched_ignore_rule_id: 'gpl' });
    const missing = evaluateLicensePolicy([component(null), component('MIT')], policyOf(), [
      ruleOf('missing', { license_pattern: 'UNKNOWN' }),
    ]);
    expect(missing.counts).toEqual({ allow: 1, warn: 0, deny: 0, ignored: 1 });
  });

  it('counts every rule that matches, and leaves out rules for other repositories', () => {
    const result = evaluateLicensePolicy(
      [component('SSPL-1.0', 'search')],
      policyOf(),
      [
        ruleOf('by-name', { package_pattern: 'search' }),
        ruleOf('by-license', { license_pattern: 'SSPL-*' }),
        ruleOf('elsewhere', { repo_pattern: 'demo/other', package_pattern: 'search' }),
        ruleOf('runtime', { target_stage: 'runtime', package_pattern: 'search' }),
        ruleOf('unused', { package_pattern: 'gone' }),
      ],
      { repo: 'demo/api-service' }
    );
    expect(result.matched_ignore_rule_ids).toEqual(['by-name', 'by-license']);
    expect(result.unmatched_active_ignore_rule_ids).toEqual(['unused']);
  });

  it('matches a path rule only when every copy of the package is under the path', () => {
    const rules = [ruleOf('tools', { path_pattern: '/opt/tools/*' })];
    const at = (...paths: string[]) => ({ ...component('AGPL-3.0-only'), paths });
    const result = evaluateLicensePolicy(
      [at('/opt/tools/k6'), at('/opt/tools/k6', '/app/k6')],
      policyOf(),
      rules
    );
    expect(result.components.map((row) => row.action)).toEqual(['ignored', 'deny']);
  });

  it('lets the organization leave its own packages unlicensed, and nothing more', () => {
    const own = policyOf({ first_party_packages: ['@northwind/*'] });
    const result = evaluateLicensePolicy(
      [
        component('UNLICENSED', '@northwind/ledger'),
        component(null, '@northwind/core'),
        component('AGPL-3.0-only', '@northwind/fork'),
        component('UNLICENSED', 'someone-else'),
      ],
      own
    );
    expect(result.components.map((row) => row.action)).toEqual(['allow', 'allow', 'deny', 'deny']);
  });

  it('asks for a review of an unknown license in every context', () => {
    for (const actions of Object.values(DEFAULT_LICENSE_ACTIONS_BY_CONTEXT)) {
      expect(actions.unknown).toBe('warn');
    }
    expect(DEFAULT_LICENSE_ACTIONS_BY_CONTEXT.saas_internal.network_copyleft).toBe('deny');
  });

  it('does not pass an evaluation of nothing, of no license data, or of part of a list', () => {
    expect(evaluateLicensePolicy([], policyOf())).toMatchObject({
      status: 'not_run',
      passed: false,
    });
    expect(evaluateLicensePolicy([component(null), component('')], policyOf())).toMatchObject({
      status: 'not_run',
      passed: false,
      without_license: 2,
    });
    expect(
      evaluateLicensePolicy([component('MIT')], policyOf(), [], { incomplete: true })
    ).toMatchObject({ status: 'incomplete', passed: false });
    expect(evaluateLicensePolicy([component('MIT'), component(null)], policyOf())).toMatchObject({
      status: 'evaluated',
      gap: null,
      passed: true,
      without_license: 1,
    });
  });

  it('does not pass when a whole ecosystem, or most of the list, had no license to read', () => {
    const of = (ecosystem: string, license: string | null, count: number) =>
      Array.from({ length: count }, (_, i) => ({
        ...component(license, `${ecosystem}-${String(i)}`),
        ecosystem,
      }));
    const npm = of('npm', 'MIT', 500);
    expect(evaluateLicensePolicy([...npm, ...of('Packagist', 'UNKNOWN', 1)], policyOf())).toEqual(
      expect.objectContaining({
        status: 'incomplete',
        gap: 'ecosystem_without_licenses',
        ecosystems_without_licenses: ['composer'],
        passed: false,
      })
    );
    expect(evaluateLicensePolicy([...npm, ...of('npm', null, 501)], policyOf())).toMatchObject({
      status: 'incomplete',
      gap: 'mostly_without_license',
      passed: false,
    });
    // A denied license still shows, and a decision about a package stands in for its license.
    expect(
      evaluateLicensePolicy(
        [...of('npm', 'AGPL-3.0-only', 1), ...of('composer', null, 1)],
        policyOf()
      )
    ).toMatchObject({ status: 'incomplete', counts: { deny: 1 } });
    expect(
      evaluateLicensePolicy([...npm, ...of('composer', null, 900)], policyOf(), [
        ruleOf('by-hand', { ecosystem: 'composer' }),
      ])
    ).toMatchObject({ status: 'evaluated', passed: true, counts: { ignored: 900 } });
  });
});

describe('license facts in SBOM documents', () => {
  it('reads what an SPDX document says its LicenseRefs are, and never as a permission', () => {
    const judge = (
      info: object,
      license = 'LicenseRef-1',
      extra: Partial<LicensePolicyInput> = {}
    ) =>
      evaluateLicensePolicy(
        readSbomLicenses({
          spdxVersion: 'SPDX-2.3',
          packages: [{ name: 'lib', versionInfo: '1', licenseDeclared: license }],
          hasExtractedLicensingInfos: [{ licenseId: 'LicenseRef-1', ...info }, { licenseId: 7 }],
        }).components,
        policyOf(extra)
      ).components[0]!;
    const gplText = `GNU GENERAL PUBLIC LICENSE\n   Version 3, 29 June 2007\n${'x '.repeat(9_000)}`;
    for (const info of [
      { name: 'GNU General Public License v3' },
      { name: 'NOASSERTION', extractedText: gplText },
      { extractedText: 'released under GPLv3' },
    ]) {
      expect(judge(info)).toMatchObject({ action: 'deny', tier: 'strong_copyleft' });
      expect(judge(info, 'MIT AND LicenseRef-1')).toMatchObject({
        action: 'deny',
        deciding_license: 'LicenseRef-1',
      });
      const listed = { distribution_context: 'saas_internal', deny_licenses: ['GPL-3.0-only'] };
      expect(judge(info, 'LicenseRef-1', listed as Partial<LicensePolicyInput>).action).toBe(
        'deny'
      );
    }
    for (const info of [
      { name: 'MIT License', extractedText: 'Permission is hereby granted, free of charge' },
      // The terms of a license mention others; only its title says which one it is.
      { extractedText: `Example License\n${'y '.repeat(200)} compatible with the GPL` },
      {},
    ]) {
      expect(judge(info)).toMatchObject({ action: 'warn', tier: 'unknown' });
    }
  });

  it('reads groups, nested components and file locations from CycloneDX', () => {
    const read = readSbomLicenses({
      bomFormat: 'CycloneDX',
      components: [
        { type: 'operating-system', name: 'debian', version: '12' },
        {
          type: 'application',
          name: 'package-lock.json',
          properties: [{ name: 'aquasecurity:trivy:Class', value: 'lang-pkgs' }],
        },
        {
          group: '@angular',
          name: 'core',
          version: '1',
          purl: 'pkg:npm/%40angular/core@1',
          licenses: [{ license: { id: 'MIT' } }],
          properties: [
            { name: 'syft:location:0:path', value: '/app/a' },
            { name: 'syft:location:1:path', value: '/app/b' },
          ],
          components: [
            {
              group: 'org.example',
              name: 'inner',
              version: '2',
              purl: 'pkg:maven/org.example/inner@2',
              licenses: [{ license: { url: 'https://www.gnu.org/licenses/gpl-3.0.html' } }],
              evidence: { occurrences: [{ location: '/app/a/inner.jar' }] },
            },
          ],
        },
      ],
    });
    expect(read).toMatchObject({ format: 'cyclonedx', entries: 3, not_packages: 2 });
    expect(read.components).toEqual([
      {
        name: '@angular/core',
        version: '1',
        ecosystem: 'npm',
        license: 'MIT',
        path: '/app/a',
        paths: ['/app/a', '/app/b'],
        stage: 'code',
      },
      {
        name: 'org.example:inner',
        version: '2',
        ecosystem: 'maven',
        license: 'https://www.gnu.org/licenses/gpl-3.0.html',
        path: '/app/a/inner.jar',
        stage: 'code',
      },
    ]);
    expect(evaluateLicensePolicy(read.components, policyOf()).counts.deny).toBe(1);
  });

  it('reads the package URL and location Syft writes in SPDX', () => {
    const read = readSbomLicenses(
      {
        spdxVersion: 'SPDX-2.3',
        packages: [
          {
            name: 'demo-image',
            primaryPackagePurpose: 'CONTAINER',
            licenseConcluded: 'NOASSERTION',
            licenseDeclared: 'NOASSERTION',
          },
          {
            name: 'bash',
            versionInfo: '5.2',
            downloadLocation: 'NOASSERTION',
            sourceInfo:
              'acquired package info from DPKG DB: /var/lib/dpkg/status, /usr/share/doc/bash',
            licenseConcluded: 'NOASSERTION',
            licenseDeclared: 'GPL-3.0-or-later AND LicenseRef-GPL-3',
            externalRefs: [{ referenceType: 'purl', referenceLocator: 'pkg:deb/debian/bash@5.2' }],
          },
        ],
      },
      'runtime'
    );
    expect(read).toMatchObject({ format: 'spdx_2', entries: 2, not_packages: 1 });
    expect(read.components).toEqual([
      {
        name: 'bash',
        version: '5.2',
        ecosystem: 'deb',
        license: 'GPL-3.0-or-later AND LicenseRef-GPL-3',
        path: '/var/lib/dpkg/status',
        paths: ['/var/lib/dpkg/status', '/usr/share/doc/bash'],
        stage: 'runtime',
      },
    ]);
    const ignored = evaluateLicensePolicy(read.components, policyOf(), [
      ruleOf('deb', { ecosystem: 'Debian:12', package_pattern: 'bash' }),
    ]);
    expect(ignored.components[0]?.action).toBe('ignored');
  });

  it('calls a document it cannot read unsupported', () => {
    for (const document of [
      null,
      {},
      'text',
      [],
      { '@context': 'https://spdx.org/rdf/3.0.1/spdx-context.jsonld', '@graph': [] },
    ]) {
      expect(readSbomLicenses(document)).toMatchObject({ format: 'unsupported', entries: 0 });
    }
    expect(readSbomLicenses({ bomFormat: 'CycloneDX' })).toMatchObject({ format: 'cyclonedx' });
  });
});
