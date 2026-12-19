// The range matcher against advisories in the shapes OSV publishes: a GHSA with a CVE, a
// malicious-package record with no CVE listing its versions, one affecting every version,
// last_affected and limit events, PyPI and GitHub Actions versions, and ranges the platform
// cannot order.

import { describe, expect, it } from 'vitest';
import {
  type Affected,
  comparable,
  fixedVersions,
  jsrNpmCompatName,
  normalisedName,
  osvTargetFor,
  verdict,
} from './range.js';

const LODASH: Affected[] = [
  {
    ecosystem: 'npm',
    package: 'lodash',
    ranges: [{ type: 'SEMVER', events: [{ introduced: '4.0.0' }, { fixed: '4.17.21' }] }],
    versions: [],
  },
  {
    ecosystem: 'npm',
    package: 'lodash.trim',
    ranges: [{ type: 'SEMVER', events: [{ introduced: '4.0.0' }, { last_affected: '4.5.1' }] }],
    versions: [],
  },
];

const MALICIOUS_LISTED: Affected[] = [
  { ecosystem: 'npm', package: '@hyperion-util/cookies', ranges: [], versions: ['77.77.79'] },
];

const MALICIOUS_ALL: Affected[] = [
  {
    ecosystem: 'crates.io',
    package: 'rustdecimal',
    ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }] }],
    versions: [],
  },
];

describe('verdict', () => {
  it('matches a GHSA range by package and version, never by id', () => {
    expect(verdict(LODASH, 'npm', 'lodash', '4.17.20')).toBe('affected');
    expect(verdict(LODASH, 'npm', 'lodash', '4.0.0')).toBe('affected');
    expect(verdict(LODASH, 'npm', 'lodash', '4.17.21')).toBe('unaffected');
    expect(verdict(LODASH, 'npm', 'lodash', '3.10.1')).toBe('unaffected');
    expect(verdict(LODASH, 'npm', 'lodash-es', '4.17.20')).toBe('unaffected');
    expect(verdict(LODASH, 'cargo', 'lodash', '4.17.20')).toBe('unaffected');
  });

  it('treats last_affected as the highest affected version', () => {
    expect(verdict(LODASH, 'npm', 'lodash.trim', '4.5.1')).toBe('affected');
    expect(verdict(LODASH, 'npm', 'lodash.trim', '4.5.2')).toBe('unaffected');
  });

  it('matches a malicious-package record with no CVE by its listed versions', () => {
    expect(verdict(MALICIOUS_LISTED, 'npm', '@hyperion-util/cookies', '77.77.79')).toBe('affected');
    expect(verdict(MALICIOUS_LISTED, 'npm', '@hyperion-util/cookies', '77.77.78')).toBe(
      'unaffected'
    );
  });

  it('matches every version of a record introduced at 0 with no fix', () => {
    expect(verdict(MALICIOUS_ALL, 'cargo', 'rustdecimal', '0.0.1')).toBe('affected');
    expect(verdict(MALICIOUS_ALL, 'cargo', 'rustdecimal', '99.0.0')).toBe('affected');
  });

  it('stops a range at a limit event', () => {
    const limited: Affected[] = [
      {
        ecosystem: 'npm',
        package: 'x',
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { limit: '2.0.0' }] }],
        versions: [],
      },
    ];
    expect(verdict(limited, 'npm', 'x', '1.9.9')).toBe('affected');
    expect(verdict(limited, 'npm', 'x', '2.0.0')).toBe('unaffected');
  });

  it('orders PyPI versions by PEP 440 and normalises PyPI names', () => {
    const numpy: Affected[] = [
      {
        ecosystem: 'PyPI',
        package: 'NumPy',
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed: '1.22.0' }] }],
        versions: [],
      },
    ];
    expect(verdict(numpy, 'pypi', 'numpy', '1.22.0rc1')).toBe('affected');
    expect(verdict(numpy, 'pypi', 'num_py', '1.21.6')).toBe('unaffected');
    expect(verdict(numpy, 'pypi', 'numpy', '1.21.6')).toBe('affected');
    expect(verdict(numpy, 'pypi', 'numpy', '1.22.0')).toBe('unaffected');
    expect(normalisedName('pypi', 'Foo__Bar.baz')).toBe('foo-bar-baz');
  });

  it('reads a full action tag and refuses a moving major tag', () => {
    const action: Affected[] = [
      {
        ecosystem: 'GitHub Actions',
        package: 'actions/download-artifact',
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '4.0.0' }, { fixed: '4.1.3' }] }],
        versions: [],
      },
    ];
    expect(verdict(action, 'github_actions', 'Actions/Download-Artifact', 'v4.1.2')).toBe(
      'affected'
    );
    expect(verdict(action, 'github_actions', 'actions/download-artifact', 'v4.1.3')).toBe(
      'unaffected'
    );
    expect(comparable('github_actions', 'v4')).toBeUndefined();
    expect(verdict(action, 'github_actions', 'actions/download-artifact', 'v4')).toBe('unknown');
  });

  it('says unknown, never unaffected, for ranges it cannot order', () => {
    const odd: Affected[] = [
      {
        ecosystem: 'npm',
        package: 'x',
        ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: 'not-a-version' }] }],
        versions: [],
      },
    ];
    expect(verdict(odd, 'npm', 'x', '1.0.0')).toBe('unknown');
    const git: Affected[] = [
      {
        ecosystem: 'npm',
        package: 'x',
        ranges: [{ type: 'GIT', events: [{ introduced: 'abc' }] }],
        versions: [],
      },
    ];
    expect(verdict(git, 'npm', 'x', '1.0.0')).toBe('unknown');
  });

  it('names the fixed versions for the remedy', () => {
    expect(fixedVersions(LODASH, 'npm', 'lodash')).toEqual(['4.17.21']);
    expect(fixedVersions(MALICIOUS_ALL, 'cargo', 'rustdecimal')).toEqual([]);
  });

  it('maps npm-backed deno and jsr packages cleanly into OSV targets without false matches on deno.land modules', () => {
    expect(jsrNpmCompatName('@std/path')).toBe('@jsr/std__path');
    expect(jsrNpmCompatName('jsr:@oak/oak')).toBe('@jsr/oak__oak');
    expect(osvTargetFor('jsr', '@std/path', '1.0.8')).toEqual({
      ecosystem: 'npm',
      osvEcosystem: 'npm',
      name: '@jsr/std__path',
      version: '1.0.8',
    });
    expect(osvTargetFor('deno', 'npm:lodash', '4.17.20')).toEqual({
      ecosystem: 'npm',
      osvEcosystem: 'npm',
      name: 'lodash',
      version: '4.17.20',
    });
    expect(osvTargetFor('deno', 'jsr:@std/path', 'v1.0.8')).toEqual({
      ecosystem: 'npm',
      osvEcosystem: 'npm',
      name: '@jsr/std__path',
      version: '1.0.8',
    });
    // Pure deno.land module is not mapped to npm to avoid unrelated package collisions.
    expect(osvTargetFor('deno', 'std', '0.224.0')).toBeUndefined();

    const jsrAffected: Affected[] = [
      {
        ecosystem: 'npm',
        package: '@jsr/std__path',
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.0.9' }] }],
        versions: [],
      },
    ];
    expect(verdict(jsrAffected, 'jsr', '@std/path', '1.0.8')).toBe('affected');
    expect(verdict(jsrAffected, 'jsr', '@std/path', '1.0.9')).toBe('unaffected');
    expect(fixedVersions(jsrAffected, 'jsr', '@std/path')).toEqual(['1.0.9']);
    expect(verdict(LODASH, 'deno', 'npm:lodash', '4.17.20')).toBe('affected');
    expect(verdict(LODASH, 'deno', 'npm:lodash', '4.17.21')).toBe('unaffected');
    // Unrelated deno.land module named lodash does NOT match npm lodash unless npm:-prefixed.
    expect(verdict(LODASH, 'deno', 'lodash', '4.17.20')).toBe('unaffected');
  });
});
