// Which pnpm overrides and patches suppress a match, and how the priority signals raise severity.

import { describe, expect, it } from 'vitest';
import { prioritised, suppression } from './match.js';
import type { Affected } from './range.js';

const MINIMIST: Affected[] = [
  {
    ecosystem: 'npm',
    package: 'minimist',
    ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.2.6' }] }],
    versions: [],
  },
];

function row(
  kind: string,
  pkg: string,
  version: string,
  attrs: Record<string, unknown> = {},
  sourcePath = 'pnpm-workspace.yaml',
  branch = 'main'
) {
  return {
    branch,
    commit_sha: 'abc',
    scope: 'unknown' as const,
    ecosystem: 'npm',
    kind,
    package: pkg,
    version,
    source_path: sourcePath,
    attrs,
  };
}

const LOCKED = row('dependency', 'minimist', '1.2.5', {}, 'pnpm-lock.yaml');

describe('suppression', () => {
  it('suppresses a version an unscoped override replaces with an unaffected one', () => {
    const reason = suppression(LOCKED, MINIMIST, [
      LOCKED,
      row('override', 'minimist', '^1.2.8', { selector: '<1.2.6' }),
    ]);
    expect(reason).toBe(
      'overridden to ^1.2.8 by pnpm overrides in pnpm-workspace.yaml for <1.2.6; this advisory ' +
        'does not affect 1.2.8'
    );
  });

  it('does not suppress for an override scoped to a parent, outside its selector, or to an affected version', () => {
    for (const override of [
      row('override', 'minimist', '1.2.8', { selector: '', parent: 'mkdirp' }),
      row('override', 'minimist', '1.2.8', { selector: '>=2.0.0' }),
      row('override', 'minimist', '1.2.4', { selector: '' }),
      row('override', 'minimist', '1.2.8', { selector: '' }, 'tools/other/pnpm-workspace.yaml'),
      row('override', 'minimist', '1.2.8', { selector: '' }, 'pnpm-workspace.yaml', 'staging'),
    ]) {
      expect(suppression(LOCKED, MINIMIST, [LOCKED, override])).toBeUndefined();
    }
  });

  it('suppresses a version a patch names, or a patch for every version, and says to check it', () => {
    const exact = suppression(LOCKED, MINIMIST, [
      LOCKED,
      row('patch', 'minimist', '1.2.5', { patch_file: 'patches/minimist.patch' }),
    ]);
    expect(exact).toBe(
      'patched by patches/minimist.patch (pnpm patchedDependencies in pnpm-workspace.yaml); ' +
        'check that the patch addresses this advisory'
    );
    expect(suppression(LOCKED, MINIMIST, [LOCKED, row('patch', 'minimist', '*')])).toContain(
      'patched by a patch'
    );
    expect(
      suppression(LOCKED, MINIMIST, [LOCKED, row('patch', 'minimist', '1.2.4')])
    ).toBeUndefined();
  });

  it('never suppresses outside npm', () => {
    const crate = { ...LOCKED, ecosystem: 'cargo' };
    expect(suppression(crate, MINIMIST, [crate, row('patch', 'minimist', '*')])).toBeUndefined();
  });
});

describe('prioritised', () => {
  it('makes a known-exploited finding critical and raises one level from an EPSS of 0.1', () => {
    expect(prioritised('low', true, null)).toBe('critical');
    expect(prioritised('medium', false, 0.1)).toBe('high');
    expect(prioritised('medium', false, 0.09)).toBe('medium');
    expect(prioritised('critical', false, 0.9)).toBe('critical');
    expect(prioritised(null, false, null)).toBe('medium');
  });
});
