// What a locked version's registry facts file: each rule on a version that should fire it and on
// one that should not.

import { describe, expect, it } from 'vitest';
import { type Cached, type Locked, judgeVersion } from './judge.js';
import { builtInLicenceJudge } from './licence.js';

const NOW = new Date('2026-12-11T12:00:00.000Z');
const DAY = 86_400_000;

const locked = (extra: Partial<Locked> = {}): Locked => ({
  ecosystem: 'npm',
  package: 'lib',
  version: '1.0.0',
  direct: true,
  prod: true,
  judgeLicence: true,
  ...extra,
});

const facts = (extra: Partial<Cached> = {}): Cached => ({
  outcome: 'ok',
  deprecated: null,
  yanked: false,
  yank_reason: null,
  removed: null,
  licence: 'MIT',
  publisher: 'alice',
  install_script: false,
  published_at: new Date(NOW.getTime() - 400 * DAY),
  risk_read: false,
  previous_version: null,
  previous_install_script: null,
  previous_publisher: null,
  ...extra,
});

const rules = (l: Locked, c: Cached, isNew = false) =>
  judgeVersion(l, c, { now: NOW, newDays: 7, isNew, licences: builtInLicenceJudge() }).map((s) => [
    s.rule,
    s.severity,
  ]);

describe('judgeVersion', () => {
  it('files nothing for a healthy, permissively licensed, old version', () => {
    expect(rules(locked(), facts())).toEqual([]);
  });

  it('files the registry signals in the registry own words', () => {
    const signals = judgeVersion(locked(), facts({ deprecated: 'use lib2 instead' }), {
      now: NOW,
      newDays: 7,
      isNew: false,
      licences: builtInLicenceJudge(),
    });
    expect(signals.map((s) => [s.rule, s.severity])).toEqual([['supply:deprecated', 'low']]);
    expect(signals[0]?.description).toContain('use lib2 instead');
    expect(
      rules(locked({ ecosystem: 'cargo' }), facts({ yanked: true, yank_reason: 'unsound' }))
    ).toEqual([['supply:yanked', 'medium']]);
    expect(rules(locked(), facts({ removed: 'security_placeholder' }))).toEqual([
      ['supply:removed', 'critical'],
    ]);
    expect(rules(locked(), facts({ removed: 'version_removed' }))).toEqual([
      ['supply:removed', 'medium'],
    ]);
  });

  it('judges a version new to the repository: its age, an added install script, a new publisher', () => {
    const fresh = facts({
      published_at: new Date(NOW.getTime() - 2 * DAY),
      risk_read: true,
      install_script: true,
      publisher: 'mallory',
      previous_version: '0.9.0',
      previous_install_script: false,
      previous_publisher: 'alice',
    });
    expect(rules(locked(), fresh, true)).toEqual([
      ['supply:new_release', 'low'],
      ['supply:install_script_added', 'medium'],
      ['supply:publisher_changed', 'medium'],
    ]);
    expect(rules(locked(), fresh, false)).toEqual([]);
    expect(
      rules(
        locked(),
        facts({
          published_at: new Date(NOW.getTime() - 8 * DAY),
          risk_read: true,
          install_script: true,
          previous_install_script: true,
          previous_publisher: 'alice',
        }),
        true
      )
    ).toEqual([]);
    expect(
      rules(
        locked({ ecosystem: 'pypi' }),
        facts({ risk_read: true, install_script: null, publisher: null, previous_publisher: null }),
        true
      )
    ).toEqual([]);
  });

  it('judges the licence of what ships, when the lockfile has no licence check of its own', () => {
    expect(rules(locked(), facts({ licence: 'GPL-3.0-only' }))).toEqual([
      ['supply:licence_copyleft', 'medium'],
    ]);
    expect(rules(locked(), facts({ licence: 'MIT OR GPL-3.0-only' }))).toEqual([]);
    expect(rules(locked(), facts({ licence: null }))).toEqual([['supply:licence_unknown', 'low']]);
    expect(rules(locked(), facts({ licence: 'UNLICENSED' }))).toEqual([
      ['supply:licence_unknown', 'low'],
    ]);
    expect(rules(locked({ prod: false }), facts({ licence: 'GPL-3.0-only' }))).toEqual([]);
    expect(rules(locked({ judgeLicence: false }), facts({ licence: null }))).toEqual([]);
    expect(
      rules(
        locked({ ecosystem: 'pypi' }),
        facts({ licence: 'GNU General Public License v3 (GPLv3)' })
      )
    ).toEqual([['supply:licence_copyleft', 'medium']]);
    expect(rules(locked(), facts({ licence: 'GPL-3.0-only AND LicenseRef-custom' }))).toEqual([
      ['supply:licence_copyleft', 'medium'],
    ]);
    expect(rules(locked(), facts({ licence: 'AGPL-3.0-only AND Elastic-2.0' }))).toEqual([
      ['supply:licence_copyleft', 'medium'],
    ]);
    expect(rules(locked(), facts({ licence: 'Apache-2.0 WITH Commons-Clause' }))).toEqual([
      ['supply:licence_copyleft', 'medium'],
    ]);
  });

  it('files a licence under every name registries write it with', () => {
    for (const licence of [
      'GPLv2',
      'GPLv3',
      'GPLv3+',
      'AGPLv3',
      'GPL-2',
      'GPL-3',
      'AGPL-3',
      'LGPL-3',
      'GPL-3.0/MIT',
      'GPL-2.0-with-classpath-exception',
      'MPL-1.0',
      'EUPL-1.0',
      'BUSL-1.1',
    ]) {
      expect(rules(locked({ ecosystem: 'pypi' }), facts({ licence })), licence).toEqual([
        ['supply:licence_copyleft', 'medium'],
      ]);
    }
    expect(rules(locked(), facts({ licence: 'Some License' }))).toEqual([
      ['supply:licence_unknown', 'low'],
    ]);
    expect(rules(locked(), facts({ licence: 'Apache License, Version 2.0' }))).toEqual([]);
  });

  it('says what is wrong with a licence in the words that fit it', () => {
    const titleOf = (licence: string | null) =>
      judgeVersion(locked(), facts({ licence }), {
        now: NOW,
        newDays: 7,
        isNew: false,
        licences: builtInLicenceJudge(),
      })[0]?.title;
    expect(titleOf('BUSL-1.1')).toBe('lib 1.0.0 ships under a licence that restricts its use');
    expect(titleOf('AGPL-3.0-only')).toBe('lib 1.0.0 ships under a network copyleft licence');
    expect(titleOf('MPL-2.0')).toBe('lib 1.0.0 ships under a copyleft licence');
    expect(titleOf('Some License')).toBe(
      'lib 1.0.0 names a licence the platform does not recognise'
    );
    expect(titleOf(null)).toBe('lib 1.0.0 ships with no licence the platform can read');
  });

  it('files nothing from a read that did not run', () => {
    expect(rules(locked(), facts({ outcome: 'not_run', licence: null }))).toEqual([]);
  });
});
