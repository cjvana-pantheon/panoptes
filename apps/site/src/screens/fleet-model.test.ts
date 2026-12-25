import { IDENTIFIER_PATTERN, type InventoryCoverage } from '@panoptes/core';
import { describe, expect, it } from 'vitest';
import {
  EMPTY_LOOKUP,
  type Radius,
  RULE_NAME_INPUT,
  type Rule,
  type Settings,
  canIngest,
  coverageGaps,
  coverageVerdict,
  globsProblem,
  hides,
  lookupInput,
  lookupProblems,
  previewInput,
  radiusVerdict,
  ruleDraft,
  ruleInput,
  ruleProblems,
  settingsDraft,
  settingsInput,
  settingsProblems,
  vulnerabilityId,
} from './fleet-model.js';

const complete: InventoryCoverage = {
  status: 'complete',
  resources_total: 10,
  resources_with_software: 10,
  unknown_build_resources: 0,
  stale_resources: 0,
  unchecked_resources: 0,
  unlisted_accounts: 0,
  excluded_resources: 0,
  sandbox_resources: 0,
  unclassified_resources: 0,
};
const nothing: Radius = {
  as_of: '2026-12-24T00:00:00.000Z',
  total_affected_resources: 0,
  hidden_resources: 0,
  total_affected_bindings: 0,
  by_trust_level: {},
  by_owner_team: [],
  owner_teams_total: 0,
  unknown_build_resources: 0,
  coverage: complete,
  items: [],
  next_cursor: null,
};
const rule: Rule = {
  id: '7f9c24e5-2d3b-4a8e-9b1a-0c5d6e7f8a90',
  name: 'edge-hosts',
  priority: 50,
  enabled: true,
  match_project: null,
  match_name: 'edge-*',
  match_uid: null,
  match_label_key: null,
  match_label_value: null,
  trust_level: 'tl1',
  owner_team: null,
  environment: null,
  resource_group: null,
  excluded: false,
  note: null,
  updated_at: '2026-12-24T00:00:00.000Z',
};
const settings: Settings = {
  default_trust_level: 'tl1',
  trust_level_keys: ['trust-level'],
  owner_keys: ['team', 'owner'],
  environment_keys: ['env'],
  resource_group_keys: [],
  environment_values: { live: 'production' },
  cve_reviews_enabled: true,
  rescans_enabled: false,
};

describe('coverage', () => {
  it('lists only what is missing', () => {
    expect(coverageGaps(complete)).toEqual([]);
    expect(
      coverageGaps({
        ...complete,
        status: 'partial',
        resources_with_software: 7,
        unlisted_accounts: 1,
      }).map((gap) => [gap.key, gap.resources])
    ).toEqual([
      ['accounts', 1],
      ['software', 3],
    ]);
  });
  it('is only good when complete', () => {
    expect(coverageVerdict(complete).tone).toBe('go');
    expect(coverageVerdict({ ...complete, status: 'partial' }).tone).toBe('warn');
    expect(coverageVerdict({ ...complete, status: 'no_data' }).tone).toBe('stop');
  });
});

describe('a lookup', () => {
  it('reads an ID in any case', () => {
    expect(vulnerabilityId(' cve-2026-90001 ')).toBe('CVE-2026-90001');
    expect(vulnerabilityId('ghsa-23CF-45gh-67JM')).toBe('GHSA-23cf-45gh-67jm');
    expect(vulnerabilityId('90001')).toBeNull();
  });
  it('needs something to look for, and builds it can compare', () => {
    expect(lookupProblems(EMPTY_LOOKUP)).toHaveProperty('scope');
    expect(lookupProblems({ ...EMPTY_LOOKUP, package_name: 'openssl' })).toEqual({});
    expect(lookupProblems({ ...EMPTY_LOOKUP, vulnerability: 'openssl' })).toHaveProperty(
      'vulnerability'
    );
    expect(lookupProblems({ ...EMPTY_LOOKUP, builds: '125.19216.104.126\nlatest' }).builds).toMatch(
      '"latest"'
    );
    expect(
      lookupProblems({
        ...EMPTY_LOOKUP,
        builds: Array.from({ length: 33 }, (_, n) => `125.19216.104.${String(n)}`).join('\n'),
      })
    ).toHaveProperty('builds');
  });
  it('sends only what was filled in', () => {
    expect(
      lookupInput({ ...EMPTY_LOOKUP, vulnerability: 'cve-2026-90001', builds: ' 125.1.2.3 \n\n' })
    ).toEqual({
      cve_id: 'CVE-2026-90001',
      fixed_os_builds: ['125.1.2.3'],
      include_sandbox: false,
      include_excluded_paths: false,
    });
  });
  it('is clean only when everything was covered', () => {
    expect(radiusVerdict(nothing).tone).toBe('go');
    for (const gap of [
      { hidden_resources: 1 },
      { unknown_build_resources: 2 },
      { coverage: { ...complete, status: 'partial' as const } },
      { coverage: { ...complete, status: 'no_data' as const } },
    ]) {
      const verdict = radiusVerdict({ ...nothing, ...gap });
      expect(verdict.tone).toBe('warn');
      expect(verdict.detail).not.toBe('');
    }
  });
  it('says when an affected list may be short', () => {
    const affected = { ...nothing, total_affected_resources: 1 };
    expect(radiusVerdict(affected)).toEqual({
      tone: 'stop',
      title: '1 resource affected',
      detail: '',
    });
    expect(
      radiusVerdict({ ...affected, coverage: { ...complete, status: 'partial' } }).detail
    ).toBe('Coverage is partial, so there may be more.');
  });
});

describe('a classification rule', () => {
  const draft = { ...ruleDraft(null), name: 'edge-hosts', match_name: 'edge-*', excluded: true };

  it('needs a free name, a pattern and something to set', () => {
    expect(ruleProblems(draft, [])).toEqual({});
    expect(ruleProblems(draft, ['edge-hosts'])).toHaveProperty('name');
    expect(ruleProblems({ ...draft, name: 'edge hosts' }, [])).toHaveProperty('name');
    expect(Object.keys(ruleProblems(ruleDraft(null), []))).toEqual(['name', 'match', 'sets']);
  });
  it('gives browsers the same rule for a name', () => {
    const browser = new RegExp(`^(?:${RULE_NAME_INPUT})$`, 'v');
    for (let code = 0; code < 256; code += 1) {
      const name = `a${String.fromCharCode(code)}b`;
      expect([name, browser.test(name)]).toEqual([name, IDENTIFIER_PATTERN.test(name)]);
    }
    expect(browser.test('a'.repeat(120))).toBe(true);
    expect(browser.test('a'.repeat(121))).toBe(false);
  });
  it('refuses a pattern that matches everything, and half a label', () => {
    expect(ruleProblems({ ...draft, match_name: '**?' }, [])).toHaveProperty('match_name');
    expect(ruleProblems({ ...draft, match_label_key: 'team' }, [])).toHaveProperty(
      'match_label_value'
    );
    expect(
      ruleProblems({ ...draft, match_label_key: 'team', match_label_value: '*' }, [])
    ).toHaveProperty('match_label_value');
  });
  it.each(['0', '10001', '1.5', '', 'first', '1e3'])('refuses the priority "%s"', (priority) => {
    expect(ruleProblems({ ...draft, priority }, [])).toHaveProperty('priority');
  });
  it('sends all of a new rule and only the changes to a stored one', () => {
    expect(ruleInput(draft, null)).toMatchObject({
      name: 'edge-hosts',
      match_name: 'edge-*',
      match_project: null,
      excluded: true,
    });
    expect(ruleInput(ruleDraft(rule), rule)).toEqual({ name: 'edge-hosts' });
    expect(ruleInput({ ...ruleDraft(rule), trust_level: '', note: ' Moved. ' }, rule)).toEqual({
      name: 'edge-hosts',
      trust_level: null,
      note: 'Moved.',
    });
  });
  it('previews the patterns alone', () => {
    const before = JSON.stringify(previewInput(draft));
    expect(JSON.stringify(previewInput({ ...draft, owner_team: 'edge' }))).toBe(before);
    expect(JSON.stringify(previewInput({ ...draft, match_name: 'edge-1*' }))).not.toBe(before);
    expect(previewInput({ ...draft, name: 'not a name' })).not.toHaveProperty('name');
  });
  it('knows when it hides resources', () => {
    expect(hides(draft)).toBe(true);
    expect(hides({ ...draft, enabled: false })).toBe(false);
    expect(hides({ ...draft, excluded: false })).toBe(false);
    expect(hides({ ...draft, excluded: false, environment: 'sandbox' })).toBe(true);
  });
});

describe('settings', () => {
  it('sends nothing when nothing changed', () => {
    expect(settingsInput(settingsDraft(settings), settings)).toEqual({});
  });
  it('sends only what changed', () => {
    const draft = {
      ...settingsDraft(settings),
      owner_keys: 'owner\nteam',
      environment_values: 'Live = production\na=b = staging',
    };
    expect(settingsProblems(draft)).toEqual({});
    expect(settingsInput(draft, settings)).toEqual({
      owner_keys: ['owner', 'team'],
      environment_values: { live: 'production', 'a=b': 'staging' },
    });
  });
  it.each(['live', 'live = sandbox', '= production', 'live = production\nLIVE = staging'])(
    'refuses the environment values "%s"',
    (environment_values) => {
      expect(settingsProblems({ ...settingsDraft(settings), environment_values })).toHaveProperty(
        'environment_values'
      );
    }
  );
  it('limits the label lists', () => {
    const many = Array.from({ length: 21 }, (_, n) => `label-${String(n)}`).join('\n');
    expect(settingsProblems({ ...settingsDraft(settings), owner_keys: many })).toHaveProperty(
      'owner_keys'
    );
  });
});

describe('account access', () => {
  it('refuses a path that would hide everything', () => {
    expect(globsProblem('/var/lib/docker/*\n')).toBeUndefined();
    expect(globsProblem('/opt/*\n**')).toMatch('"**"');
    expect(globsProblem('')).toBeUndefined();
  });
  it('offers only tokens that can send an inventory', () => {
    const token = {
      id: rule.id,
      name: 'Collector',
      owner_name: 'Ada',
      scopes: ['run'],
      ci: null,
      collector: null,
      expires_at: '2027-01-01T00:00:00.000Z',
      revoked_at: null,
    };
    const now = Date.parse('2026-12-24T00:00:00.000Z');
    expect(canIngest(token, now)).toBe(true);
    expect(canIngest({ ...token, scopes: ['read'] }, now)).toBe(false);
    expect(canIngest({ ...token, revoked_at: '2026-12-01T00:00:00.000Z' }, now)).toBe(false);
    expect(canIngest(token, Date.parse('2027-01-01T00:00:00.000Z'))).toBe(false);
    expect(canIngest({ ...token, collector: 'vercel' }, now)).toBe(false);
  });
});
