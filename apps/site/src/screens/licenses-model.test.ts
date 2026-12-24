import { DEFAULT_LICENSE_ACTIONS_BY_CONTEXT } from '@panoptes/core';
import { describe, expect, it } from 'vitest';
import {
  type Evaluation,
  type Policy,
  dayFrom,
  entriesOf,
  gapText,
  lastRuleDay,
  policyDraft,
  policyInput,
  policyProblems,
  ruleDraft,
  ruleInput,
  ruleProblems,
  ruleState,
  verdictOf,
  whyText,
  withContext,
} from './licenses-model.js';

const now = new Date(2026, 11, 24, 15, 30);
const stored = (overrides: Partial<Policy> = {}): Policy => ({
  id: '11111111-1111-4111-8111-111111111111',
  scope_kind: 'org',
  scope_target: '*',
  distribution_context: 'saas_internal',
  tier_actions: { ...DEFAULT_LICENSE_ACTIONS_BY_CONTEXT.saas_internal, unknown: 'deny' },
  allow_licenses: ['LGPL-3.0-only'],
  deny_licenses: ['SSPL-1.0', 'GPL-*'],
  first_party_packages: ['@acme/*'],
  active: true,
  notes: { untrusted: true, text: 'Agreed with Northwind Ledger' },
  updated_at: '2026-12-01T00:00:00.000Z',
  ...overrides,
});

describe('policy form', () => {
  it('starts a first policy from the built-in one', () => {
    const draft = policyDraft(null, null);
    expect(draft).toMatchObject({
      scope_kind: 'org',
      scope_target: '*',
      distribution_context: 'distributed_customer',
      active: true,
    });
    expect(draft.tier_actions).toEqual(DEFAULT_LICENSE_ACTIONS_BY_CONTEXT.distributed_customer);
  });

  it('starts a narrower policy from the organization one, unless that is off', () => {
    expect(policyDraft(null, stored()).tier_actions.unknown).toBe('deny');
    expect(policyDraft(null, stored()).notes).toBe('');
    expect(policyDraft(null, stored({ active: false })).distribution_context).toBe(
      'distributed_customer'
    );
  });

  it('sends every field of a stored policy back unchanged', () => {
    const policy = stored({ active: false });
    expect(policyInput(policyDraft(policy, null))).toEqual({
      scope_kind: 'org',
      scope_target: '*',
      distribution_context: 'saas_internal',
      permissive_action: 'allow',
      weak_copyleft_action: 'allow',
      strong_copyleft_action: 'allow',
      network_copyleft_action: 'deny',
      prohibited_action: 'deny',
      unknown_action: 'deny',
      allow_licenses: ['LGPL-3.0-only'],
      deny_licenses: ['SSPL-1.0', 'GPL-*'],
      first_party_packages: ['@acme/*'],
      active: false,
      notes: 'Agreed with Northwind Ledger',
    });
  });

  it('moves only the actions nobody changed when the use changes', () => {
    const next = withContext(policyDraft(stored(), null), 'distributed_customer');
    expect(next.tier_actions).toMatchObject({ strong_copyleft: 'deny', unknown: 'deny' });
    const back = withContext(next, 'saas_internal');
    expect(back.tier_actions).toEqual(stored().tier_actions);
  });

  it('keeps a comma inside a license name and drops blanks and repeats', () => {
    expect(entriesOf(' Apache License, Version 2.0 \r\n\nMIT\nMIT\n')).toEqual([
      'Apache License, Version 2.0',
      'MIT',
    ]);
  });

  it('names the entry that is wrong', () => {
    const problems = (change: object) =>
      policyProblems({ ...policyDraft(null, null), ...change }, []);
    expect(problems({ allow: 'MIT\nGPL-*' }).allow).toContain('"GPL-*"');
    expect(problems({ deny: 'GPL-*' })).toEqual({});
    expect(problems({ first_party: '*' }).first_party).toContain('Name packages');
    expect(problems({ first_party: 'caf\u00e9' }).first_party).toContain('"caf');
    expect(problems({ deny: 'x'.repeat(101) }).deny).toContain('at most 100 characters');
    const many = Array.from({ length: 101 }, (_, n) => `LicenseRef-${String(n)}`).join('\n');
    expect(problems({ deny: many }).deny).toBe('Use at most 100 entries.');
  });

  it('refuses a second policy for one target, whatever its letter case', () => {
    const draft = {
      ...policyDraft(null, stored()),
      scope_kind: 'repo' as const,
      scope_target: 'Acme/Shop',
    };
    const taken = [{ scope_kind: 'repo' as const, scope_target: 'acme/shop' }];
    expect(policyProblems(draft, taken).scope_target).toContain('already stored');
    expect(policyProblems(draft, [])).toEqual({});
    expect(policyProblems({ ...draft, scope_target: '' }, []).scope_target).toContain('acme/shop');
    expect(
      policyProblems({ ...draft, scope_kind: 'service', scope_target: '' }, []).scope_target
    ).toBe('Choose a service.');
  });
});

describe('ignore rule form', () => {
  const draft = { ...ruleDraft(now), package_pattern: 'acme-charts', rationale: 'Reviewed.' };

  it('needs something to match, a reason and an end within a year', () => {
    expect(Object.keys(ruleProblems(ruleDraft(now), now)).sort()).toEqual(['rationale', 'scope']);
    expect(ruleProblems(draft, now)).toEqual({});
    expect(ruleProblems({ ...draft, package_pattern: '**' }, now).scope).toBeDefined();
    for (const day of ['', '2026-12-23', dayFrom(now, 365), '9999-12-31', 'tomorrow'])
      expect(ruleProblems({ ...draft, expires_on: day }, now).expires_on).toBeDefined();
    for (const day of [dayFrom(now, 0), lastRuleDay(now)])
      expect(ruleProblems({ ...draft, expires_on: day }, now)).toEqual({});
  });

  it('refuses text no license can match', () => {
    const license = (license_pattern: string) =>
      ruleProblems({ ...draft, license_pattern }, now).license_pattern;
    expect(license('LGPL-2.1-only')).toBeUndefined();
    expect(license('GPL-*')).toBeUndefined();
    expect(license('MIT OR GPL-3.0-only')).toBeDefined();
  });

  it('ends the rule when the chosen day ends, in at most 365 days', () => {
    const input = ruleInput({ ...draft, expires_on: lastRuleDay(now), ticket_ref: ' SEC-100 ' });
    expect(input).toMatchObject({
      package_pattern: 'acme-charts',
      license_pattern: null,
      policy_id: null,
      ticket_ref: 'SEC-100',
      approved_by: null,
    });
    const end = new Date(input.expires_at);
    expect([end.getHours(), end.getMinutes()]).toEqual([23, 59]);
    expect(end.getTime() - now.getTime()).toBeLessThan(365 * 86_400_000);
  });

  it('counts days across a month end and a clock change', () => {
    expect(dayFrom(new Date(2027, 0, 31, 23, 59), 1)).toBe('2027-02-01');
    expect(dayFrom(new Date(2027, 2, 13, 23, 30), 1)).toBe('2027-03-14');
    expect(dayFrom(new Date(2027, 10, 6, 23, 30), 2)).toBe('2027-11-08');
  });

  it('reads the state from the server clock', () => {
    const at = '2026-12-24T00:00:00.000Z';
    expect(ruleState({ revoked_at: null, expires_at: '2026-12-24T00:00:01.000Z' }, at)).toBe(
      'active'
    );
    expect(ruleState({ revoked_at: null, expires_at: at }, at)).toBe('expired');
    expect(ruleState({ revoked_at: at, expires_at: '2027-12-24T00:00:00.000Z' }, at)).toBe(
      'revoked'
    );
  });
});

describe('check result', () => {
  const result = (overrides: Partial<Evaluation>): Evaluation => ({
    policy_source: 'built_in',
    distribution_context: 'distributed_customer',
    status: 'evaluated',
    status_reason: null,
    passed: true,
    total_components: 3,
    without_license: 0,
    ecosystems_without_licenses: [],
    counts: { allow: 3, warn: 0, deny: 0, ignored: 0 },
    by_tier: {
      permissive: 3,
      weak_copyleft: 0,
      strong_copyleft: 0,
      network_copyleft: 0,
      prohibited: 0,
      unknown: 0,
    },
    violations: [],
    violations_truncated: false,
    ...overrides,
  });

  it('reads as allowed only when the whole list was judged and nothing is denied', () => {
    expect(verdictOf(result({}))).toMatchObject({ tone: 'go', title: 'Allowed' });
    expect(verdictOf(result({ counts: { allow: 2, warn: 1, deny: 0, ignored: 0 } }))).toMatchObject(
      { tone: 'warn', detail: '1 of 3 need a review.' }
    );
    expect(
      verdictOf(result({ passed: false, counts: { allow: 2, warn: 0, deny: 1, ignored: 0 } }))
    ).toMatchObject({ tone: 'stop', detail: '1 package is denied.' });
  });

  it.each(['no_license_data', 'component_count_mismatch', 'a_later_reason'])(
    'never reads as allowed when incomplete: %s',
    (status_reason) => {
      const verdict = verdictOf(result({ status: 'incomplete', status_reason, passed: false }));
      expect(verdict).toMatchObject({ tone: 'warn', title: 'Incomplete, not a pass' });
      expect(verdict.detail).toBe(gapText(status_reason));
    }
  );

  it('says which license decided when a package names several', () => {
    const text = (value: string) => ({ untrusted: true as const, text: value });
    const row = {
      license: text('MIT AND GPL-3.0-only'),
      deciding_license: text('GPL-3.0-only'),
      tier: 'strong_copyleft' as const,
      reason: 'strong_copyleft under distributed_customer policy',
    };
    expect(whyText(row)).toBe('Policy for strong copyleft, because of GPL-3.0-only');
    expect(
      whyText({ ...row, license: text('GPL-3.0-only'), reason: 'on the deny list of the policy' })
    ).toBe('On the deny list');
  });

  it('says so when nothing was judged, and keeps a denial in a partial list', () => {
    expect(
      verdictOf(result({ status: 'not_run', status_reason: 'unknown_repo', passed: false }))
    ).toMatchObject({ tone: 'neutral', title: 'Not checked' });
    expect(
      verdictOf(
        result({
          status: 'incomplete',
          status_reason: 'mostly_without_license',
          passed: false,
          counts: { allow: 0, warn: 0, deny: 2, ignored: 0 },
        })
      )
    ).toEqual({
      tone: 'stop',
      title: 'Incomplete, not a pass',
      detail: `${gapText('mostly_without_license')} 2 packages are denied.`,
    });
  });
});
