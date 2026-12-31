import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { ASSET_KINDS, EVENT_ACTIONS, FINDING_STATUSES, SEVERITIES } from './enums.js';
import {
  SEARCH_EVENT_RANGE_MAX_DAYS,
  SEARCH_EXPLANATION_MAX,
  SEARCH_RESULTS_PER_TARGET_MAX,
  SEARCH_TARGETS,
  type SearchTarget,
  buildFallbackSearchPlan,
  limitExplanation,
  parseSearchResponse,
  searchModelMessages,
  searchPlanSchema,
  securitySearchFromRow,
} from './search.js';

const NOW = new Date('2026-12-10T15:00:00.000Z');

const validResponse = {
  plan: {
    targets: ['findings', 'cases'],
    findings: {
      severity: ['critical', 'high'],
      status: ['open'],
      source: 'scanner',
      overdue: true,
      repo: 'acme/hub',
      asset_key: null,
      q: 'sql',
    },
    cases: {
      status: 'open',
      severity: ['critical'],
      verdict: null,
      q: null,
    },
    assets: null,
    events: null,
    limit_per_target: 15,
  },
  explanation: 'Open overdue critical and high scanner findings and critical open cases.',
};

describe('plain-language security search contracts', () => {
  it('builds vocabulary-only system prompts and marks the user question untrusted', () => {
    const messages = searchModelMessages('Show critical findings with Bearer secretvalue1234', {
      targets: ['findings', 'cases'],
      limit: 10,
      now: NOW,
    });
    expect(messages).toHaveLength(2);
    expect(messages[0]?.role).toBe('system');
    expect(messages[1]?.role).toBe('user');
    const system = messages[0]?.content[0];
    expect(typeof system).toBe('string');
    expect(system).toContain('Allowed targets: findings, cases');
    expect(system).toContain('Never produce SQL');
    expect(system).toContain('severities: info, low, medium, high, critical');
    expect(system).not.toContain('secretvalue1234');
    expect(messages[1]?.content).toEqual([
      { untrusted: true, text: 'Show critical findings with Bearer secretvalue1234' },
    ]);
  });

  it('accepts a valid plan, clamps limit, deduplicates enums and redacts explanation text', () => {
    const parsed = parseSearchResponse(
      {
        ...validResponse,
        plan: {
          ...validResponse.plan,
          targets: ['findings', 'findings', 'cases'],
          findings: {
            ...validResponse.plan.findings,
            severity: ['critical', 'critical', 'high'],
          },
          assets: { kind: ['repo'], parent_key: null, q: 'ignored' },
          limit_per_target: 25,
        },
        explanation: 'Open findings for review. Token syntheticfixture',
      },
      { targets: ['findings', 'cases'], limit: 8, now: NOW }
    );
    expect(parsed.plan.targets).toEqual(['findings', 'cases']);
    expect(parsed.plan.findings?.severity).toEqual(['critical', 'high']);
    expect(parsed.plan.assets).toBeNull();
    expect(parsed.plan.limit_per_target).toBe(8);
    expect(parsed.explanation).toBe('Open findings for review. [redacted]');
  });

  it('refuses raw SQL fields, unknown enums, disallowed targets, bad windows and invalid text', () => {
    const tooWideStart = new Date(
      NOW.getTime() - (SEARCH_EVENT_RANGE_MAX_DAYS + 2) * 86_400_000
    ).toISOString();
    for (const bad of [
      { ...validResponse, sql: 'select * from accounts' },
      { ...validResponse, plan: { ...validResponse.plan, raw_sql: '1=1' } },
      {
        ...validResponse,
        plan: {
          ...validResponse.plan,
          findings: { ...validResponse.plan.findings, severity: ['extreme'] },
        },
      },
      {
        ...validResponse,
        plan: { ...validResponse.plan, targets: ['assets'] },
      },
      {
        ...validResponse,
        plan: { ...validResponse.plan, limit_per_target: SEARCH_RESULTS_PER_TARGET_MAX + 1 },
      },
      {
        ...validResponse,
        plan: {
          targets: ['events'],
          findings: null,
          cases: null,
          assets: null,
          events: {
            action: ['sign_in_failed'],
            actor_kind: null,
            outcome: 'failure',
            source: null,
            since: NOW.toISOString(),
            until: NOW.toISOString(),
          },
          limit_per_target: 5,
        },
      },
      {
        ...validResponse,
        plan: {
          targets: ['events'],
          findings: null,
          cases: null,
          assets: null,
          events: {
            action: null,
            actor_kind: null,
            outcome: null,
            source: null,
            since: tooWideStart,
            until: NOW.toISOString(),
          },
          limit_per_target: 5,
        },
      },
      {
        ...validResponse,
        plan: {
          targets: ['events'],
          findings: null,
          cases: null,
          assets: null,
          events: {
            action: null,
            actor_kind: null,
            outcome: null,
            source: null,
            since: tooWideStart,
            until: null,
          },
          limit_per_target: 5,
        },
      },
      { ...validResponse, explanation: 'Bearer syntheticfixture' },
      { ...validResponse, explanation: 'bad' + String.fromCharCode(0) },
      { ...validResponse, explanation: String.fromCharCode(0xd800) },
    ])
      expect(() =>
        parseSearchResponse(bad, { targets: ['findings', 'cases', 'events'], limit: 10, now: NOW })
      ).toThrow(/^Invalid search plan$/);
  });

  it('builds a deterministic schema-valid keyword fallback without contacting a model', () => {
    const result = buildFallbackSearchPlan(
      'Show overdue critical scanner findings about checkout',
      { targets: null, limit: 12, now: NOW, reason: 'switched_off' }
    );
    expect(searchPlanSchema.parse(result.plan)).toEqual(result.plan);
    expect(result.plan.targets).toEqual(['findings']);
    expect(result.plan.findings).toMatchObject({
      severity: ['critical'],
      source: 'scanner',
      overdue: true,
      q: 'checkout',
    });
    expect(result.plan.limit_per_target).toBe(12);
    expect(result.explanation).toContain('switched off');
    expect(result.explanation).toContain('no model answer applied');

    const eventsFallback = buildFallbackSearchPlan('failed sign_in_failed events in last 7 days', {
      targets: null,
      limit: 5,
      now: NOW,
      reason: 'budget_exceeded',
    });
    expect(eventsFallback.plan.targets).toEqual(['events']);
    expect(eventsFallback.plan.events).toMatchObject({
      action: ['sign_in_failed'],
      outcome: 'failure',
      since: new Date(NOW.getTime() - 7 * 86_400_000).toISOString(),
    });
  });

  it('drops question words from the fallback keywords and names the ones it requires', () => {
    const ask = (question: string) =>
      buildFallbackSearchPlan(question, {
        targets: null,
        limit: 10,
        now: NOW,
        reason: 'switched_off',
      });
    for (const question of [
      'Do we have any critical findings?',
      'How many critical findings do we have?',
      'What critical findings are open right now?',
      'Can you please list critical findings',
      'Critical findings in the last 30 days',
    ]) {
      const { plan, explanation } = ask(question);
      expect(plan.targets, question).toEqual(['findings']);
      expect(plan.findings, question).toMatchObject({ severity: ['critical'], q: null });
      expect(explanation, question).not.toContain('Keywords required');
    }

    const keywords = ask('How many critical sql findings are in the checkout report?');
    expect(keywords.plan.findings?.q).toBe('sql checkout report');
    expect(keywords.explanation).toContain('Keywords required in findings: sql, checkout, report.');
    // A negation changes the question, so it is never dropped as filler.
    expect(ask('findings that do not mention checkout').plan.findings?.q).toContain('not');
    // Parts of the question that only filter other records are named instead of passing silently.
    expect(ask('Which repos have critical findings?')).toMatchObject({
      plan: { findings: { severity: ['critical'], q: null }, assets: { kind: ['repo'], q: null } },
      explanation: expect.stringContaining('The asset kind applies to assets only.') as string,
    });
    expect(ask('Critical findings in the last 30 days').explanation).toContain(
      'The time range applies to events only.'
    );
    // Event searches have no keyword filter, so no keyword is claimed for them.
    const events = ask('failed sign_in_failed events for mallory');
    expect(events.plan.targets).toEqual(['events']);
    expect(events.explanation).not.toContain('Keywords required');
  });

  it('reads asset kinds and finding statuses written as words, plurals or identifiers', () => {
    const ask = (question: string) =>
      buildFallbackSearchPlan(question, {
        targets: null,
        limit: 10,
        now: NOW,
        reason: 'switched_off',
      }).plan;
    for (const [question, kind] of [
      ['Domain and edge function assets', ['edge_function', 'domain']],
      ['edge_function assets', ['edge_function']],
      ['List our domains, sites and branches.', ['branch', 'site', 'domain']],
      // The longer name wins: a cloud account is not also an account.
      ['Show cloud accounts', ['cloud_account']],
      ['Show accounts and cloud accounts', ['account', 'cloud_account']],
    ] as const)
      expect(ask(question).assets, question).toMatchObject({ kind, q: null });

    for (const [question, status] of [
      ['accepted risk findings', ['accepted_risk']],
      ['Do we have any false-positive or fixed findings?', ['false_positive', 'fixed']],
      ['findings awaiting promotion', ['awaiting_promotion']],
    ] as const)
      expect(ask(question).findings, question).toMatchObject({ status, q: null });

    // A kind inside a longer name stays part of that name.
    expect(ask('findings in acme/edge-function-gateway')).toMatchObject({
      targets: ['findings'],
      findings: { q: 'acme edge function gateway' },
    });
  });

  it('keeps event actions literal so failed sign-ins are not narrowed to successful ones', () => {
    const { plan } = buildFallbackSearchPlan('Failed sign-in events', {
      targets: null,
      limit: 10,
      now: NOW,
      reason: 'switched_off',
    });
    expect(plan.targets).toEqual(['events']);
    expect(plan.events).toMatchObject({ action: null, outcome: 'failure' });
  });

  describe('fallback reading of ordinary questions', () => {
    const plan = (question: string, targets: readonly SearchTarget[] | null = SEARCH_TARGETS) =>
      buildFallbackSearchPlan(question, { targets, limit: 10, now: NOW, reason: 'switched_off' });
    const hoursAgo = (hours: number) => new Date(NOW.getTime() - hours * 3_600_000).toISOString();

    it('never turns a negated filter into the opposite answer', () => {
      const without = <T extends string>(values: readonly T[], ...gone: T[]) =>
        values.filter((value) => !gone.includes(value));
      for (const [question, status] of [
        ['Which critical findings are not false positives?', ['false_positive']],
        ["Which critical findings aren't false positives?", ['false_positive']],
        ['Which critical findings aren\u2019t accepted risks?', ['accepted_risk']],
        ['Critical findings that are not fixed or retired', ['fixed', 'retired']],
        [
          'Critical findings, excluding false positives and accepted risks',
          ['accepted_risk', 'false_positive'],
        ],
        ['Critical findings other than fixed', ['fixed']],
        ['Critical non-fixed findings', ['fixed']],
      ] as const) {
        const { plan: read, explanation } = plan(question);
        expect(read.targets, question).toEqual(['findings']);
        expect(read.findings, question).toMatchObject({
          severity: ['critical'],
          status: without(FINDING_STATUSES, ...status),
          q: null,
        });
        for (const value of status)
          expect(explanation, question).toContain(value.replaceAll('_', ' '));
        expect(explanation, question).toContain('Excluded:');
      }
      expect(plan('Open findings that are not critical').plan.findings).toMatchObject({
        severity: without(SEVERITIES, 'critical'),
        status: ['open'],
        q: null,
      });
      expect(plan('Findings that are not fixed and critical').plan.findings).toMatchObject({
        severity: ['critical'],
        status: without(FINDING_STATUSES, 'fixed'),
      });
      expect(plan('Findings that are not overdue').plan.findings?.overdue).toBe(false);
      expect(plan('Cases that are not closed').plan.cases?.status).toBe('open');
      expect(plan('Assets except domains').plan.assets?.kind).toEqual(
        without(ASSET_KINDS, 'domain')
      );
    });

    it('drops a filter it cannot negate and says so instead of guessing', () => {
      // "No critical" can ask whether any exist or ask to leave them out, so neither is assumed.
      for (const question of [
        'Are there no critical findings?',
        "Don't we have any critical findings?",
        'Not just critical findings',
      ]) {
        const { plan: read, explanation } = plan(question);
        expect(read.findings, question).toMatchObject({ severity: null, q: null });
        expect(explanation, question).toContain('Not applied:');
        expect(explanation, question).toContain('critical');
      }
      // The plan holds one source and one verdict, so everything else cannot be asked for.
      expect(plan('Findings not from the scanner')).toMatchObject({
        plan: { findings: { source: null, q: null } },
        explanation: expect.stringContaining('Not applied: not scanner.') as string,
      });
      expect(plan('Cases that are not benign')).toMatchObject({
        plan: { cases: { verdict: null, q: null } },
        explanation: expect.stringContaining('Not applied: not benign.') as string,
      });
      // Before an ordinary keyword a negation is only text, and the explanation says so.
      expect(plan('Findings about actions not pinned')).toMatchObject({
        plan: { findings: { q: 'actions not pinned' } },
        explanation: expect.stringContaining('matched as text and excludes nothing') as string,
      });
    });

    it('leaves out a status the question says is still to be reached', () => {
      const statusOf = (question: string) => plan(question).plan.findings?.status;
      const without = (...gone: string[]) =>
        FINDING_STATUSES.filter((status) => !gone.includes(status));
      for (const [question, status] of [
        ['What critical findings still need to be fixed?', ['fixed']],
        ['Critical findings yet to be fixed', ['fixed']],
        ['Which critical findings have to be fixed?', ['fixed']],
        ['Which critical findings ought to be fixed?', ['fixed']],
        ['Critical findings waiting to be triaged', ['triaged']],
        ['Critical findings left to be triaged', ['triaged']],
        ['Which critical findings should be triaged?', ['triaged']],
        ['Which critical findings must be properly fixed?', ['fixed']],
        ['Critical findings that will be retired', ['retired']],
        ['Which critical findings need to be triaged or fixed?', ['triaged', 'fixed']],
        ['Which critical findings can not be fixed?', ['fixed']],
        ['Critical findings that are not really fixed', ['fixed']],
        ['Critical findings not yet fixed', ['fixed']],
        ['Critical findings that are not actually fixed', ['fixed']],
        ['Critical findings that have not been fully fixed', ['fixed']],
        ['Critical findings never fixed', ['fixed']],
        ['Show all critical findings but the false positives', ['false_positive']],
        ['Critical findings but false positives', ['false_positive']],
        ['Critical findings but those that are fixed', ['fixed']],
      ] as const) {
        const { plan: read, explanation } = plan(question);
        expect(read.findings, question).toMatchObject({
          severity: ['critical'],
          status: without(...status),
          q: null,
        });
        expect(explanation, question).toContain('Excluded:');
        expect(explanation, question).not.toContain('Not applied:');
      }
      expect(plan('What needs to be fixed?').plan).toMatchObject({
        targets: ['findings'],
        findings: { status: without('fixed'), q: null },
      });
      expect(statusOf('Which findings need to be reviewed and fixed?')).toEqual(without('fixed'));
      expect(plan('Which cases still need to be closed?').plan.cases).toMatchObject({
        status: 'open',
        q: null,
      });
      // Other words of the question stay required, and the explanation names them.
      expect(plan('findings to be fixed first')).toMatchObject({
        plan: { findings: { status: without('fixed'), q: 'first' } },
        explanation: expect.stringContaining('Keywords required in findings: first.') as string,
      });
      expect(plan('Findings about keys that must be left to expire').plan.findings).toMatchObject({
        status: null,
        q: 'keys must left expire',
      });
    });

    it('sets no status filter when it cannot tell whether the status was reached', () => {
      for (const [question, word] of [
        ['Findings that should have been fixed', 'should have been fixed'],
        ['Which findings should we have fixed by now?', 'should have fixed'],
        ['Findings that must have been fixed', 'must have been fixed'],
        ['Which findings do not need to be fixed?', 'not fixed'],
        ['Findings that need fixed', 'need fixed'],
        ['Findings that still need to get fixed', 'to get fixed'],
        ['Findings being fixed', 'being fixed'],
        ['Which findings should we get fixed?', 'to get fixed'],
        ['Findings we want fixed', 'want fixed'],
        ['Do not hide fixed findings', 'hide fixed'],
        ['Which findings should be open?', 'to be open'],
        ['Findings except those to be fixed', 'except fixed'],
        ['All findings but those that are not fixed', 'not fixed'],
        ['Findings that are not necessarily fixed', 'not fixed'],
        ['Findings in checkout but fixed', 'but fixed'],
      ] as const) {
        const { plan: read, explanation } = plan(question);
        expect(read.findings?.status, question).toBeNull();
        expect(explanation, question).toMatch(new RegExp('Not applied: [^.]*' + word));
      }
      const late = plan('Cases that should have been closed');
      expect(late.plan.cases).toMatchObject({ status: null, q: null });
      expect(late.explanation).toContain('Not applied: should have been closed.');
      // The plan holds one verdict, so "still to be confirmed" cannot be asked for.
      const verdict = plan('Which cases need to be confirmed?');
      expect(verdict.plan.cases).toMatchObject({ verdict: null, q: null });
      expect(verdict.explanation).toContain('Not applied: to be confirmed.');
    });

    it('still reads a status that was reached as a filter', () => {
      for (const [question, status] of [
        ['Which critical findings are fixed?', ['fixed']],
        ['Findings fixed this week', ['fixed']],
        ['Which findings has been fixed?', ['fixed']],
        ['Which findings have been triaged?', ['triaged']],
        ['Which findings have we fixed?', ['fixed']],
        ['Do we have fixed findings?', ['fixed']],
        ['Can you list the fixed findings?', ['fixed']],
        ['Which findings are still open?', ['open']],
        ['Findings left open', ['open']],
        ['Findings that are critical but fixed', ['fixed']],
        ['Nothing but fixed findings', ['fixed']],
        ['Get fixed findings', ['fixed']],
      ] as const) {
        const { plan: read, explanation } = plan(question);
        expect(read.findings, question).toMatchObject({ status, q: null });
        expect(explanation, question).not.toContain('Not applied:');
      }
      expect(plan('Which cases were closed?').plan.cases?.status).toBe('closed');
      expect(plan('Which cases have been closed?').plan.cases?.status).toBe('closed');
    });

    it('leaves nothing out when a report or a list only sounds like it', () => {
      const without = (...gone: string[]) =>
        FINDING_STATUSES.filter((status) => !gone.includes(status));
      // "Found to be" reports a state, and nothing in it says that work is left.
      for (const [question, note] of [
        ['Which findings were found to be false positives?', 'be false positive'],
        ['Which critical findings were reported to be fixed?', 'be fixed'],
        ['Findings reported to actually be fixed', 'be fixed'],
        ['Findings that turned out to be false positives', 'be false positive'],
        ['Which findings are supposed to be fixed?', 'supposed to be fixed'],
        ['Which findings might be false positives?', 'might be false positive'],
        ['Which findings may be fixed already?', 'may be fixed'],
        ['Findings expected to be false positives', 'expected to be false positive'],
        ['I want all critical findings fixed', 'want fixed'],
        ['We need these findings closed and fixed', 'fixed'],
      ] as const) {
        const { plan: read, explanation } = plan(question);
        expect(read.findings?.status, question).toBeNull();
        expect(explanation, question).toMatch(new RegExp('Not applied: [^.]*' + note));
        expect(explanation, question).not.toContain('Excluded:');
      }
      for (const [question, severity, status] of [
        ['Show me findings but critical only', ['critical'], null],
        ['Findings but critical and high only', ['high', 'critical'], null],
        ['Findings but the critical ones only', ['critical'], null],
        ['Findings but false positives only', null, ['false_positive']],
        ['Which critical findings are not fixed and open?', ['critical'], ['open']],
        ['Critical findings not fixed, open', ['critical'], ['open']],
        ['Hide false positives, open only', null, ['open']],
        ['Hide medium, critical only', ['critical'], null],
        ['Findings, critical only', ['critical'], null],
        ['Exclude low, open only', ['info', 'medium', 'high', 'critical'], ['open']],
      ] as const) {
        const { plan: read, explanation } = plan(question);
        expect(read.findings?.severity, question).toEqual(severity);
        expect(read.findings?.status, question).toEqual(status);
        expect(explanation, question).not.toContain('Not applied:');
      }
      // "Open" after another word for leaving out could be meant either way.
      const listed = plan('Exclude fixed and open findings');
      expect(listed.plan.findings?.status).toEqual(without('fixed'));
      expect(listed.explanation).toContain('Not applied: exclude open.');
      const mixed = plan('Show everything except low, medium and open').plan.findings;
      expect(mixed).toMatchObject({ status: null, severity: ['info', 'high', 'critical'] });
      expect(plan('Findings except low and fixed').plan.findings?.status).toBeNull();
      expect(plan('Findings that are not open or fixed').plan.findings?.status).toEqual(
        without('open', 'fixed')
      );
      expect(plan('Findings not critical only').plan.findings?.severity).toBeNull();
    });

    it('reads the short signs for leaving a value out', () => {
      const without = <T extends string>(values: readonly T[], ...gone: T[]) =>
        values.filter((value) => !gone.includes(value));
      for (const question of [
        'Critical findings w/o false positives',
        'Critical findings status != false_positive',
        'Critical findings status!=false_positive',
        'Critical findings status <> false_positive',
        'Critical findings -false_positive',
        'Critical findings -status:false_positive',
        'Critical findings !false_positive',
        'Critical findings status:!false_positive',
        'Critical findings status:-false_positive',
      ]) {
        const { plan: read, explanation } = plan(question);
        expect(read.findings, question).toMatchObject({
          severity: ['critical'],
          status: without(FINDING_STATUSES, 'false_positive'),
          q: null,
        });
        expect(explanation, question).toContain('Excluded: false positive.');
      }
      expect(plan('findings severity!=low').plan.findings?.severity).toEqual(
        without(SEVERITIES, 'low')
      );
      // A list mark or a hyphen inside a name is no such sign.
      expect(plan('- critical findings').plan.findings?.severity).toEqual(['critical']);
      expect(plan('findings in pre-fixed-build').plan.findings?.status).toBeNull();
      expect(plan('findings -checkout').plan.findings?.q).toBe('checkout');
    });

    it('names every value that reached no filter', () => {
      for (const [question, note] of [
        ['Which assets are critical?', 'Not applied: critical.'],
        ['Critical events today', 'Not applied: critical.'],
        ['Scanner and posture findings', 'Not applied: posture.'],
        ['Benign and suspicious cases', 'Not applied: suspicious.'],
        ['Failed and denied sign-in events', 'Not applied: denied.'],
      ] as const)
        expect(plan(question).explanation, question).toContain(note);
      // Sign-in words are not looked up in the other record types that are searched.
      const mixed = plan('Are there any cases about failed sign-ins?');
      expect(mixed.plan).toMatchObject({
        targets: ['cases', 'events'],
        events: { outcome: 'failure' },
      });
      expect(mixed.explanation).toContain(
        'Sign-in words, event actions and outcomes filter events only.'
      );
      expect(plan('Failed sign-in events').explanation).not.toContain('filter events only');
      expect(plan('Which critical findings are fixed?').explanation).not.toContain('Not applied');
    });

    it('says when a keyword is not used', () => {
      const long = plan('findings about alpha bravo delta gamma kappa omega sigma');
      expect(long.plan.findings?.q).toBe('alpha bravo delta gamma kappa omega');
      expect(long.explanation).toContain('Only the first 6 keywords are used.');
      expect(plan('Failed sign-in events for mallory').explanation).toContain(
        'Keywords are not looked up in events.'
      );
      expect(plan('sql findings').explanation).not.toMatch(/Only the first|not looked up/);
    });

    it('says when none of the record types the question points to was selected', () => {
      const note = 'The question points to events, which is not selected.';
      expect(plan('Failed sign-in events', ['findings', 'assets']).explanation).toContain(note);
      expect(plan('Failed sign-in events', ['events']).explanation).not.toContain('not selected');
      expect(plan('Critical findings', null).explanation).not.toContain('not selected');
    });

    it('ignores request, ranking and recency words', () => {
      for (const question of [
        'Give me all critical findings',
        'What are the latest critical findings?',
        'Are there any new critical findings?',
        "Show me every critical finding we've got",
        'What are our top critical findings?',
        "What's the worst critical finding?",
        'Any more critical findings?',
        "Let's see today's critical findings",
        'What critical findings did we get this week?',
        'Critical findings from the last 2 weeks',
        'Critical findings found yesterday',
        'Critical findings in the past month',
      ])
        expect(plan(question).plan, question).toMatchObject({
          targets: ['findings'],
          findings: { severity: ['critical'], status: null, q: null },
        });
      // Words that can describe a weakness stay required.
      expect(plan('Give me the latest critical sql findings').plan.findings?.q).toBe('sql');
    });

    it('uses one time range for the event filter and its explanation', () => {
      for (const [phrase, hours] of [
        ['today', 24],
        ['yesterday', 48],
        ['this week', 7 * 24],
        ['last week', 7 * 24],
        ['in the last 2 weeks', 14 * 24],
        ['in the past month', 30 * 24],
        ['in the last 1000 hours', 1000],
        ['in the last 24h', 24],
        ['in the last 365 days', SEARCH_EVENT_RANGE_MAX_DAYS * 24],
      ] as const)
        expect(plan('Failed sign-in events ' + phrase).plan.events, phrase).toMatchObject({
          outcome: 'failure',
          since: hoursAgo(hours),
        });
      const mixed = plan('Show failed sign-ins and cases from the last 1000 hours');
      expect(mixed.plan).toMatchObject({
        targets: ['cases', 'events'],
        events: { since: hoursAgo(1000) },
      });
      expect(mixed.explanation).toContain('The time range applies to events only.');
      // A range it cannot read is reported, not claimed.
      const vague = plan('Failed sign-in events in the last few weeks');
      expect(vague.plan.events?.since).toBeNull();
      expect(vague.explanation).toContain('The time range was not understood');
      expect(vague.explanation).not.toContain('applies to events only');
    });

    it('searches the record types the question names, within the ones requested', () => {
      for (const [question, targets] of [
        // The four questions the search screen suggests, sent with every record type ticked.
        ['Critical overdue open findings', ['findings']],
        ['Open high severity cases', ['cases']],
        ['Failed sign-in events', ['events']],
        ['Domain and edge function assets', ['assets']],
        ['Do we have any critical findings?', ['findings']],
        ['List our domains', ['assets']],
        ['What happened in the last 24 hours?', ['events']],
        // Without a named record type, keywords are still looked up in every record that has them.
        ['Cross-site scripting', ['findings', 'cases', 'assets']],
        ['exposed storage buckets', ['findings', 'cases', 'assets']],
        ['sql injection in repo acme/checkout', ['findings', 'cases', 'assets']],
      ] as const) {
        expect(plan(question).plan.targets, question).toEqual(targets);
        expect(plan(question, null).plan.targets, question).toEqual(targets);
      }
      // Requested types are a limit, never widened, and are used as given when none is named.
      expect(plan('Critical findings', ['findings', 'cases']).plan.targets).toEqual(['findings']);
      expect(plan('Critical findings', ['cases']).plan.targets).toEqual(['cases']);
      expect(plan('Failed sign-in events', ['findings', 'assets']).plan.targets).toEqual([
        'findings',
        'assets',
      ]);
    });

    it('reads names and spaced sources without splitting or shortening them', () => {
      for (const [question, q] of [
        ['findings in acme/site', 'acme site'],
        ['findings in acme/billing-account', 'acme billing account'],
        ['Cross-site scripting findings', 'cross site scripting'],
      ] as const)
        expect(plan(question), question).toMatchObject({
          plan: { targets: ['findings'], findings: { status: null, q } },
          explanation: expect.not.stringContaining('asset kind') as string,
        });
      expect(plan('assets domain:example.com').plan.assets).toMatchObject({
        kind: ['domain'],
        q: 'example com',
      });
      for (const [question, source] of [
        ['Show cloud posture findings', 'cloud_posture'],
        ['deep analysis findings', 'deep_analysis'],
        ['posture findings', 'posture'],
      ] as const)
        expect(plan(question).plan.findings, question).toMatchObject({ source, q: null });
      expect(plan('open/triaged critical/high findings').plan.findings).toMatchObject({
        severity: ['high', 'critical'],
        status: ['open', 'triaged'],
        q: null,
      });
      // Text shaped like the reader's own markers is only text.
      expect(plan('findings about <bogus> tags').plan.findings?.q).toBe('bogus tags');
    });

    it('reads repeated filler words in a long question without backtracking', () => {
      for (const words of [
        'not actually ',
        'should still yet ',
        'be reviewed and ',
        'but the ',
        'i want all ',
        'but critical and ',
        'findings to be ',
        ', low ',
      ]) {
        const started = performance.now();
        plan(words.repeat(500).slice(0, 500));
        expect(performance.now() - started, words).toBeLessThan(500);
      }
    });

    it('keeps the explanation within its column and still says what was not applied', () => {
      // The shortest values name the most of them, and each one used to repeat its negation.
      const values = [
        ...new Set<string>([...EVENT_ACTIONS, ...ASSET_KINDS, ...FINDING_STATUSES, ...SEVERITIES]),
      ].sort((a, b) => a.length - b.length);
      const longest = (start: string, join: string) =>
        values.reduce(
          (text, value) =>
            text.length + join.length + value.length > 490 ? text : text + join + value,
          start + values[0]
        ) + ' xx not yy';
      const listed = plan(longest('excluding just ', ' or ')).explanation;
      expect(listed).toMatch(/Not applied: excluding low, read, repo, site and \d+ more\./);
      for (const question of [
        longest('excluding just ', ' or '),
        longest('excluding ', ' or '),
        longest('excluding just ', '. excluding just '),
        ['no', 'not', 'except', 'exclude', 'hide', 'ignore', 'never', 'omit', 'skip', 'without']
          .map((word) => word + ' ' + values.slice(0, 8).join(' or '))
          .join('. ')
          .slice(0, 500),
      ]) {
        expect(question.length, question).toBeGreaterThan(400);
        expect(question.length, question).toBeLessThanOrEqual(500);
        const { explanation } = plan(question);
        expect(explanation.length, question).toBeLessThanOrEqual(SEARCH_EXPLANATION_MAX);
        expect(explanation, question).toContain('Not applied:');
      }
      // The last resort, for vocabularies that grow: never cut inside a word.
      const long = 'Not applied: not scanner. ' + 'checkout '.repeat(200);
      const cut = limitExplanation(long);
      expect(cut.length).toBeLessThanOrEqual(SEARCH_EXPLANATION_MAX);
      expect(cut).toMatch(/^Not applied: not scanner\. (?:checkout )+\.\.\.$/);
      expect(limitExplanation('Short.')).toBe('Short.');
    });
  });

  it('marks stored security_searches question, plan and explanation as untrusted', () => {
    const row = securitySearchFromRow({
      id: randomUUID(),
      account_id: randomUUID(),
      question: 'open critical findings',
      requested_targets: ['findings'],
      requested_limit: 10,
      state: 'done',
      mode: 'fallback',
      fallback_reason: 'switched_off',
      plan: validResponse.plan,
      explanation: 'Fallback search',
      model_call_id: null,
      attempts: 1,
      created_at: NOW,
      started_at: NOW,
      finished_at: NOW,
    });
    expect(row.question).toEqual({ untrusted: true, text: 'open critical findings' });
    expect(row.explanation).toEqual({ untrusted: true, text: 'Fallback search' });
    expect(row.plan).toEqual({ untrusted: true, text: JSON.stringify(validResponse.plan) });
  });
});
