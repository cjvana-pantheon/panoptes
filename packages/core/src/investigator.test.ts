import { describe, expect, it } from 'vitest';
import {
  assignmentSchema,
  caseContextSchema,
  evidenceSchema,
  redactBriefProse,
  redactCaseText,
} from './investigator.js';

const aggregate = {
  severity: 'medium',
  alerts: 0,
  events: 0,
  signals: [],
  truncated: false,
};
const text = (value: string) => ({ untrusted: true, text: value });
const now = '2026-03-01T08:00:00.000Z';
const context = {
  title: text('Checkout export volume'),
  status: 'open',
  verdict: 'undetermined',
  opened_at: now,
  updated_at: now,
  last_alert_at: now,
  assigned: false,
  services: [],
  actors: [],
  timeline: [],
  alerts: [],
  events: [],
  totals: {
    services: 0,
    actors: 0,
    timeline: 0,
    alerts: 0,
    events: 0,
    notes: 0,
    conclusions: 0,
    reported_events: 0,
    missing_events: 0,
  },
  truncated: false,
  redacted: false,
  omissions: [],
};

describe('case investigator contract', () => {
  it('accepts the original signal format and the bounded redacted extension', () => {
    expect(evidenceSchema.parse(aggregate)).toEqual(aggregate);
    const assignment = {
      id: '00000000-0000-4000-8000-000000000001',
      evidence: { ...aggregate, context },
    };
    expect(assignmentSchema.parse(assignment)).toEqual(assignment);
    expect(caseContextSchema.parse(context)).toEqual(context);
  });
  it('rejects unknown payload fields, trusted, oversized or unredacted labels and invalid references', () => {
    for (const overrides of [
      { raw: {} },
      { title: 'Title' },
      { title: { text: 'Title', untrusted: false } },
      { title: { ...text('Title'), data: {} } },
      { title: text('Title '.repeat(40)) },
      { title: text('token = private fixture') },
      { actors: [{ ref: 1, kind: 'user', name: text('person@example.invalid'), role: null }] },
      { services: [{ ref: 13, name: text('checkout'), events: 1 }] },
      {
        services: Array.from({ length: 13 }, () => ({ ref: 1, name: text('checkout'), events: 1 })),
      },
      {
        events: [
          {
            action: 'read',
            actor: 'user',
            at: now,
            outcome: 'success',
            actor_ref: null,
            target_kind: null,
            target_ref: null,
            service_ref: null,
            provider: null,
            alerts: [],
            direct: true,
            detail: {},
          },
        ],
      },
      { omissions: ['custom'] },
    ])
      expect(
        evidenceSchema.safeParse({ ...aggregate, context: { ...context, ...overrides } }).success
      ).toBe(false);
  });
});

describe('plain case text', () => {
  it('keeps ordinary evidence, normalizes whitespace and is stable on a second pass', () => {
    expect(redactCaseText('  Jane Smith\n  checked export counts. ')).toBe(
      'Jane Smith checked export counts.'
    );
    for (const plain of [
      'The billing export completed at 10:45 UTC.',
      'Update: The operator reported four exports. Outcome: expected.',
      'Observations: The account recorded 16 sign-ins. Limitations: Retention window is 30 days. Limits: Prior logs are unavailable. Limit: 50 rows. Evidence: [1] [2].',
      'Notes: Context: Gaps: Facts: Rationale: Timeline: Caveats: Attribution: Unknowns: Scope: Signals: Events: Findings: Details: Recommendations: Next steps: Verdict: Confidence: Uncertainties: Redactions: Sampling: Missing: Background: Overview: Conclusions: Analysis: Activity: Behavior: Risks: Severity: Window: Period: Duration: Actors: Services: Targets: Sources: Open questions: Reviewed.',
      'Assessments: Results: Impacts: Actions: Alerts: Reasons: Incidents: Cases: Outcomes: Updates: Follow-ups: Expected.',
      'Checkout alert. Confirm the roster with the shift lead.',
      'shop.checkout',
      'A password_changed event [1] preceded key_created activity [2].',
      'team-owner',
      'Check the deployment before taking action.',
      'Saved [redacted] for review.',
    ])
      expect(redactCaseText(plain)).toBe(plain);
    expect(redactCaseText('   ')).toBe('');
  });

  it('rejects secrets, ambiguous fragments, identifiers and opaque strings before slicing', () => {
    const marker = 'syntheticvalue';
    for (const sample of [
      'api_key=' + marker,
      'Secret: ' + marker,
      'authorization: Basic ' + marker,
      'Access Token\n' + marker,
      'Cookie: sid=' + marker,
      'Password is ' + marker,
      'http://demo.fake/' + marker + '?other=1',
      'postgres://user:' + marker + '@db.invalid/db',
      'foo@' + marker + '.invalid',
      'X-Custom-Token: ' + marker,
      'X-Custom-Header: ' + marker,
      'Custom-Header: ' + marker,
      'Status: session_key ' + marker,
      'Observations: Bearer ' + marker,
      'Evidence: api_key=' + marker,
      'Source: https://example.invalid/' + marker,
      'HMAC_KEY ' + marker,
      'database_URL ' + marker,
      'customCredential ' + marker,
      'tokenValue ' + marker,
      'HMAC_KEY = ' + marker,
      'signing key: ' + marker,
      'refreshToken = ' + marker,
      'client_secret=' + marker,
      'OTP ' + marker,
      'a=' + marker,
      'Bearer ' + marker,
      'private-key ' + marker,
      'x-api-key ' + marker,
      'sk_' + marker,
      'ghp_' + marker,
      'xoxb-' + marker,
      'pk_live_' + marker,
      'PANOPTES_Xy12abcd_' + marker.repeat(2),
      'pansl_' + marker.repeat(3),
      '-----BEGIN PRIVATE KEY-----\n' + marker + '\n-----END PRIVATE KEY-----',
      'secret\u200b: ' + marker,
      'private ' + marker.repeat(2),
      'eyJ' + marker + '.eyJ' + marker + '.payload',
      '{"password":"' + marker + '"}',
      'ＴＯＫＥＮ = ' + marker,
    ]) {
      const value = redactCaseText('Checked one order. ' + sample);
      expect(value).not.toContain(marker);
      expect(value).toContain('[redacted]');
      expect(redactCaseText(value)).toBe(value);
    }
    // Short/punctuation-heavy JWT-prefixed tokens are redacted identically by both redactors.
    for (const shortJwt of ['eyJ--__abcd12', 'eyJ_12-34ab']) {
      expect(redactCaseText(`Observed ${shortJwt} in logs.`)).toBe('Observed [redacted] in logs.');
      expect(redactBriefProse(`Observed ${shortJwt} in logs.`)).toBe(
        'Observed [redacted] in logs.'
      );
    }
    for (const value of [
      '192.0.2.31',
      '2030:db8::1',
      'ABCDEF0123456789',
      'A'.repeat(21),
      '99'.repeat(6),
      'a'.repeat(20001),
      'X-Custom-Header: ' + marker,
      'Secret: ' + marker,
    ])
      expect(redactCaseText(value)).toBe('[redacted]');
  });
});

describe('brief prose redaction', () => {
  it('preserves multi-sentence security prose, benign headings and timestamps with zero truncation and is idempotent', () => {
    const samples = [
      'The account showed unauthenticated sign-in attempts without a password reset, token revocation, webhook alert, authorization failure, or credential rotation.',
      'Observations: No authentication, authorization, authorized session, passwords, tokens, tokenized links, tokenization, webhooks, credentials, secret scanning, secrets, signature verification, signatures, key rotation, keys, status code 403, codes, cookie flags, cookies, sessions, pin checks, pins, passkey, or passkeys changed. Limits: Retention window is 30 days. Evidence: [1] [2] [14].',
      'Summary: A dormant user account recorded 14 signal groups from 2026-12-19T15:40:00Z to 2026-12-19T15:48:00Z (15:40 UTC) with sign_in, session_refreshed, key_used, password_changed, and webhook_failed events; 100% of reads succeeded.',
      'Limitations: Risk-based and network-level telemetry are absent for the api_key actor and webhook_provider target. Gaps: Prior bearer token and API key rotation history is missing. Key findings: Confirm the "Dormant account revival" alert with the owner.',
      'The password is unchanged, the token is expired, the key is still active, and the secret is redacted from the snapshot.',
      'The webhook was triggered twice, the token was refreshed after sign-in, the key is expiring soon, and the authorization is failing repeatedly.',
      'Context: Scope: Attribution: Timeline: Note: Follow-up: Follow-ups: Caveats: Findings: Constraints: Reviewed.',
      'Saved [redacted] for review.',
    ];
    for (const prose of samples) {
      const first = redactBriefProse(prose);
      expect(first).toBe(prose);
      expect(redactBriefProse(first)).toBe(first);
    }
    expect(redactBriefProse('   ')).toBe('');
  });

  it('still fails closed on credential leaks, secret headers, URLs, emails, IPs and key shapes and stays idempotent', () => {
    const marker = 'syntheticvalue';
    const fixture = 'syntheticfixture';
    for (const [sample, forbidden] of [
      ['Bearer ' + fixture, fixture],
      ['Bearer ' + marker, marker],
      ['Token ' + fixture, fixture],
      ['Access Token\n' + fixture, fixture],
      ['Password: mysecret123', 'mysecret123'],
      ['Password is ' + marker, marker],
      ['Password is mysecret123', 'mysecret123'],
      ['Password was mysecret123', 'mysecret123'],
      ['Password is "running"', 'running'],
      ['Secret: ' + marker, marker],
      ['Secret is ' + marker, marker],
      ['Authorization: Basic ' + marker, marker],
      ['Cookie: sid=' + marker, marker],
      ['API key: ' + marker, marker],
      ['signing key: ' + marker, marker],
      ['Key: ' + marker, marker],
      ['X-Custom-Header: ' + marker, marker],
      ['X-Custom-Token: ' + marker, marker],
      ['Custom-Header: ' + marker, marker],
      ['api_key=abc12345', 'abc12345'],
      ['a=' + marker, marker],
      ['token = private fixture', 'private'],
      ['refreshToken = ' + marker, marker],
      ['HMAC_KEY ' + marker, marker],
      ['session_key ' + marker, marker],
      ['database_URL ' + marker, marker],
      ['tokenValue ' + marker, marker],
      ['customCredential ' + marker, marker],
      ['OTP 482910', '482910'],
      ['PIN 1234', '1234'],
      ['sk-or-v1-abc1234567890', 'abc1234567890'],
      ['sk_' + marker, marker],
      ['ghp_' + marker, marker],
      ['xoxb-' + marker, marker],
      ['sb_secret_abc1234567890', 'abc1234567890'],
      ['panoptes_Xy12abcd_' + marker, marker],
      ['AKIAIOSFODNN7EXAMPLE', 'AKIAIOSFODNN7EXAMPLE'],
      ['eyJ' + marker + '.eyJ' + marker + '.payload', marker],
      ['https://evil.example/a', 'evil.example'],
      ['postgres://user:' + marker + '@db.invalid/db', marker],
      ['ops@company.com', 'company.com'],
      ['192.0.2.31', '192.0.2.31'],
      ['2030:db8::1', '2030:db8::1'],
      ['-----BEGIN PRIVATE KEY-----\n' + marker + '\n-----END PRIVATE KEY-----', marker],
      ['secret\u200b: ' + marker, marker],
      ['{"password":"' + marker + '"}', marker],
      ['ＴＯＫＥＮ = ' + marker, marker],
    ] as const) {
      const standalone = redactBriefProse(sample);
      expect(standalone, sample).toBe('[redacted]');
      expect(redactBriefProse(standalone)).toBe(standalone);

      const prefixed = redactBriefProse('Observed sign-ins. ' + sample);
      expect(prefixed, sample).not.toContain(forbidden);
      expect(prefixed, sample).toContain('[redacted]');
      expect(redactBriefProse(prefixed)).toBe(prefixed);
    }
  });
});
