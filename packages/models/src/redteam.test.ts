import { describe, expect, it } from 'vitest';
import { sanitizeRedteamAgentOutput } from './redteam.js';

const draft = {
  assessment: 'confirmed',
  summary: 'Synthetic red-team draft',
  note: 'Human review is required.',
  finding: {
    title: 'Synthetic tenant isolation draft',
    severity: 'high',
    confidence: 'likely',
    reproduction: 'Use the synthetic example route.',
    impact: 'Synthetic impact statement.',
    remediation: 'Enforce tenant authorization in the synthetic route.',
  },
  new_surfaces: [
    {
      kind: 'route',
      location: 'https://example.test/api/users',
      method: 'GET',
      reach: 'user',
      params: [],
      tags: [],
      source: 'code:routes.ts:1',
    },
  ],
} as const;

describe('red-team agent output sanitization', () => {
  it('preserves useful synthetic structure and ordinary remediation language', () => {
    const cleaned = sanitizeRedteamAgentOutput(draft);
    expect(cleaned.finding?.remediation).toBe(
      'Enforce tenant authorization in the synthetic route.'
    );
    expect(cleaned.new_surfaces[0]?.location).toBe('https://example.test/api/users');
  });

  it('removes secrets from prose and source-like fields before storage', () => {
    const secret = 'Bearer synthetic-principal-secret';
    const cleaned = sanitizeRedteamAgentOutput({
      ...draft,
      summary: `Observed ${secret}`,
      finding: { ...draft.finding, reproduction: `Observed ${secret}` },
      new_surfaces: [
        {
          ...draft.new_surfaces[0],
          note: secret,
          tags: [secret, 'tenant-param'],
        },
      ],
    });
    expect(JSON.stringify(cleaned)).not.toContain(secret);
    expect(cleaned.new_surfaces[0]?.note).toBeUndefined();
    expect(cleaned.new_surfaces[0]?.tags).toEqual(['tenant-param']);
  });

  it('keeps redacted fields within their schema bounds', () => {
    const suffix = ' password: a';
    const title = 'x'.repeat(500 - suffix.length) + suffix;
    const summaryBase = 'safe summary with words. '.repeat(200);
    const summary = summaryBase.slice(0, 4000 - suffix.length) + suffix;
    expect(title).toHaveLength(500);
    expect(summary).toHaveLength(4000);
    const cleaned = sanitizeRedteamAgentOutput({
      ...draft,
      summary,
      finding: { ...draft.finding, title },
    });
    expect(cleaned.finding?.title).toHaveLength(500);
    expect(cleaned.finding?.title).toContain('[redacted]');
    expect(cleaned.summary.length).toBeLessThanOrEqual(4000);
    expect(cleaned.summary.length).toBeGreaterThan(0);
    expect(cleaned.summary).toContain('[redacted]');
  });

  it('fails closed when required prose is completely redacted', () => {
    expect(() =>
      sanitizeRedteamAgentOutput({
        ...draft,
        summary: 'Bearer synthetic-principal-secret',
      })
    ).toThrow();
  });
});

describe('red-team finding credential clauses', () => {
  it('redacts finding prose while preserving safe URLs and source syntax', () => {
    const cleaned = sanitizeRedteamAgentOutput({
      ...draft,
      finding: {
        ...draft.finding,
        title: 'Use Bearer shortpin',
        reproduction: 'Use Bearer shortpin to reproduce at https://example.test/api/users.',
        impact: 'The password is violet garden. Rotate it.',
        remediation:
          'Keep https://example.com/password:abc and const password: abc = getPassword(); rotate it.',
      },
    });
    const serialized = JSON.stringify(cleaned.finding);
    expect(serialized).not.toContain('shortpin');
    expect(serialized).not.toContain('violet garden');
    expect(serialized).not.toContain('shortpass');
    expect(cleaned.finding?.reproduction).toContain('https://example.test/api/users');
    expect(cleaned.finding?.remediation).toContain('https://example.com/password:abc');
    expect(cleaned.finding?.remediation).toContain('const password: abc = getPassword();');
    expect(cleaned.finding?.impact).toBe('The password is [redacted]. Rotate it.');
  });
});

describe('offensive action sanitization', () => {
  it('redacts secrets from structured offensive action drafts', () => {
    const secret = 'Bearer synthetic-principal-secret';
    const cleaned = sanitizeRedteamAgentOutput({
      ...draft,
      offensive_actions: [
        {
          action: 'brute_force',
          surface_id: '00000000-0000-4000-8000-000000000002',
          principal_ids: ['00000000-0000-4000-8000-000000000003'],
          attempts: 2,
          body_template: `{"password":"${secret}","next":"{{authorization}}"}`,
          content_type: 'application/json',
        },
      ],
    });
    expect(cleaned.offensive_actions).toHaveLength(1);
    expect(JSON.stringify(cleaned)).not.toContain(secret);
  });
});
