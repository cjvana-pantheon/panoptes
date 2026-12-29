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

  it('fails closed when required prose is completely redacted', () => {
    expect(() =>
      sanitizeRedteamAgentOutput({
        ...draft,
        summary: 'Bearer synthetic-principal-secret',
      })
    ).toThrow();
  });
});
