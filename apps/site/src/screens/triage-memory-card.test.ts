import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  driftSeverityDisplay,
  exceptionDriftItemClientSchema,
  findingPrecedentClientSchema,
  findingsPrecedentsClientSchema,
  precedentMatchSummary,
  precedentSignalLabel,
  precedentStatusLabel,
  precedentStatusTone,
  precedentSuggestionDisplay,
  workflowExceptionsDriftClientSchema,
} from './triage-memory-card.js';

describe('triage-memory UI schemas and view helpers', () => {
  it('validates untrusted precedent payloads and rejects unwrapped text', () => {
    const validPrecedent = {
      finding_id: '11111111-1111-4111-8111-111111111111',
      title: { untrusted: true as const, text: 'Reflected XSS in filter response handler' },
      status: 'false_positive' as const,
      severity: 'high' as const,
      repo: { untrusted: true as const, text: 'demo/api-service' },
      path: { untrusted: true as const, text: 'apps/api/src/routes/filter.ts' },
      similarity_score: 96,
      matched_signals: ['exact_rule_id', 'same_repo', 'same_directory', 'token_overlap'] as const,
      rationale: {
        untrusted: true as const,
        text: 'Response content-type is pinned to application/json.',
      },
      decided_at: '2026-12-01T10:00:00.000Z',
    };

    expect(findingPrecedentClientSchema.safeParse(validPrecedent).success).toBe(true);
    expect(
      findingPrecedentClientSchema.safeParse({
        ...validPrecedent,
        rationale: 'raw unwrapped rationale',
      }).success
    ).toBe(false);
    expect(
      findingPrecedentClientSchema.safeParse({
        ...validPrecedent,
        title: 'raw unwrapped title',
      }).success
    ).toBe(false);

    expect(
      findingsPrecedentsClientSchema.safeParse({
        finding_id: '22222222-2222-4222-8222-222222222222',
        precedents: [validPrecedent],
        suggestion: {
          kind: 'promote_suppression_rule',
          message:
            '3 similar findings were marked false positive; consider creating a scoped workspace suppression rule.',
        },
        advisory_note:
          'Institutional triage memory is advisory only and never auto-closes or auto-suppresses findings.',
      }).success
    ).toBe(true);
  });

  it('validates compensating-control drift payloads and rejects raw unwrapped drift signals', () => {
    const validItem = {
      exception_id: '33333333-3333-4333-8333-333333333333',
      finding_id: '44444444-4444-4444-8444-444444444444',
      title: { untrusted: true as const, text: 'Legacy downstream client requires TLS fallback' },
      repo: { untrusted: true as const, text: 'demo/api-service' },
      expires_at: '2026-12-19T12:00:00.000Z',
      compensating_controls: {
        untrusted: true as const,
        text: 'Edge termination pinned in nginx/tls.conf behind Cloudflare Access.',
      },
      drifted: true,
      drift_severity: 'high' as const,
      drift_signals: [
        {
          untrusted: true as const,
          text: 'Post-approval high finding (checkov:CKV_NGINX_TLS11) touches referenced compensating control path "nginx/tls.conf".',
        },
      ],
      recommendation:
        'Compensating control assumptions may be invalidated by post-approval findings or severity escalation.',
    };

    expect(exceptionDriftItemClientSchema.safeParse(validItem).success).toBe(true);
    expect(
      workflowExceptionsDriftClientSchema.safeParse({
        checked_count: 1,
        drifted_count: 1,
        items: [validItem],
      }).success
    ).toBe(true);
    expect(
      exceptionDriftItemClientSchema.safeParse({
        ...validItem,
        drift_signals: ['raw unwrapped signal'],
      }).success
    ).toBe(false);
  });

  it('maps precedent statuses, signals, suggestions, and drift severities to brand tones', () => {
    expect(precedentStatusLabel('false_positive')).toBe('False positive');
    expect(precedentStatusLabel('accepted_risk')).toBe('Accepted risk');
    expect(precedentStatusLabel('fixed')).toBe('Fixed');

    expect(precedentStatusTone('false_positive')).toBe('neutral');
    expect(precedentStatusTone('accepted_risk')).toBe('warn');
    expect(precedentStatusTone('fixed')).toBe('go');

    expect(precedentMatchSummary(96, 'false_positive')).toBe('96% match - False positive');
    expect(precedentSignalLabel('exact_rule_id')).toBe('Exact rule');
    expect(precedentSignalLabel('same_directory')).toBe('Same directory');
    expect(precedentSignalLabel('token_overlap')).toBe('Token overlap');

    expect(precedentSuggestionDisplay('promote_suppression_rule')).toEqual({
      label: 'Suppression rule candidate',
      tone: 'signal',
      dot: false,
    });
    expect(precedentSuggestionDisplay('likely_real_regression')).toEqual({
      label: 'Likely regression',
      tone: 'stop',
      dot: true,
    });
    expect(precedentSuggestionDisplay('prior_risk_acceptance')).toEqual({
      label: 'Prior risk exception',
      tone: 'warn',
      dot: false,
    });

    expect(driftSeverityDisplay('high')).toEqual({
      label: 'Control drift: High',
      tone: 'stop',
      dot: true,
    });
    expect(driftSeverityDisplay('medium')).toEqual({
      label: 'Control drift: Medium',
      tone: 'warn',
      dot: false,
    });
    expect(driftSeverityDisplay('none')).toBeNull();
  });

  it('keeps triage-memory-card.tsx strictly ASCII-only and free of raw hex colors', () => {
    const content = readFileSync(new URL('./triage-memory-card.tsx', import.meta.url), 'utf8');
    for (let i = 0; i < content.length; i += 1) {
      expect(content.charCodeAt(i), `non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
    }
    expect(content).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
  });
});
