import { describe, expect, it } from 'vitest';
import { label } from '../enums.js';
import {
  canDirectAcceptRisk,
  defaultExceptionDaysForSeverity,
  exceptionOptionLabel,
  exceptionStateTone,
  formatRiskRegisterCsv,
  formatRiskRegisterJson,
  maxExceptionDaysForSeverity,
  neutralizeCsvCell,
  requiresCompensatingControls,
  validateRiskExceptionInput,
  type RiskExceptionEntry,
} from './risk-exceptions-model.js';

const sampleEntry = (overrides: Partial<RiskExceptionEntry> = {}): RiskExceptionEntry => ({
  id: '11111111-1111-4111-8111-111111111111',
  finding_id: '22222222-2222-4222-8222-222222222222',
  state: 'approved',
  title: { untrusted: true, text: 'Legacy TLS cipher in staging gateway' },
  severity: 'critical',
  requester: { untrusted: true, text: 'Security Lead' },
  rule_id: null,
  reviewer: { untrusted: true, text: 'Security Lead' },
  risk_owner_account_id: '33333333-3333-4333-8333-333333333333',
  risk_owner: { untrusted: true, text: 'Platform Owner' },
  requested_at: '2026-12-01T00:00:00.000Z',
  reason: { untrusted: true, text: 'Scheduled cutover to TLS 1.3 during Q4 freeze' },
  compensating_controls: {
    untrusted: true,
    text: 'Restricted to private VPC with mTLS ingress allowlist',
  },
  days: 14,
  decision_by: '2026-12-08T00:00:00.000Z',
  days_remaining: 5,
  expiring_soon: true,
  can_approve: false,
  can_decline: false,
  can_revoke: true,
  review_note: { untrusted: true, text: 'Approved for 14 days pending gateway upgrade' },
  expires_at: '2026-12-15T00:00:00.000Z',
  decided_at: '2026-12-01T00:00:00.000Z',
  revoked_by_account_id: null,
  revoked_by: null,
  revoked_at: null,
  revocation_note: null,
  renewed_from_id: null,
  ...overrides,
});

describe('formal risk exception UI helpers', () => {
  it('renders revoked label and enforces severity bounds and single-admin vs two-person labels', () => {
    expect(label('revoked')).toBe('Revoked');
    expect(maxExceptionDaysForSeverity('critical')).toBe(30);
    expect(maxExceptionDaysForSeverity('high')).toBe(90);
    expect(maxExceptionDaysForSeverity('low')).toBe(90);
    expect(defaultExceptionDaysForSeverity('critical')).toBe(14);
    expect(defaultExceptionDaysForSeverity('medium')).toBe(30);
    expect(requiresCompensatingControls('critical')).toBe(true);
    expect(requiresCompensatingControls('high')).toBe(false);

    expect(canDirectAcceptRisk({ role: 'admin', requireReview: false })).toBe(true);
    expect(canDirectAcceptRisk({ role: 'admin', requireReview: true })).toBe(false);
    expect(canDirectAcceptRisk({ role: 'member', requireReview: false })).toBe(false);

    expect(exceptionOptionLabel({ role: 'admin', requireReview: false })).toBe(
      'Accepted risk (formal exception)'
    );
    expect(exceptionOptionLabel({ role: 'admin', requireReview: true })).toBe(
      'Request risk exception (accepted risk)'
    );
    expect(exceptionOptionLabel({ role: 'member', requireReview: false })).toBe(
      'Request risk exception (accepted risk)'
    );
  });

  it('validates bounded duration and mandatory compensating controls for critical findings', () => {
    expect(
      validateRiskExceptionInput({
        severity: 'critical',
        daysRaw: '31',
        reasonRaw: 'Maintenance window',
        compensatingControlsRaw: 'WAF virtual patch',
      })
    ).toMatchObject({ ok: false, field: 'days' });

    expect(
      validateRiskExceptionInput({
        severity: 'critical',
        daysRaw: '14',
        reasonRaw: 'Maintenance window',
        compensatingControlsRaw: '   ',
      })
    ).toMatchObject({ ok: false, field: 'compensating_controls' });

    expect(
      validateRiskExceptionInput({
        severity: 'critical',
        daysRaw: '14',
        reasonRaw: 'Maintenance window',
        compensatingControlsRaw: 'mTLS enforced on ingress',
      })
    ).toEqual({
      ok: true,
      days: 14,
      reason: 'Maintenance window',
      compensatingControls: 'mTLS enforced on ingress',
    });

    expect(
      validateRiskExceptionInput({
        severity: 'high',
        daysRaw: '90',
        reasonRaw: 'Scheduled migration',
        compensatingControlsRaw: '',
      })
    ).toEqual({
      ok: true,
      days: 90,
      reason: 'Scheduled migration',
      compensatingControls: undefined,
    });

    expect(
      validateRiskExceptionInput({
        severity: 'high',
        daysRaw: '91',
        reasonRaw: 'Too long',
        compensatingControlsRaw: '',
      })
    ).toMatchObject({ ok: false, field: 'days' });
  });

  it('assigns semantic status tones including <= 7d expiring-soon warning', () => {
    expect(exceptionStateTone('pending')).toBe('warn');
    expect(exceptionStateTone('approved', 3)).toBe('warn');
    expect(exceptionStateTone('approved', 7)).toBe('warn');
    expect(exceptionStateTone('approved', 8)).toBe('signal');
    expect(exceptionStateTone('revoked')).toBe('stop');
    expect(exceptionStateTone('expired')).toBe('neutral');
    expect(exceptionStateTone('declined')).toBe('neutral');
    expect(exceptionStateTone('superseded')).toBe('neutral');
  });

  it('neutralizes CSV formula injection across =, +, -, @, tab, CR, and leading whitespace', () => {
    expect(neutralizeCsvCell('=CMD|"/C calc"!A0')).toBe('"\'=CMD|""/C calc""!A0"');
    expect(neutralizeCsvCell('+1+1')).toBe("'+1+1");
    expect(neutralizeCsvCell('-2+3')).toBe("'-2+3");
    expect(neutralizeCsvCell('@SUM(A1:A2)')).toBe("'@SUM(A1:A2)");
    expect(neutralizeCsvCell('\t=1+1')).toBe("'\t=1+1");
    expect(neutralizeCsvCell('\r=1+1')).toBe('"\'\r=1+1"');
    expect(neutralizeCsvCell('  =HYPERLINK("https://example.com")')).toBe(
      '"\'  =HYPERLINK(""https://example.com"")"'
    );
    expect(neutralizeCsvCell('Normal, "quoted"\nline')).toBe('"Normal, ""quoted""\nline"');
    expect(neutralizeCsvCell(null)).toBe('');
  });

  it('formats CSV and JSON risk registers with safe headers and neutralized payloads', () => {
    const hostile = sampleEntry({
      title: { untrusted: true, text: '=WEBSERVICE("https://example.com")' },
      reason: { untrusted: true, text: '+cmd, "quoted" reason' },
      compensating_controls: { untrusted: true, text: '@control-1' },
      revocation_note: { untrusted: true, text: '-revoked early' },
    });
    const csv = formatRiskRegisterCsv([hostile]);
    const lines = csv.trimEnd().split('\n');
    expect(lines).toHaveLength(2);
    expect(lines[0]).toBe(
      'exception_id,finding_id,finding_title,severity,state,days,days_remaining,expiring_soon,requester,risk_owner,reviewer,revoked_by,requested_at,decided_at,expires_at,revoked_at,renewed_from_id,reason,compensating_controls,review_note,revocation_note'
    );
    expect(lines[1]).toContain('"\'=WEBSERVICE(""https://example.com"")"');
    expect(lines[1]).toContain('"\'+cmd, ""quoted"" reason"');
    expect(lines[1]).toContain("'@control-1");
    expect(lines[1]).toContain("'-revoked early");

    const json = JSON.parse(
      formatRiskRegisterJson([sampleEntry()], { state: 'approved' }, '2026-12-10T00:00:00.000Z')
    ) as { count: number; filters: Record<string, unknown>; exceptions: Record<string, unknown>[] };
    expect(json.count).toBe(1);
    expect(json.filters).toEqual({ state: 'approved' });
    expect(json.exceptions[0]).toMatchObject({
      severity: 'critical',
      state: 'approved',
      days: 14,
      days_remaining: 5,
      expiring_soon: true,
      risk_owner: 'Platform Owner',
      compensating_controls: 'Restricted to private VPC with mTLS ingress allowlist',
    });
  });
});
