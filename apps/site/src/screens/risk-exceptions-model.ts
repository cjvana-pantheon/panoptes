import { z } from 'zod';
import {
  CRITICAL_EXCEPTION_MAX_DAYS,
  EXCEPTION_EXPIRING_SOON_DAYS,
  EXCEPTION_MAX_DAYS,
  EXCEPTION_STATES,
  SEVERITIES,
  type AccountRole,
  type Severity,
} from '../enums.js';
import type { Tone } from './parity-ui.js';
import { outside } from './workflow-ui.js';

export type ExceptionState = (typeof EXCEPTION_STATES)[number];

export const activeRiskExceptionSchema = z.object({
  id: z.guid(),
  state: z.enum(['pending', 'approved']),
  days: z.int().min(1).max(EXCEPTION_MAX_DAYS),
  reason: outside,
  compensating_controls: outside.nullable(),
  risk_owner_account_id: z.guid().nullable(),
  risk_owner_name: outside.nullable(),
  requester_name: outside,
  reviewer_name: outside.nullable(),
  requested_at: z.string(),
  decided_at: z.string().nullable(),
  decision_by: z.string(),
  expires_at: z.string().nullable(),
  days_remaining: z.int().nullable(),
  expiring_soon: z.boolean(),
  renewed_from_id: z.guid().nullable(),
  can_approve: z.boolean(),
  can_decline: z.boolean(),
  can_revoke: z.boolean(),
});
export type ActiveRiskException = z.output<typeof activeRiskExceptionSchema>;

export const findingRiskExceptionSchema = z.object({
  require_review: z.boolean(),
  active_exception: activeRiskExceptionSchema.nullable(),
});
export type FindingRiskException = z.output<typeof findingRiskExceptionSchema>;

export const riskExceptionEntrySchema = z.object({
  id: z.guid(),
  finding_id: z.guid(),
  state: z.enum(EXCEPTION_STATES),
  initial_status: z.enum(['open', 'triaged', 'awaiting_promotion']).optional(),
  title: outside,
  severity: z.enum(SEVERITIES),
  requester: outside,
  rule_id: z.guid().nullable(),
  reviewer: outside.nullable(),
  risk_owner_account_id: z.guid().nullable(),
  risk_owner: outside.nullable(),
  requested_at: z.string(),
  reason: outside,
  compensating_controls: outside.nullable(),
  days: z.int(),
  decision_by: z.string(),
  days_remaining: z.int().nullable(),
  expiring_soon: z.boolean(),
  can_approve: z.boolean(),
  can_decline: z.boolean(),
  can_revoke: z.boolean(),
  review_note: outside.nullable(),
  expires_at: z.string().nullable(),
  decided_at: z.string().nullable(),
  revoked_by_account_id: z.guid().nullable(),
  revoked_by: outside.nullable(),
  revoked_at: z.string().nullable(),
  revocation_note: outside.nullable(),
  renewed_from_id: z.guid().nullable(),
});
export type RiskExceptionEntry = z.output<typeof riskExceptionEntrySchema>;

export const riskExceptionSummarySchema = z.object({
  pending: z.int().min(0),
  approved: z.int().min(0),
  expiring_soon: z.int().min(0),
  expiring_within_14d: z.int().min(0),
  revoked: z.int().min(0),
  expired: z.int().min(0),
  declined: z.int().min(0),
  superseded: z.int().min(0),
});
export type RiskExceptionSummary = z.output<typeof riskExceptionSummarySchema>;

export const activeOwnersSchema = z.object({
  owners: z.array(z.object({ id: z.guid(), name: outside })),
});
export type ActiveOwnerOption = z.output<typeof activeOwnersSchema>['owners'][number];

export function maxExceptionDaysForSeverity(severity: Severity): number {
  return severity === 'critical' ? CRITICAL_EXCEPTION_MAX_DAYS : EXCEPTION_MAX_DAYS;
}

export function defaultExceptionDaysForSeverity(severity: Severity): number {
  return severity === 'critical' ? 14 : 30;
}

export function requiresCompensatingControls(severity: Severity): boolean {
  return severity === 'critical';
}

export function canDirectAcceptRisk(params: {
  role: AccountRole;
  requireReview: boolean;
}): boolean {
  return params.role === 'admin' && !params.requireReview;
}

export function exceptionOptionLabel(params: {
  role: AccountRole;
  requireReview: boolean;
}): string {
  return canDirectAcceptRisk(params)
    ? 'Accepted risk (formal exception)'
    : 'Request risk exception (accepted risk)';
}

export function exceptionDurationHint(severity: Severity): string {
  if (severity === 'critical') {
    return 'Critical risk exceptions are capped at 30 days, require documented compensating controls, and automatically reopen on expiry.';
  }
  return 'Bounded to 1 to 90 days. Findings automatically reopen when the exception expires or severity changes.';
}

export function exceptionStateTone(state: ExceptionState, daysRemaining?: number | null): Tone {
  if (state === 'pending') return 'warn';
  if (state === 'revoked') return 'stop';
  if (state === 'approved') {
    if (
      daysRemaining !== null &&
      daysRemaining !== undefined &&
      daysRemaining <= EXCEPTION_EXPIRING_SOON_DAYS
    ) {
      return 'warn';
    }
    return 'signal';
  }
  return 'neutral';
}

export type RiskExceptionValidationResult =
  | {
      ok: true;
      days: number;
      reason: string;
      compensatingControls: string | undefined;
    }
  | {
      ok: false;
      field: 'days' | 'reason' | 'compensating_controls';
      message: string;
    };

export function validateRiskExceptionInput(input: {
  severity: Severity;
  daysRaw: string;
  reasonRaw: string;
  compensatingControlsRaw: string;
}): RiskExceptionValidationResult {
  const maxDays = maxExceptionDaysForSeverity(input.severity);
  const trimmedDays = input.daysRaw.trim();
  const parsedDays = Number(trimmedDays);
  if (!trimmedDays || !Number.isInteger(parsedDays) || parsedDays < 1 || parsedDays > maxDays) {
    return {
      ok: false,
      field: 'days',
      message: `Enter a whole number of days between 1 and ${maxDays}.`,
    };
  }
  const reason = input.reasonRaw.trim();
  if (!reason) {
    return {
      ok: false,
      field: 'reason',
      message: 'Enter a business justification for this risk exception.',
    };
  }
  if (reason.length > 2000) {
    return {
      ok: false,
      field: 'reason',
      message: 'Business justification must be 2,000 characters or fewer.',
    };
  }
  const controls = input.compensatingControlsRaw.trim();
  if (requiresCompensatingControls(input.severity) && !controls) {
    return {
      ok: false,
      field: 'compensating_controls',
      message: 'Compensating controls are required for critical risk exceptions.',
    };
  }
  if (controls.length > 2000) {
    return {
      ok: false,
      field: 'compensating_controls',
      message: 'Compensating controls must be 2,000 characters or fewer.',
    };
  }
  return {
    ok: true,
    days: parsedDays,
    reason,
    compensatingControls: controls || undefined,
  };
}

/**
 * Neutralizes spreadsheet formula injection on untrusted CSV cells before RFC 4180 quoting.
 * Prefixes values starting with =, +, -, @, tab, or carriage return (including after leading
 * spaces) with a single apostrophe so spreadsheet tools treat them strictly as literal text.
 */
export function neutralizeCsvCell(value: string | number | null | undefined): string {
  if (value === null || value === undefined) return '';
  const raw = String(value);
  const neutralized =
    raw.length > 0 && (/^[=+\-@\t\r]/.test(raw) || /^\s+[=+\-@]/.test(raw)) ? `'${raw}` : raw;
  if (/[",\n\r]/.test(neutralized)) {
    return `"${neutralized.replaceAll('"', '""')}"`;
  }
  return neutralized;
}

export const RISK_REGISTER_CSV_HEADERS = [
  'exception_id',
  'finding_id',
  'finding_title',
  'severity',
  'state',
  'days',
  'days_remaining',
  'expiring_soon',
  'requester',
  'risk_owner',
  'reviewer',
  'revoked_by',
  'requested_at',
  'decided_at',
  'expires_at',
  'revoked_at',
  'renewed_from_id',
  'reason',
  'compensating_controls',
  'review_note',
  'revocation_note',
] as const;

export function formatRiskRegisterCsv(items: readonly RiskExceptionEntry[]): string {
  const lines: string[] = [RISK_REGISTER_CSV_HEADERS.join(',')];
  for (const item of items) {
    const row = [
      item.id,
      item.finding_id,
      item.title.text,
      item.severity,
      item.state,
      item.days,
      item.days_remaining,
      item.expiring_soon ? 'true' : 'false',
      item.requester.text,
      item.risk_owner?.text ?? '',
      item.reviewer?.text ?? '',
      item.revoked_by?.text ?? '',
      item.requested_at,
      item.decided_at ?? '',
      item.expires_at ?? '',
      item.revoked_at ?? '',
      item.renewed_from_id ?? '',
      item.reason.text,
      item.compensating_controls?.text ?? '',
      item.review_note?.text ?? '',
      item.revocation_note?.text ?? '',
    ].map(neutralizeCsvCell);
    lines.push(row.join(','));
  }
  return lines.join('\n') + '\n';
}

export function formatRiskRegisterJson(
  items: readonly RiskExceptionEntry[],
  filters: Record<string, unknown>,
  exportedAt: string
): string {
  const payload = {
    exported_at: exportedAt,
    notice:
      'Risk exception register export. Free-text fields (finding_title, requester, risk_owner, reviewer, revoked_by, reason, compensating_controls, review_note, revocation_note) are untrusted records.',
    filters,
    count: items.length,
    exceptions: items.map((item) => ({
      exception_id: item.id,
      finding_id: item.finding_id,
      finding_title: item.title.text,
      severity: item.severity,
      state: item.state,
      days: item.days,
      days_remaining: item.days_remaining,
      expiring_soon: item.expiring_soon,
      requester: item.requester.text,
      risk_owner_account_id: item.risk_owner_account_id,
      risk_owner: item.risk_owner?.text ?? null,
      reviewer: item.reviewer?.text ?? null,
      revoked_by: item.revoked_by?.text ?? null,
      requested_at: item.requested_at,
      decided_at: item.decided_at,
      expires_at: item.expires_at,
      revoked_at: item.revoked_at,
      renewed_from_id: item.renewed_from_id,
      reason: item.reason.text,
      compensating_controls: item.compensating_controls?.text ?? null,
      review_note: item.review_note?.text ?? null,
      revocation_note: item.revocation_note?.text ?? null,
    })),
  };
  return JSON.stringify(payload, null, 2) + '\n';
}
