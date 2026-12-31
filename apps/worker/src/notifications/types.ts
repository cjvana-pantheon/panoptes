// Shared types, severity ranking, safe text escaping, and deep-link formatting
// for Panoptes multi-channel alert & ticketing sinks.
import type { AlertSinkKind, AlertSinkSubjectKind, Severity } from '@panoptes/core';
import type { ResolveHostFn } from './ssrf.js';

export const SEVERITY_RANK: Readonly<Record<Severity, number>> = Object.freeze({
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
});

export function severityMeetsMinimum(actual: Severity, minimum: Severity): boolean {
  return SEVERITY_RANK[actual] >= SEVERITY_RANK[minimum];
}

export interface SinkMessage {
  readonly subjectKind: AlertSinkSubjectKind;
  readonly subjectId: string | null;
  readonly noticeId: string | null;
  readonly topic: string;
  readonly severity: Severity;
  readonly title: string;
  readonly summary: string;
  /** Short name of the record, such as `case 7d020c4e`. Never its title. */
  readonly reference?: string;
  readonly dedupKey: string;
  /** Names this event in the delivery ledger when the notice alone doesn't. */
  readonly ledgerKey?: string;
  readonly deepLink: string | null;
  readonly occurredAt: Date;
  readonly action?: 'trigger' | 'resolve';
}

export type ExtendedAlertSinkKind = AlertSinkKind | 'teams' | 'opsgenie' | 'siem';

export interface SinkDeliveryRecord {
  readonly id: string;
  readonly kind: ExtendedAlertSinkKind;
  readonly name: string;
  readonly enabled: boolean;
  readonly minSeverity: Severity;
  readonly topics: readonly string[];
  readonly targetConfig: Readonly<Record<string, unknown>>;
}

export interface SinkSendResult {
  readonly status: 'sent' | 'failed' | 'rate_limited' | 'skipped';
  readonly httpStatus: number | null;
  readonly externalRef: string | null;
  readonly retryAfterMs: number | null;
  readonly errorClass: string | null;
  readonly retryable: boolean;
}

export interface SinkTransportOptions {
  readonly fetcher?: typeof fetch;
  readonly resolve?: ResolveHostFn;
  readonly timeoutMs?: number;
  readonly webhookAllowedHosts?: readonly string[];
  readonly signal?: AbortSignal;
}

export function sanitizePublicOrigin(raw: string | undefined): string | null {
  if (!raw || raw.length > 260) return null;
  try {
    const url = new URL(raw.trim());
    return url.protocol === 'https:' &&
      (raw.trim() === url.origin || raw.trim() === url.origin + '/')
      ? url.origin
      : null;
  } catch {
    return null;
  }
}

export function buildSafeDeepLink(
  publicUrl: string | undefined,
  relativeHref: string
): string | null {
  const origin = sanitizePublicOrigin(publicUrl);
  if (!origin) return null;
  if (
    !relativeHref.startsWith('/') ||
    relativeHref.startsWith('//') ||
    relativeHref.includes('..')
  ) {
    return null;
  }
  return origin + relativeHref;
}

/** Strips ASCII control characters and escapes Slack mrkdwn special tokens (`&`, `<`, `>`). */
export function escapeSlackMrkdwn(input: string, maxLength = 400): string {
  const cleaned = input.replace(/\p{Cc}/gu, ' ').trim();
  const escaped = cleaned.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
  return escaped.length > maxLength ? escaped.slice(0, maxLength - 3) + '...' : escaped;
}

/** Strips control characters and bounds plain text for ticketing systems (Linear/Jira/PagerDuty). */
export function sanitizePlainText(input: string, maxLength = 500): string {
  const cleaned = input.replace(/\p{Cc}/gu, (ch) => (ch === '\n' || ch === '\t' ? ch : ' ')).trim();
  return cleaned.length > maxLength ? cleaned.slice(0, maxLength - 3) + '...' : cleaned;
}

/** Validates an external deep link is strictly HTTPS with no embedded credentials or control chars. */
export function sanitizeSafeHttpsLink(raw: string | null | undefined): string | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (trimmed === '' || trimmed.length > 2048 || /[\p{Cc}\p{Cf}]/u.test(trimmed)) return null;
  try {
    const url = new URL(trimmed);
    if (url.protocol !== 'https:' || url.username !== '' || url.password !== '') return null;
    return url.toString();
  } catch {
    return null;
  }
}

export function severityLabel(severity: Severity): string {
  return severity.toUpperCase();
}

/** The title and the summary on one line. A title that is a sentence keeps its period. */
export function headline(title: string, summary: string): string {
  return `${title}${title.endsWith('.') ? '' : ':'} ${summary}`;
}

/** What tells one ticket from the next in a list. */
export function ticketTitle(message: SinkMessage, maxLength: number): string {
  const reference = message.reference ? ` (${message.reference})` : '';
  return sanitizePlainText(
    `[${severityLabel(message.severity)}] ${message.title}${reference}`,
    maxLength
  );
}
