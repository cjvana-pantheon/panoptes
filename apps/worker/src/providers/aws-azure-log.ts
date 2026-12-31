// How the AWS and Azure collectors say that a log was not read in full. A feed holds one checkpoint
// and one error, so the event names the log and the reason.
import type { EventInput } from '@panoptes/core';
import { type LogRead, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

/** How soon a feed whose log did not answer is read again. The worker's own pace. */
const RETRY_MS = 5 * 60_000;

/** Whether a service said no for good, as it does without a permission or licence. */
export const isRefusal = (error: unknown): error is ReadError =>
  error instanceof ReadError &&
  (['invalid_setting', 'not_permitted', 'plan_required', 'not_found'].includes(error.kind) ||
    (error.kind === 'http_error' && (error.status ?? 500) < 500));

/**
 * What to store for a log that was cut short, once for each checkpoint it happened at. A gap is
 * lost for good, and an unread log is asked for again.
 */
export function logNotes(
  feed: RemoteFeed,
  log: string,
  { gap, failure, through }: LogRead<unknown>
): EventInput[] {
  const note = (check: string, from: Date, detail: Record<string, string>): EventInput => ({
    source: feed.source,
    event_id: digest(`${check.replace('_', '-')}:${log}:${from.getTime()}`),
    at: from.toISOString(),
    action: 'provider_change',
    outcome: 'failure',
    actor: { kind: 'system' },
    target: { kind: 'audit_log', id: digest(`${feed.source}:${log}`) },
    detail: { check, log, from: from.toISOString(), ...detail },
  });
  return [
    ...(gap
      ? [note('log_gap', gap.from, { severity: 'high', until: gap.until.toISOString() })]
      : []),
    ...(failure && failure.kind !== 'rate_limited'
      ? [note('log_unread', through, { severity: 'medium', reason: failure.kind })]
      : []),
  ];
}

/** The pause to ask for. It also makes the worker keep the rows and show that the feed failed. */
export function pauseFor(failures: readonly (ReadError | undefined)[]): { retryAfterMs?: number } {
  const waits = failures.flatMap((failure) =>
    failure === undefined ? [] : [Math.max(RETRY_MS, failure.retryMs)]
  );
  return waits.length === 0 ? {} : { retryAfterMs: Math.max(...waits) };
}
