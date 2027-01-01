import type { EventInput } from '@panoptes/core';
import { digest, type RemoteFeed } from './settings.js';

/**
 * Records that a log was not read in full between two times, because it held more than a poll can
 * read or did not answer. A collector stores this when it moves on, because a feed that waited there
 * for good would never read anything again.
 */
export function logGap(feed: RemoteFeed, log: string, from: number, until: number): EventInput {
  return {
    source: feed.source,
    event_id: digest(`log-gap:${log}:${from}`),
    at: new Date(from).toISOString(),
    action: 'provider_change',
    outcome: 'failure',
    actor: { kind: 'system' },
    target: { kind: 'audit_log', id: digest(`${feed.source}:${log}`) },
    detail: {
      check: 'log_gap',
      severity: 'high',
      log,
      from: new Date(from).toISOString(),
      until: new Date(until).toISOString(),
    },
  };
}
