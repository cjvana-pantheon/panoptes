import { setTimeout as wait } from 'node:timers/promises';
import type { Sql } from '@panoptes/db';
import { safeErrorTag } from './error-tag.js';
import { cveReviewsCycle } from './cve-reviews.js';
import { expiryCycle } from './expiry.js';
import { inboxCycle } from './inbox.js';
import { investigatorCycle } from './investigator.js';
import { minimizeCycle } from './minimize.js';
import { modelsCycle } from './models.js';
import { playbooksCycle } from './playbooks.js';
import { providersCycle } from './providers.js';
import { reportsCycle } from './reports.js';
import { rescansCycle } from './rescans.js';
import { responseCycle } from './response.js';
import { scheduleCycle } from './schedule.js';
import { ticketingCycle } from './ticketing.js';
import { workflowCycle } from './workflow.js';

export type Cycle = (db: Sql, now: Date, signal?: AbortSignal) => Promise<void>;
export const operations = {
  sessions: expiryCycle,
  schedule: scheduleCycle,
  workflow: workflowCycle,
  playbooks: playbooksCycle,
  providers: providersCycle,
  rescans: rescansCycle,
  cve_reviews: cveReviewsCycle,
  inbox: inboxCycle,
  reports: reportsCycle,
  minimize: minimizeCycle,
  // Idle until an administrator enables a ticketing policy.
  ticketing: ticketingCycle,
  // Off unless an administrator turned model use on and a key file is mounted.
  models: modelsCycle,
  investigator: investigatorCycle,
  // This process can expire a human handoff. It has no responder or approval credentials.
  expire: responseCycle,
} satisfies Record<string, Cycle>;

/** Keep slow services off the queue consumer's path. Each stream runs
 * sequentially with independent failure recovery and receives the shutdown AbortSignal. */
export async function runOperations(
  db: Sql,
  stop: AbortSignal,
  note: (message: string) => void,
  services: Readonly<Record<string, Cycle>> = operations,
  periodMs = 60_000
): Promise<void> {
  const entries = Object.entries(services);
  const staggerWindow = periodMs >= 5_000 ? Math.min(Math.floor(periodMs / 4), 12_000) : 0;
  const runners = entries.map(async ([label, cycle], index) => {
    // Spread non-healthcheck cycles slightly at startup so the cycles do not slam the DB pool
    // in lockstep every minute. Keep `schedule` at 0 ms so container readiness updates at once.
    const initialOffset =
      staggerWindow > 0 && label !== 'schedule' && index > 0
        ? Math.floor((index * staggerWindow) / entries.length)
        : 0;
    if (initialOffset > 0 && !stop.aborted) {
      await wait(initialOffset, undefined, { signal: stop }).catch(() => undefined);
    }
    while (!stop.aborted) {
      const start = new Date();
      try {
        await cycle(db, start, stop);
      } catch (error) {
        if (stop.aborted) break;
        note(`${label} cycle failed (${safeErrorTag(error)}). Retrying next interval.`);
      }
      const left = periodMs - (Date.now() - start.getTime());
      if (!stop.aborted)
        await wait(Math.max(10, left), undefined, { signal: stop }).catch(() => undefined);
    }
  });
  await Promise.all(runners);
}
