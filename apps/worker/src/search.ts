// Plain-language security search loop. Polls queued search requests quickly so interactive
// questions complete in seconds while keeping provider credentials isolated inside the worker.
// Makes zero network calls when no search is queued or when model use is off.
import { setTimeout as wait } from 'node:timers/promises';
import { processNextSecuritySearch, type ProcessSearchResult } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import { type Environment } from '@panoptes/models';
import { safeErrorTag } from './error-tag.js';
import { resolveActiveWorkerProvider } from './models-provider.js';

export interface SearchLoopOptions {
  readonly db: Sql;
  readonly signal: AbortSignal;
  readonly note?: (message: string) => void;
  readonly env?: Environment;
  readonly now?: () => Date;
  readonly pollMs?: number;
}

export async function searchStepWith(
  db: Sql,
  now: () => Date,
  env: Environment,
  signal?: AbortSignal
): Promise<ProcessSearchResult> {
  const active = await resolveActiveWorkerProvider(db, env);
  return processNextSecuritySearch({
    db,
    provider: active.provider,
    zdrEnforced: active.zdrEnforced,
    now,
    ...(signal ? { signal } : {}),
  });
}

export async function runSearchLoop(options: SearchLoopOptions): Promise<void> {
  const { db, signal, note } = options;
  const env = options.env ?? process.env;
  const now = options.now ?? (() => new Date());
  const baseDelay = options.pollMs ?? 1000;
  let delay = baseDelay;
  while (!signal.aborted) {
    try {
      const outcome = await searchStepWith(db, now, env, signal);
      delay = baseDelay;
      if (outcome.ran) continue;
    } catch (error) {
      if (signal.aborted) break;
      note?.(`Security search queue unavailable (${safeErrorTag(error)}). Retrying.`);
      delay = Math.min(30_000, delay * 2);
    }
    if (!signal.aborted) await wait(delay, undefined, { signal }).catch(() => undefined);
  }
}
