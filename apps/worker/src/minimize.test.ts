import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { minimizeCycle } from './minimize.js';

describe('minimizeCycle', () => {
  it('prunes finished security_searches older than 30 days without touching live or recent rows', () =>
    withRuntimeTestDb(async (app) => {
      const now = new Date();
      const oldAt = new Date(now.getTime() - 45 * 86_400_000);
      const recentAt = new Date(now.getTime() - 10 * 86_400_000);
      const [account] = await app<{ id: string }[]>`
        insert into accounts (email, display_name, role)
        values ('minimize-test@example.test', 'Minimize Test', 'member')
        returning id`;
      const accountId = account!.id;
      await app`
        insert into security_searches
          (account_id, question, requested_limit, state, mode, fallback_reason, plan,
           created_at, started_at, finished_at)
        values
          (${accountId}, 'old done 1', 10, 'done', 'fallback', 'switched_off', '{}'::jsonb, ${oldAt}, ${oldAt}, ${oldAt}),
          (${accountId}, 'old done 2', 10, 'done', 'model', null, '{}'::jsonb, ${oldAt}, ${oldAt}, ${oldAt}),
          (${accountId}, 'old queued', 10, 'queued', null, null, null, ${oldAt}, null, null),
          (${accountId}, 'old running', 10, 'running', null, null, null, ${oldAt}, ${oldAt}, null),
          (${accountId}, 'recent done', 10, 'done', 'fallback', 'switched_off', '{}'::jsonb, ${recentAt}, ${recentAt}, ${recentAt})`;

      await minimizeCycle(app, now);
      // Even with a skewed future clock, the DB-clock 30-day floor keeps recent rows intact.
      await minimizeCycle(app, new Date(now.getTime() + 90 * 86_400_000));

      const remaining = await app<{ question: string; state: string }[]>`
        select question, state from security_searches order by question`;
      expect(remaining).toEqual([
        { question: 'old queued', state: 'queued' },
        { question: 'old running', state: 'running' },
        { question: 'recent done', state: 'done' },
      ]);
    }));

  it('yields when another worker holds the security_searches retention lock and honors AbortSignal', () =>
    withRuntimeTestDb(async (app, owner) => {
      const now = new Date();
      const oldAt = new Date(now.getTime() - 45 * 86_400_000);
      const [account] = await app<{ id: string }[]>`
        insert into accounts (email, display_name, role)
        values ('minimize-lock@example.test', 'Minimize Lock', 'member')
        returning id`;
      const accountId = account!.id;
      await app`
        insert into security_searches
          (account_id, question, requested_limit, state, mode, fallback_reason, plan,
           created_at, started_at, finished_at)
        values
          (${accountId}, 'expired search', 10, 'done', 'fallback', 'switched_off', '{}'::jsonb, ${oldAt}, ${oldAt}, ${oldAt})`;

      // Pre-aborted signal returns immediately without pruning.
      const aborted = new AbortController();
      aborted.abort();
      await minimizeCycle(app, now, aborted.signal);
      expect(await app`select id from security_searches`).toHaveLength(1);

      // Contended advisory lock skips pruning cleanly without blocking.
      await owner.begin(async (tx) => {
        await tx`select pg_advisory_xact_lock(hashtextextended('security_searches.retention', 0))`;
        await minimizeCycle(app, now);
        expect(await tx`select id from security_searches`).toHaveLength(1);
      });

      // Once the lock releases, the expired search is pruned cleanly.
      await minimizeCycle(app, now);
      expect(await app`select id from security_searches`).toHaveLength(0);
    }));
});
