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

  it('prunes expired rows in edr_events_default and siem_events_default without dropping default partitions', () =>
    withRuntimeTestDb(async (app, owner) => {
      const now = new Date();
      // 45 days ago and pre-2020 timestamps land in *_default because no dated partitions exist for them.
      const oldAt45d = new Date(now.getTime() - 45 * 86_400_000);
      const oldPre2020 = new Date('2019-06-15T12:00:00.000Z');
      // 10 days ago (without a dated partition) also lands in *_default and MUST be retained.
      const recentAt10d = new Date(now.getTime() - 10 * 86_400_000);

      await app`
        insert into public.edr_events (
          observed_at, producer, event_kind, severity, hostname, pid, comm, raw_digest
        )
        values
          (${oldAt45d}, 'panoptes_ebpf', 'process_exec', 'info', 'old-edr-45d.example.com', 101, 'sh', ${'a'.repeat(64)}),
          (${oldPre2020}, 'panoptes_ebpf', 'process_exec', 'info', 'old-edr-2019.example.com', 102, 'sh', ${'b'.repeat(64)}),
          (${recentAt10d}, 'panoptes_ebpf', 'process_exec', 'info', 'recent-edr-10d.example.com', 103, 'node', ${'c'.repeat(64)})`;

      await app`
        insert into public.siem_events (
          observed_at, source_type, source_name, category, action, raw_digest
        )
        values
          (${oldAt45d}, 'waf_http', 'acme-waf', 'http', 'old_45d', ${'d'.repeat(64)}),
          (${oldPre2020}, 'waf_http', 'acme-waf', 'http', 'old_2019', ${'e'.repeat(64)}),
          (${recentAt10d}, 'waf_http', 'acme-waf', 'http', 'recent_10d', ${'f'.repeat(64)})`;

      // Confirm all 6 rows landed in the default partitions before minimizeCycle runs.
      const [edrBefore] = await app<{ n: number }[]>`
        select count(*)::int as n from public.edr_events_default`;
      const [siemBefore] = await app<{ n: number }[]>`
        select count(*)::int as n from public.siem_events_default`;
      expect(edrBefore?.n).toBe(3);
      expect(siemBefore?.n).toBe(3);

      // Contended default-retention advisory lock skips default pruning cleanly.
      await owner.begin(async (tx) => {
        await tx`select pg_advisory_xact_lock(hashtextextended('telemetry_default.retention', 0))`;
        await minimizeCycle(app, now);
        const [edrLocked] = await tx<{ n: number }[]>`
          select count(*)::int as n from public.edr_events_default`;
        const [siemLocked] = await tx<{ n: number }[]>`
          select count(*)::int as n from public.siem_events_default`;
        expect(edrLocked?.n).toBe(3);
        expect(siemLocked?.n).toBe(3);
      });

      // Normal cycle prunes expired default rows (including pre-2020) and preserves recent rows.
      await minimizeCycle(app, now);
      // Even a skewed future clock must NOT prune recent rows inside *_default.
      await minimizeCycle(app, new Date(now.getTime() + 90 * 86_400_000));

      const remainingEdr = await app<{ hostname: string }[]>`
        select hostname from public.edr_events_default order by hostname`;
      const remainingSiem = await app<{ action: string }[]>`
        select action from public.siem_events_default order by action`;
      expect(remainingEdr).toEqual([{ hostname: 'recent-edr-10d.example.com' }]);
      expect(remainingSiem).toEqual([{ action: 'recent_10d' }]);

      // Default partitions themselves MUST remain attached and intact.
      for (const defaultPart of ['public.edr_events_default', 'public.siem_events_default']) {
        const [partRow] = await owner<{ exists: boolean }[]>`
          select to_regclass(${defaultPart}) is not null as exists`;
        expect(partRow?.exists, defaultPart).toBe(true);
      }
    }));
});
