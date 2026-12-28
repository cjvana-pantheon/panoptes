import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { type Actor, exposedOverMcp } from './define.js';
import {
  endpointCredentialCapabilities,
  endpointCredsCaseClose,
  endpointCredsCasesList,
  endpointCredsEventsIngest,
  endpointCredsPolicyList,
  endpointCredsPolicyUpsert,
  endpointCredsWeeklySummary,
} from './endpoint-credentials.js';
import { invokeWith } from './invoke.js';
import { ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

const NOW = new Date('2026-12-28T12:00:00.000Z');

describe('endpoint plaintext credential-file hygiene capabilities', () => {
  it('enforces MCP/admin boundaries, idempotent ingest, out-of-order delete safety, manual close, and weekly deltas', () =>
    withRuntimeTestDb(async (db) => {
      expect(exposedOverMcp(endpointCredsPolicyList)).toBe(true);
      expect(exposedOverMcp(endpointCredsCasesList)).toBe(true);
      expect(exposedOverMcp(endpointCredsWeeklySummary)).toBe(true);
      expect(exposedOverMcp(endpointCredsPolicyUpsert)).toBe(false);
      expect(exposedOverMcp(endpointCredsEventsIngest)).toBe(false);
      expect(exposedOverMcp(endpointCredsCaseClose)).toBe(false);

      const adminId = await insertAccount(db, { role: 'admin', email: 'cred-admin@example.test' });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'run', 'read'] };
      const runner = tokenActor(randomUUID(), ['run', 'read']);
      const reader = tokenActor(randomUUID(), ['read']);

      // 1. Default policies load cleanly; admin overrides ssh_private_key due_days.
      const defaults = (await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, reader), now: () => NOW },
        'endpointcreds.policy_list',
        {}
      )) as { items: { credential_class: string; mode: string; overridden: boolean }[] };
      expect(defaults.items).toHaveLength(12);
      expect(defaults.items.find((p) => p.credential_class === 'ssh_private_key')).toMatchObject({
        mode: 'enforce_notify',
        overridden: false,
      });

      await expectCode(
        invokeWith(
          endpointCredentialCapabilities,
          { ...ctxFor(db, runner), now: () => NOW },
          'endpointcreds.policy_upsert',
          { credential_class: 'ssh_private_key', mode: 'enforce_notify', due_days: 14 }
        ),
        'forbidden'
      );

      await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, admin), now: () => NOW },
        'endpointcreds.policy_upsert',
        {
          credential_class: 'ssh_private_key',
          mode: 'enforce_notify',
          due_days: 10,
          reminder_days: 3,
          guide_url: 'https://docs.example.com/security/hardware-ssh-keys',
        }
      );

      // 2. Ingest events across prior 7d and current 7d windows + duplicate replay + delete auto-close.
      const batch = {
        source: 'edr:northwind',
        events: [
          {
            event_id: 'ev-prev-1',
            event_kind: 'created' as const,
            machine_key: 'laptop-01',
            owner_handle: 'alex',
            os_family: 'macos' as const,
            path: '~/.ssh/id_ed25519',
            process_name: 'ssh-keygen',
            observed_at: '2026-12-16T10:00:00.000Z',
          },
          {
            event_id: 'ev-cur-1',
            event_kind: 'created' as const,
            machine_key: 'laptop-02',
            owner_handle: 'sam',
            os_family: 'macos' as const,
            path: '~/.ssh/id_rsa',
            process_name: 'ssh-keygen',
            observed_at: '2026-12-23T10:00:00.000Z',
          },
          {
            event_id: 'ev-cur-2',
            event_kind: 'created' as const,
            machine_key: 'laptop-03',
            owner_handle: 'pat',
            os_family: 'linux' as const,
            path: '~/.ssh/id_ed25519',
            process_name: 'ssh-keygen',
            observed_at: '2026-12-24T10:00:00.000Z',
          },
          {
            event_id: 'ev-cur-2-del',
            event_kind: 'deleted' as const,
            machine_key: 'laptop-03',
            owner_handle: 'pat',
            os_family: 'linux' as const,
            path: '~/.ssh/id_ed25519',
            observed_at: '2026-12-25T10:00:00.000Z',
          },
        ],
      };

      const first = (await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, runner), now: () => NOW },
        'endpointcreds.events_ingest',
        batch
      )) as { inserted: number; cases_opened: number; cases_closed_deleted: number };
      expect(first).toMatchObject({ inserted: 4, cases_opened: 3, cases_closed_deleted: 1 });

      // Exact replay is a clean no-op (no inflated weekly counts or duplicate cases).
      const replay = (await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, runner), now: () => NOW },
        'endpointcreds.events_ingest',
        batch
      )) as { inserted: number; duplicates_skipped: number };
      expect(replay).toMatchObject({ inserted: 0, duplicates_skipped: 4 });

      // Delayed older write arriving after deletion must NOT reopen laptop-03's closed case.
      const delayed = (await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, runner), now: () => NOW },
        'endpointcreds.events_ingest',
        {
          source: 'edr:northwind',
          events: [
            {
              event_id: 'ev-cur-2-stale-write',
              event_kind: 'modified',
              machine_key: 'laptop-03',
              path: '~/.ssh/id_ed25519',
              observed_at: '2026-12-24T12:00:00.000Z',
            },
          ],
        }
      )) as { inserted: number; cases_opened: number };
      expect(delayed).toMatchObject({ inserted: 1, cases_opened: 0 });

      // 3. Weekly summary compares [now-7d, now) vs [now-14d, now-7d) accurately.
      const summary = (await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, reader), now: () => NOW },
        'endpointcreds.weekly_summary',
        {}
      )) as {
        items: {
          credential_class: string;
          machines_7d: number;
          machines_prev_7d: number;
          machines_delta: number;
          open_cases: number;
          overdue_cases: number;
        }[];
      };
      const sshRow = summary.items.find((i) => i.credential_class === 'ssh_private_key');
      expect(sshRow).toMatchObject({
        machines_7d: 2,
        machines_prev_7d: 1,
        machines_delta: 1,
        open_cases: 2,
        overdue_cases: 1, // laptop-01 due 2026-12-26 < 2026-12-28
      });

      // 4. Manual close on laptop-01 (e.g. returned laptop) requires admin + rationale.
      const openCases = (await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, reader), now: () => NOW },
        'endpointcreds.cases_list',
        { overdue_only: true }
      )) as { overdue_count: number; items: { id: string }[] };
      expect(openCases.overdue_count).toBe(1);

      const closed = (await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, admin), now: () => NOW },
        'endpointcreds.case_close',
        {
          id: openCases.items[0]!.id,
          close_reason: 'Laptop returned to IT and wiped; SSH public key removed from hosts',
        }
      )) as { status: string };
      expect(closed.status).toBe('closed_manual');
    }));

  it('preserves policy defaults on partial upsert, handles out-of-order deletes, counts disabled/now events, and serializes concurrent writes', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin', email: 'hyg-admin@example.test' });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'run', 'read'] };
      const runner = tokenActor(randomUUID(), ['run', 'read']);
      const reader = tokenActor(randomUUID(), ['read']);

      // 1. Policy upsert preserves class-specific defaults (cloud_sa_key reminder_days = 2 <= due_days = 5),
      // trims leading/trailing space on guide_url, rejects embedded newline in guide_url, and preserves fields when omitted.
      await expectCode(
        invokeWith(
          endpointCredentialCapabilities,
          { ...ctxFor(db, admin), now: () => NOW },
          'endpointcreds.policy_upsert',
          {
            credential_class: 'cloud_sa_key',
            mode: 'enforce_notify',
            guide_url: 'https://docs.example.com/\ninject',
          }
        ),
        'invalid_input'
      );
      const savedSa = (await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, admin), now: () => NOW },
        'endpointcreds.policy_upsert',
        {
          credential_class: 'cloud_sa_key',
          mode: 'enforce_notify',
          due_days: 5,
          guide_url: '  https://docs.example.com/security/wif  ',
        }
      )) as { due_days: number; reminder_days: number; guide_url: { text: string } | null };
      expect(savedSa.due_days).toBe(5);
      expect(savedSa.reminder_days).toBe(2);
      expect(savedSa.guide_url?.text).toBe('https://docs.example.com/security/wif');

      // Omitting guide_url keeps saved URL; explicit null clears it.
      const keptSa = (await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, admin), now: () => NOW },
        'endpointcreds.policy_upsert',
        { credential_class: 'cloud_sa_key', mode: 'report_only' }
      )) as { due_days: number; guide_url: { text: string } | null };
      expect(keptSa.due_days).toBe(5);
      expect(keptSa.guide_url?.text).toBe('https://docs.example.com/security/wif');

      // Disable npmrc to verify disabled_skipped counter.
      await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, admin), now: () => NOW },
        'endpointcreds.policy_upsert',
        { credential_class: 'npmrc', mode: 'disabled' }
      );

      // 2. Same-timestamp deleted+created (sent deleted first) leaves zero phantom open cases,
      // and disabled events increment disabled_skipped.
      const sameTs = '2026-12-27T15:00:00+00:00';
      const batch1 = (await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, runner), now: () => NOW },
        'endpointcreds.events_ingest',
        {
          source: 'edr:acme',
          events: [
            {
              event_id: 'same-del',
              event_kind: 'deleted',
              machine_key: 'host-order',
              os_family: 'macos',
              path: '/Users/dev/.aws/credentials',
              observed_at: sameTs,
            },
            {
              event_id: 'same-create',
              event_kind: 'created',
              machine_key: 'host-order',
              os_family: 'macos',
              path: '/Users/dev/work/../.aws/./credentials',
              observed_at: sameTs,
            },
            {
              event_id: 'early-del-before-create',
              event_kind: 'deleted',
              machine_key: 'host-ooo',
              os_family: 'macos',
              path: '.ssh/id_ed25519',
              observed_at: '2026-12-27T18:00:00Z',
            },
            {
              event_id: 'disabled-npmrc',
              event_kind: 'created',
              machine_key: 'host-order',
              os_family: 'macos',
              path: '.npmrc',
              observed_at: sameTs,
            },
            // Future-skewed event clamped to NOW must still appear in weekly_summary.
            {
              event_id: 'skew-now',
              event_kind: 'created',
              machine_key: 'host-skew',
              os_family: 'macos',
              path: '.netrc',
              observed_at: new Date(NOW.getTime() + 60_000).toISOString(),
            },
          ],
        }
      )) as {
        inserted: number;
        disabled_skipped: number;
        cases_opened: number;
        cases_closed_deleted: number;
      };
      expect(batch1).toMatchObject({
        inserted: 4,
        disabled_skipped: 1,
        cases_opened: 2,
        cases_closed_deleted: 1,
      });

      // Batch 2 arrives with an older created event for host-ooo after its deleted event was ingested.
      const batch2 = (await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, runner), now: () => NOW },
        'endpointcreds.events_ingest',
        {
          source: 'edr:acme',
          events: [
            {
              event_id: 'late-create-after-del',
              event_kind: 'created',
              machine_key: 'host-ooo',
              os_family: 'macos',
              path: '.ssh/id_ed25519',
              observed_at: '2026-12-27T17:00:00Z',
            },
          ],
        }
      )) as { inserted: number; cases_opened: number };
      expect(batch2).toMatchObject({ inserted: 1, cases_opened: 0 });

      // Verify observed_at === NOW (clamped skew) appears in weekly_summary.
      const summary = (await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, reader), now: () => NOW },
        'endpointcreds.weekly_summary',
        {}
      )) as { items: { credential_class: string; machines_7d: number; files_7d: number }[] };
      expect(summary.items.find((i) => i.credential_class === 'netrc')).toMatchObject({
        machines_7d: 1,
        files_7d: 1,
      });

      // 3. Concurrency: (a) duplicate (source, event_id) across two different machines commits
      // strictly 1 event and 1 case (zero phantom second case via savepoint rollback);
      // (b) simultaneous deleted event + manual case_close on host-skew never leaves orphaned closed_by.
      const skewCases = (await invokeWith(
        endpointCredentialCapabilities,
        { ...ctxFor(db, reader), now: () => NOW },
        'endpointcreds.cases_list',
        { machine_key: 'host-skew', status: 'open' }
      )) as { items: { id: string }[] };
      const skewCaseId = skewCases.items[0]!.id;

      const [dupA, dupB, raceDel, raceClose] = await Promise.allSettled([
        invokeWith(
          endpointCredentialCapabilities,
          { ...ctxFor(db, runner), now: () => NOW },
          'endpointcreds.events_ingest',
          {
            source: 'edr:acme',
            events: [
              {
                event_id: 'shared-race-id',
                event_kind: 'created',
                machine_key: 'race-host-a',
                os_family: 'macos',
                path: '.kube/config',
                observed_at: '2026-12-28T11:00:00Z',
              },
            ],
          }
        ),
        invokeWith(
          endpointCredentialCapabilities,
          { ...ctxFor(db, runner), now: () => NOW },
          'endpointcreds.events_ingest',
          {
            source: 'edr:acme',
            events: [
              {
                event_id: 'shared-race-id',
                event_kind: 'created',
                machine_key: 'race-host-b',
                os_family: 'macos',
                path: '.kube/config',
                observed_at: '2026-12-28T11:00:00Z',
              },
            ],
          }
        ),
        invokeWith(
          endpointCredentialCapabilities,
          { ...ctxFor(db, runner), now: () => NOW },
          'endpointcreds.events_ingest',
          {
            source: 'edr:acme',
            events: [
              {
                event_id: 'skew-del-race',
                event_kind: 'deleted',
                machine_key: 'host-skew',
                os_family: 'macos',
                path: '.netrc',
                observed_at: NOW.toISOString(),
              },
            ],
          }
        ),
        invokeWith(
          endpointCredentialCapabilities,
          { ...ctxFor(db, admin), now: () => NOW },
          'endpointcreds.case_close',
          { id: skewCaseId, close_reason: 'Admin manual close racing with endpoint delete' }
        ),
      ]);

      expect(dupA.status).toBe('fulfilled');
      expect(dupB.status).toBe('fulfilled');
      const kubeCases = await db<{ id: string }[]>`
        select id from endpoint_credential_cases
        where machine_key in ('race-host-a', 'race-host-b')`;
      expect(kubeCases).toHaveLength(1);

      expect(raceDel.status).toBe('fulfilled');
      const [skewFinal] = await db<{ status: string; closed_by: string | null }[]>`
        select status, closed_by from endpoint_credential_cases where id = ${skewCaseId}::uuid`;
      if (skewFinal!.status === 'closed_deleted') {
        expect(skewFinal!.closed_by).toBeNull();
        expect(raceClose.status).toBe('rejected');
      } else {
        expect(skewFinal!.status).toBe('closed_manual');
        expect(skewFinal!.closed_by).toBe(adminId);
        expect(raceClose.status).toBe('fulfilled');
      }
    }));
});
