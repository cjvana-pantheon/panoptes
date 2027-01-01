import { randomUUID } from 'node:crypto';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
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
const DAY = 24 * 60 * 60 * 1000;
/** A time `days` before NOW. */
const ago = (days: number) => new Date(NOW.getTime() - days * DAY);

interface Ingested {
  inserted: number;
  duplicates_skipped: number;
  disabled_skipped: number;
  unclassified_skipped: number;
  cases_opened: number;
  cases_closed_deleted: number;
}
interface Case {
  id: string;
  os_family: string;
  credential_class: string;
  status: string;
  policy_mode: string;
  due_at: Date | null;
  normalized_path: { text: string };
}

/** The capabilities these tests drive, each as an actor that may call it. */
async function desk(db: Sql) {
  const adminId = await insertAccount(db, { role: 'admin', email: 'desk-admin@example.test' });
  const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'run', 'read'] };
  const runner = tokenActor(randomUUID(), ['run', 'read']);
  const call = <T>(actor: Actor, name: string, input: unknown) =>
    invokeWith(endpointCredentialCapabilities, ctxFor(db, actor, NOW), name, input) as Promise<T>;
  return {
    policy: (credential_class: string, mode: string, due_days?: number) =>
      call(admin, 'endpointcreds.policy_upsert', { credential_class, mode, due_days }),
    ingest: (...events: { event_kind: string; path: string; at: Date; [key: string]: unknown }[]) =>
      call<Ingested>(runner, 'endpointcreds.events_ingest', {
        source: 'edr:northwind',
        events: events.map(({ at, ...event }) => ({
          event_id: randomUUID(),
          machine_key: 'laptop-01',
          observed_at: at.toISOString(),
          ...event,
        })),
      }),
    cases: (input: object = {}) =>
      call<{ overdue_count: number; items: Case[] }>(runner, 'endpointcreds.cases_list', input),
    weekly: () =>
      call<{ items: { credential_class: string; files_7d: number; machines_7d: number }[] }>(
        runner,
        'endpointcreds.weekly_summary',
        {}
      ),
    close: (id: string) =>
      call(admin, 'endpointcreds.case_close', { id, close_reason: 'Laptop wiped and returned' }),
  };
}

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

  it('closes an open case on deletion after its class is disabled', () =>
    withRuntimeTestDb(async (db) => {
      const { policy, ingest, cases } = await desk(db);
      const path = '/Users/dev/.npmrc';
      await ingest({ event_kind: 'created', path, at: ago(5) });
      await policy('npmrc', 'disabled');
      expect(await ingest({ event_kind: 'modified', path, at: ago(4) })).toMatchObject({
        inserted: 0,
        disabled_skipped: 1,
      });
      expect(await ingest({ event_kind: 'deleted', path, at: ago(3) })).toMatchObject({
        inserted: 1,
        disabled_skipped: 0,
        cases_closed_deleted: 1,
      });
      expect((await cases()).items.map((item) => item.status)).toEqual(['closed_deleted']);
    }));

  it('applies a changed class mode to an open case on its next write and leaves the rest alone', () =>
    withRuntimeTestDb(async (db) => {
      const { policy, ingest, cases } = await desk(db);
      const write = { event_kind: 'modified', path: '/Users/dev/.kube/config' };
      const current = async () => {
        const [item] = (await cases()).items;
        return [item?.policy_mode, item?.due_at];
      };
      const dueFrom = (from: Date, days: number) => new Date(from.getTime() + days * DAY);
      await ingest({ ...write, at: ago(9) });
      expect(await current()).toEqual(['report_only', null]);

      // The policy change alone does nothing. The next write picks up the mode and a due date.
      await policy('kubeconfig', 'enforce_notify', 10);
      expect(await current()).toEqual(['report_only', null]);
      await ingest({ ...write, at: ago(6) });
      expect(await current()).toEqual(['enforce_notify', dueFrom(ago(6), 10)]);

      // The same mode with another due_days does not move the date of an open case.
      await policy('kubeconfig', 'enforce_notify', 20);
      await ingest({ ...write, at: ago(5) });
      expect(await current()).toEqual(['enforce_notify', dueFrom(ago(6), 10)]);

      // The mode comes from the class of the case, not from a class the later event claims.
      await ingest({ ...write, at: ago(4), credential_class: 'dotenv' });
      expect(await current()).toEqual(['enforce_notify', dueFrom(ago(6), 10)]);

      await policy('kubeconfig', 'report_only');
      await ingest({ ...write, at: ago(3) });
      expect(await current()).toEqual(['report_only', null]);

      // A delayed write does not make the case overdue by its own old date.
      await policy('kubeconfig', 'enforce_notify', 8);
      await ingest({ ...write, at: ago(8) });
      expect(await current()).toEqual(['enforce_notify', dueFrom(ago(3), 8)]);
    }));

  it('counts every overdue case beyond the page and lists open cases before closed ones', () =>
    withRuntimeTestDb(async (db) => {
      const { ingest, cases } = await desk(db);
      const path = '/home/dev/.aws/credentials';
      const write = { event_kind: 'created', path };
      await ingest(
        { ...write, machine_key: 'closed-old', at: ago(60) },
        { ...write, machine_key: 'closed-old', event_kind: 'deleted', at: ago(50) },
        { ...write, machine_key: 'late-01', at: ago(40) },
        { ...write, machine_key: 'late-02', at: ago(30) },
        { ...write, machine_key: 'on-time', at: ago(1) }
      );
      const page = await cases({ limit: 1 });
      expect([page.overdue_count, page.items.map((item) => item.status)]).toEqual([2, ['open']]);
      const all = await cases();
      expect(all.items.map((item) => item.status)).toEqual([
        'open',
        'open',
        'open',
        'closed_deleted',
      ]);
      expect(all.overdue_count).toBe(2);
      expect((await cases({ machine_key: 'late-01' })).overdue_count).toBe(1);
      expect((await cases({ status: 'closed_deleted' })).overdue_count).toBe(0);
    }));

  it('matches a deletion without an OS family to the open case on that machine', () =>
    withRuntimeTestDb(async (db) => {
      const { ingest, cases } = await desk(db);
      const linux = { os_family: 'linux', at: ago(5) };
      await ingest({ ...linux, event_kind: 'created', path: '/home/Dev/.aws/credentials' });
      expect(
        await ingest({ event_kind: 'deleted', path: '/home/Dev/.aws/credentials', at: ago(4) })
      ).toMatchObject({ cases_closed_deleted: 1 });

      // In one batch, each deletion still follows the write it belongs to, whatever the hashes are.
      const paths = Array.from({ length: 8 }, (_, i) => `/home/Dev/App-${i}/.env`);
      expect(
        await ingest(
          ...paths.map((path) => ({ event_kind: 'deleted', path, at: ago(2) })),
          ...paths.map((path) => ({ ...linux, event_kind: 'created', path, at: ago(3) }))
        )
      ).toMatchObject({ cases_opened: 8, cases_closed_deleted: 8 });

      // Linux paths stay case sensitive, and a case stored under another family still matches.
      await ingest(
        { ...linux, event_kind: 'created', path: '/srv/App/.env' },
        { event_kind: 'created', path: '/srv/Other/.env', at: ago(5) }
      );
      expect(
        await ingest(
          { event_kind: 'deleted', path: '/srv/app/.env', at: ago(1) },
          { event_kind: 'deleted', path: '/srv/Other/.env', at: ago(1) }
        )
      ).toMatchObject({ cases_closed_deleted: 1 });
      expect(
        (await cases({ status: 'open' })).items.map((item) => item.normalized_path.text)
      ).toEqual(['/srv/App/.env']);
    }));

  it('accepts a long path in a batch and keeps two long paths in separate cases', () =>
    withRuntimeTestDb(async (db) => {
      const { ingest, cases } = await desk(db);
      const deep = `/home/dev/${'nested/'.repeat(150)}`;
      const paths = [`${deep}one/.ssh/id_ed25519`, `${deep}two/.ssh/id_ed25519`];
      // The 500 character cut would fall between the two halves of this character.
      const split = `/${'a'.repeat(498)}\u{1f511}/.netrc`;
      const write = { event_kind: 'created', os_family: 'linux', at: ago(2) };
      expect(
        await ingest(...[...paths, split, '/home/dev/.npmrc'].map((path) => ({ ...write, path })))
      ).toMatchObject({ inserted: 4, unclassified_skipped: 0, cases_opened: 4 });
      const stored = (await cases()).items;
      expect(stored.map((item) => item.credential_class).sort()).toEqual([
        'netrc',
        'npmrc',
        'ssh_private_key',
        'ssh_private_key',
      ]);
      for (const { normalized_path } of stored) {
        expect(normalized_path.text.length).toBeLessThanOrEqual(500);
        expect(normalized_path.text.isWellFormed()).toBe(true);
      }
      expect(await ingest({ event_kind: 'deleted', path: paths[0]!, at: ago(1) })).toMatchObject({
        cases_closed_deleted: 1,
      });
      expect((await cases({ status: 'open' })).items).toHaveLength(3);
      await expectCode(ingest({ ...write, path: `/${'a'.repeat(4096)}` }), 'invalid_input');
    }));

  it('closes a case on a deletion that names no class when its path names none either', () =>
    withRuntimeTestDb(async (db) => {
      const { ingest, cases } = await desk(db);
      const path = '/srv/northwind/deploy-token.txt';
      const write = { event_kind: 'created', path, credential_class: 'cli_token' };
      const gone = { event_kind: 'deleted', path, event_id: 'gone-1', at: ago(4) };
      await ingest({ ...write, at: ago(5) });
      expect(await ingest(gone)).toMatchObject({
        inserted: 1,
        unclassified_skipped: 0,
        cases_closed_deleted: 1,
      });
      expect([
        ...(await db`
          select credential_class from endpoint_credential_events where event_kind = 'deleted'`),
      ]).toEqual([{ credential_class: 'cli_token' }]);

      // A replay is a duplicate, though its case is closed by now.
      expect(await ingest(gone)).toMatchObject({ duplicates_skipped: 1, unclassified_skipped: 0 });

      // The write can be in the same batch. Another path, machine or closed case gives no class.
      expect(
        await ingest(
          { event_kind: 'deleted', path, at: ago(2) },
          { ...write, at: ago(3) },
          { event_kind: 'deleted', path, at: ago(1) },
          { event_kind: 'deleted', path: '/srv/northwind/notes.txt', at: ago(1) },
          { event_kind: 'deleted', path, machine_key: 'laptop-02', at: ago(1) }
        )
      ).toMatchObject({
        inserted: 2,
        unclassified_skipped: 3,
        cases_opened: 1,
        cases_closed_deleted: 1,
      });
      expect((await cases({ status: 'open' })).items).toEqual([]);
    }));

  it('keeps one case for one file when only some events name the OS family', () =>
    withRuntimeTestDb(async (db) => {
      const { ingest, cases, close } = await desk(db);
      const path = '/home/Dev/App/.env';
      const linux = { os_family: 'linux' };
      const outcomes = [];
      for (const [i, [first, second]] of [
        [{}, linux],
        [linux, {}],
      ].entries()) {
        const on = (suffix: string) => ({ path, machine_key: `host-${i}-${suffix}` });
        // A write by one collector, a write by the other, then a deletion by the second.
        outcomes.push(
          await ingest({ ...on('write'), ...first, event_kind: 'created', at: ago(5) }),
          await ingest({ ...on('write'), ...second, event_kind: 'modified', at: ago(4) }),
          await ingest({ ...on('write'), ...second, event_kind: 'deleted', at: ago(3) }),
          // The same without the write in between.
          await ingest({ ...on('gone'), ...first, event_kind: 'created', at: ago(5) }),
          await ingest({ ...on('gone'), ...second, event_kind: 'deleted', at: ago(3) }),
          // A deletion without a case still turns a late write away.
          await ingest({ ...on('late'), ...first, event_kind: 'deleted', at: ago(3) }),
          await ingest({ ...on('late'), ...second, event_kind: 'created', at: ago(4) }),
          await ingest({ ...on('manual'), ...first, event_kind: 'created', at: ago(5) })
        );
        // So does a case that somebody closed.
        await close((await cases({ machine_key: `host-${i}-manual` })).items[0]!.id);
        outcomes.push(
          await ingest({ ...on('manual'), ...second, event_kind: 'modified', at: ago(4) })
        );
      }
      const seen = outcomes.map((o) => [o.cases_opened, o.cases_closed_deleted]);
      const expected = [
        [1, 0],
        [0, 0],
        [0, 1],
        [1, 0],
        [0, 1],
        [0, 0],
        [0, 0],
        [1, 0],
        [0, 0],
      ];
      expect(seen).toEqual([...expected, ...expected]);
      expect((await cases({ status: 'open' })).items).toEqual([]);
    }));

  it('keeps two files that differ only in letter case apart on a machine that reports linux', () =>
    withRuntimeTestDb(async (db) => {
      const { ingest, cases } = await desk(db);
      const [lower, upper] = ['/srv/app/.env', '/srv/App/.env'];
      const linux = { os_family: 'linux' };
      const open = async (machine_key: string) =>
        (await cases({ status: 'open', machine_key })).items
          .map((item) => `${item.os_family} ${item.normalized_path.text}`)
          .sort();
      const at = (days: number, machine_key: string) => ({ at: ago(days), machine_key });

      // The second collector never names the family, but the machine is known to run linux.
      const known = 'host-known';
      await ingest({ ...linux, ...at(9, known), event_kind: 'created', path: lower });
      expect(await ingest({ ...at(8, known), event_kind: 'created', path: upper })).toMatchObject({
        cases_opened: 1,
      });
      expect(await open(known)).toEqual([`linux ${upper}`, `linux ${lower}`]);
      await ingest({ ...linux, ...at(7, known), event_kind: 'deleted', path: upper });
      expect(await open(known)).toEqual([`linux ${lower}`]);
      // Its report of the same deletion leaves the other file alone.
      expect(await ingest({ ...at(7, known), event_kind: 'deleted', path: upper })).toMatchObject({
        cases_closed_deleted: 0,
      });
      expect(await open(known)).toEqual([`linux ${lower}`]);

      // A case opened before the family was known takes it, so the other file gets its own.
      const learned = 'host-learned';
      await ingest({ ...at(9, learned), event_kind: 'created', path: upper });
      expect(await open(learned)).toEqual([`unknown ${upper}`]);
      await ingest({ ...linux, ...at(8, learned), event_kind: 'modified', path: upper });
      expect(await open(learned)).toEqual([`linux ${upper}`]);
      await ingest({ ...linux, ...at(7, learned), event_kind: 'created', path: lower });
      expect(await open(learned)).toEqual([`linux ${upper}`, `linux ${lower}`]);
      await ingest({ ...linux, ...at(6, learned), event_kind: 'deleted', path: lower });
      expect(await open(learned)).toEqual([`linux ${upper}`]);

      // The first event that names linux can be about the other file. In both directions, it must
      // neither take over the case nor close it.
      for (const [name, first, second] of [
        ['up', upper, lower],
        ['low', lower, upper],
      ] as const) {
        const other = `host-other-${name}`;
        await ingest({ ...at(9, other), event_kind: 'created', path: first });
        expect(
          await ingest({ ...linux, ...at(8, other), event_kind: 'created', path: second })
        ).toMatchObject({ inserted: 1, cases_opened: 1 });
        expect(await open(other)).toEqual([`linux ${upper}`, `linux ${lower}`]);
        await ingest({ ...linux, ...at(7, other), event_kind: 'deleted', path: second });
        expect(await open(other)).toEqual([`linux ${first}`]);

        const gone = `host-gone-${name}`;
        await ingest({ ...at(9, gone), event_kind: 'created', path: first });
        expect(
          await ingest({ ...linux, ...at(8, gone), event_kind: 'deleted', path: second })
        ).toMatchObject({ cases_closed_deleted: 0 });
        expect(await open(gone)).toEqual([`linux ${first}`]);

        // A deletion of the other file does not turn a late write of this one away.
        const late = `host-late-${name}`;
        await ingest({ ...at(7, late), event_kind: 'deleted', path: first });
        expect(
          await ingest({ ...linux, ...at(8, late), event_kind: 'created', path: second })
        ).toMatchObject({ cases_opened: 1 });
      }

      // A machine can report two families, such as a laptop that also runs linux containers.
      for (const family of ['macos', 'windows']) {
        const both = `host-both-${family}`;
        await ingest({ ...at(9, both), os_family: family, event_kind: 'created', path: upper });
        expect(
          await ingest(
            { ...linux, ...at(8, both), event_kind: 'modified', path: lower },
            { ...at(7, both), os_family: family, event_kind: 'modified', path: upper },
            { ...at(6, both), event_kind: 'created', path: '/srv/other/.env' }
          )
        ).toMatchObject({ inserted: 3, cases_opened: 1 });
      }

      // macOS and an unknown family fold case.
      expect(
        await ingest(
          { ...at(9, 'mac'), event_kind: 'created', path: upper },
          { ...at(8, 'mac'), event_kind: 'modified', path: lower, os_family: 'macos' },
          { ...at(7, 'mac'), event_kind: 'modified', path: upper }
        )
      ).toMatchObject({ inserted: 3, cases_opened: 1 });
    }));

  it('counts a file once in the weekly summary when its OS family became known later', () =>
    withRuntimeTestDb(async (db) => {
      const { ingest, weekly } = await desk(db);
      const linux = { os_family: 'linux' };
      const files = async (cls: string) =>
        (await weekly()).items.find((item) => item.credential_class === cls)?.files_7d;
      // The case is open when the family becomes known, already closed, or was never opened.
      const [open, closed, never] = ['.env', '.netrc', '.npmrc'].map((f) => `/home/Dev/${f}`);
      await ingest({ event_kind: 'created', path: open!, at: ago(6) });
      await ingest({ event_kind: 'created', path: closed!, at: ago(5) });
      await ingest({ event_kind: 'deleted', path: closed!, at: ago(4) });
      await ingest({ event_kind: 'deleted', path: never!, at: ago(5) });
      await ingest({ event_kind: 'created', path: never!, at: ago(6) });
      for (const path of [open!, closed!, never!])
        await ingest({ ...linux, event_kind: 'modified', path, at: ago(2) });
      expect([await files('dotenv'), await files('netrc'), await files('npmrc')]).toEqual([
        1, 1, 1,
      ]);
      // A file that differs in letter case is another one here.
      await ingest({ ...linux, event_kind: 'created', path: '/home/dev/.env', at: ago(1) });
      expect(await files('dotenv')).toBe(2);
    }));

  it('finds the case of the same path when a machine reports linux and another family', () =>
    withRuntimeTestDb(async (db) => {
      const { ingest, cases, weekly } = await desk(db);
      const path = '/Users/Dev/.env';
      const container = { os_family: 'linux', event_kind: 'created', path: '/srv/other/.env' };
      for (const family of ['macos', 'windows']) {
        const orders = [
          [family, 'unknown'],
          ['unknown', family],
          [family, 'linux'],
          ['linux', family],
        ];
        for (const [i, [first, second]] of orders.entries()) {
          const on = { machine_key: `${family}-${i}` };
          await ingest({ ...on, os_family: first, event_kind: 'created', path, at: ago(9) });
          await ingest({ ...on, ...container, at: ago(8) });
          const write = { ...on, os_family: second, event_kind: 'modified', path, at: ago(7) };
          expect(await ingest(write)).toMatchObject({ inserted: 1, cases_opened: 0 });
          const gone = { ...write, event_kind: 'deleted', at: ago(6) };
          expect(await ingest(gone)).toMatchObject({ cases_closed_deleted: 1 });
          const { items } = await cases({ ...on, status: 'open' });
          expect(items.map((item) => item.normalized_path.text)).toEqual([container.path]);
        }
      }
      // Two files on each of the eight machines, counted once whatever the family of their events.
      await ingest(
        ...['macos', 'windows'].flatMap((family) =>
          [0, 1, 2, 3].flatMap((i) =>
            [family, 'linux', 'unknown'].map((os_family) => ({
              machine_key: `${family}-${i}`,
              os_family,
              event_kind: 'modified',
              path,
              at: ago(5),
            }))
          )
        ),
        ...['macos', 'windows'].flatMap((family) =>
          [0, 1, 2, 3].map((i) => ({ ...container, machine_key: `${family}-${i}`, at: ago(5) }))
        )
      );
      const dotenv = (await weekly()).items.find((item) => item.credential_class === 'dotenv');
      expect(dotenv).toMatchObject({ machines_7d: 8, files_7d: 16 });

      // Two open cases can match a path on such a machine. The one with the same path is taken,
      // whichever of the two hashes sorts first.
      for (const user of ['Ada', 'Dev', 'Eve', 'Kim', 'Lee', 'Max']) {
        const on = { machine_key: `two-${user}` };
        const same = `/Users/${user}/.env`;
        const folded = same.toLowerCase();
        await ingest(
          { ...on, os_family: 'macos', event_kind: 'created', path: folded, at: ago(5) },
          { ...on, os_family: 'linux', event_kind: 'created', path: same, at: ago(5) }
        );
        await ingest({ ...on, os_family: 'macos', event_kind: 'deleted', path: same, at: ago(4) });
        const { items } = await cases({ ...on, status: 'open' });
        expect(items.map((item) => item.normalized_path.text)).toEqual([folded]);
      }
    }));

  it('remembers that a machine runs linux after any stored event, and not after a skipped one', () =>
    withRuntimeTestDb(async (db) => {
      const { policy, ingest, cases } = await desk(db);
      const [lower, upper] = ['/srv/app/.env', '/srv/App/.env'];
      // A late linux write that opens no case is enough.
      await ingest({ event_kind: 'deleted', path: upper, at: ago(5) });
      await ingest({ os_family: 'linux', event_kind: 'created', path: upper, at: ago(6) });
      await ingest({ event_kind: 'created', path: upper, at: ago(4) });
      expect(await ingest({ event_kind: 'created', path: lower, at: ago(3) })).toMatchObject({
        cases_opened: 1,
      });
      await ingest({ event_kind: 'deleted', path: lower, at: ago(2) });
      const { items } = await cases({ status: 'open' });
      expect(items.map((item) => item.normalized_path.text)).toEqual([upper]);

      // An event that is not stored changes no case: a write in a disabled class, a deletion of a
      // file without a class or case, and a replay that now names linux.
      await policy('kubeconfig', 'disabled');
      const on = { machine_key: 'laptop-02' };
      const first = { ...on, event_id: 'write-1', event_kind: 'created', path: upper, at: ago(5) };
      await ingest(first);
      const linux = { ...on, os_family: 'linux', at: ago(4) };
      expect(
        await ingest(
          { ...linux, event_kind: 'created', path: '/h/.kube/config' },
          { ...linux, event_kind: 'deleted', path: '/tmp/build.log' },
          { ...first, os_family: 'linux' }
        )
      ).toMatchObject({
        inserted: 0,
        disabled_skipped: 1,
        unclassified_skipped: 1,
        duplicates_skipped: 1,
      });
      expect((await cases(on)).items.map((item) => item.os_family)).toEqual(['unknown']);
      // Letter case still does not split a file here.
      expect(await ingest({ ...on, event_kind: 'deleted', path: lower, at: ago(3) })).toMatchObject(
        { cases_closed_deleted: 1 }
      );

      // A linux deletion without a class finds the case by its path, and is stored.
      const token = { machine_key: 'laptop-03', path: '/srv/App/deploy.txt' };
      const typed = { ...token, credential_class: 'cli_token' };
      await ingest({ ...typed, event_kind: 'created', at: ago(5) });
      expect(
        await ingest({ ...token, os_family: 'linux', event_kind: 'deleted', at: ago(6) })
      ).toMatchObject({ inserted: 1, cases_closed_deleted: 0 });
      expect(
        await ingest({ ...typed, path: '/srv/app/deploy.txt', event_kind: 'created', at: ago(4) })
      ).toMatchObject({ cases_opened: 1 });
      expect(await ingest({ ...token, event_kind: 'deleted', at: ago(3) })).toMatchObject({
        cases_closed_deleted: 1,
      });
    }));

  it('handles a batch as if its events had come one at a time', () =>
    withRuntimeTestDb(async (db) => {
      const { ingest, cases } = await desk(db);
      // The first deletion says that the machine runs linux, so what follows names other files.
      const typed = { path: '/srv/App/deploy.txt', credential_class: 'cli_token' };
      await ingest(
        { event_kind: 'created', path: '/srv/App/.env', at: ago(5) },
        { ...typed, event_kind: 'created', at: ago(5) }
      );
      expect(
        await ingest(
          { os_family: 'linux', event_kind: 'deleted', path: typed.path, at: ago(4) },
          { event_kind: 'deleted', path: '/srv/app/.env', at: ago(3) },
          { event_kind: 'created', path: '/srv/APP/.env', at: ago(2) }
        )
      ).toMatchObject({ inserted: 3, cases_closed_deleted: 1, cases_opened: 1 });
      const open = await cases({ status: 'open' });
      expect(open.items.map((item) => item.os_family)).toEqual(['linux', 'linux']);

      // The copy that names linux is a duplicate, so the machine stays unknown.
      const event = { machine_key: 'laptop-02', event_id: 'write-1', event_kind: 'created' };
      const write = { ...event, path: '/srv/App/.env', at: ago(5) };
      expect(await ingest(write, { ...write, os_family: 'linux' })).toMatchObject({
        inserted: 1,
        duplicates_skipped: 1,
      });
      const { items } = await cases({ machine_key: 'laptop-02' });
      expect(items.map((item) => item.os_family)).toEqual(['unknown']);
    }));

  it('keeps nothing a collector sent in the audit log but its source and the event count', () =>
    withRuntimeTestDb(async (db) => {
      const contents = 'synthetic file contents that must not be kept';
      const event = {
        event_id: 'write-1',
        event_kind: 'created',
        machine_key: 'laptop-01',
        path: '/home/dev/.env',
        observed_at: ago(1).toISOString(),
      };
      const send = (scopes: ('run' | 'read')[], input: unknown) =>
        invokeWith(
          endpointCredentialCapabilities,
          ctxFor(db, tokenActor(randomUUID(), scopes), NOW),
          'endpointcreds.events_ingest',
          input
        );
      const source = 'edr:northwind';
      await expectCode(
        send(['run'], { source, events: [{ ...event, file_contents: contents }] }),
        'invalid_input'
      );
      await expectCode(send(['run'], { source: contents, events: contents }), 'invalid_input');
      await expectCode(send(['run'], contents), 'invalid_input');
      await expectCode(send(['read'], { source, events: [event, contents] }), 'forbidden');
      await send(['run'], { source, events: [event] });
      const rows = await db<{ outcome: string; args: unknown }[]>`
        select outcome, args from audit_log
        where capability = 'endpointcreds.events_ingest' order by at, id`;
      const kept = (from: string | null, event_count: number) => ({
        input: { source: from, event_count },
      });
      expect(rows.map((row) => [row.outcome, row.args])).toEqual([
        ['error', kept(source, 1)],
        ['error', kept(null, 0)],
        ['error', kept(null, 0)],
        ['denied', kept(source, 2)],
        ['ok', kept(source, 1)],
      ]);
    }));

  it('refuses a guide link it could not store, and keeps both of two first policy changes', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin', email: 'first@example.test' });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'run', 'read'] };
      const save = (input: object) =>
        invokeWith(
          endpointCredentialCapabilities,
          ctxFor(db, admin, NOW),
          'endpointcreds.policy_upsert',
          { mode: 'report_only', ...input }
        );
      for (const guide_url of ['HTTPS://example.com/guide', 'https:/example.com/guide']) {
        await expectCode(save({ credential_class: 'dotenv', guide_url }), 'invalid_input');
      }
      // Whichever comes first, the change that names no days leaves the 33 of the other in place.
      const { items } = (await invokeWith(
        endpointCredentialCapabilities,
        ctxFor(db, admin, NOW),
        'endpointcreds.policy_list',
        {}
      )) as { items: { credential_class: string }[] };
      await Promise.all(
        items.flatMap(({ credential_class }) => [
          save({ credential_class, due_days: 33 }),
          save({ credential_class }),
        ])
      );
      const rows = await db<{ due_days: number }[]>`
        select due_days from endpoint_credential_policies`;
      expect(rows.map((row) => row.due_days)).toEqual(items.map(() => 33));
    }));

  it('does not close a case when a file with a space around its name is deleted', () =>
    withRuntimeTestDb(async (db) => {
      const { ingest, cases } = await desk(db);
      const path = '/home/dev/.aws/credentials';
      for (const [i, os_family] of ['linux', 'macos', 'windows', 'unknown'].entries()) {
        const on = { machine_key: `host-${i}`, os_family };
        await ingest({ ...on, event_kind: 'created', path, at: ago(3) });
        for (const other of [`${path} `, ` ${path}`, `${path}\u00a0`]) {
          expect(
            await ingest(
              { ...on, event_kind: 'created', path: other, at: ago(2) },
              { ...on, event_kind: 'deleted', path: other, at: ago(1) }
            )
          ).toMatchObject({ cases_opened: 1, cases_closed_deleted: 1 });
        }
        expect((await cases({ machine_key: on.machine_key, status: 'open' })).items).toHaveLength(
          1
        );
      }
    }));

  it('takes paths with control characters or broken text without merging them', () =>
    withRuntimeTestDb(async (db) => {
      const { ingest, cases } = await desk(db);
      const write = { event_kind: 'created', os_family: 'linux', at: ago(2) };
      const paths = [
        '/home/dev/.npmrc',
        '/home/dev/.npm\u0007rc',
        '/home/dev/.npm\u0000rc',
        '/home/dev/.npmrc\n',
        '/home/dev/\ud800/.npmrc',
        '/home/dev/\ud801/.npmrc',
        '/home/dev/\ufffd/.npmrc',
      ];
      expect(await ingest(...paths.map((path) => ({ ...write, path })))).toMatchObject({
        inserted: 7,
        unclassified_skipped: 0,
        cases_opened: 7,
      });
      const names = async () =>
        (await cases({ status: 'open' })).items.map((item) => item.normalized_path.text).sort();
      const plain = '/home/dev/.npmrc';
      const replaced = '/home/dev/\ufffd/.npmrc';
      expect(await names()).toEqual([plain, plain, plain, plain, replaced, replaced, replaced]);

      // Each deletion closes the case of its own raw path, however the path is spelled otherwise.
      expect(
        await ingest(
          { event_kind: 'deleted', path: '/home/dev/x/..//.npm\u0007rc', at: ago(1) },
          { event_kind: 'deleted', path: '/home/dev/\ud801/.npmrc', at: ago(1) }
        )
      ).toMatchObject({ cases_closed_deleted: 2 });
      expect(await names()).toEqual([plain, plain, plain, replaced, replaced]);

      // Nothing is left of these paths, so they are counted and the rest of the batch goes in.
      const blank = ['', '  ', '\u0007\n', './ /', `./${' '.repeat(600)}x`];
      expect(
        await ingest(
          ...blank.map((path) => ({ ...write, path, credential_class: 'dotenv' })),
          ...blank.map((path) => ({ event_kind: 'deleted', path, at: ago(1) })),
          { ...write, path: '/home/dev/.netrc' }
        )
      ).toMatchObject({ inserted: 1, unclassified_skipped: 10, cases_opened: 1 });
      // The same when nothing else is in the batch.
      expect(await ingest({ ...write, path: '\u0007' })).toMatchObject({
        inserted: 0,
        unclassified_skipped: 1,
      });
    }));

  it('keeps the order of a deletion and a new write that both lie in the future', () =>
    withRuntimeTestDb(async (db) => {
      const { ingest, cases } = await desk(db);
      const path = '/Users/dev/.netrc';
      const at = (seconds: number) => new Date(NOW.getTime() + seconds * 1000);
      const status = async (machine_key: string) =>
        (await cases({ machine_key })).items.map((item) => item.status);

      const again = { path, machine_key: 'host-again' };
      await ingest({ ...again, event_kind: 'created', at: ago(1) });
      expect(
        await ingest(
          { ...again, event_kind: 'created', at: at(120) },
          { ...again, event_kind: 'deleted', at: at(60) }
        )
      ).toMatchObject({ cases_opened: 1, cases_closed_deleted: 1 });
      expect(await status('host-again')).toEqual(['open', 'closed_deleted']);

      const gone = { path, machine_key: 'host-gone' };
      expect(
        await ingest(
          { ...gone, event_kind: 'deleted', at: at(120) },
          { ...gone, event_kind: 'created', at: at(60) }
        )
      ).toMatchObject({ cases_opened: 1, cases_closed_deleted: 1 });
      expect(await status('host-gone')).toEqual(['closed_deleted']);
    }));
});
