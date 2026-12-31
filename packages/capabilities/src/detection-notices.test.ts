import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { casesGet } from './cases.js';
import { edrCapabilities } from './edr.js';
import { inboxCapabilities } from './inbox.js';
import { invokeWith } from './invoke.js';
import { siemCapabilities } from './siem.js';
import {
  clientsOn,
  ctxFor,
  endClients,
  insertAccount,
  releasedTogether,
  tokenActor,
} from './test-support.js';

const NOW = new Date('2026-12-15T12:00:00.000Z');
const at = (minutes: number) => new Date(NOW.getTime() + minutes * 60_000);
const COLLECTOR = '00000000-0000-4000-8000-000000000061';

/** High on its own, critical when a web server started the reader. */
const readShadow = (observedAt: Date, options: { web?: boolean; container?: string } = {}) => {
  const base = {
    host: 'ledger-api.example.com',
    ...(options.container ? { container_id: options.container } : {}),
  };
  return [
    ...(options.web
      ? [
          {
            ...base,
            event_kind: 'process_exec',
            observed_at: new Date(observedAt.getTime() - 1_000).toISOString(),
            pid: 8100,
            ppid: 1,
            comm: 'nginx',
            exe: '/usr/sbin/nginx',
          },
        ]
      : []),
    {
      ...base,
      event_kind: 'file_access',
      observed_at: observedAt.toISOString(),
      pid: 8105,
      ppid: options.web ? 8100 : 1,
      comm: 'cat',
      exe: '/usr/bin/cat',
      target_path: '/etc/shadow',
    },
  ];
};
const ingestEdr = (db: Sql, now: Date, events: readonly unknown[]) =>
  invokeWith(edrCapabilities, ctxFor(db, tokenActor(COLLECTOR, ['run']), now), 'edr.ingest', {
    producer: 'panoptes_ebpf',
    events,
  });
async function triage(db: Sql, now: Date, status: string) {
  const reviewer = await insertAccount(db);
  const [detection] = await db<{ id: string }[]>`select id from edr_detections`;
  await invokeWith(
    edrCapabilities,
    ctxFor(db, tokenActor(reviewer, ['triage']), now),
    'edr.detection_update',
    { id: detection!.id, status }
  );
}
/** The first batch of a day creates its partitions under a lock, which would run the rest in turn. */
const createPartitions = (owner: Sql) =>
  owner`select ensure_telemetry_partitions(${NOW.toISOString().slice(0, 10)}::date, 14)`;
const severities = async (db: Sql) =>
  (
    await db<{ severity: string }[]>`
      select severity from inbox_notices order by created_at, severity`
  ).map((row) => row.severity);

describe('runtime detections reach the inbox', () => {
  it('publishes a new high detection with its title and a link', () =>
    withRuntimeTestDb(async (db) => {
      const reader = await insertAccount(db);
      await ingestEdr(db, NOW, readShadow(at(-1)));
      const [detection] = await db<{ title: string }[]>`select title from edr_detections`;
      expect(
        await invokeWith(
          inboxCapabilities,
          ctxFor(db, { kind: 'account', id: reader, scopes: ['read'] }, at(1)),
          'notifications.list',
          {}
        )
      ).toMatchObject({
        items: [
          {
            kind: 'alert',
            severity: 'high',
            message: 'New runtime detection with 1 event.',
            href: '/cloud-posture/runtime',
            context: { text: detection!.title },
          },
        ],
      });
    }));

  it('says nothing about more events, and speaks up once when severity rises', () =>
    withRuntimeTestDb(async (db) => {
      await ingestEdr(db, NOW, readShadow(at(-1)));
      await ingestEdr(db, NOW, readShadow(at(-1)));
      await ingestEdr(db, at(2), readShadow(at(1)));
      expect(await severities(db)).toEqual(['high']);
      await ingestEdr(db, at(4), readShadow(at(3), { web: true }));
      await ingestEdr(db, at(6), readShadow(at(5), { web: true }));
      expect(await severities(db)).toEqual(['high', 'critical']);
    }));

  it('publishes again when activity returns after someone resolved it', () =>
    withRuntimeTestDb(async (db) => {
      await ingestEdr(db, NOW, readShadow(at(-1)));
      await triage(db, at(5), 'resolved');
      await ingestEdr(db, at(11), readShadow(at(10)));
      await ingestEdr(db, at(13), readShadow(at(12)));
      expect(await severities(db)).toEqual(['high', 'high']);
    }));

  it('publishes the return of a detection that got worse earlier in the same hour', () =>
    withRuntimeTestDb(async (db) => {
      await ingestEdr(db, NOW, readShadow(at(-1)));
      await triage(db, at(5), 'investigating');
      await ingestEdr(db, at(11), readShadow(at(10), { web: true }));
      await triage(db, at(15), 'resolved');
      await ingestEdr(db, at(21), readShadow(at(20), { web: true }));
      expect(await severities(db)).toEqual(['high', 'critical', 'critical']);
    }));

  it('stays quiet about a false positive until it gets worse', () =>
    withRuntimeTestDb(async (db) => {
      await ingestEdr(db, NOW, readShadow(at(-1)));
      await triage(db, at(5), 'false_positive');
      await ingestEdr(db, at(11), readShadow(at(10)));
      expect(await severities(db)).toEqual(['high']);
      await ingestEdr(db, at(13), readShadow(at(12), { web: true }));
      expect(await severities(db)).toEqual(['high', 'critical']);
    }));

  it('stays quiet when a person reopens a detection', () =>
    withRuntimeTestDb(async (db) => {
      await ingestEdr(db, NOW, readShadow(at(-1)));
      const reviewer = await insertAccount(db);
      for (const [minute, status] of [
        [70, 'resolved'],
        [75, 'open'],
      ] as const) {
        const [detection] = await db<{ id: string }[]>`select id from edr_detections`;
        await invokeWith(
          edrCapabilities,
          ctxFor(db, tokenActor(reviewer, ['triage']), at(minute)),
          'edr.detection_update',
          { id: detection!.id, status }
        );
      }
      expect(await severities(db)).toEqual(['high']);
    }));

  it('sends one notice an hour for a container that keeps restarting', () =>
    withRuntimeTestDb(async (db) => {
      const restarts = Array.from({ length: 50 }, (_, i) =>
        readShadow(at(-1), { container: `ledger-api-${i}` })
      ).flat();
      await ingestEdr(db, NOW, restarts);
      expect(await db`select 1 from edr_detections`).toHaveLength(50);
      expect(await severities(db)).toEqual(['high']);
      await ingestEdr(db, at(61), readShadow(at(60), { container: 'ledger-api-later' }));
      expect(await severities(db)).toEqual(['high', 'high']);
    }));

  it('ignores telemetry that arrives more than a day late', () =>
    withRuntimeTestDb(async (db) => {
      await ingestEdr(db, NOW, readShadow(at(-25 * 60)));
      expect(await db`select status from edr_detections`).toEqual([{ status: 'open' }]);
      expect(await severities(db)).toEqual([]);
    }));

  it('sends one more notice, not one per container, when a closed group comes back', () =>
    withRuntimeTestDb(async (db) => {
      const containers = (observedAt: Date) =>
        Array.from({ length: 20 }, (_, i) =>
          readShadow(observedAt, { container: `ledger-api-${i}` })
        ).flat();
      await ingestEdr(db, NOW, containers(at(-1)));
      const reviewer = await insertAccount(db);
      const rows = await db<{ id: string }[]>`select id from edr_detections order by id`;
      for (const [i, row] of rows.entries()) {
        await invokeWith(
          edrCapabilities,
          ctxFor(db, tokenActor(reviewer, ['triage']), new Date(at(5).getTime() + i * 1_000)),
          'edr.detection_update',
          { id: row.id, status: 'resolved' }
        );
      }
      await ingestEdr(db, at(11), containers(at(10)));
      expect(await db`select 1 from edr_detections where status = 'open'`).toHaveLength(20);
      expect(await severities(db)).toEqual(['high', 'high']);
    }));

  it('survives concurrent batches that list shared hosts in opposite order', () =>
    withRuntimeTestDb(async (_db, owner) => {
      // Every batch has high and critical detections on all six hosts, so they share notice keys.
      const batch = (tag: string, reverse: boolean) =>
        Array.from({ length: 36 }, (_, i) =>
          readShadow(at(-1), { container: `${tag}-${i}`, web: i % 12 < 6 }).map((event) => ({
            ...event,
            host: `ledger-${reverse ? 5 - (i % 6) : i % 6}.example.com`,
          }))
        ).flat();
      await createPartitions(owner);
      const clients = clientsOn(owner, 6);
      try {
        for (let round = 0; round < 3; round += 1) {
          const settled = await releasedTogether(owner, 'edr_events', clients.length, () =>
            clients.map((client, i) =>
              ingestEdr(client, at(round * 60), batch(`${round}-${i}`, i % 2 === 1))
            )
          );
          expect(settled.filter((call) => !call.ok)).toEqual([]);
        }
      } finally {
        await endClients(clients);
      }
      expect(await severities(owner)).toHaveLength(3 * 6 * 2);
    }));
});

const adminBinding = (observedAt: Date, id: string, user = 'api-service') => ({
  apiVersion: 'audit.k8s.io/v1',
  kind: 'Event',
  auditID: id,
  requestReceivedTimestamp: observedAt.toISOString(),
  verb: 'create',
  user: { username: `system:serviceaccount:demo:${user}` },
  sourceIPs: ['192.0.2.50'],
  objectRef: { resource: 'clusterrolebindings', name: `cluster-admin-${id}` },
  responseStatus: { code: 201 },
});
const ingestSiem = (db: Sql, now: Date, records: readonly unknown[]) =>
  invokeWith(siemCapabilities, ctxFor(db, tokenActor(COLLECTOR, ['run']), now), 'siem.ingest', {
    format: 'k8s_audit',
    records,
  });
const openCases = (db: Sql) => db<{ id: string; evidence: { group_keys: string[] }[] }[]>`
  select id, evidence from cases where status = 'open' order by opened_at, id`;

describe('log rule matches open a case', () => {
  it('opens one critical case, tells the inbox, and adds later matches to it', () =>
    withRuntimeTestDb(async (db) => {
      expect(await ingestSiem(db, NOW, [adminBinding(at(-1), 'one')])).toMatchObject({
        rule_hits: 1,
      });
      expect(await db`select severity, written_by_kind from cases`).toEqual([
        { severity: 'critical', written_by_kind: 'system' },
      ]);
      const flood = Array.from({ length: 1_000 }, (_, i) =>
        adminBinding(at(1), `flood-${i}`, `service-${i % 80}`)
      );
      await ingestSiem(db, at(2), flood);
      const cases = await openCases(db);
      expect(cases).toHaveLength(1);
      expect(cases[0]!.evidence[0]!.group_keys).toHaveLength(50);
      expect(await db`select kind, severity from inbox_notices`).toEqual([
        { kind: 'case_opened', severity: 'critical' },
      ]);
    }));

  it('tells the inbox about one GKE request that lists every secret', () =>
    withRuntimeTestDb(async (db) => {
      const listSecrets = (principalEmail: string, callerSuppliedUserAgent: string) => ({
        timestamp: at(-1).toISOString(),
        resource: { type: 'k8s_cluster', labels: { cluster_name: 'ledger-demo' } },
        protoPayload: {
          serviceName: 'k8s.io',
          methodName: 'io.k8s.core.v1.secrets.list',
          resourceName: 'core/v1/secrets',
          authenticationInfo: { principalEmail },
          requestMetadata: { callerIp: '192.0.2.50', callerSuppliedUserAgent },
          status: {},
        },
      });
      await ingestSiem(db, NOW, [
        listSecrets('system:kube-controller-manager', 'kube-controller-manager/v1.36.0'),
      ]);
      expect(await openCases(db)).toEqual([]);
      await ingestSiem(db, NOW, [listSecrets('ops@northwind.example', 'kubectl/v1.36.0')]);
      expect((await openCases(db))[0]!.evidence).toMatchObject([
        { rule_key: 'siem:k8s_secret_list_read', group_keys: ['ops@northwind.example'] },
      ]);
      expect(await db`select kind, severity from inbox_notices`).toEqual([
        { kind: 'case_opened', severity: 'high' },
      ]);
    }));

  it('opens another case once the first one is closed', () =>
    withRuntimeTestDb(async (db) => {
      await ingestSiem(db, NOW, [adminBinding(at(-1), 'one')]);
      await db`update cases set status = 'closed'`;
      await ingestSiem(db, at(2), [adminBinding(at(1), 'two')]);
      expect(await openCases(db)).toHaveLength(1);
      expect(await db`select 1 from inbox_notices where kind = 'case_opened'`).toHaveLength(2);
    }));

  it('opens another case for a new actor once someone owns the first, at most hourly', () =>
    withRuntimeTestDb(async (db) => {
      const owner = await insertAccount(db);
      await ingestSiem(db, NOW, [adminBinding(at(-1), 'one')]);
      await db`update cases set assignee_account_id = ${owner}`;
      await ingestSiem(db, at(10), [adminBinding(at(9), 'two', 'second')]);
      expect(await openCases(db)).toHaveLength(1);
      await ingestSiem(db, at(90), [adminBinding(at(89), 'three')]);
      expect(await openCases(db)).toHaveLength(1);
      await ingestSiem(db, at(92), [adminBinding(at(91), 'four', 'third')]);
      expect(await openCases(db)).toHaveLength(2);
    }));

  it('keeps each known actor with its own case', () =>
    withRuntimeTestDb(async (db) => {
      const owner = await insertAccount(db);
      await ingestSiem(db, NOW, [adminBinding(at(-1), 'one', 'first')]);
      await db`update cases set assignee_account_id = ${owner}`;
      await ingestSiem(db, at(90), [adminBinding(at(89), 'two', 'second')]);
      await db`update cases set assignee_account_id = ${owner}`;
      const before = await openCases(db);
      expect(before.map((row) => row.evidence[0]!.group_keys.length)).toEqual([1, 1]);

      await ingestSiem(db, at(95), [adminBinding(at(94), 'three', 'first')]);
      await ingestSiem(db, at(200), [
        adminBinding(at(199), 'four', 'first'),
        adminBinding(at(199), 'five', 'second'),
      ]);
      expect(await openCases(db)).toEqual(before);
      expect(await db`select 1 from cases where last_alert_at = ${at(199)}`).toHaveLength(2);
    }));

  it('dates each case by its own matches', () =>
    withRuntimeTestDb(async (db) => {
      const owner = await insertAccount(db);
      await ingestSiem(db, NOW, [adminBinding(at(-1), 'one', 'first')]);
      await db`update cases set assignee_account_id = ${owner}`;
      await ingestSiem(db, at(90), [adminBinding(at(89), 'two', 'second')]);
      await db`update cases set assignee_account_id = ${owner}`;
      await ingestSiem(db, at(200), [
        adminBinding(at(120), 'three', 'first'),
        adminBinding(at(199), 'four', 'second'),
      ]);
      expect(await db`select last_alert_at from cases order by opened_at`).toEqual([
        { last_alert_at: at(120) },
        { last_alert_at: at(199) },
      ]);
    }));

  it('tells apart two long names that differ only at the end', () =>
    withRuntimeTestDb(async (db) => {
      const owner = await insertAccount(db);
      await invokeWith(
        siemCapabilities,
        ctxFor(db, { kind: 'account', id: owner, scopes: ['read', 'admin'] }, NOW),
        'siem.rule_save',
        {
          rule_key: 'custom:bindings',
          title: 'Repeated bindings by one account',
          description: 'Counts role bindings by account.',
          severity: 'high',
          definition: {
            mode: 'threshold',
            where: [{ field: 'source_type', equals: 'k8s_audit' }],
            group_by: ['actor'],
            threshold: 2,
            window_seconds: 300,
          },
        }
      );
      const pair = (minutes: number, end: string) =>
        [1, 2].map((n) => adminBinding(at(minutes), `${end}-${n}`, 'a'.repeat(270) + end));
      const groups = async () =>
        (
          await db<{ keys: string[] }[]>`
            select evidence->0->'group_keys' as keys from cases
            where evidence->0->>'rule_key' = 'custom:bindings' order by opened_at`
        ).map((row) => row.keys);
      await ingestSiem(db, NOW, pair(-1, 'x'));
      await db`update cases set assignee_account_id = ${owner}`;
      await ingestSiem(db, at(90), pair(89, 'y'));
      const keys = await groups();
      expect(keys.map((row) => row.map((key) => key.length))).toEqual([[300], [300]]);
      await ingestSiem(db, at(180), [...pair(178, 'x'), ...pair(179, 'y')]);
      expect(await groups()).toEqual(keys);
    }));

  it('stores the whole batch when a long name has a character across the cut', () =>
    withRuntimeTestDb(async (db) => {
      // One pair straddles the actor limit (300), the other the shortened group name (283).
      const prefix = 'system:serviceaccount:demo:'.length;
      const name = 'a'.repeat(282 - prefix) + '\u{1f600}' + 'b'.repeat(15) + '\u{1f600}';
      await ingestSiem(db, NOW, [
        adminBinding(at(-2), 'plain'),
        adminBinding(at(-1), 'crafted', name),
      ]);
      expect(await db`select 1 from siem_events`).toHaveLength(2);
      const [row] = await openCases(db);
      expect(row?.evidence.flatMap((item) => item.group_keys)).toHaveLength(2);
    }));

  it('lists what matched on the case page, once for each account', () =>
    withRuntimeTestDb(async (db) => {
      const reader = await insertAccount(db);
      await ingestSiem(db, NOW, [
        adminBinding(at(-2), 'one', 'first'),
        adminBinding(at(-1), 'two', 'first'),
      ]);
      await ingestSiem(db, at(2), [
        adminBinding(at(1), 'three', 'first'),
        adminBinding(at(1), 'four', 'second'),
      ]);
      const [row] = await openCases(db);
      const page = await invokeWith(
        [casesGet],
        ctxFor(db, { kind: 'account', id: reader, scopes: ['read'] }, at(3)),
        'cases.get',
        { id: row!.id }
      );
      const notes = z
        .object({ notes: z.array(z.object({ body: z.object({ text: z.string() }) })) })
        .parse(page)
        .notes.map((note) => note.body.text);
      expect(notes).toHaveLength(2);
      expect(notes[0]).toContain(`- [${at(-1).toISOString()}]`);
      expect(notes[0]!.match(/demo:first/g)).toHaveLength(1);
      expect(notes[1]).toContain('demo:second');
      expect(notes[1]).not.toContain('demo:first');
    }));

  it('keeps the note within its limit when many long names match at once', () =>
    withRuntimeTestDb(async (db) => {
      const names = Array.from({ length: 60 }, (_, i) => `${i}-`.padEnd(270, 'b'));
      await ingestSiem(
        db,
        NOW,
        names.map((name, i) => adminBinding(at(-1), `long-${i}`, name))
      );
      const notes = () => db<{ body: string }[]>`select body from case_notes`;
      expect((await notes())[0]!.body.split('\n')).toHaveLength(51);
      await ingestSiem(db, at(2), [adminBinding(at(1), 'late', 'one-more')]);
      expect(await notes()).toHaveLength(1);
      expect(await openCases(db)).toHaveLength(1);
    }));

  it('raises the open case when the rule becomes more severe', () =>
    withRuntimeTestDb(async (db) => {
      await ingestSiem(db, NOW, [adminBinding(at(-1), 'one')]);
      await db`update cases set severity = 'high'`;
      await ingestSiem(db, at(2), [adminBinding(at(1), 'two')]);
      expect(await db`select severity from cases`).toEqual([{ severity: 'critical' }]);
      expect(await db`select 1 from inbox_notices where kind = 'case_raised'`).toHaveLength(1);
    }));

  it('opens nothing for logs from last month', () =>
    withRuntimeTestDb(async (db) => {
      const old = at(-30 * 24 * 60);
      expect(await ingestSiem(db, NOW, [adminBinding(old, 'old')])).toMatchObject({ rule_hits: 1 });
      expect(await openCases(db)).toHaveLength(0);
    }));

  it('opens one case when several batches match the same rule at once', () =>
    withRuntimeTestDb(async (_db, owner) => {
      await createPartitions(owner);
      const clients = clientsOn(owner, 4);
      try {
        const settled = await releasedTogether(owner, 'siem_events', clients.length, () =>
          clients.map((client, i) =>
            ingestSiem(client, NOW, [adminBinding(at(-1), `case-${i}`, `service-${i}`)])
          )
        );
        expect(settled.filter((call) => !call.ok)).toEqual([]);
      } finally {
        await endClients(clients);
      }
      expect(await openCases(owner)).toHaveLength(1);
    }));
});
