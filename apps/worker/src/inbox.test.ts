import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { createServer } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { env } from 'node:process';
import { promisify } from 'node:util';
import { invoke } from '@panoptes/capabilities';
import { inboxNoticeSchema, inboxSummary, untrusted, type InboxNotice } from '@panoptes/core';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import {
  MAX_DISCORD_PAUSE_SECONDS,
  discordPayload,
  discordRelay,
  type Delivery,
  type Relay,
} from './inbox-discord.js';
import { runInboxCycle } from './inbox.js';

const initial = new Date();
// Keep simulated delivery windows clear of the daily cutoff.
if (initial.getUTCHours() < 9) initial.setUTCHours(9);
const when = (seconds: number) => new Date(initial.getTime() + seconds * 1000);
const addr = 'https://example.test';
const outside = '@everyone <https://example.invalid> outside fixture';
const off = discordRelay({});
function destination(result: Delivery = { state: 'sent' }) {
  const calls: string[] = [];
  const relay: Relay = {
    channel: 'ready',
    send: (record) => {
      calls.push(discordPayload(record, addr));
      return Promise.resolve(result);
    },
  };
  return { relay, calls };
}
async function cases(db: Sql, count = 1) {
  await db`insert into accounts(display_name,email,role) values ('Fixture','fixture@example.test','member') on conflict do nothing`;
  await db`insert into cases(title,written_by_kind,severity)
     select ${outside},'system','medium' from generate_series(1,${count}::int)`;
}
async function active(db: Sql, relay: Relay) {
  await db`update inbox_topics set discord=true where kind='case_opened'`;
  await runInboxCycle(db, when(0), relay);
}

it('requires both opt-ins and keeps all outside text out of messages and audit', () =>
  withRuntimeTestDb(async (db) => {
    const { relay, calls } = destination();
    await cases(db);
    await runInboxCycle(db, when(0), relay);
    await cases(db);
    await active(db, relay);
    await cases(db);
    await Promise.all([runInboxCycle(db, when(1), relay), runInboxCycle(db, when(1), relay)]);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toContain('https://example.test/cases/');
    expect(JSON.parse(calls[0] ?? '')).toMatchObject({ allowed_mentions: { parse: [] } });
    expect(calls[0]).not.toMatch(/outside|@|invalid/);
    expect(await db`select notice_id from inbox_recipients`).toHaveLength(3);
    const log = await db`select args from audit_log where capability='notifications.delivery'`;
    expect(log).toHaveLength(1);
    expect(JSON.stringify(log)).not.toMatch(/outside|@|https/);
    const [notice] = await db`select * from inbox_notices where delivery='sent'`;
    expect(discordPayload(inboxNoticeSchema.parse(notice), 'http://127.0.0.1:58080')).not.toContain(
      'http'
    );
    expect(
      discordPayload(inboxNoticeSchema.parse(notice), 'https://example.test/not-an-origin')
    ).not.toContain('https');
  }));

it('skips stale, resolved, muted and disconnected deliveries without deleting local history', () =>
  withRuntimeTestDb(async (db) => {
    const { relay, calls } = destination();
    await active(db, relay);
    await cases(db);
    await db`update inbox_notices set created_at=${when(-90000)}`;
    await cases(db);
    await db`update cases set status='closed'`;
    await runInboxCycle(db, when(1), relay);
    await cases(db);
    await db`update inbox_topics set discord=false`;
    await runInboxCycle(db, when(2), relay);
    await active(db, relay);
    await cases(db);
    await runInboxCycle(db, when(3), off);
    await runInboxCycle(db, when(4), relay);
    expect(calls).toHaveLength(0);
    expect(await db`select 1 from inbox_notices where delivery='skipped'`).toHaveLength(4);
    expect(await db`select 1 from inbox_recipients`).toHaveLength(4);
  }));

it('avoids repeating an uncertain attempt even if the first worker later reports success', () =>
  withRuntimeTestDb(async (db) => {
    const started = Promise.withResolvers<void>(),
      release = Promise.withResolvers<Delivery>();
    const blocked: Relay = {
      channel: 'ready',
      send: () => {
        started.resolve();
        return release.promise;
      },
    };
    const { relay, calls } = destination();
    await active(db, relay);
    await cases(db);
    const dispatch = runInboxCycle(db, when(1), blocked);
    await started.promise;
    try {
      await runInboxCycle(db, when(45), relay);
      await runInboxCycle(db, when(75), relay);
    } finally {
      release.resolve({ state: 'sent' });
      await dispatch;
    }
    await runInboxCycle(db, when(90), relay);
    expect(calls).toHaveLength(0);
    expect(await db`select result from inbox_attempts`).toEqual([{ result: 'unknown' }]);
    expect(await db`select delivery from inbox_notices`).toEqual([{ delivery: 'unknown' }]);
  }));

it('pauses globally on throttling and records at most three failed attempts', () =>
  withRuntimeTestDb(async (db) => {
    const { relay, calls } = destination({ state: 'limited', seconds: 75.5 });
    await active(db, relay);
    await cases(db);
    await runInboxCycle(db, when(1), relay);
    await runInboxCycle(db, when(76), relay);
    expect(calls).toHaveLength(1);
    for (const seconds of [77, 160, 260]) await runInboxCycle(db, when(seconds), relay);
    expect(calls).toHaveLength(3);
    expect(await db`select attempts,delivery from inbox_notices`).toEqual([
      { attempts: 3, delivery: 'failed' },
    ]);
    expect(await db`select 1 from inbox_recipients where read_at is null`).toHaveLength(1);
  }));

it('reserves the last hourly slot for one group and resumes after a full hour', () =>
  withRuntimeTestDb(async (db) => {
    const { relay, calls } = destination();
    await active(db, relay);
    await cases(db, 22);
    for (let n = 1; n < 25; n++) await runInboxCycle(db, when(n), relay);
    expect(calls).toHaveLength(20);
    expect(calls.at(-1)).toContain('3 more');
    await cases(db);
    await runInboxCycle(db, when(3590), relay);
    expect(calls).toHaveLength(20);
    await runInboxCycle(db, when(3603), relay);
    expect(calls).toHaveLength(21);
    expect(await db`select 1 from inbox_recipients`).toHaveLength(23);
  }));

it('sends a critical notice ahead of an older backlog', () =>
  withRuntimeTestDb(async (db) => {
    const { relay, calls } = destination();
    await active(db, relay);
    await cases(db, 30);
    await db`insert into cases(title,written_by_kind,severity) values (${outside},'system','critical')`;
    await runInboxCycle(db, when(1), relay);
    expect(await db`select severity from inbox_notices where delivery='sent'`).toEqual([
      { severity: 'critical' },
    ]);
    expect(calls).toHaveLength(1);
  }));

async function lastSlot(db: Sql, size: number) {
  const { relay, calls } = destination();
  await active(db, relay);
  await cases(db, 19);
  for (let i = 1; i < 20; i++) await runInboxCycle(db, when(i), relay);
  expect(calls).toHaveLength(19);
  await cases(db, size);
}

it('rechecks a rate-limited group after its first and last cases close', () =>
  withRuntimeTestDb(async (db) => {
    await lastSlot(db, 4);
    const { relay, calls } = destination({ state: 'limited', seconds: 75 });
    await runInboxCycle(db, when(20), relay);
    expect(calls[0]).toContain('4 more');
    const pending = await db<
      { subject_id: string; attempts: number; retry_at: Date | null }[]
    >`select subject_id,attempts,retry_at from inbox_notices
      where delivery='queued' order by created_at,id`;
    expect(pending).toHaveLength(4);
    expect(pending.every((n) => n.attempts === 1 && n.retry_at instanceof Date)).toBe(true);
    const closed = pending.filter((_, i) => i === 0 || i === 3).map((n) => n.subject_id);
    await db`update cases set status='closed' where id=any(${closed}::uuid[])`;
    const next = destination();
    await runInboxCycle(db, when(60), next.relay);
    await runInboxCycle(db, when(3600), next.relay);
    expect(next.calls).toHaveLength(0);
    // Exactly one slot opens up. Rebuild the summary using only eligible rows.
    await runInboxCycle(db, when(3601), next.relay);
    expect(next.calls).toHaveLength(1);
    expect(next.calls[0]).toContain('2 more');
    expect(await db`select 1 from inbox_notices where delivery='skipped'`).toHaveLength(2);
    expect(await db`select 1 from inbox_notices where delivery='grouped'`).toHaveLength(1);
    expect(
      await db`select grouped from inbox_notices where delivery='sent' and attempts=2`
    ).toEqual([{ grouped: 1 }]);
    expect(await db`select 1 from inbox_attempts`).toHaveLength(21);
    expect(await db`select 1 from inbox_recipients where read_at is null`).toHaveLength(23);
  }));

it('splits a temporary failure into current notices, dropping a newly muted topic', () =>
  withRuntimeTestDb(async (db) => {
    await lastSlot(db, 2);
    await db`update inbox_topics set discord=true where kind='digest'`;
    await db`select inbox_publish('digest',gen_random_uuid(),'summary',null,null,${when(19)})`;
    const failed = destination({ state: 'unavailable' });
    await runInboxCycle(db, when(20), failed.relay);
    expect(failed.calls[0]).toContain('3 more');
    await db`update inbox_topics set discord=false where kind='digest'`;
    const next = destination();
    for (const time of [3610, 3611, 3612]) await runInboxCycle(db, when(time), next.relay);
    expect(next.calls).toHaveLength(2);
    for (const call of next.calls) expect(call).toContain('A new case has opened.');
    expect(await db`select delivery from inbox_notices where kind='digest'`).toEqual([
      { delivery: 'skipped' },
    ]);
    expect(await db`select 1 from inbox_notices where grouped>0`).toHaveLength(0);
  }));

it('charges every grouped send against the three-attempt limit and leaves tests separate', () =>
  withRuntimeTestDb(async (db) => {
    await lastSlot(db, 2);
    await db`insert into inbox_notices(kind,subject,event_key,created_at,delivery)
      select 'test','summary',gen_random_uuid(),max(created_at)+interval '1 millisecond','queued' from inbox_notices`;
    const { relay, calls } = destination({ state: 'unavailable' });
    for (const time of [20, 3601]) await runInboxCycle(db, when(time), relay);
    expect(calls).toHaveLength(2);
    for (const call of calls) expect(call).toContain('2 more');
    expect(await db`select attempts from inbox_notices where kind='test'`).toEqual([
      { attempts: 0 },
    ]);
    for (const time of [3722, 3723]) await runInboxCycle(db, when(time), relay);
    expect(
      await db`select 1 from inbox_notices where delivery='failed' and attempts=3`
    ).toHaveLength(2);
    const next = destination();
    for (const time of [3724, 7300]) await runInboxCycle(db, when(time), next.relay);
    expect(next.calls).toHaveLength(1);
    expect(next.calls[0]).toContain('Security desk notification test.');
  }));

it.each([
  ['refused', 'failed'],
  ['unknown', 'unknown'],
] as const)('finishes every grouped notice when delivery is %s', (state, delivery) =>
  withRuntimeTestDb(async (db) => {
    await lastSlot(db, 3);
    const { relay, calls } = destination({ state });
    await runInboxCycle(db, when(20), relay);
    await runInboxCycle(db, when(3700), relay);
    expect(calls).toHaveLength(1);
    expect(
      await db`select 1 from inbox_notices where delivery=${delivery} and retry_at is null`
    ).toHaveLength(3);
    expect(await db`select 1 from inbox_attempts where result=${state}`).toHaveLength(1);
  })
);

it('does not retry a group whose acknowledgement was lost, including a late 429', () =>
  withRuntimeTestDb(async (db) => {
    await lastSlot(db, 3);
    const started = Promise.withResolvers<void>();
    const reply = Promise.withResolvers<Delivery>();
    const dispatch = runInboxCycle(db, when(20), {
      channel: 'ready',
      send: () => {
        started.resolve();
        return reply.promise;
      },
    });
    const fresh = destination();
    await started.promise;
    try {
      expect(await db`select 1 from inbox_notices where delivery='posting'`).toHaveLength(3);
      await runInboxCycle(db, when(79), fresh.relay);
      await runInboxCycle(db, when(81), fresh.relay);
    } finally {
      reply.resolve({ state: 'limited', seconds: 7200 });
      await dispatch;
    }
    await runInboxCycle(db, when(3700), fresh.relay);
    expect(fresh.calls).toHaveLength(0);
    expect(await db`select 1 from inbox_notices where delivery='unknown'`).toHaveLength(3);
    expect(await db`select paused_until from inbox_runtime`).toEqual([{ paused_until: null }]);
  }));

it('bounds a group at 250 and sends a test separately', () =>
  withRuntimeTestDb(async (db) => {
    await lastSlot(db, 251);
    const { relay, calls } = destination();
    await db`insert into inbox_notices(kind,subject,event_key,created_at,delivery)
      select 'test','summary',gen_random_uuid(),max(created_at)+interval '1 millisecond','queued' from inbox_notices`;
    await runInboxCycle(db, when(21), relay);
    expect(calls[0]).toContain('250 more');
    expect(await db`select 1 from inbox_notices where delivery='queued'`).toHaveLength(2);
    for (const time of [3610, 3611, 3612]) await runInboxCycle(db, when(time), relay);
    expect(calls).toHaveLength(3);
    expect(calls[1]).toContain('A new case has opened.');
    expect(calls[2]).toContain('Security desk notification test.');
  }));

it('uses only active deadlines, deduplicates daily digests and separates enabled provider outages', () =>
  withRuntimeTestDb(async (db) => {
    const cutoff = new Date(initial);
    cutoff.setUTCDate(cutoff.getUTCDate() + 1);
    cutoff.setUTCHours(8, 0, 0, 0);
    const at = (seconds: number) => new Date(cutoff.getTime() + seconds * 1000);
    await runInboxCycle(db, at(-120), off);
    await db`insert into provider_feeds(source,provider,label,configured,current_scope,created_at,next_attempt_at)
      values ('provider-github','github','Public demo',true,true,${at(-120)},${at(-120)}),
        ('provider-github-0000000000000001','github','Inactive',false,false,${at(-120)},${at(-120)})`;
    await db`insert into cases(title,severity,written_by_kind,opened_at,status)
       values ('Current','high','system',${at(-60)}::timestamptz-interval '30 days','open'),
              ('Old','high','system',${at(-60)}::timestamptz-interval '60 days','open'),
              ('Resolved','high','system',${at(-60)}::timestamptz-interval '30 days','closed')`;
    await runInboxCycle(db, at(2), off);
    await runInboxCycle(db, at(62), off);
    expect(await db`select id from inbox_notices where kind='overdue'`).toHaveLength(1);
    const digests = await db`select * from inbox_notices where kind='digest'`;
    expect(digests).toHaveLength(1);
    expect(inboxSummary(inboxNoticeSchema.parse(digests[0])).message).toContain(
      '2 open cases and 2 overdue items'
    );
    await runInboxCycle(db, at(1600), off);
    expect(await db`select 1 from inbox_notices where kind='provider_stale'`).toHaveLength(0);
    await runInboxCycle(db, at(1680), off);
    await runInboxCycle(db, at(1800), off);
    expect(await db`select 1 from inbox_notices where kind='provider_stale'`).toHaveLength(1);
    await db`update provider_feeds set last_ok_at=${at(1900)}`;
    await runInboxCycle(db, at(2000), off);
    await runInboxCycle(db, at(3701), off);
    await runInboxCycle(db, at(86460), off);
    expect(await db`select 1 from inbox_notices where kind='provider_stale'`).toHaveLength(2);
    expect(await db`select 1 from inbox_notices where kind='digest'`).toHaveLength(2);
  }));

describe('stopped SIEM log sources', () => {
  const HOUR_MS = 3_600_000;
  const base = Math.floor(initial.getTime() / HOUR_MS) * HOUR_MS;
  const at = (hour: number, minute = 20) => new Date(base + hour * HOUR_MS + minute * 60_000);
  const NOTICES = `kind='log_source_stopped'`;

  /** One hour of events, `lag` hours old when they arrive. */
  const arrive = (db: Sql, name: string, hours: readonly number[], lag = 0) => db`
    insert into public.siem_rollups_hourly ${db(
      hours.map((hour) => ({
        bucket_start: new Date(base + (hour - lag) * HOUR_MS),
        source_type: 'waf_http',
        source_name: name,
        event_count: 10,
        updated_at: at(hour, 10),
        first_arrived_at: at(hour, 10),
      }))
    )}`;
  const span = (from: number, to: number, step = 1) =>
    Array.from({ length: Math.floor((to - from) / step) + 1 }, (_, i) => from + i * step);
  const notices = (db: Sql) =>
    db<{ id: string; total: number }[]>`
      select * from inbox_notices where ${db.unsafe(NOTICES)} order by created_at`;
  const installedBefore = (db: Sql, hour: number) =>
    db`update inbox_runtime set installed_at=${at(hour)}`;

  it('sends one notice per silence and names the source only in the console', () =>
    withRuntimeTestDb(async (db) => {
      const id = await insertMember(db);
      await installedBefore(db, -400);
      await arrive(db, 'edge-waf.example.com', span(-200, 0));

      await runInboxCycle(db, at(6), off);
      expect(await notices(db)).toHaveLength(0);
      for (const hour of [7, 8, 20]) await runInboxCycle(db, at(hour), off);
      const [notice, ...more] = await notices(db);
      expect(more).toEqual([]);

      const list = () =>
        invoke(
          { db, actor: { kind: 'account', id, scopes: ['read'] }, now: () => at(20) },
          'notifications.list',
          { kind: 'log_source_stopped' }
        ) as Promise<{ items: { context: unknown; href: string; message: string }[] }>;
      expect((await list()).items).toEqual([
        expect.objectContaining({
          context: untrusted('waf_http:edge-waf.example.com'),
          href: '/events',
          message: 'A SIEM log source has stopped sending events.',
        }),
      ]);
      expect(discordPayload(inboxNoticeSchema.parse(notice), addr)).not.toContain('edge-waf');

      await arrive(db, 'edge-waf.example.com', [21]);
      await runInboxCycle(db, at(21, 30), off);
      expect(await db`select 1 from inbox_health where kind='log_source'`).toHaveLength(0);
      for (const hour of [55, 56]) await runInboxCycle(db, at(hour), off);
      expect(await notices(db)).toHaveLength(2);
    }));

  it('stays quiet about sources that deliver late or once a day', () =>
    withRuntimeTestDb(async (db) => {
      await insertMember(db);
      await installedBefore(db, -400);
      await arrive(db, 'daily-export', span(-240, 0, 24));
      await arrive(db, 'eight-hours-behind', span(-200, 0), 8);
      await arrive(db, 'clock-nine-hours-ahead', span(-200, 0), -9);
      for (const hour of span(1, 23)) {
        await arrive(db, 'eight-hours-behind', [hour], 8);
        await arrive(db, 'clock-nine-hours-ahead', [hour], -9);
        await runInboxCycle(db, at(hour), off);
      }
      expect(await notices(db)).toEqual([]);
    }));

  it('shares one notice among sources that stop together', () =>
    withRuntimeTestDb(async (db) => {
      const id = await insertMember(db);
      await installedBefore(db, -400);
      for (const name of ['log-a', 'log-b', 'log-c']) await arrive(db, name, span(-200, 0));
      for (const hour of [8, 9]) await runInboxCycle(db, at(hour), off);
      expect(await notices(db)).toEqual([expect.objectContaining({ total: 3 })]);

      await arrive(db, 'log-a', [10]);
      await runInboxCycle(db, at(10), off);
      const list = (await invoke(
        { db, actor: { kind: 'account', id, scopes: ['read'] }, now: () => at(10) },
        'notifications.list',
        { kind: 'log_source_stopped' }
      )) as { items: { context: unknown; message: string }[] };
      expect(list.items).toEqual([
        expect.objectContaining({
          context: untrusted('waf_http:log-b, waf_http:log-c'),
          message: '3 SIEM log sources have stopped sending events.',
        }),
      ]);
    }));

  it('says nothing about sources that stopped before the desk was installed or were retired', () =>
    withRuntimeTestDb(async (db) => {
      await insertMember(db);
      await installedBefore(db, 5);
      await arrive(db, 'before-install', span(-200, 0));
      await arrive(db, 'retired', span(-400, -180));
      for (const hour of [8, 30]) await runInboxCycle(db, at(hour), off);
      expect(await notices(db)).toEqual([]);
    }));
});

const insertMember = async (db: Sql) => {
  const [row] = await db<{ id: string }[]>`
    insert into accounts (display_name, email, role)
    values ('Northwind Analyst', 'analyst@example.com', 'member') returning id`;
  return row!.id;
};

describe('reminders about work nobody picked up', () => {
  const minute = (n: number) => when(n * 60);
  const reminders = (db: Sql) => db<{ severity: string; total: number; cases: number }[]>`
    select severity,total,cases from inbox_notices where kind='unanswered' order by created_at`;
  async function openCase(db: Sql, severity: string, opened: Date) {
    const [row] = await db<{ id: string }[]>`
      insert into cases(title,written_by_kind,severity,opened_at,last_alert_at)
      values ('Northwind Ledger review','system',${severity},${opened},${opened}) returning id`;
    return row!.id;
  }
  const detections = (db: Sql, count: number, seen: Date) => db`
    insert into edr_detections(fingerprint,rule_id,hostname,severity,title,summary,
        first_seen_at,last_seen_at,created_at,updated_at)
      select 'fixture-'||n,'edr:fixture','ledger-api.example.com','high','Fixture','Fixture',
        ${seen}::timestamptz,${seen}::timestamptz,${seen}::timestamptz,${seen}::timestamptz
      from generate_series(1,${count}::int) n`;

  it('waits an hour, then repeats every 4 hours while something critical is active', () =>
    withRuntimeTestDb(async (db) => {
      await openCase(db, 'critical', minute(0));
      await openCase(db, 'medium', minute(0));
      for (let n = 0; n < 60; n += 5) await runInboxCycle(db, minute(n), off);
      expect(await reminders(db)).toHaveLength(0);
      for (let n = 60; n < 60 + 24 * 60; n += 10) await runInboxCycle(db, minute(n), off);
      expect(await reminders(db)).toHaveLength(6);
      expect((await reminders(db))[0]).toEqual({ severity: 'critical', total: 1, cases: 1 });
    }));

  it('drops to once a day when the critical work has gone quiet', () =>
    withRuntimeTestDb(async (db) => {
      await openCase(db, 'critical', minute(-3 * 24 * 60));
      for (let n = 0; n < 48 * 60; n += 30) await runInboxCycle(db, minute(n), off);
      expect(await reminders(db)).toHaveLength(2);
    }));

  it('covers a large backlog with one notice', () =>
    withRuntimeTestDb(async (db) => {
      await detections(db, 5000, minute(-10 * 24 * 60));
      for (let n = 0; n < 30; n += 5) await runInboxCycle(db, minute(n), off);
      expect(await reminders(db)).toEqual([{ severity: 'high', total: 5000, cases: 0 }]);
    }));

  it('stops when everything has an owner or an answer, and resumes when an owner is disabled', () =>
    withRuntimeTestDb(async (db) => {
      const id = await openCase(db, 'high', minute(-120));
      await detections(db, 1, minute(-120));
      const [owner] = await db<{ id: string }[]>`
        insert into accounts(display_name,email,role) values ('Fixture','owner@example.test','member')
        returning id`;
      const day = (n: number) => minute(n * 25 * 60);
      await runInboxCycle(db, day(0), off);
      expect(await reminders(db)).toHaveLength(1);
      await db`update cases set assignee_account_id=${owner!.id} where id=${id}`;
      await runInboxCycle(db, day(1), off);
      expect(await reminders(db)).toHaveLength(2);
      await db`update edr_detections set status='investigating'`;
      await runInboxCycle(db, day(2), off);
      expect(await reminders(db)).toHaveLength(2);
      await db`update accounts set disabled_at=now() where id=${owner!.id}`;
      await runInboxCycle(db, day(3), off);
      expect(await reminders(db)).toHaveLength(3);
    }));

  it('leaves out a detection that an open case already covers', () =>
    withRuntimeTestDb(async (db) => {
      const id = await openCase(db, 'high', minute(-120));
      await detections(db, 1, minute(-120));
      await db`update edr_detections set case_id=${id}`;
      await runInboxCycle(db, minute(0), off);
      expect(await reminders(db)).toEqual([{ severity: 'high', total: 1, cases: 1 }]);
    }));
});

it('skips outdated deadlines, feed recoveries and proposals already approved before dispatch', () =>
  withRuntimeTestDb(async (db) => {
    const { relay, calls } = destination();
    const at = (offset: number) => new Date(initial.getTime() + 7200000 + offset * 1000);
    await db`update inbox_topics set discord=kind in ('provider_stale','proposal','overdue')`;
    await runInboxCycle(db, at(-1800), relay);
    await db`insert into provider_feeds(source,provider,label,configured,created_at,next_attempt_at)
      values ('provider-github','github','Public demo',true,${at(-1800)},${at(-1800)})`;
    await db`insert into cases(title,severity,written_by_kind,opened_at)
      values ('Current','high','system',${at(-10)}::timestamptz-interval '30 days')`;
    await db`insert into response_actions(source,digest,expires_at,reason,action,target_kind,target_id,proposed_by_kind)
      values('manual-staging',repeat('a',64),${at(4000)},'Review access','review','sample','one','system')`;
    // A pause lets several records change before their first attempt.
    await db`update inbox_runtime set paused_until=${at(60)}`;
    await runInboxCycle(db, at(1), relay);
    expect(await db`select 1 from inbox_notices where delivery='queued'`).toHaveLength(3);
    await db`update response_actions set state='approved'`;
    await db`update provider_feeds set last_ok_at=${at(10)}`;
    await db`update workflow_policy set high=31`;
    await runInboxCycle(db, at(61), relay);
    expect(calls).toHaveLength(0);
    expect(await db`select 1 from inbox_notices where delivery='skipped'`).toHaveLength(3);
    await db`update provider_feeds set configured=false`;
    await runInboxCycle(db, at(86401), relay);
    await runInboxCycle(db, at(86462), relay);
    expect(calls).toHaveLength(1);
    expect(calls[0]).toContain('A deadline has passed.');
  }));

// A nonfunctional example is assembled in memory. No test dials an outside
// service. The transport check uses a temporary localhost certificate.
const placeholder = `https://discord.com/api/webhooks/${'2'.repeat(18)}/${'sample_'.repeat(4)}`;
async function exampleNotice(): Promise<InboxNotice> {
  return withRuntimeTestDb(async (db) => {
    await cases(db);
    const [row] = await db`select * from inbox_notices`;
    return inboxNoticeSchema.parse(row);
  });
}
it('rejects noncanonical URLs and all nonpublic or mixed address results', async () => {
  expect(discordRelay({})).toEqual({ channel: 'off' });
  for (const candidate of [
    placeholder + '?x',
    placeholder + '/more',
    placeholder + '#extra',
    placeholder.replace('https:', 'http:'),
    placeholder.replace('discord.com', 'discord.com.example'),
    placeholder.replace('discord.com', 'demo@discord.com'),
  ])
    expect(discordRelay({ PANOPTES_DISCORD_WEBHOOK_URL: candidate })).toEqual({
      channel: 'invalid',
    });
  const sample = await exampleNotice();
  for (const ips of [['127.0.0.1'], ['::1'], ['203.0.113.1', '127.0.0.1'], []]) {
    const relay = discordRelay(
      { PANOPTES_DISCORD_WEBHOOK_URL: placeholder },
      { addresses: () => Promise.resolve(ips) }
    );
    if (relay.channel !== 'ready') throw new Error('Invalid fixture');
    expect(JSON.stringify(relay)).not.toContain('sample_');
    expect(await relay.send(sample)).toEqual({ state: 'refused' });
  }
});

it('performs a bounded TLS POST and respects rate limits even when the body stalls', async () => {
  const notice = await exampleNotice();
  const dir = await mkdtemp(join(tmpdir(), 'desk-relay-'));
  const cert = join(dir, 'localhost.crt'),
    key = join(dir, 'localhost.key');
  try {
    await promisify(execFile)(
      'openssl',
      [
        'req',
        '-x509',
        '-nodes',
        '-newkey',
        'rsa:2048',
        '-days',
        '1',
        '-subj',
        '/CN=localhost',
        '-addext',
        'subjectAltName=DNS:localhost',
        '-keyout',
        key,
        '-out',
        cert,
      ],
      { env: { PATH: env.PATH } }
    );
    const ca = await readFile(cert, 'utf8');
    const requests: boolean[] = [];
    const server = createServer({ cert: ca, key: await readFile(key) }, (req, res) => {
      req.resume();
      requests.push(
        req.method === 'POST' &&
          !!req.url?.endsWith('?wait=true') &&
          req.headers['user-agent'] === 'panoptes-notifier'
      );
      switch (requests.length) {
        case 1:
          res.writeHead(302, { location: '/ignore' });
          break;
        case 2:
          res.writeHead(429);
          res.end('{"retry_after":45.5}');
          return;
        case 3:
          res.writeHead(429, { 'retry-after': '91' });
          res.flushHeaders();
          return;
        case 4:
          res.writeHead(200);
          break;
        case 5:
          res.writeHead(503);
          break;
        case 6:
          return;
        case 7:
          res.writeHead(429, { 'retry-after': '99999999' });
          res.end('{"retry_after": 99999999}');
          return;
        default:
          res.writeHead(400);
      }
      res.end();
    });
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', resolve);
    });
    try {
      const local = server.address();
      if (!local || typeof local === 'string') throw new Error('Missing test port');
      const relay = discordRelay(
        { PANOPTES_DISCORD_WEBHOOK_URL: placeholder },
        {
          loopback: { port: local.port, ca },
          timeoutMs: 500,
        }
      );
      if (relay.channel !== 'ready') throw new Error('Invalid fixture');
      const expected: Delivery[] = [
        { state: 'refused' },
        { state: 'limited', seconds: 45.5 },
        { state: 'limited', seconds: 91 },
        { state: 'sent' },
        { state: 'unavailable' },
        { state: 'unknown' },
        { state: 'limited', seconds: MAX_DISCORD_PAUSE_SECONDS },
        { state: 'refused' },
      ];
      for (const receipt of expected) expect(await relay.send(notice)).toEqual(receipt);
      expect(requests).toEqual(Array<boolean>(expected.length).fill(true));
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
