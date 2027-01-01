import { type SiemIocEntry, matchSiemIocs, parseSiemBatch } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import type { z } from 'zod';
import { edrCapabilities } from './edr.js';
import { siemIocActivity } from './ioc-activity.js';
import { invokeWith } from './invoke.js';
import { siemCapabilities } from './siem.js';
import { NOW, ctxFor, expectCode, insertAccount } from './test-support.js';

type Activity = z.output<typeof siemIocActivity.output>;
const minutesAgo = (minutes: number) => new Date(NOW.getTime() - minutes * 60_000).toISOString();

const connection = (at: string, host: string, destIp: string, extra: object = {}) => ({
  observed_at: at,
  source_type: 'custom',
  source_name: 'edge-firewall',
  category: 'network',
  action: 'connect',
  outcome: 'blocked',
  host,
  dest_ip: destIp,
  ...extra,
});

const withDesk = (
  run: (desk: {
    log: (events: object[]) => Promise<void>;
    edr: (events: object[]) => Promise<void>;
    watch: (type: string, value: string) => Promise<string>;
    check: (id: string, hours?: number) => Promise<Activity>;
    db: Sql;
  }) => Promise<void>
) =>
  withRuntimeTestDb(async (db, owner) => {
    const id = await insertAccount(db, { role: 'admin' });
    const ctx = ctxFor(
      db,
      { kind: 'account', id, scopes: ['read', 'triage', 'run', 'admin'] },
      NOW
    );
    const all = [...siemCapabilities, ...edrCapabilities, siemIocActivity];
    const call = (name: string, input: unknown) => invokeWith(all, ctx, name, input);
    let line = 0;
    const digest = () => (line += 1).toString(16).padStart(64, '0');
    // An event arrives when it happens, unless its clock is ahead or the test says otherwise.
    const arrival = (at: string) => (new Date(at) > NOW ? NOW.toISOString() : at);
    await run({
      db,
      log: async (events) => {
        for (const event of events) {
          const row = { category: 'network', action: 'connect', attrs: {}, ...event } as Record<
            string,
            unknown
          >;
          const at = row.observed_at as string;
          await db`insert into siem_events ${db({
            indicators: [],
            tags: [],
            received_at: arrival(at),
            ...row,
            attrs: db.json(row.attrs as never),
            raw_digest: digest(),
          } as never)}`;
          await db`insert into siem_rollups_hourly (bucket_start, source_type, source_name, event_count)
            values (date_trunc('hour', ${at}::timestamptz, 'UTC'),
              ${row.source_type as string}, ${row.source_name as string}, 1)
            on conflict (bucket_start, source_type, source_name)
            do update set event_count = siem_rollups_hourly.event_count + 1`;
        }
      },
      edr: async (events) => {
        await call('edr.ingest', {
          events: events.map((event) => ({
            producer: 'panoptes_ebpf',
            event_kind: 'network_connect',
            pid: 40,
            comm: 'worker',
            dest_port: 443,
            raw_digest: digest(),
            ...event,
          })),
        });
        await owner`update edr_events set received_at = least(observed_at, ${NOW})`;
      },
      watch: async (type, value) => {
        const ioc = await call('siem.ioc_upsert', {
          ioc_type: type,
          ioc_value: value,
          source: 'northwind-feed',
        });
        await db`update siem_iocs set created_at = ${NOW} where ioc_value = ${value}`;
        return (ioc as { id: string }).id;
      },
      check: async (iocId, hours) =>
        siemIocActivity.output.parse(
          await call('siem.ioc_activity', { id: iocId, ...(hours ? { hours } : {}) })
        ),
    });
  });

const BAD = '203.0.113.50';
const OTHER = '192.0.2.10';
const every = (from: number, to: number, step: number) =>
  Array.from({ length: Math.floor((from - to) / step) + 1 }, (_, i) => from - i * step);
const states = (activity: Activity) =>
  activity.results.map((r) => [r.host?.text ?? null, r.status, r.unclear_reason]);

describe('siem.ioc_activity', () => {
  it('finds events from before the indicator was added and judges each host', () =>
    withDesk(async (desk) => {
      await desk.log([
        ...every(180, 60, 2).map((m) => connection(minutesAgo(m), 'app-1', BAD)),
        ...every(180, 0, 2).map((m) => connection(minutesAgo(m), 'app-2', BAD)),
        ...every(180, 0, 5).map((m) => connection(minutesAgo(m), 'app-1', OTHER)),
        ...every(180, 0, 5).map((m) => connection(minutesAgo(m), 'app-3', OTHER)),
      ]);
      const activity = await desk.check(await desk.watch('ip', BAD));

      expect(activity).toMatchObject({ verdict: 'active', hosts_total: 2, results_total: 2 });
      expect(activity.hits).toBe(61 + 91);
      expect(activity.hits_before_added).toBe(61 + 90);
      expect(states(activity)).toEqual([
        ['app-2', 'active', null],
        ['app-1', 'stopped', null],
      ]);
      expect(activity.results[1]).toMatchObject({
        hits: 61,
        refused: 61,
        outbound: 61,
        longest_gap_seconds: 120,
        quiet_seconds: 3600,
        required_quiet_seconds: 900,
      });
    }));

  it('does not call a host stopped because other hosts still log', () =>
    withDesk(async (desk) => {
      await desk.log([
        ...every(300, 120, 2).map((m) => connection(minutesAgo(m), 'app-1', BAD)),
        connection(minutesAgo(119), 'app-1', OTHER),
        ...every(300, 0, 2).map((m) => connection(minutesAgo(m), 'app-2', OTHER)),
      ]);
      await desk.edr([
        ...every(300, 120, 2).map((m) => ({
          observed_at: minutesAgo(m),
          host: 'app-7',
          dest_ip: BAD,
        })),
        { observed_at: minutesAgo(119), host: 'app-7', dest_ip: OTHER },
        { observed_at: minutesAgo(0), host: 'app-8', dest_ip: OTHER },
      ]);
      const activity = await desk.check(await desk.watch('ip', BAD));
      expect(activity.verdict).toBe('unclear');
      expect(states(activity).sort()).toEqual([
        ['app-1', 'unclear', 'log_behind'],
        ['app-7', 'unclear', 'log_behind'],
      ]);
    }));

  it('judges a host by its own slow clock', () =>
    withDesk(async (desk) => {
      const slow = (m: number, ip: string) =>
        connection(minutesAgo(m + 20), 'app-west', ip, { received_at: minutesAgo(m) });
      await desk.log([
        ...every(180, 0, 2).map((m) => slow(m, BAD)),
        ...every(180, 0, 2).map((m) => connection(minutesAgo(m), 'app-east', OTHER)),
      ]);
      const activity = await desk.check(await desk.watch('ip', BAD));
      expect(states(activity)).toEqual([['app-west', 'active', null]]);
    }));

  it('reports a clock that is ahead instead of hiding its newest hits', () =>
    withDesk(async (desk) => {
      await desk.log([
        ...every(300, 200, 5).map((m) => connection(minutesAgo(m), 'app-1', BAD)),
        ...every(190, 0, 10).map((m) => connection(minutesAgo(m), 'app-1', OTHER)),
        ...[-535, -537, -539].map((m) => connection(minutesAgo(m), 'app-1', BAD)),
      ]);
      const activity = await desk.check(await desk.watch('ip', BAD));
      expect(activity).toMatchObject({ verdict: 'unclear', hits: 24 });
      expect(states(activity)).toEqual([['app-1', 'unclear', 'clock_ahead']]);
    }));

  it('cannot tell when every match is dated in the future', () =>
    withDesk(async (desk) => {
      await desk.log([
        ...every(-240, -290, 5).map((m) =>
          connection(minutesAgo(m), 'app-1', BAD, { received_at: minutesAgo(m + 540) })
        ),
        connection(minutesAgo(-540), 'app-1', OTHER),
      ]);
      const activity = await desk.check(await desk.watch('ip', BAD));
      expect(states(activity)).toEqual([['app-1', 'unclear', 'clock_ahead']]);
    }));

  it('waits a day after a single burst', () =>
    withDesk(async (desk) => {
      await desk.log([
        ...every(121, 120, 0.05).map((m) => connection(minutesAgo(m), 'app-1', BAD)),
        ...every(120, 0, 5).map((m) => connection(minutesAgo(m), 'app-1', OTHER)),
      ]);
      const activity = await desk.check(await desk.watch('ip', BAD));
      expect(activity.verdict).toBe('watching');
      expect(activity.results[0]).toMatchObject({ required_quiet_seconds: 86_400 });
    }));

  it('lists only logs with stored events as searched', () =>
    withDesk(async (desk) => {
      const id = await desk.watch('ip', BAD);
      expect(await desk.check(id)).toMatchObject({ verdict: 'no_logs', logs_searched: [] });

      // Rollups survive a restore and the removal of old events.
      await desk.db`insert into siem_rollups_hourly (bucket_start, source_type, source_name, event_count)
        values (${minutesAgo(60)}, 'custom', 'restored-log', 5)`;
      expect(await desk.check(id)).toMatchObject({ verdict: 'no_logs', logs_searched: [] });

      await desk.log([
        connection(minutesAgo(70), 'app-1', OTHER, { source_name: 'before-the-window' }),
      ]);
      expect((await desk.check(id, 1)).logs_searched).toEqual([]);

      const behind = await desk.check(id);
      expect(behind).toMatchObject({ verdict: 'unclear', logs_searched_total: 1, logs_behind: 1 });

      await desk.log([connection(minutesAgo(3), 'app-1', OTHER)]);
      const activity = await desk.check(id);
      expect(activity).toMatchObject({ verdict: 'not_seen', hits: 0, results: [], logs_behind: 1 });
      expect(activity.logs_searched.map((log) => [log.source_name.text, log.behind])).toEqual([
        ['edge-firewall', false],
        ['before-the-window', true],
      ]);
    }));

  it('includes EDR events only for indicators they can hold', () =>
    withDesk(async (desk) => {
      await desk.edr(
        every(20, 0, 2).map((m) => ({ observed_at: minutesAgo(m), host: 'app-7', dest_ip: BAD }))
      );
      const activity = await desk.check(await desk.watch('cidr', '203.0.113.0/24'));
      expect(activity).toMatchObject({ verdict: 'active', hits: 11 });
      expect(activity.results[0]).toMatchObject({ source_type: 'ebpf_edr', outbound: 11 });

      expect(await desk.check(await desk.watch('user_agent', 'eviltool/1.0'))).toMatchObject({
        verdict: 'no_logs',
        logs_searched: [],
      });
    }));

  it('does not depend on the time zone of the database session', () =>
    withDesk(async (desk) => {
      await desk.log([connection(minutesAgo(50), 'app-1', OTHER)]);
      const id = await desk.watch('ip', BAD);
      await desk.db`set timezone = 'Asia/Kolkata'`;
      expect((await desk.check(id, 1)).logs_searched).toHaveLength(1);
    }));

  it('matches every stored event that ingest would', () =>
    withDesk(async (desk) => {
      const hash = 'ab'.repeat(32);
      const ja3 = 'cd'.repeat(16);
      const variants: object[] = [
        { src_ip: BAD },
        { dest_ip: BAD },
        { dest_ip: '203.0.113.51' },
        { indicators: [BAD, 'not-an-address'] },
        { indicators: [`::ffff:${BAD}`] },
        { indicators: ['203.0.113.0/24'] },
        { host: 'C2.Example.net.' },
        { target: 'beacon.c2.example.net' },
        { target: 'notc2.example.net' },
        { target: 'c2.example.net..' },
        { target: 'c2.example.net.evil.example.com' },
        { attrs: { domain: 'c2.example.net' } },
        { attrs: { dest_domain: 'a.b.c2.example.net' } },
        { indicators: ['c2.example.net'] },
        { target: 'see x .c2.example.net' },
        { attrs: { sha256: `SHA256:${hash.toUpperCase()}` } },
        { attrs: { file_hash: hash } },
        { indicators: [hash] },
        { attrs: { sha256: 'ef'.repeat(32) } },
        { user_agent: 'EvilTool/1.0 (linux)' },
        { user_agent: 'EvilTool/1.0\u00a0(linux)' },
        { user_agent: 'EvilTool/1.0\u2003(linux)' },
        { user_agent: '\u00a0EvilTool/1.0' },
        { user_agent: 'eviltool/1.0' },
        { user_agent: 'Mozilla/5.0 EvilTool/1.0' },
        { attrs: { ja3 } },
        { indicators: [`JA3:${ja3.toUpperCase()}`] },
        { indicators: [ja3.toUpperCase()] },
      ];
      const events = variants.map((variant) => ({
        observed_at: minutesAgo(5),
        source_type: 'custom',
        source_name: 'mixed-log',
        ...variant,
      }));
      await desk.log(events);

      const [template] = parseSiemBatch([
        `203.0.113.9 - - [05/Jan/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 1 "-" "-"`,
      ]).events;
      for (const [type, value, expected] of [
        ['ip', BAD, 4],
        ['cidr', '203.0.113.0/24', 5],
        ['domain', 'c2.example.net', 5],
        ['sha256', hash, 3],
        ['user_agent', 'EvilTool/1.0', 5],
        ['ja3', ja3, 3],
      ] as const) {
        const ioc = { ioc_type: type, ioc_value: value, severity: 'high', active: true };
        const atIngest = matchSiemIocs(
          events.map((event, i) => ({
            ...template!,
            src_ip: undefined,
            user_agent: undefined,
            target: undefined,
            host: undefined,
            attrs: {},
            indicators: [],
            ...event,
            raw_digest: i.toString(16).padStart(64, '0'),
          })) as never,
          [ioc as unknown as SiemIocEntry],
          NOW
        );
        const { hits } = await desk.check(await desk.watch(type, value));
        expect([type, atIngest.length, hits]).toEqual([type, expected, expected]);
      }
    }));

  it('answers not_found for an unknown indicator', () =>
    withDesk(async (desk) => {
      await expectCode(desk.check('00000000-0000-4000-8000-000000000001'), 'not_found');
    }));
});
