import { untrusted } from '@panoptes/core';
import { type Sql, withRuntimeTestDb, withScannerTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { exposedOverMcp } from './define.js';
import { invokeWith } from './invoke.js';
import { loadLogSources, logSourceCapabilities, siemSourcesHealth } from './log-sources.js';
import { siemCapabilities } from './siem.js';
import { NOW, ctxFor, tokenActor } from './test-support.js';

const HOUR_MS = 3_600_000;
const admin = tokenActor('00000000-0000-4000-8000-0000000000b2', [
  'read',
  'triage',
  'run',
  'admin',
]);
const ago = (hours: number) => new Date(NOW.getTime() - hours * HOUR_MS);

const fill = (db: Sql, prefix: string, sources: number, from: number, to: number) => db`
  insert into siem_rollups_hourly
    (bucket_start, source_type, source_name, event_count, updated_at, first_arrived_at)
  select t, 'custom', ${prefix} || s, 10, t, t
  from generate_series(${to}::int, ${from}::int) h, generate_series(1, ${sources}::int) s,
    lateral (select ${NOW}::timestamptz - make_interval(hours => h) as t) as at`;
const check = async (db: Sql, input: object = {}) =>
  siemSourcesHealth.output.parse(
    await invokeWith(
      logSourceCapabilities,
      ctxFor(db, tokenActor('00000000-0000-4000-8000-0000000000b1', ['read'])),
      'siem.sources_health',
      input
    )
  );

describe('siem.sources_health', () => {
  it('lists stopped sources first, with untrusted names and the counts of all of them', () =>
    withRuntimeTestDb(async (db) => {
      await fill(db, 'steady-', 2, 200, 0);
      await fill(db, 'late-', 1, 200, 4);
      await fill(db, 'dead-', 1, 200, 12);
      await fill(db, 'fresh-', 1, 3, 0);
      await fill(db, 'retired-', 1, 400, 175);
      const all = await check(db);
      expect(all.counts).toEqual({ stopped: 1, late: 1, new: 1, receiving: 2 });
      expect(all.sources.map((s) => [s.source_name.text, s.status])).toEqual([
        ['dead-1', 'stopped'],
        ['late-1', 'late'],
        ['fresh-1', 'new'],
        ['steady-1', 'receiving'],
        ['steady-2', 'receiving'],
      ]);
      expect(all.sources[0]).toEqual({
        source_type: 'custom',
        source_name: untrusted('dead-1'),
        status: 'stopped',
        last_arrival_at: ago(12),
        last_event_hour: ago(12),
        silent_hours: 11,
        usual_longest_gap_hours: 0,
        events_24h: '120',
        events_7d: '1560',
      });
      const late = await check(db, { status: 'late' });
      expect(late.sources).toHaveLength(1);
      expect(late.counts).toEqual(all.counts);
      expect((await check(db, { source_type: 'dns_query' })).sources).toEqual([]);
    }));

  it('gives the worker the same stopped sources from its shorter read', () =>
    withRuntimeTestDb(async (db) => {
      await fill(db, 'steady-', 3, 200, 0);
      await fill(db, 'dead-', 2, 200, 9);
      const stopped = async (quietHours?: number) =>
        (await loadLogSources(db, NOW, quietHours === undefined ? {} : { quietHours }))
          .filter((source) => source.status === 'stopped')
          .map((source) => source.source_name)
          .sort();
      expect(await stopped(6)).toEqual(['dead-1', 'dead-2']);
      expect(await stopped(6)).toEqual(await stopped());
    }));

  it('keeps the rhythm of a source when late events reach its older hours', () =>
    withRuntimeTestDb(async (db) => {
      const at = (hoursAgo: number) => new Date(ago(hoursAgo).getTime() + 60_000);
      const ingest = (now: Date, hours: readonly number[]) =>
        invokeWith(siemCapabilities, ctxFor(db, admin, now), 'siem.ingest', {
          format: 'syslog',
          source_name: 'audit',
          records: hours.map(
            (hour) =>
              `<34>1 ${at(hour).toISOString()} app-1 audit ${now.getTime()} - - event ${hour}`
          ),
        });
      for (let hour = 60; hour >= 13; hour -= 1) await ingest(at(hour), [hour]);
      await ingest(
        at(12),
        Array.from({ length: 48 }, (_, i) => i + 13)
      );

      const [source] = await loadLogSources(db, NOW);
      expect(source).toMatchObject({ status: 'stopped', silentHours: 11, usualLongestGapHours: 0 });
    }));

  it('says when the list is cut', () =>
    withRuntimeTestDb(async (db) => {
      await fill(db, 'log-', 201, 30, 0);
      const { truncated, sources, counts } = await check(db);
      expect([truncated, sources.length, counts.receiving]).toEqual([true, 200, 201]);
    }));

  it('is a read tool that the scanner role cannot use', () =>
    withScannerTestDb(async (scanner) => {
      expect(exposedOverMcp(siemSourcesHealth)).toBe(true);
      await expect(loadLogSources(scanner, NOW)).rejects.toMatchObject({ code: '42501' });
    }));
});
