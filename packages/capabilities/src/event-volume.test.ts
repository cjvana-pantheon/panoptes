import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { it, expect } from 'vitest';
import { z } from 'zod';
import { eventsVolume, eventsSearch } from './events.js';
import { ctxFor, tokenActor } from './test-support.js';
import { invokeWith } from './invoke.js';

const series = z.object({
  items: z.array(
    z.object({
      since: z.date(),
      until: z.date(),
      success: z.int(),
      failure: z.int(),
      denied: z.int(),
    })
  ),
});
interface PlanNode {
  Alias?: string;
  'Actual Loops': number;
  Plans?: PlanNode[];
}
const n = (items: z.output<typeof series>['items']) =>
  items.reduce((sum, t) => sum + t.success + t.failure + t.denied, 0);
const at = (minute: number) => new Date(Date.UTC(2026, 3, 17, 6, minute, 0)).toISOString();
async function fixture(db: Sql) {
  await db`insert into events(at,source,actor_kind,actor_id,action,ip,outcome,ingest_key,attrs)
 select ${at(0)}::timestamptz+i*interval '1 minute','example','user','Bill_Example','read','192.0.2.1',
 (array['success','failure','denied'])[1+i%3],'id'||i,'{}' from generate_series(0,89) as x(i)`;
  const actor = tokenActor(randomUUID(), ['read']);
  return {
    volume: async (args: unknown) =>
      series.parse(await invokeWith([eventsVolume], ctxFor(db, actor), 'events.volume', args))
        .items,
    search: async (args: unknown) =>
      z
        .object({ items: z.array(z.unknown()) })
        .parse(await invokeWith([eventsSearch], ctxFor(db, actor), 'events.search', args)).items,
  };
}
it('covers every page with contiguous bins and no record-level fields', () =>
  withRuntimeTestDb(async (db) => {
    const { volume, search } = await fixture(db);
    const items = await volume({});
    expect(items).toHaveLength(18);
    expect(n(items)).toBe(90);
    expect(items[0]).toEqual({
      since: new Date(at(0)),
      until: new Date(at(5)),
      success: 2,
      failure: 2,
      denied: 1,
    });
    expect(items.at(-1)?.until).toEqual(new Date(at(90)));
    items.slice(1).forEach((p, i) => expect(p.since).toEqual(items[i]?.until));
    expect(await search({ limit: 25 })).toHaveLength(25);
    const inc = {
      since: at(2),
      until: at(10),
      actor_kind: 'user',
      actor_id: 'Bill_Example',
      action: ['read'],
      source: 'example',
      address: '192.0.2.0/24',
    };
    expect(n(await volume(inc))).toBe(8);
    for (const outcome of ['success', 'failure', 'denied']) {
      const input = { ...inc, outcome };
      expect(n(await volume(input))).toBe((await search(input)).length);
    }
    for (const change of [
      { actor_kind: 'system' },
      { actor_id: 'bill_example' },
      { action: ['export'] },
      { source: 'unavailable' },
      { address: '192.0.3.0/24' },
    ]) {
      expect(await volume({ ...inc, ...change })).toEqual([]);
    }
  }));
it('keeps empty time intervals, respects partial minutes and handles extreme and reverse bounds', () =>
  withRuntimeTestDb(async (db) => {
    const { volume } = await fixture(db);
    const start = new Date(new Date(at(88)).valueOf() + 45000);
    const end = new Date(new Date(at(110)).valueOf() + 251);
    const items = await volume({ since: start.toISOString(), until: end.toISOString() });
    expect(items[0]?.since).toEqual(start);
    expect(items.at(-1)?.until).toEqual(end);
    expect(items[0]?.denied).toBe(0);
    expect(items[1]?.denied).toBe(1);
    expect(n(items)).toBe(1);
    expect(items).toHaveLength(23);
    const long = await volume({ since: '0001-02-01T00:00:00Z', until: '9999-09-01T00:00:00Z' });
    expect(long.length).toBeLessThanOrEqual(36);
    expect(n(long)).toBe(90);
    await expect(volume({ since: at(1), until: at(0) })).rejects.toMatchObject({
      code: 'invalid_input',
    });
    await expect(volume({ limit: 1 })).rejects.toMatchObject({ code: 'invalid_input' });
    await expect(
      invokeWith([eventsVolume], ctxFor(db, tokenActor(randomUUID(), ['run'])), 'events.volume', {})
    ).rejects.toMatchObject({ code: 'forbidden' });
  }));
it('counts events with the same instant in a single minute and returns an empty result for no rows', () =>
  withRuntimeTestDb(async (db) => {
    const read = () =>
      invokeWith(
        [eventsVolume],
        ctxFor(db, tokenActor(randomUUID(), ['read'])),
        'events.volume',
        {}
      );
    expect(await read()).toEqual({ items: [] });
    await db`insert into events(at,source,actor_kind,action,outcome,ingest_key,attrs)
 select '1969-12-31T23:59:59.950Z'::timestamptz,'example','system','read','success','example'||i,'{}' from generate_series(1,3000) x(i)`;
    expect(await read()).toEqual({
      items: [
        { since: new Date(-60000), until: new Date(0), success: 3000, failure: 0, denied: 0 },
      ],
    });
  }));
it('picks the interval once for the query, not again for every event', () =>
  withRuntimeTestDb(async (db) => {
    const { volume } = await fixture(db);
    const sent: { text: string; values: string[] }[] = [];
    db.options.debug = (_connection, text, values: string[]) => sent.push({ text, values });
    await volume({});
    db.options.debug = false;
    const query = sent.find(({ text }) => text.startsWith('with selected'));
    const [row] = await db.unsafe<{ 'QUERY PLAN': [{ Plan: PlanNode }] }[]>(
      `explain (analyze, format json) ${query!.text}`,
      query!.values
    );
    const nodes = (node: PlanNode): PlanNode[] => [node, ...(node.Plans ?? []).flatMap(nodes)];
    const picks = nodes(row!['QUERY PLAN'][0].Plan).filter((node) => node.Alias === 'choices');
    expect(picks.map((node) => node['Actual Loops'])).toEqual([1]);
  }));
