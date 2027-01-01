import { expect, it, vi } from 'vitest';
import { collectDatadog } from './datadog.js';
import { digest, type RemoteFeed } from './settings.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const MINUTE = 60_000;
const minute = (n: number) => new Date(NOW.getTime() + n * MINUTE);
const feed: RemoteFeed = {
  provider: 'datadog',
  source: 'provider-datadog-0123456789abcdef',
  label: 'Acme SIEM',
  configured: true,
  resource: 'datadoghq.com',
  credential: 'synthetic-datadog-key-1234567890',
  options: { appKey: 'synthetic-datadog-app-key-1234567890' },
};
interface Row {
  id: string;
  at: Date;
}
interface Search {
  filter: { from: string; to: string };
  sort: string;
  page: { limit: number; cursor?: string };
}
const evenly = (from: Date, to: Date, perMinute: number): Row[] =>
  Array.from({ length: ((to.getTime() - from.getTime()) / MINUTE) * perMinute }, (_, i) => ({
    id: `r${i}`,
    at: new Date(from.getTime() + Math.floor((i * MINUTE) / perMinute)),
  }));

/** Answers like both search endpoints: sorted, `page.limit` rows and a cursor when more remain. */
function site(lists: { signals?: readonly Row[]; audit?: readonly Row[] }) {
  const asked: string[] = [];
  const fetcher: typeof fetch = (input, init) => {
    const url = new URL(input instanceof Request ? input.url : input);
    const list = url.pathname.includes('/audit/') ? 'audit' : 'signals';
    const { filter, sort, page } = JSON.parse(init!.body as string) as Search;
    asked.push(`${list} ${sort}`);
    const found = (lists[list] ?? [])
      .filter((row) => row.at >= new Date(filter.from) && row.at <= new Date(filter.to))
      .sort((a, b) => a.at.getTime() - b.at.getTime());
    if (sort === '-timestamp') found.reverse();
    const skip = Number(page.cursor ?? 0);
    const next = skip + page.limit;
    return Promise.resolve(
      Response.json({
        data: found.slice(skip, next).map((row) => ({
          id: row.id,
          attributes: { timestamp: row.at.toISOString() },
        })),
        meta: { page: next < found.length ? { after: String(next) } : {} },
      })
    );
  };
  return { asked, fetcher };
}
it.each([
  ['12 rows a minute', 12, 7, 24],
  ['150 rows a minute', 150, 7, 12],
  ['a three hour outage at 20 a minute', 20, 182, 12],
])(
  'never moves the checkpoint past a row it did not read in either list, at %s',
  async (_name, rate, minutesBehind, polls) => {
    const first = minute(-minutesBehind);
    const log = evenly(first, minute(polls * 5), rate);
    const { asked, fetcher } = site({ signals: log, audit: log });
    const read = new Set<string>();
    let cursor = first;
    let at = NOW;
    for (let poll = 0; poll < polls; poll += 1) {
      asked.length = 0;
      const { events, through } = await collectDatadog(feed, at, cursor, first, fetcher);
      expect(asked.length).toBeLessThanOrEqual(12);
      for (const event of events) read.add(event.event_id);
      expect(through.getTime()).toBeGreaterThan(cursor.getTime());
      cursor = through;
      at = new Date(at.getTime() + (at.getTime() - cursor.getTime() > 600_000 ? 1 : 5) * MINUTE);
    }
    for (const list of ['signal', 'audit'])
      expect(
        log.filter(
          (row) =>
            row.at > first &&
            row.at.getTime() < cursor.getTime() - 10 * MINUTE &&
            !read.has(digest(`datadog:${list}:${row.id}`))
        )
      ).toHaveLength(0);
  }
);

it('stops the shared checkpoint where the shorter list ends', async () => {
  const { fetcher } = site({
    signals: evenly(minute(-7), minute(-2), 1),
    audit: evenly(minute(-7), minute(-2), 400),
  });
  const { through } = await collectDatadog(feed, NOW, minute(-7), minute(-60), fetcher);
  expect(through.getTime()).toBeGreaterThan(minute(-5).getTime());
  expect(through.getTime()).toBeLessThan(minute(-4).getTime());
});

it.each(['signals', 'audit'] as const)(
  'moves past a millisecond of %s that a poll cannot read, and records the gap',
  async (list) => {
    const burst = Array.from({ length: 1_001 }, (_, i) => ({ id: `r${i}`, at: minute(-5) }));
    const { fetcher } = site({ [list]: [...burst, { id: 'after', at: minute(-4) }] });
    const first = await collectDatadog(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(first.through).toEqual(new Date(minute(-5).getTime() + 1));
    expect(first.events).toHaveLength(1_001);
    expect(first.events.at(-1)).toMatchObject({
      action: 'provider_change',
      target: { kind: 'audit_log' },
      detail: { check: 'log_gap', severity: 'high' },
    });
    const second = await collectDatadog(feed, minute(1), first.through, minute(-60), fetcher);
    expect(second.through).toEqual(minute(-1));
    const kind = list === 'audit' ? 'audit' : 'signal';
    expect(second.events.map((event) => event.event_id)).toContain(digest(`datadog:${kind}:after`));
  }
);

it('reads smaller pages when 250 rows are too large for one answer', async () => {
  const { fetcher } = site({ signals: evenly(minute(-7), minute(-2), 20) });
  const result = await collectDatadog(feed, NOW, minute(-7), minute(-60), (input, init) => {
    const { page } = JSON.parse(init!.body as string) as Search;
    return page.limit > 100
      ? Promise.resolve(
          new Response('{}', { headers: { 'content-length': String(5 * 1024 * 1024) } })
        )
      : fetcher(input, init);
  });
  expect(new Set(result.events.map((event) => event.event_id)).size).toBe(100);
  expect(result.through).toEqual(minute(-2));
});

it('reads rows that arrived late, from the ten minutes before the checkpoint', async () => {
  const late = [{ id: 'late', at: minute(-9) }];
  const { fetcher } = site({ signals: late, audit: late });
  const { events } = await collectDatadog(feed, NOW, minute(-7), minute(-60), fetcher);
  expect(events.map((event) => event.event_id)).toEqual(
    ['signal', 'audit'].map((list) => digest(`datadog:${list}:late`))
  );
});

const refuseAudit =
  (fetcher: typeof fetch, status: number): typeof fetch =>
  (input, init) =>
    (input as URL).pathname.includes('/audit/')
      ? Promise.resolve(
          new Response(null, { status, headers: status === 429 ? { 'retry-after': '600' } : {} })
        )
      : fetcher(input, init);

it('gives both lists 20 seconds together', async () => {
  const limit = vi.spyOn(AbortSignal, 'timeout');
  await collectDatadog(feed, NOW, minute(-7), minute(-60), site({}).fetcher);
  expect(limit.mock.calls).toEqual([[20_000]]);
  limit.mockRestore();
});

it.each([
  ['signals', 429, 7, true],
  ['signals', 503, 7, true],
  ['audit', 429, 29, true],
  // Rows that arrived late must not stop the feed for good.
  ['audit', 429, 120, false],
  ['audit', 503, 30, false],
] as const)(
  'does not skip late rows silently when the overlap of %s answers %i, %i minutes behind',
  async (list, status, behind, held) => {
    const { asked, fetcher } = site({ signals: [{ id: 's1', at: minute(-4) }] });
    const path = list === 'audit' ? 'audit/events/search' : 'security_monitoring/signals/search';
    const result = await collectDatadog(feed, NOW, minute(-behind), minute(-600), (input, init) => {
      const { sort } = JSON.parse(init!.body as string) as Search;
      return sort === '-timestamp' && (input as URL).pathname.endsWith(path)
        ? Promise.resolve(new Response(null, { status }))
        : fetcher(input, init);
    });
    expect(asked).toContain(`${list} timestamp`);
    expect(result.events[0]!.event_id).toBe(digest('datadog:signal:s1'));
    expect(result.through).toEqual(minute(held ? -behind : -2));
    // All new rows were read, so the feed still counts as updated.
    expect(result.logUnread).toBeUndefined();
    expect(result.events.slice(1)).toMatchObject(
      held
        ? []
        : [
            {
              detail: {
                check: 'log_gap',
                log: path,
                from: minute(-behind - 10).toISOString(),
                until: minute(-behind).toISOString(),
              },
            },
          ]
    );
  }
);

it('reads old audit rows again after a rate limit, however old the checkpoint is', async () => {
  const { fetcher } = site({
    signals: [{ id: 's1', at: minute(-80) }],
    audit: [{ id: 'a1', at: minute(-90) }],
  });
  const limited = refuseAudit(fetcher, 429);
  const first = await collectDatadog(feed, NOW, minute(-120), minute(-600), limited);
  expect(first.events).toHaveLength(1);
  // `poll()` then reports the feed as stale, although its signals are stored.
  expect(first).toMatchObject({ through: minute(-120), retryAfterMs: 600_000, logUnread: true });
  const second = await collectDatadog(feed, minute(10), first.through, minute(-600), fetcher);
  expect(second.events.map((event) => event.event_id)).toContain(digest('datadog:audit:a1'));
  expect(second.through).toEqual(minute(8));
  expect(second.logUnread).toBeUndefined();
});

it('gives up half an hour of audit logs at most for one server error, and records it', async () => {
  const { fetcher } = site({ audit: [{ id: 'a1', at: minute(-80) }] });
  const failing = refuseAudit(fetcher, 503);
  const first = await collectDatadog(feed, NOW, minute(-120), minute(-600), failing);
  expect(first.through).toEqual(minute(-90));
  expect(first.events).toMatchObject([
    {
      action: 'provider_change',
      outcome: 'failure',
      target: { kind: 'audit_log' },
      detail: {
        check: 'log_gap',
        log: 'audit/events/search',
        from: minute(-120).toISOString(),
        until: minute(-90).toISOString(),
      },
    },
  ]);
  const second = await collectDatadog(feed, minute(1), first.through, minute(-600), fetcher);
  expect(second.events.map((event) => event.event_id)).toEqual([digest('datadog:audit:a1')]);
});

it.each([
  ['a rate limit', 429, 7, true, 0, 600_000],
  ['a server error', 503, 7, true, 0, undefined],
  // Signals must not wait for good.
  ['a server error for half an hour', 503, 30, false, 1, undefined],
  // An account without audit logs.
  ['no access', 403, 7, false, 0, undefined],
  ['a refused request', 400, 7, false, 0, undefined],
])(
  'keeps the signals when audit logs answer with %s',
  async (_name, status, behind, held, gaps, wait) => {
    const { fetcher } = site({ signals: [{ id: 's1', at: minute(-4) }] });
    const refusing = refuseAudit(fetcher, status);
    const result = await collectDatadog(feed, NOW, minute(-behind), minute(-60), refusing);
    expect(result.events.map((event) => event.detail?.['check'])).toEqual([
      undefined,
      ...Array.from({ length: gaps }, () => 'log_gap'),
    ]);
    expect(result.through).toEqual(minute(held ? -behind : -2));
    expect(result.retryAfterMs).toBe(wait);
    // An account that may not read audit logs has none to wait for.
    expect(result.logUnread).toBe(held || gaps > 0 ? true : undefined);
  }
);

const AUDIT = 'audit/events/search';
/** Answers audit searches that `broken` picks with a row that does not pass the schema. */
const breakAudit =
  (fetcher: typeof fetch, broken: (search: Search) => boolean): typeof fetch =>
  (input, init) =>
    (input as URL).pathname.endsWith(AUDIT) && broken(JSON.parse(init!.body as string) as Search)
      ? Promise.resolve(Response.json({ data: [{ id: 'broken' }] }))
      : fetcher(input, init);

it('keeps the audit rows before a malformed page, then records what it could not read', async () => {
  const { fetcher } = site({
    signals: [{ id: 's1', at: minute(-4) }],
    audit: evenly(minute(-7), minute(-3), 100),
  });
  const second = breakAudit(fetcher, ({ page }) => page.cursor !== undefined);
  const first = await collectDatadog(feed, NOW, minute(-7), minute(-60), second);
  const ids = first.events.map((event) => event.event_id);
  expect(ids).toContain(digest('datadog:signal:s1'));
  expect(ids).toContain(digest('datadog:audit:r249'));
  expect(first.events).toHaveLength(251);
  // The next poll starts just before the last row that was read.
  expect(first.through.getTime()).toBe(minute(-7).getTime() + 249 * 600 - 1);

  const all = breakAudit(fetcher, () => true);
  const next = await collectDatadog(feed, minute(1), first.through, minute(-60), all);
  expect(next.through).toEqual(minute(-1));
  expect(next.logUnread).toBe(true);
  expect(next.events).toMatchObject([
    { action: 'risk_score_crossed' },
    {
      action: 'provider_change',
      detail: {
        check: 'log_gap',
        log: AUDIT,
        from: first.through.toISOString(),
        until: minute(-1).toISOString(),
      },
    },
  ]);
});

it('records a malformed overlap and keeps the new audit rows', async () => {
  const { fetcher } = site({ audit: [{ id: 'a1', at: minute(-4) }] });
  const overlap = breakAudit(fetcher, ({ sort }) => sort === '-timestamp');
  const { events, through } = await collectDatadog(feed, NOW, minute(-7), minute(-60), overlap);
  expect(through).toEqual(minute(-2));
  expect(events).toMatchObject([
    { event_id: digest('datadog:audit:a1') },
    { detail: { from: minute(-17).toISOString(), until: minute(-7).toISOString() } },
  ]);
});

it('waits as long as either list asks', async () => {
  const { fetcher } = site({ signals: [{ id: 's1', at: minute(-4) }] });
  const limited = refuseAudit(fetcher, 429);
  const { retryAfterMs } = await collectDatadog(
    feed,
    NOW,
    minute(-7),
    minute(-60),
    (input, init) => {
      const { sort } = JSON.parse(init!.body as string) as Search;
      return sort === '-timestamp' && !(input as URL).pathname.endsWith(AUDIT)
        ? Promise.resolve(new Response(null, { status: 503 }))
        : limited(input, init);
    }
  );
  expect(retryAfterMs).toBe(600_000);
});
