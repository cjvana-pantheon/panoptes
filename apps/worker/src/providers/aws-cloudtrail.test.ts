import { describe, expect, it, vi } from 'vitest';
import { withSlowPages } from './aws-azure-test-support.js';
import { collectAws } from './aws.js';
import { type PageClock, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const MINUTE = 60_000;
const feed: RemoteFeed = {
  provider: 'aws',
  source: 'provider-aws-aaaaaaaaaaaaaaaa',
  label: 'Northwind Ledger',
  configured: true,
  resource: '123456789012:us-east-1',
  credential: 'synthetic-secret-access-key',
  options: { accessKeyId: 'AKIAIOSFODNN7EXAMPLE' },
};

/** Time that only passes when the collector waits. */
function fakeClock() {
  let elapsed = 0;
  const waits: number[] = [];
  const clock: PageClock = {
    now: () => elapsed,
    sleep: (ms) => {
      waits.push(ms);
      elapsed += ms;
      return Promise.resolve();
    },
  };
  return { clock, waits };
}

interface Lookup {
  readonly StartTime: number;
  readonly EndTime: number;
  readonly MaxResults: number;
  readonly NextToken?: string;
  readonly LookupAttributes?: readonly { AttributeKey: string; AttributeValue: string }[];
}

/** An account where only CloudTrail answers. */
const account =
  (lookup: (query: Lookup) => Response): typeof fetch =>
  (input, init) => {
    const { hostname } = new URL(input instanceof Request ? input.url : input);
    return Promise.resolve(
      hostname.startsWith('cloudtrail.')
        ? lookup(JSON.parse(init?.body as string) as Lookup)
        : new Response('', { status: 403 })
    );
  };

const row = (name: string, record?: Record<string, unknown> | string, user = 'mallory') => ({
  EventId: `event-${name}`,
  EventName: name,
  EventSource: 'iam.amazonaws.com',
  EventTime: NOW.getTime() / 1000 - 1_200,
  Username: user,
  ReadOnly: 'false',
  Resources: [{ ResourceType: 'AWS::IAM::User', ResourceName: 'mallory' }],
  ...(record === undefined
    ? {}
    : { CloudTrailEvent: typeof record === 'string' ? record : JSON.stringify(record) }),
});

async function store(name: string, record?: Record<string, unknown> | string, user?: string) {
  const { events } = await collectAws(
    feed,
    NOW,
    null,
    NOW,
    account(() => Response.json({ Events: [row(name, record, user)] })),
    undefined,
    fakeClock().clock
  );
  expect(events).toHaveLength(1);
  return events[0]!;
}

const from = { eventVersion: '1.08', sourceIPAddress: '203.0.113.9' };

describe('what CloudTrail recorded', () => {
  it.each([
    'AccessDenied',
    'AccessDeniedException',
    'UnauthorizedOperation',
    'Client.UnauthorizedOperation',
  ])('stores a call refused with %s as denied, with its address', async (errorCode) => {
    expect(await store('AttachUserPolicy', { ...from, errorCode })).toMatchObject({
      action: 'iam_policy_changed',
      outcome: 'denied',
      ip: '203.0.113.9',
    });
  });

  it('stores a call that failed for another reason as a failure', async () => {
    expect(
      await store('CreateAccessKey', { ...from, errorCode: 'LimitExceededException' })
    ).toMatchObject({ action: 'key_created', outcome: 'failure' });
  });

  it('stores a call that worked as a success', async () => {
    expect(
      await store('AttachUserPolicy', { ...from, responseElements: null, errorCode: null })
    ).toMatchObject({ outcome: 'success', ip: '203.0.113.9' });
  });

  it('stores console sign-ins as sign-ins by the user', async () => {
    const user = { kind: 'user', id: digest(`${feed.source}:mallory`) };
    expect(
      await store('ConsoleLogin', {
        ...from,
        errorMessage: 'Failed authentication',
        responseElements: { ConsoleLogin: 'Failure' },
      })
    ).toMatchObject({
      action: 'sign_in_failed',
      outcome: 'failure',
      actor: user,
      target: user,
      ip: '203.0.113.9',
    });
    expect(
      await store('ConsoleLogin', { ...from, responseElements: { ConsoleLogin: 'Success' } })
    ).toMatchObject({ action: 'sign_in', outcome: 'success', target: user });
  });

  it('takes a user name AWS hides for no account, not for one that many attempts share', async () => {
    const event = await store(
      'ConsoleLogin',
      { ...from, responseElements: { ConsoleLogin: 'Failure' } },
      'HIDDEN_DUE_TO_SECURITY_REASONS'
    );
    expect(event).toMatchObject({
      action: 'sign_in_failed',
      actor: { kind: 'anonymous' },
      ip: '203.0.113.9',
    });
    expect(event).not.toHaveProperty('target');
  });

  it.each<[string, Record<string, unknown>]>([
    ['CreateAccessKey', from],
    ['ConsoleLogin', { ...from, responseElements: { ConsoleLogin: 'Success' } }],
  ])('stores the user for %s, as IAM allows that text as a real name', async (name, record) => {
    const event = await store(name, record, 'HIDDEN_DUE_TO_SECURITY_REASONS');
    expect(event?.actor).toEqual({
      kind: 'user',
      id: digest(`${feed.source}:HIDDEN_DUE_TO_SECURITY_REASONS`),
    });
  });

  it.each([
    ['CreateAccessKey', 'key_created'],
    ['UpdateAccessKey', 'cloud_config_changed'],
    ['DeleteAccessKey', 'key_revoked'],
    ['SwitchRole', 'cloud_config_changed'],
    ['AttachRolePolicy', 'iam_policy_changed'],
    ['EnableMFADevice', 'mfa_changed'],
    ['RunInstances', 'cloud_config_changed'],
  ])('classifies %s as %s', async (name, action) => {
    expect(await store(name, from)).toMatchObject({ action, outcome: 'success' });
  });

  it('keeps no address for a call an AWS service made', async () => {
    expect(
      await store('CreateRole', { ...from, sourceIPAddress: 'cloudformation.amazonaws.com' })
    ).not.toHaveProperty('ip');
  });

  it('does not claim success for a record it cannot read', async () => {
    expect(await store('AttachUserPolicy', '{"errorCode":"Acce')).toMatchObject({
      action: 'iam_policy_changed',
      outcome: 'failure',
      detail: { record_unreadable: true },
    });
  });

  it('stores a row without the record as before', async () => {
    expect(await store('CreateAccessKey')).toEqual({
      source: feed.source,
      event_id: digest('aws:ct:event-CreateAccessKey'),
      at: '2026-12-10T11:40:00.000Z',
      action: 'key_created',
      outcome: 'success',
      actor: { kind: 'user', id: digest(`${feed.source}:mallory`) },
      target: { kind: 'aws::iam::user', id: digest('mallory') },
      detail: {
        event_name: 'CreateAccessKey',
        region: 'us-east-1',
        account: digest('123456789012').slice(0, 16),
      },
    });
  });

  it('never keeps the record or its error text', async () => {
    const event = await store('CreateAccessKey', {
      ...from,
      errorCode: 'AccessDenied',
      errorMessage: 'User arn:aws:iam::123456789012:user/mallory is not authorized',
    });
    expect(JSON.stringify(event)).not.toMatch(/not authorized|errorMessage|arn:aws/);
  });
});

describe('paging CloudTrail', () => {
  interface Entry {
    readonly id: string;
    readonly at: number;
    readonly read: boolean;
  }

  /** An even log of so many writes and reads a minute, newest first as CloudTrail answers. */
  function activity(start: number, end: number, writes: number, reads: number): Entry[] {
    const step = MINUTE / (writes + reads);
    return Array.from({ length: Math.floor((end - start) / step) }, (_, index) => ({
      id: `event-${index}`,
      at: Math.floor((start + index * step) / 1_000) * 1_000,
      read: index % (writes + reads) >= writes,
    })).reverse();
  }

  /** `visible` is the newest entry that CloudTrail lists yet. */
  const serve = (log: readonly Entry[], visible = Infinity, asked: Lookup[] = []) =>
    account((query) => {
      asked.push(query);
      const only = query.LookupAttributes?.find(({ AttributeKey }) => AttributeKey === 'ReadOnly');
      const found = log.filter(
        (entry) =>
          entry.at <= visible &&
          entry.at >= query.StartTime * 1_000 &&
          entry.at <= query.EndTime * 1_000 &&
          (only === undefined || String(entry.read) === only.AttributeValue)
      );
      const offset = Number(query.NextToken ?? 0);
      const next = offset + query.MaxResults;
      return Response.json({
        Events: found.slice(offset, next).map((entry) => ({
          EventId: entry.id,
          EventName: entry.read ? 'DescribeInstances' : 'CreateAccessKey',
          EventTime: entry.at / 1_000,
          ReadOnly: String(entry.read),
        })),
        ...(found.length > next ? { NextToken: String(next) } : {}),
      });
    });

  /** Polls as the worker does. Returns the writes before the checkpoint that were not stored. */
  async function follow(log: readonly Entry[], first: number, polls: number, delay = 0) {
    const stored = new Set<string>();
    let cursor = new Date(first);
    let at = NOW.getTime();
    for (let poll = 0; poll < polls; poll += 1) {
      const { events, through } = await collectAws(
        feed,
        new Date(at),
        cursor,
        cursor,
        serve(log, at - delay),
        undefined,
        fakeClock().clock
      );
      for (const event of events) stored.add(event.event_id);
      expect(through.getTime()).toBeGreaterThan(cursor.getTime());
      cursor = through;
      // The worker polls again after a minute while a feed is more than ten minutes behind.
      if (poll < polls - 1) at += at - through.getTime() > 10 * MINUTE ? MINUTE : 5 * MINUTE;
    }
    const missed = log.filter(
      (entry) =>
        !entry.read &&
        entry.at > first &&
        entry.at <= cursor.getTime() &&
        !stored.has(digest(`aws:ct:${entry.id}`))
    );
    return { missed: missed.length, behind: (at - cursor.getTime()) / MINUTE, stored };
  }

  it.each([
    ['a steady account', 5, 45, 24, 12],
    ['a busy account', 60, 0, 24, 12],
    ['a three hour outage', 10, 40, 24, 182],
  ])(
    'never moves the checkpoint past a write it did not read, for %s',
    async (_name, writes, reads, polls, behind) => {
      const first = NOW.getTime() - behind * MINUTE;
      const end = NOW.getTime() + polls * 5 * MINUTE;
      const log = activity(first - 15 * MINUTE, end, writes, reads);
      expect((await follow(log, first, polls)).missed).toBe(0);
    }
  );

  it.each([60, 100])(
    'stores writes that are listed five minutes late, at %d a minute',
    async (writes) => {
      const first = NOW.getTime() - 12 * MINUTE;
      const log = activity(first - 15 * MINUTE, NOW.getTime() + 150 * MINUTE, writes, 0);
      expect((await follow(log, first, 30, 5 * MINUTE)).missed).toBe(0);
    }
  );

  it.each([30, 100])('catches up from an hour behind, at %d writes a minute', async (writes) => {
    const first = NOW.getTime() - 60 * MINUTE;
    const log = activity(first - 15 * MINUTE, NOW.getTime() + 60 * MINUTE, writes, 0);
    const { missed, behind } = await follow(log, first, 45);
    expect(missed).toBe(0);
    expect(behind).toBeLessThan(15);
  });

  it('reads the rest of the overlap when requests are left', async () => {
    // 450 writes. The pages that hold the new ones are not enough for the ten minutes before them.
    const start = NOW.getTime() - 5 * MINUTE;
    const log = activity(start - 10 * MINUTE, NOW.getTime() - 2 * MINUTE, 34, 0);
    const { events } = await collectAws(
      feed,
      NOW,
      new Date(start),
      NOW,
      serve(log),
      undefined,
      fakeClock().clock
    );
    expect(events).toHaveLength(log.length);
  });

  it('waits between pages, as AWS allows two lookups a second', async () => {
    const { clock, waits } = fakeClock();
    const log = activity(NOW.getTime() - 60 * MINUTE, NOW.getTime(), 3, 0);
    await collectAws(feed, NOW, null, NOW, serve(log), undefined, clock);
    expect(waits.length).toBeGreaterThan(1);
    expect(waits.every((ms) => ms >= 500)).toBe(true);
  });

  const collect = (fetcher: typeof fetch, cursor: number, now = NOW) =>
    collectAws(feed, now, new Date(cursor), NOW, fetcher, undefined, fakeClock().clock);
  const gapsIn = (events: readonly { detail?: Record<string, unknown> | undefined }[]) =>
    events.flatMap(({ detail }) => (detail?.check === 'log_gap' ? [detail] : []));

  it('uses every request to finish a busy minute', async () => {
    const start = NOW.getTime() - 12 * MINUTE;
    const log = activity(start - 15 * MINUTE, NOW.getTime(), 900, 0);
    const { events, through } = await collect(serve(log), start);
    expect(through).toEqual(new Date(start + MINUTE));
    expect(events.length).toBeGreaterThanOrEqual(900);
    expect(gapsIn(events)).toEqual([]);
  });

  it('moves past a minute with more writes than it can read, and records the gap', async () => {
    const start = NOW.getTime() - 12 * MINUTE;
    // 2,000 in the first minute after the checkpoint, then two a minute.
    const log = [
      ...activity(start + MINUTE, NOW.getTime() + 5 * MINUTE, 2, 0).map((entry) => ({
        ...entry,
        id: `later-${entry.id}`,
      })),
      ...activity(start, start + MINUTE, 2_000, 0),
    ];
    const first = await collect(serve(log), start);
    expect(first.through).toEqual(new Date(start + MINUTE));
    // The newest of that minute are kept.
    expect(first.events.length).toBeGreaterThan(400);
    const [gap, ...others] = gapsIn(first.events);
    expect(others).toEqual([]);
    expect(gap).toMatchObject({
      severity: 'high',
      log: 'cloudtrail',
      from: new Date(start).toISOString(),
    });
    expect(Date.parse(String(gap?.until))).toBeGreaterThan(start);
    expect(Date.parse(String(gap?.until))).toBeLessThan(start + MINUTE);
    expect(first.events.find(({ detail }) => detail?.check === 'log_gap')).toMatchObject({
      action: 'provider_change',
      outcome: 'failure',
      actor: { kind: 'system' },
      target: { kind: 'audit_log' },
    });

    const next = await collect(
      serve(log),
      first.through.getTime(),
      new Date(NOW.getTime() + MINUTE)
    );
    expect(gapsIn(next.events)).toEqual([]);
    expect(next.through).toEqual(new Date(NOW.getTime() - 6 * MINUTE));
    const ids = new Set(next.events.map((event) => event.event_id));
    const later = log.filter(
      (entry) => entry.id.startsWith('later-') && entry.at <= next.through.getTime()
    );
    expect(later.length).toBeGreaterThan(10);
    expect(later.every((entry) => ids.has(digest(`aws:ct:${entry.id}`)))).toBe(true);
  });

  const huge = () => new Response('x', { headers: { 'content-length': '5000000' } });

  it('asks for smaller pages when an answer is too large', async () => {
    const start = NOW.getTime() - 12 * MINUTE;
    const log = activity(start - 10 * MINUTE, NOW.getTime(), 3, 0);
    const asked: Lookup[] = [];
    const small = serve(log, Infinity, asked);
    const { events, through } = await collect((input, init) => {
      const { hostname } = new URL(input instanceof Request ? input.url : input);
      const tooLarge =
        hostname.startsWith('cloudtrail.') &&
        (JSON.parse(init?.body as string) as Lookup).MaxResults > 10;
      return tooLarge ? Promise.resolve(huge()) : small(input, init);
    }, start);
    expect(asked.every(({ MaxResults }) => MaxResults === 10)).toBe(true);
    expect(through).toEqual(new Date(NOW.getTime() - 7 * MINUTE));
    expect(gapsIn(events)).toEqual([]);
  });

  it('moves past a minute whose answers are always too large, and records the gap', async () => {
    const start = NOW.getTime() - 12 * MINUTE;
    const { events, through } = await collect(account(huge), start);
    expect(through).toEqual(new Date(start + MINUTE));
    expect(gapsIn(events)).toMatchObject([
      { from: new Date(start).toISOString(), until: new Date(start + MINUTE).toISOString() },
    ]);
  });

  it('gives the pages more time than they have to wait', async () => {
    const timeout = vi.spyOn(AbortSignal, 'timeout');
    try {
      const { clock, waits } = fakeClock();
      const log = activity(NOW.getTime() - 60 * MINUTE, NOW.getTime(), 900, 0);
      await collectAws(feed, NOW, null, NOW, serve(log), undefined, clock);
      const waited = waits.reduce((sum, ms) => sum + ms, 0);
      expect(waited).toBeGreaterThan(8_000);
      expect(timeout.mock.calls[0]?.[0]).toBeGreaterThan(waited);
    } finally {
      timeout.mockRestore();
    }
  });

  it('keeps the pages it read when a later one fails, and holds the checkpoint', async () => {
    const start = NOW.getTime() - 12 * MINUTE;
    const log = activity(start - 10 * MINUTE, NOW.getTime(), 20, 0);
    const pages = serve(log);
    let page = 0;
    const { events, through, retryAfterMs } = await collect((input, init) => {
      const { hostname } = new URL(input instanceof Request ? input.url : input);
      return hostname.startsWith('cloudtrail.') && ++page > 1
        ? Promise.resolve(new Response('', { status: 503 }))
        : pages(input, init);
    }, start);
    expect(through).toEqual(new Date(start));
    expect(retryAfterMs).toBe(5 * MINUTE);
    expect(events).toHaveLength(51);
    expect(events[0]).toMatchObject({
      action: 'provider_change',
      outcome: 'failure',
      detail: {
        check: 'log_unread',
        severity: 'medium',
        log: 'cloudtrail',
        reason: 'http_error',
      },
    });
  });

  describe('when CloudTrail answers slowly', () => {
    const start = NOW.getTime() - 12 * MINUTE;
    const poll = (fetcher: typeof fetch, ms: number, cursor = start, now = NOW.getTime()) =>
      withSlowPages(ms, (slow, clock) =>
        collectAws(feed, new Date(now), new Date(cursor), NOW, slow(fetcher), undefined, clock)
      );

    it.each([
      [1_300, 900, true],
      [2_000, 100, false],
      [6_000, 100, true],
    ])(
      'moves on at every poll, with pages of %d ms and %d writes a minute',
      async (ms, writes, loses) => {
        const log = activity(start - 10 * MINUTE, NOW.getTime() + 10 * MINUTE, writes, 0);
        const stored = new Set<string>();
        const gaps: Record<string, unknown>[] = [];
        let cursor = start;
        for (let minute = 0; minute < 6; minute += 1) {
          const now = NOW.getTime() + minute * MINUTE;
          const { events, through, retryAfterMs } = await poll(serve(log, now), ms, cursor, now);
          expect(through.getTime()).toBeGreaterThanOrEqual(cursor + MINUTE);
          expect(retryAfterMs).toBeUndefined();
          for (const event of events) stored.add(event.event_id);
          gaps.push(...gapsIn(events));
          cursor = through.getTime();
        }
        expect(gaps.length > 0).toBe(loses);
        const lost = log.filter(
          ({ id, at }) =>
            at > start &&
            at <= cursor &&
            !stored.has(digest(`aws:ct:${id}`)) &&
            !gaps.some(
              ({ from, until }) => at >= Date.parse(String(from)) && at <= Date.parse(String(until))
            )
        );
        expect(lost).toEqual([]);
      }
    );

    it('moves past a minute whose answers are too large until the time ends', async () => {
      const { events, through, retryAfterMs } = await poll(account(huge), 1_300);
      expect(through).toEqual(new Date(start + MINUTE));
      expect(retryAfterMs).toBeUndefined();
      expect(gapsIn(events)).toHaveLength(1);
    });

    it.each<[string, number, number]>([
      ['does not answer before the time ends', 30_000, 1],
      ['ends the connection at once', 1_300, 1],
      ['ends the connection after a page of the busy minute', 1_300, 4],
    ])('holds the checkpoint and reports a log that %s', async (_name, ms, broken) => {
      const log = serve(activity(start - 10 * MINUTE, NOW.getTime(), 900, 0));
      let page = 0;
      const { events, through, retryAfterMs } = await poll((input, init) => {
        const { hostname } = new URL(input instanceof Request ? input.url : input);
        return hostname.startsWith('cloudtrail.') && ++page >= broken
          ? Promise.reject(new TypeError('fetch failed'))
          : log(input, init);
      }, ms);
      expect(through).toEqual(new Date(start));
      expect(retryAfterMs).toBe(5 * MINUTE);
      expect(events[0]?.detail).toMatchObject({ check: 'log_unread', reason: 'unreachable' });
      expect(gapsIn(events)).toEqual([]);
    });
  });

  it('treats the throttling AWS answers as a 400 as a rate limit', async () => {
    const start = NOW.getTime() - 12 * MINUTE;
    const answer = (body: unknown) => account(() => Response.json(body, { status: 400 }));
    expect(
      await collect(answer({ __type: 'ThrottlingException', message: 'Rate exceeded' }), start)
    ).toMatchObject({ events: [], through: new Date(start), retryAfterMs: 900_000 });
    await expect(collect(answer({ __type: 'InvalidTimeRangeException' }), start)).rejects.toEqual(
      new ReadError('http_error', 0, 400)
    );
  });
});
