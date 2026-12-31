import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it, vi } from 'vitest';
import { collectProviders } from '../providers.js';
import { withSlowPages } from './aws-azure-test-support.js';
import { collectAzure } from './azure.js';
import type { PageClock } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const MINUTE = 60_000;
const TENANT = '11111111-1111-4111-8111-111111111111';
const feed: RemoteFeed = {
  provider: 'azure',
  source: 'provider-azure-aaaaaaaaaaaaaaaa',
  label: 'Northwind Ledger',
  configured: true,
  resource: TENANT,
  credential: 'synthetic-bearer-token',
};
const SUBSCRIPTION = '22222222-2222-4222-8222-222222222222';
const openGroup = {
  id: `/subscriptions/${SUBSCRIPTION}/resourceGroups/ledger/providers/Microsoft.Network/networkSecurityGroups/web`,
  name: 'web',
  properties: {
    securityRules: [
      {
        properties: {
          protocol: 'Tcp',
          access: 'Allow',
          direction: 'Inbound',
          sourceAddressPrefix: 'Internet',
          destinationPortRange: '22',
        },
      },
    ],
  },
};
const AUDITS = '/v1.0/auditLogs/directoryAudits';
const SIGN_INS = '/v1.0/auditLogs/signIns';

/** Time that only passes when the collector waits. */
function fakeClock() {
  let elapsed = 0;
  const clock: PageClock = {
    now: () => elapsed,
    sleep: (ms) => {
      elapsed += ms;
      return Promise.resolve();
    },
  };
  return { clock, elapsed: () => elapsed };
}

/** Microsoft Graph, where a log answers what is given here and everything else is empty. */
const graph =
  (logs: Record<string, (url: URL) => Response>): typeof fetch =>
  (input) => {
    const url = new URL(input instanceof Request ? input.url : input);
    if (url.hostname === 'login.microsoftonline.com') {
      return Promise.resolve(Response.json({ access_token: 'synthetic-access-token' }));
    }
    return Promise.resolve(logs[url.pathname]?.(url) ?? Response.json({ value: [] }));
  };

const collect = (logs: Record<string, (url: URL) => Response>) =>
  collectAzure(feed, NOW, null, NOW, graph(logs), undefined, fakeClock().clock);

/** One sign-in as Graph answers it, nulls included. */
const signIn = (id: string, at: number, errorCode = 50126, conditionalAccess = 'notApplied') => ({
  id,
  createdDateTime: new Date(at).toISOString(),
  userId: `user-${id}`,
  userPrincipalName: null,
  ipAddress: '198.51.100.20',
  conditionalAccessStatus: conditionalAccess,
  status: { errorCode, failureReason: null, additionalDetails: null },
});

const audit = (id: string, at: number, result = 'success') => ({
  id,
  activityDateTime: new Date(at).toISOString(),
  activityDisplayName: 'Add member to role',
  result,
  initiatedBy: { app: null, user: { id: 'user-1', displayName: null, ipAddress: null } },
  targetResources: [{ id: 'role-1', type: 'Role', displayName: null }],
});

describe('what Entra recorded', () => {
  it('reads rows with the nulls Graph sends', async () => {
    const at = NOW.getTime() - 20 * MINUTE;
    const byApp = {
      ...audit('a-2', at),
      initiatedBy: { app: { appId: null, displayName: 'Sync' }, user: null },
      targetResources: [{ id: null, type: null }],
    };
    const { events } = await collect({
      [AUDITS]: () => Response.json({ value: [audit('a-1', at), byApp] }),
      [SIGN_INS]: () => Response.json({ value: [{ ...signIn('s-1', at), userId: null }] }),
    });
    expect(events).toMatchObject([
      { action: 'role_change', outcome: 'success', actor: { kind: 'user' } },
      { action: 'role_change', actor: { kind: 'system' }, target: { kind: 'directory_object' } },
      { action: 'sign_in_failed', outcome: 'failure', actor: { kind: 'anonymous' } },
    ]);
  });

  it.each(['failure', 'timeout'])(
    'stores a change that ended in %s as a failure',
    async (result) => {
      const { events } = await collect({
        [AUDITS]: () =>
          Response.json({ value: [audit('a-1', NOW.getTime() - 20 * MINUTE, result)] }),
      });
      expect(events).toMatchObject([{ action: 'role_change', outcome: 'failure' }]);
    }
  );

  it('does not call a sign-in no policy applied to an MFA bypass', async () => {
    const at = NOW.getTime() - 20 * MINUTE;
    const { events } = await collect({
      [SIGN_INS]: () =>
        Response.json({ value: [signIn('s-1', at, 0), signIn('s-2', at, 0, 'success')] }),
    });
    expect(events).toMatchObject([
      { action: 'sign_in', outcome: 'success', detail: { conditional_access: 'notApplied' } },
    ]);
  });
});

describe('paging Entra logs', () => {
  interface Entry {
    readonly id: string;
    readonly at: number;
  }

  const activity = (start: number, end: number, perMinute: number): Entry[] =>
    Array.from({ length: Math.floor(((end - start) / MINUTE) * perMinute) }, (_, index) => ({
      id: `row-${index}`,
      at: Math.floor(start + (index * MINUTE) / perMinute),
    })).reverse();

  /** Answers a log newest first and in pages, with a paging link that points somewhere else. */
  const serve =
    (log: readonly Entry[], row: (id: string, at: number) => unknown, asked: URL[] = []) =>
    (url: URL) => {
      asked.push(url);
      const [from, until] = [...url.searchParams.get('$filter')!.matchAll(/\d{4}-[^ ]+Z/g)].map(
        ([date]) => Date.parse(date)
      );
      const top = Number(url.searchParams.get('$top'));
      const offset = Number(url.searchParams.get('$skiptoken') ?? 0);
      const found = log.filter((entry) => entry.at >= from! && entry.at <= until!);
      return Response.json({
        value: found.slice(offset, offset + top).map((entry) => row(entry.id, entry.at)),
        ...(found.length > offset + top
          ? { '@odata.nextLink': `https://elsewhere.example.com/?$skiptoken=${offset + top}` }
          : {}),
      });
    };

  /** Polls as the worker does, for logs with so many rows a minute. */
  async function follow(audits: number, signIns: number, polls: number, startBehind: number) {
    const first = NOW.getTime() - startBehind * MINUTE;
    const end = NOW.getTime() + polls * 5 * MINUTE;
    const logs = {
      audit: activity(first - 15 * MINUTE, end, audits),
      signin: activity(first - 15 * MINUTE, end, signIns),
    };
    const fetcher = graph({
      [AUDITS]: serve(logs.audit, audit),
      [SIGN_INS]: serve(logs.signin, signIn),
    });
    const stored = new Set<string>();
    let cursor = new Date(first);
    let at = NOW.getTime();
    let most = 0;
    for (let poll = 0; poll < polls; poll += 1) {
      const { events, through } = await collectAzure(
        feed,
        new Date(at),
        cursor,
        cursor,
        fetcher,
        undefined,
        fakeClock().clock
      );
      most = Math.max(most, events.length);
      for (const event of events) stored.add(event.event_id);
      expect(through.getTime()).toBeGreaterThan(cursor.getTime());
      cursor = through;
      // The worker polls again after a minute while a feed is more than ten minutes behind.
      if (poll < polls - 1) at += at - through.getTime() > 10 * MINUTE ? MINUTE : 5 * MINUTE;
    }
    const missed = (kind: 'audit' | 'signin') =>
      logs[kind].filter(
        (entry) =>
          entry.at > first &&
          entry.at <= cursor.getTime() &&
          !stored.has(digest(`azure:${kind}:${entry.id}`))
      ).length;
    return {
      missed: { audits: missed('audit'), signIns: missed('signin') },
      behind: (at - cursor.getTime()) / MINUTE,
      most,
    };
  }

  it.each([
    ['a steady tenant', 12, 12, 24, 12],
    ['a busy tenant', 90, 90, 24, 12],
    ['a tenant with few changes and many sign-ins', 1, 200, 24, 12],
    ['a tenant with many changes and few sign-ins', 200, 1, 24, 12],
    ['a three hour outage', 12, 12, 24, 182],
  ])(
    'never moves the checkpoint past a row it did not read, for %s',
    async (_name, audits, signIns, polls, startBehind) => {
      const { missed, most } = await follow(audits, signIns, polls, startBehind);
      expect(missed).toEqual({ audits: 0, signIns: 0 });
      // More would not fit in the one statement that stores a poll.
      expect(most).toBeLessThan(3_400);
    }
  );

  it.each([30, 100])('catches up from an hour behind, at %d rows a minute', async (perMinute) => {
    const { missed, behind } = await follow(perMinute, perMinute, 45, 60);
    expect(missed).toEqual({ audits: 0, signIns: 0 });
    expect(behind).toBeLessThan(15);
  });

  it('asks for the next page itself instead of following the link', async () => {
    const asked: URL[] = [];
    const log = activity(NOW.getTime() - 62 * MINUTE, NOW.getTime(), 8);
    const { events } = await collect({ [SIGN_INS]: serve(log, signIn, asked) });
    expect(events.length).toBeGreaterThan(300);
    expect(asked.map((url) => url.origin + url.pathname)).toEqual([
      `https://graph.microsoft.com${SIGN_INS}`,
      `https://graph.microsoft.com${SIGN_INS}`,
    ]);
    expect(asked[1]?.searchParams.get('$skiptoken')).toBe('300');
  });

  it('asks Graph for no more than five report pages in ten seconds', async () => {
    const { clock, elapsed } = fakeClock();
    const sent: number[] = [];
    const log = activity(NOW.getTime() - 62 * MINUTE, NOW.getTime(), 600);
    const timed = (row: (id: string, at: number) => unknown) => (url: URL) => {
      sent.push(elapsed());
      return serve(log, row)(url);
    };
    const { events } = await collectAzure(
      feed,
      NOW,
      null,
      NOW,
      graph({ [AUDITS]: timed(audit), [SIGN_INS]: timed(signIn) }),
      undefined,
      clock
    );
    expect(events.length).toBeGreaterThan(0);
    expect(sent.length).toBeGreaterThan(5);
    for (const [index, at] of sent.entries()) {
      expect(at - (sent[index - 5] ?? -Infinity)).toBeGreaterThanOrEqual(10_000);
    }
  });

  it('gives the pages more time than they have to wait', async () => {
    const timeout = vi.spyOn(AbortSignal, 'timeout');
    try {
      const { clock, elapsed } = fakeClock();
      const log = activity(NOW.getTime() - 62 * MINUTE, NOW.getTime(), 600);
      const logs = { [AUDITS]: serve(log, audit), [SIGN_INS]: serve(log, signIn) };
      await collectAzure(feed, NOW, null, NOW, graph(logs), undefined, clock);
      expect(elapsed()).toBeGreaterThan(8_000);
      expect(timeout.mock.calls[0]?.[0]).toBeGreaterThan(elapsed());
    } finally {
      timeout.mockRestore();
    }
  });

  it('asks for smaller pages when an answer is too large', async () => {
    const start = NOW.getTime() - 12 * MINUTE;
    const log = activity(start - 10 * MINUTE, NOW.getTime(), 5);
    const pages = serve(log, signIn);
    const { events, through } = await collectAzure(
      feed,
      NOW,
      new Date(start),
      NOW,
      graph({
        [SIGN_INS]: (url) =>
          Number(url.searchParams.get('$top')) > 100
            ? new Response('x', { headers: { 'content-length': '5000000' } })
            : pages(url),
      }),
      undefined,
      fakeClock().clock
    );
    expect(through).toEqual(new Date(NOW.getTime() - 7 * MINUTE));
    expect(events.length).toBeGreaterThan(50);
    expect(events.every(({ action }) => action === 'sign_in_failed')).toBe(true);
  });

  it('moves past a minute with more sign-ins than it can read, and records the gap', async () => {
    const start = NOW.getTime() - 62 * MINUTE;
    const log = activity(start - 10 * MINUTE, NOW.getTime(), 5_000);
    const { events, through } = await collect({ [SIGN_INS]: serve(log, signIn) });
    expect(through).toEqual(new Date(start + MINUTE));
    expect(events.filter(({ action }) => action === 'sign_in_failed').length).toBeGreaterThan(500);
    expect(events.filter(({ action }) => action !== 'sign_in_failed')).toMatchObject([
      {
        action: 'provider_change',
        outcome: 'failure',
        target: { kind: 'audit_log' },
        detail: {
          check: 'log_gap',
          severity: 'high',
          log: 'sign_ins',
          from: new Date(start).toISOString(),
        },
      },
    ]);
  });

  it.each([
    ['both logs are', 5_000, 5_000, 2_500],
    ['the audits are', 5_000, 5, 5_000],
    ['the sign-ins are', 5, 5_000, 5_000],
  ])('moves on when %s busy and answer slowly', async (_name, audits, signIns, ms) => {
    const start = NOW.getTime() - 12 * MINUTE;
    const log = (rows: number) => activity(start - 10 * MINUTE, NOW.getTime(), rows);
    const { through, retryAfterMs, events } = await withSlowPages(ms, (slow, clock) =>
      collectAzure(
        feed,
        NOW,
        new Date(start),
        NOW,
        slow(
          graph({ [AUDITS]: serve(log(audits), audit), [SIGN_INS]: serve(log(signIns), signIn) })
        ),
        undefined,
        clock
      )
    );
    expect(through.getTime()).toBeGreaterThanOrEqual(start + MINUTE);
    expect(retryAfterMs).toBeUndefined();
    expect(
      events.filter(({ detail }) => detail?.check === 'log_gap').map(({ detail }) => detail?.log)
    ).toEqual([...(audits > 5 ? ['directory_audits'] : []), ...(signIns > 5 ? ['sign_ins'] : [])]);
  });
});

describe('when the sign-in log does not answer', () => {
  const env = {
    PANOPTES_PROVIDER_AZURE_TENANTS: `Corp=${TENANT}`,
    PANOPTES_PROVIDER_AZURE_CLIENT_ID: '33333333-3333-4333-8333-333333333333',
    PANOPTES_PROVIDER_AZURE_CLIENT_SECRET: 'synthetic-client-secret',
  };

  it('keeps the checkpoint, the audits and the group checks, and reads it on the next poll', () =>
    withRuntimeTestDb(async (db) => {
      const changed = audit('a-1', NOW.getTime() - 30 * MINUTE);
      const missed = signIn('s-1', NOW.getTime() - 40 * MINUTE);
      const inWindow = (url: URL) => {
        const [from, until] = [...url.searchParams.get('$filter')!.matchAll(/\d{4}-[^ ]+Z/g)].map(
          ([date]) => Date.parse(date)
        );
        const at = Date.parse(missed.createdDateTime);
        return Response.json({ value: at >= from! && at <= until! ? [missed] : [] });
      };
      const poll = async (minutes: number, signIns: (url: URL) => Response) => {
        await collectProviders(
          db,
          new Date(NOW.getTime() + minutes * MINUTE),
          { ...env, PANOPTES_PROVIDER_AZURE_TENANTS: `Corp=${TENANT}:${SUBSCRIPTION}` },
          graph({
            [AUDITS]: () => Response.json({ value: [changed] }),
            [SIGN_INS]: signIns,
            [`/subscriptions/${SUBSCRIPTION}/providers/Microsoft.Network/networkSecurityGroups`]:
              () => Response.json({ value: [openGroup] }),
          })
        );
        const [state] = await db<{ last_error: string | null; collected_through: Date | null }[]>`
          select last_error, collected_through from provider_feeds where provider = 'azure'`;
        const events = await db<{ action: string; attrs: Record<string, unknown> }[]>`
          select action, attrs from events order by action`;
        const checks = await db`
          select status from posture_checks where check_id = 'cspm.azure.nsg_open_admin_port'`;
        return {
          ...state,
          events: events.map(({ action, attrs }) => attrs.reason ?? action),
          checks: [...checks],
        };
      };
      const start = new Date(NOW.getTime() - 62 * MINUTE);
      const down = () => new Response('', { status: 500 });
      const held = {
        // The worker has one way to keep rows and show a failure. The event gives the reason.
        last_error: 'rate_limited',
        collected_through: start,
        events: ['http_error', 'role_change'],
        checks: [{ status: 'fail' }],
      };
      expect(await poll(0, down)).toEqual(held);
      // The same outage is recorded once.
      expect(await poll(6, down)).toEqual(held);
      expect(await poll(12, inWindow)).toEqual({
        last_error: null,
        collected_through: new Date(NOW.getTime() + 5 * MINUTE),
        events: ['http_error', 'role_change', 'sign_in_failed'],
        checks: [{ status: 'fail' }],
      });
    }));

  it('still advances when the tenant may not read the log, and says it was not read', () =>
    withRuntimeTestDb(async (db) => {
      await collectProviders(
        db,
        NOW,
        env,
        graph({ [SIGN_INS]: () => new Response('', { status: 403 }) })
      );
      expect(
        await db`select last_error, collected_through from provider_feeds where provider = 'azure'`
      ).toEqual([{ last_error: null, collected_through: new Date(NOW.getTime() - 7 * MINUTE) }]);
      expect(
        await db`select status, evidence from posture_checks
                 where check_id = 'cspm.azure.entra_sign_in_log'`
      ).toEqual([{ status: 'skipped', evidence: { reason: 'not_permitted' } }]);
    }));

  it('holds the checkpoint and names the reason after an answer it cannot read', async () => {
    const at = NOW.getTime() - 20 * MINUTE;
    const { events, through, retryAfterMs } = await collect({
      [AUDITS]: () => Response.json({ value: [audit('a-1', at)] }),
      [SIGN_INS]: () => new Response('{'),
    });
    expect(through).toEqual(new Date(NOW.getTime() - 62 * MINUTE));
    expect(retryAfterMs).toBe(5 * MINUTE);
    expect(events).toMatchObject([
      { action: 'role_change' },
      { action: 'provider_change', detail: { log: 'sign_ins', reason: 'malformed' } },
    ]);
  });

  it.each([
    ['sign-in log', SIGN_INS, ['role_change'], [AUDITS, SIGN_INS]],
    ['audit log', AUDITS, [], [AUDITS]],
  ])('leaves Graph alone after a rate limit on the %s', async (_name, limited, actions, asked) => {
    const paths: string[] = [];
    const answer = (path: string, body: unknown) => () => {
      paths.push(path);
      return path === limited
        ? new Response('', { status: 429, headers: { 'retry-after': '1200' } })
        : Response.json(body);
    };
    const roles = '/v1.0/roleManagement/directory/roleAssignments';
    const { events, through, retryAfterMs } = await collect({
      [AUDITS]: answer(AUDITS, { value: [audit('a-1', NOW.getTime() - 20 * MINUTE)] }),
      [SIGN_INS]: answer(SIGN_INS, { value: [] }),
      [roles]: answer(roles, { value: [] }),
    });
    expect(events.map(({ action }) => action)).toEqual(actions);
    expect(paths).toEqual(asked);
    expect(through).toEqual(new Date(NOW.getTime() - 62 * MINUTE));
    expect(retryAfterMs).toBe(20 * MINUTE);
  });

  it('still reports an application that may not read the audit log', async () => {
    await expect(
      collect({ [AUDITS]: () => new Response('', { status: 403 }) })
    ).rejects.toMatchObject({ kind: 'not_permitted' });
  });
});
