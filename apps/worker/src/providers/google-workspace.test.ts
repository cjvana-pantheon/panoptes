import type { EventInput } from '@panoptes/core';
import { describe, expect, it, vi } from 'vitest';
import { collectGoogleWorkspace } from './google-workspace.js';
import { digest, type RemoteFeed } from './settings.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const MINUTE = 60_000;
const minute = (n: number) => new Date(NOW.getTime() + n * MINUTE);
const feed: RemoteFeed = {
  provider: 'google_workspace',
  source: 'provider-google_workspace-0123456789abcdef',
  label: 'Acme Workspace',
  configured: true,
  resource: 'C0ACME',
  credential: 'synthetic-google-token-1234567890',
};

type App = 'login' | 'admin' | 'token' | 'drive';
interface Entry {
  app: App;
  id: string;
  at: Date;
  names: string[];
  status?: string;
}
const entry = (app: App, name: string, at: Date, id = `${app}-${name}`): Entry => ({
  app,
  id,
  at,
  names: [name],
});
const evenly = (app: App, name: string, from: Date, to: Date, perMinute: number) =>
  Array.from({ length: ((to.getTime() - from.getTime()) / MINUTE) * perMinute }, (_, i) =>
    entry(app, name, new Date(from.getTime() + Math.floor((i * MINUTE) / perMinute)), `${app}-${i}`)
  );

/** Answers like the Reports API: newest first, `maxResults` at a time, one event name at most. */
function domain(entries: readonly Entry[]) {
  const asked: URL[] = [];
  const fetcher: typeof fetch = (input) => {
    const url = new URL(input instanceof Request ? input.url : input);
    asked.push(url);
    const app = url.pathname.split('/').at(-1);
    const ask = (name: string) => url.searchParams.get(name);
    const found = entries
      .filter(
        (row) =>
          row.app === app &&
          row.at >= new Date(ask('startTime')!) &&
          row.at <= new Date(ask('endTime')!) &&
          (ask('eventName') === null || row.names.includes(ask('eventName')!))
      )
      .sort((a, b) => b.at.getTime() - a.at.getTime());
    const skip = Number(ask('pageToken') ?? 0);
    const next = skip + Number(ask('maxResults'));
    return Promise.resolve(
      Response.json({
        ...(next < found.length ? { nextPageToken: String(next) } : {}),
        items: found.slice(skip, next).map((row) => ({
          id: { time: row.at.toISOString(), uniqueQualifier: row.id, applicationName: row.app },
          actor: { profileId: `profile-${row.id}` },
          ipAddress: '203.0.113.9',
          events: row.names.map((name) => ({
            name,
            ...(row.status
              ? { parameters: [{ name: 'login_challenge_status', value: row.status }] }
              : {}),
          })),
        })),
      })
    );
  };
  return { asked, fetcher };
}

describe('Google Workspace event names', () => {
  // Names from https://developers.google.com/workspace/admin/reports/v1/appendix/activity
  it.each([
    // Changed: these were stored as successful sign-ins or as new keys.
    ['login', 'logout', 'sign_out success'],
    ['login', 'user_signed_out_due_to_suspicious_session_cookie', 'sign_out denied'],
    ['login', 'login_challenge', 'verification_requested success'],
    ['login', 'login_verification', 'verification_requested success'],
    ['login', 'account_disabled_hijacked', 'account_changed denied'],
    ['login', 'account_disabled_password_leak', 'account_changed denied'],
    ['login', 'risky_sensitive_action_blocked', 'account_changed denied'],
    ['login', 'risky_sensitive_action_allowed', 'account_changed success'],
    ['login', 'password_edit', 'password_changed success'],
    ['login', 'passkey_enrolled', 'mfa_changed success'],
    ['login', 'recovery_email_edit', 'account_changed success'],
    ['login', 'email_forwarding_out_of_domain', 'account_changed success'],
    ['login', 'a_name_added_later', 'provider_change success'],
    ['token', 'deny', 'key_created denied'],
    ['token', 'request', 'provider_change success'],
    ['token', 'activity', undefined],
    // Unchanged.
    ['login', 'login_success', 'sign_in success'],
    ['login', 'login_failure', 'sign_in_failed failure'],
    ['login', 'suspicious_login', 'sign_in_failed failure'],
    ['login', '2sv_disable', 'idp_mfa_bypassed failure'],
    ['login', '2sv_enroll', 'mfa_changed success'],
    ['login', 'gov_attack_warning', 'idp_mfa_bypassed failure'],
    ['token', 'authorize', 'key_created success'],
    ['token', 'revoke', 'key_revoked success'],
    ['admin', 'ASSIGN_ROLE', 'role_change success'],
    ['admin', 'CREATE_USER', 'admin_action success'],
    ['drive', 'change_user_access', 'share_created success'],
    ['drive', 'change_document_visibility', 'share_created success'],
    ['drive', 'change_document_access_scope', 'provider_change success'],
    ['drive', 'view', undefined],
  ] as const)('files %s %s as %s', async (app, name, expected) => {
    const { fetcher } = domain([entry(app, name, minute(-5))]);
    const { events } = await collectGoogleWorkspace(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(events.map((event) => `${event.action} ${event.outcome}`)).toEqual(
      expected ? [expected] : []
    );
  });

  it('records a challenge that was not passed as a failure', async () => {
    const { fetcher } = domain([
      { ...entry('login', 'login_challenge', minute(-5)), status: 'Challenge Failed.' },
    ]);
    const { events } = await collectGoogleWorkspace(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(events).toMatchObject([{ action: 'verification_requested', outcome: 'failure' }]);
  });
});

describe('Google Workspace log reads', () => {
  it.each([
    ['12 sign-ins a minute', 12, 7, 24],
    ['300 sign-ins a minute', 300, 7, 12],
    ['a three hour outage at 60 a minute', 60, 182, 12],
  ])(
    'never moves the checkpoint past a record it did not read, at %s',
    async (_name, rate, minutesBehind, polls) => {
      const first = minute(-minutesBehind);
      const log = [
        ...evenly('login', 'login_success', first, minute(polls * 5), rate),
        ...evenly('admin', 'CREATE_USER', first, minute(polls * 5), rate / 4),
      ];
      const { fetcher } = domain(log);
      const read = new Set<string>();
      let cursor = first;
      let at = NOW;
      for (let poll = 0; poll < polls; poll += 1) {
        const { events, through } = await collectGoogleWorkspace(feed, at, cursor, first, fetcher);
        // Postgres takes 65,535 values in one statement: about 3,400 events.
        expect(events.length).toBeLessThanOrEqual(3_000);
        for (const event of events) read.add(event.event_id);
        expect(through.getTime()).toBeGreaterThan(cursor.getTime());
        cursor = through;
        at = new Date(at.getTime() + (at.getTime() - cursor.getTime() > 600_000 ? 1 : 5) * MINUTE);
      }
      const missing = log.filter(
        (row) =>
          row.at > first &&
          row.at.getTime() < cursor.getTime() - 10 * MINUTE &&
          !read.has(digest(`gws:${row.app}:${row.id}:0`))
      );
      expect(missing).toHaveLength(0);
    }
  );

  it('finds a share behind 60 document views', async () => {
    const { fetcher } = domain([
      entry('drive', 'change_user_access', minute(-6)),
      ...evenly('drive', 'view', minute(-5), minute(-3), 30),
    ]);
    const { events } = await collectGoogleWorkspace(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(events.map((event) => event.action)).toEqual(['share_created']);
  });

  it('asks for Drive and app grant events by name, so 2,400 others cannot fill the pages', async () => {
    const { asked, fetcher } = domain([
      entry('drive', 'change_user_access', minute(-6)),
      ...evenly('drive', 'view', minute(-5), minute(-2), 800),
      ...evenly('token', 'activity', minute(-5), minute(-2), 800),
    ]);
    const result = await collectGoogleWorkspace(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(result.events.map((event) => event.action)).toEqual(['share_created']);
    expect(result.through).toEqual(minute(-2));
    const named = asked.filter((url) => /\/(drive|token)$/.test(url.pathname));
    expect(named.map((url) => url.searchParams.get('eventName'))).not.toContain(null);
    expect(named).toHaveLength(7);
  });

  it('reads a shorter range when an answer is too large', async () => {
    const log = evenly('login', 'login_success', minute(-7), minute(-2), 20);
    const { fetcher } = domain(log);
    const result = await collectGoogleWorkspace(
      feed,
      NOW,
      minute(-7),
      minute(-60),
      (input, init) => {
        const ask = (input as URL).searchParams;
        const range = Date.parse(ask.get('endTime')!) - Date.parse(ask.get('startTime')!);
        return range > 2 * MINUTE && (input as URL).pathname.endsWith('/login')
          ? Promise.resolve(
              new Response('{}', { headers: { 'content-length': String(5 * 1024 * 1024) } })
            )
          : fetcher(input, init);
      }
    );
    expect(result.through.getTime()).toBeGreaterThan(minute(-7).getTime());
    expect(result.events).toHaveLength(log.filter((row) => row.at <= result.through).length);
  });

  it('keeps every change of one Drive activity', async () => {
    const { fetcher } = domain([
      {
        ...entry('drive', 'edit', minute(-5)),
        names: ['edit', 'change_user_access', 'change_user_access', 'change_document_visibility'],
      },
    ]);
    const { events } = await collectGoogleWorkspace(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(new Set(events.map((event) => event.event_id)).size).toBe(3);
  });

  it('finds an app grant that Google published two hours late', async () => {
    const { fetcher } = domain([entry('token', 'authorize', minute(-127))]);
    const { events } = await collectGoogleWorkspace(feed, NOW, minute(-7), minute(-600), fetcher);
    expect(events.map((event) => event.action)).toEqual(['key_created']);
  });

  it('gives up the overlap of a full log only, and keeps the checkpoint moving', async () => {
    const { fetcher } = domain([
      ...evenly('login', 'login_success', minute(-17), minute(-7), 200),
      ...evenly('login', 'logout', minute(-7), minute(-2), 100),
      entry('token', 'authorize', minute(-127)),
    ]);
    const result = await collectGoogleWorkspace(feed, NOW, minute(-7), minute(-600), fetcher);
    expect(result.events.filter((event) => event.action === 'sign_out')).toHaveLength(500);
    expect(result.events.filter((event) => event.action === 'key_created')).toHaveLength(1);
  });

  it('gives up the three hours of app grants before the ten minutes of the other logs', async () => {
    const { fetcher } = domain([
      ...evenly('token', 'authorize', minute(-187), minute(-7), 10),
      ...evenly('token', 'revoke', minute(-187), minute(-7), 10),
      entry('login', 'login_failure', minute(-9)),
    ]);
    const { events, through } = await collectGoogleWorkspace(
      feed,
      NOW,
      minute(-7),
      minute(-600),
      fetcher
    );
    expect(events.map((event) => event.action)).toContain('sign_in_failed');
    expect(events.length).toBeLessThanOrEqual(3_000);
    expect(through).toEqual(minute(-2));
  });

  /** Polls every minute until the checkpoint has passed `until`, or 30 times. */
  async function drain(log: readonly Entry[], until: Date) {
    const { fetcher } = domain(log);
    const read = new Set<string>();
    const gaps: EventInput[] = [];
    let cursor = minute(-7);
    let polls = 0;
    while (cursor < until && polls < 30) {
      const now = new Date(NOW.getTime() + polls * MINUTE);
      const { events, through } = await collectGoogleWorkspace(
        feed,
        now,
        cursor,
        minute(-60),
        fetcher
      );
      expect(events.length).toBeLessThanOrEqual(3_010);
      expect(through.getTime()).toBeGreaterThan(cursor.getTime());
      for (const event of events) {
        read.add(event.event_id);
        if (event.detail?.['check'] === 'log_gap') gaps.push(event);
      }
      cursor = through;
      polls += 1;
    }
    expect(cursor.getTime()).toBeGreaterThanOrEqual(until.getTime());
    return { gaps, missing: log.filter((row) => !read.has(digest(`gws:${row.app}:${row.id}:0`))) };
  }

  // Anybody can make failed sign-ins, so a burst must not stop the feed.
  it('reads all of a burst of 5,000 failed sign-ins in one minute', async () => {
    const burst = evenly('login', 'login_failure', minute(-5), minute(-4), 5_000);
    const after = entry('admin', 'CREATE_USER', minute(-3));
    const { gaps, missing } = await drain([...burst, after], minute(-2));
    expect(missing).toHaveLength(0);
    expect(gaps).toHaveLength(0);
  });

  it('moves past a second with more than a poll can read, and records the gap', async () => {
    const burst = Array.from({ length: 2_600 }, (_, i) =>
      entry('login', 'login_failure', minute(-5), `login-${i}`)
    );
    const after = entry('login', 'login_success', minute(-3), 'login-after');
    const { gaps, missing } = await drain([...burst, after], minute(-2));
    expect(missing).toHaveLength(600);
    expect(missing).not.toContain(after);
    expect(gaps).toMatchObject([
      {
        action: 'provider_change',
        outcome: 'failure',
        target: { kind: 'audit_log' },
        detail: { check: 'log_gap', severity: 'high', log: 'login' },
      },
    ]);
    const { from, until } = gaps[0]!.detail as { from: string; until: string };
    expect(new Date(from) <= minute(-5) && new Date(until) >= minute(-5)).toBe(true);
    expect(Date.parse(until) - Date.parse(from)).toBeLessThanOrEqual(1_000);
  });

  it('records the gap when all logs together hold more in a second than a poll can store', async () => {
    const burst = (['login', 'admin'] as const).flatMap((app) =>
      Array.from({ length: 1_600 }, (_, i) => entry(app, 'logout', minute(-5), `${app}-${i}`))
    );
    const { gaps, missing } = await drain(burst, minute(-2));
    expect(missing).toHaveLength(200);
    expect(gaps).toMatchObject([{ detail: { check: 'log_gap', log: 'all' } }]);
  });

  it('names every log of a second in which one is too long and the rest do not fit', async () => {
    const burst = (['login', 'admin'] as const).flatMap((app) =>
      Array.from({ length: app === 'login' ? 2_500 : 1_600 }, (_, i) =>
        entry(app, 'logout', minute(-5), `${app}-${i}`)
      )
    );
    const { gaps } = await drain(burst, minute(-2));
    expect(gaps.map((gap) => gap.detail!['log'])).toEqual(['login', 'all']);
  });

  /**
   * Polls in which every page of the login log takes `perPage` milliseconds, and the time is up
   * after 20 seconds. Returns the seconds the checkpoint moved, or 0 when the poll failed, and
   * whether the poll stored a log gap.
   */
  async function slowPoll(log: readonly Entry[], cursor: Date, perPage: number, now = NOW) {
    const { asked, fetcher } = domain(log);
    const spent = () => asked.filter((url) => url.pathname.endsWith('/login')).length * perPage;
    const spy = vi.spyOn(performance, 'now').mockImplementation(spent);
    const failed = { events: [], through: cursor };
    const { events, through } = await collectGoogleWorkspace(
      feed,
      now,
      cursor,
      minute(-600),
      (input, init) =>
        spent() > 20_000 ? Promise.reject(new Error('timeout')) : fetcher(input, init)
    )
      .then((result) => (spent() > 20_000 ? failed : result))
      .catch(() => failed);
    spy.mockRestore();
    return {
      seconds: (through.getTime() - cursor.getTime()) / 1_000,
      gap: events.some((event) => event.detail?.['check'] === 'log_gap'),
    };
  }
  const pageTimes = [700, 900, 1_100, 1_300, 1_500, 1_700, 2_000];
  const slowPageTimes = [2_500, 2_900, 3_300];

  it.each([
    ['three hours', 182],
    ['six hours', 362],
  ])(
    'catches up after %s, however slow each answer is',
    async (_name, behind) => {
      const log = evenly('login', 'login_success', minute(-behind - 10), minute(0), 60);
      for (const perPage of pageTimes) {
        const { seconds } = await slowPoll(log, minute(-behind), perPage);
        expect(seconds, `${perPage} ms`).toBeGreaterThan(15 * 60);
      }
    },
    30_000
  );

  it.each(slowPageTimes)(
    'still catches up after six hours when a page takes %d ms',
    async (perPage) => {
      const log = evenly('login', 'login_success', minute(-372), minute(20), 60);
      let cursor = minute(-362);
      for (let poll = 0; poll < 20; poll += 1) {
        const { seconds } = await slowPoll(log, cursor, perPage, minute(poll));
        // Every poll moves on, or a feed that is asked again five minutes later would stand still.
        expect(seconds, `poll ${poll}`).toBeGreaterThanOrEqual(1);
        cursor = new Date(cursor.getTime() + seconds * 1_000);
      }
      // Twice as fast as new records arrive.
      expect((cursor.getTime() - minute(-362).getTime()) / MINUTE).toBeGreaterThan(40);
    },
    30_000
  );

  it.each([
    ['a quiet five minutes', -7],
    ['a three hour outage', -182],
  ])(
    'gets past a dense burst before %s, however slow each answer is',
    async (_name, behind) => {
      const burst = Array.from({ length: 3_000 }, (_, i) =>
        entry('login', 'login_failure', new Date(minute(behind).getTime() + i), `login-${i}`)
      );
      const log = [
        ...burst,
        ...evenly('login', 'login_success', minute(behind + 1), minute(-2), 60),
      ];
      for (const perPage of [...pageTimes, ...slowPageTimes]) {
        // A failed poll is repeated after five minutes, and then the minute is odd.
        const even = await slowPoll(log, minute(behind), perPage);
        const odd = await slowPoll(log, minute(behind), perPage, minute(5));
        if (perPage < 1_700) expect(even.seconds, `${perPage} ms`).toBeGreaterThanOrEqual(1);
        expect(odd.seconds, `${perPage} ms`).toBeGreaterThanOrEqual(1);
        // Only two of the three pages of that second fit, so what is missing must be on record.
        if (perPage >= 2_900) expect(odd.gap, `${perPage} ms`).toBe(true);
      }
    },
    30_000
  );
});
