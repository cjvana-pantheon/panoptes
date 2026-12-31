import { ensureDetectionRows, evaluateNewEvents } from '@panoptes/capabilities';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it, vi } from 'vitest';
import { collectProviders } from '../providers.js';
import { collectOkta } from './okta.js';
import { digest, type RemoteFeed } from './settings.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const MINUTE = 60_000;
const minute = (n: number) => new Date(NOW.getTime() + n * MINUTE);
const feed: RemoteFeed = {
  provider: 'okta',
  source: 'provider-okta-0123456789abcdef',
  label: 'Acme Okta',
  configured: true,
  resource: 'acme.okta.com',
  credential: 'synthetic-okta-token-1234567890',
};

interface Entry {
  uuid: string;
  published: string;
  eventType: string;
  outcome?: { result: string };
  actor?: { id: string; type: string };
  client?: { ipAddress: string };
  target?: { id: string; type: string }[];
}
const entry = (uuid: string, at: Date, eventType: string, result = 'SUCCESS'): Entry => ({
  uuid,
  published: at.toISOString(),
  eventType,
  outcome: { result },
  actor: { id: `user-${uuid}`, type: 'User' },
  client: { ipAddress: '203.0.113.9' },
  target: [{ id: `app-${uuid}`, type: 'AppInstance' }],
});

const urlOf = (input: Parameters<typeof fetch>[0]): URL =>
  new URL(input instanceof Request ? input.url : input);

/** Answers like the System Log: bounded, ordered by `published`, `limit` entries at a time. */
function tenant(
  entries: readonly Entry[],
  options: { mostPerPage?: number; exclusive?: boolean; tooLargeAbove?: number } = {}
) {
  const asked: string[] = [];
  const fetcher: typeof fetch = (input) => {
    const url = urlOf(input);
    if (url.pathname !== '/api/v1/logs') {
      asked.push(url.pathname);
      return Promise.resolve(Response.json([]));
    }
    const newestFirst = url.searchParams.get('sortOrder') === 'DESCENDING';
    asked.push(newestFirst ? 'replay' : 'logs');
    if (Number(url.searchParams.get('limit')) > (options.tooLargeAbove ?? Infinity))
      return Promise.resolve(
        new Response('[]', { headers: { 'content-length': String(5 * 1024 * 1024) } })
      );
    const edge = options.exclusive ? 1 : 0;
    const since = Date.parse(url.searchParams.get('since')!) + edge;
    const until = Date.parse(url.searchParams.get('until')!) - edge;
    const found = entries
      .filter((row) => Date.parse(row.published) >= since && Date.parse(row.published) <= until)
      .sort((a, b) => Date.parse(a.published) - Date.parse(b.published));
    if (newestFirst) found.reverse();
    const page = found.slice(
      0,
      Math.min(Number(url.searchParams.get('limit')), options.mostPerPage ?? Infinity)
    );
    return Promise.resolve(
      Response.json(page, {
        headers:
          page.length < found.length
            ? { link: '<https://acme.okta.com/api/v1/logs?after=opaque>; rel="next"' }
            : {},
      })
    );
  };
  return { asked, fetcher };
}

const evenly = (from: Date, to: Date, perMinute: number, eventType = 'user.session.start') =>
  Array.from({ length: ((to.getTime() - from.getTime()) / MINUTE) * perMinute }, (_, i) =>
    entry(`e${i}`, new Date(from.getTime() + Math.floor((i * MINUTE) / perMinute)), eventType)
  );

const env = {
  PANOPTES_PROVIDER_OKTA_ORG: 'Idp=acme.okta.com',
  PANOPTES_PROVIDER_OKTA_TOKEN: 'okta-fixture-token-123',
};

describe('Okta System Log reads', () => {
  it('stores a spray that follows 100 routine entries', () =>
    withRuntimeTestDb(async (db) => {
      const log = [
        ...Array.from({ length: 100 }, (_, i) =>
          entry(`sso-${i}`, new Date(minute(-50).getTime() + i), 'user.authentication.sso')
        ),
        ...Array.from({ length: 60 }, (_, i) =>
          entry(
            `spray-${i}`,
            new Date(minute(-30).getTime() + i * 1_000),
            'user.session.start',
            'FAILURE'
          )
        ),
      ];
      for (let poll = 0; poll < 3; poll += 1)
        await collectProviders(db, minute(poll * 5), env, tenant(log).fetcher);
      const [failed] = await db`
        select count(*)::int as rows, count(distinct actor_id)::int as accounts
        from events where action = 'sign_in_failed' and outcome = 'failure'`;
      expect(failed).toEqual({ rows: 60, accounts: 60 });
      const [state] = await db`select last_error from provider_feeds where provider = 'okta'`;
      expect(state).toEqual({ last_error: null });
    }));

  it.each([
    ['30 entries a minute', 30, 7, 24],
    ['400 entries a minute', 400, 7, 12],
    ['a three hour outage at 60 a minute', 60, 182, 12],
  ])(
    'never moves the checkpoint past an entry it did not read, at %s',
    async (_name, rate, minutesBehind, polls) => {
      const first = minute(-minutesBehind);
      const log = evenly(first, minute(polls * 5), rate);
      const { fetcher } = tenant(log);
      const read = new Set<string>();
      let cursor = first;
      let at = NOW;
      for (let poll = 0; poll < polls; poll += 1) {
        const result = await collectOkta(feed, at, cursor, first, fetcher);
        for (const event of result.events) read.add(event.event_id);
        expect(result.through.getTime()).toBeGreaterThan(cursor.getTime());
        cursor = result.through;
        at = new Date(
          at.getTime() + (at.getTime() - cursor.getTime() > 10 * MINUTE ? 1 : 5) * MINUTE
        );
      }
      const missing = log.filter(
        (row) =>
          Date.parse(row.published) > first.getTime() &&
          Date.parse(row.published) < cursor.getTime() - 10 * MINUTE &&
          !read.has(digest(`okta:log:${row.uuid}`))
      );
      expect(missing).toHaveLength(0);
    }
  );

  it('asks for more when a short page says that entries remain', async () => {
    const log = evenly(minute(-6), minute(-3), 20);
    const { fetcher } = tenant(log, { mostPerPage: 25 });
    const result = await collectOkta(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(result.events).toHaveLength(log.length);
    expect(result.through).toEqual(minute(-2));
  });

  // Okta does not say whether `since` and `until` include entries at exactly that time.
  it.each([true, false])(
    'reads a time that two pages share (bounds excluded: %s)',
    async (exclusive) => {
      const three = (from: Date, name: string) =>
        Array.from({ length: 300 }, (_, i) =>
          entry(`${name}-${i}`, new Date(from.getTime() + Math.floor(i / 3)), 'user.session.start')
        );
      const log = [...three(minute(-10), 'late'), ...three(minute(-5), 'new')];
      const result = await collectOkta(
        feed,
        NOW,
        minute(-7),
        minute(-60),
        tenant(log, { exclusive }).fetcher
      );
      expect(result.events).toHaveLength(600);
    }
  );

  it('moves past a millisecond that fills a page, and records the gap', async () => {
    const log = [
      ...Array.from({ length: 201 }, (_, i) =>
        entry(`burst-${i}`, minute(-5), 'user.session.start')
      ),
      entry('after', minute(-4), 'user.session.start'),
    ];
    const { fetcher } = tenant(log);
    const first = await collectOkta(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(first.through).toEqual(new Date(minute(-5).getTime() + 1));
    expect(first.events).toHaveLength(201);
    expect(first.events.at(-1)).toMatchObject({
      action: 'provider_change',
      target: { kind: 'audit_log' },
      detail: {
        check: 'log_gap',
        severity: 'high',
        log: 'system_log',
        from: minute(-5).toISOString(),
      },
    });
    const second = await collectOkta(feed, minute(1), first.through, minute(-60), fetcher);
    expect(second.through).toEqual(minute(-1));
    expect(second.events.map((event) => event.event_id)).toContain(digest('okta:log:after'));
  });

  it('reads smaller pages when 200 entries are too large for one answer', async () => {
    const log = Array.from({ length: 60 }, (_, i) =>
      entry(`large-${i}`, new Date(minute(-6).getTime() + i * 1_000), 'user.session.start')
    );
    const { fetcher } = tenant(log, { tooLargeAbove: 50 });
    const result = await collectOkta(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(result.events).toHaveLength(60);
    expect(result.through).toEqual(minute(-2));
  });

  it('reads new entries first and late ones, newest first, second', async () => {
    const log = [
      entry('late', minute(-9), 'user.session.start'),
      entry('new', minute(-4), 'user.session.start'),
    ];
    const { asked, fetcher } = tenant(log);
    const result = await collectOkta(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(asked).toEqual(['logs', 'replay', '/api/v1/policies', '/api/v1/users']);
    expect(result.events.map((event) => event.event_id)).toEqual(
      ['new', 'late'].map((uuid) => digest(`okta:log:${uuid}`))
    );
  });

  const refused = () =>
    Promise.resolve(new Response(null, { status: 429, headers: { 'retry-after': '600' } }));
  const failed = () => Promise.resolve(new Response(null, { status: 503 }));

  it.each([
    ['a rate limit', refused, 600_000],
    ['a server error', failed, undefined],
  ])('keeps the pages read before %s and continues from there', async (_name, stop, wait) => {
    const log = evenly(minute(-6), minute(-3), 200);
    const { asked, fetcher } = tenant(log);
    const result = await collectOkta(feed, NOW, minute(-7), minute(-60), (input, init) =>
      asked.length === 2 ? stop() : fetcher(input, init)
    );
    expect(result.retryAfterMs).toBe(wait);
    expect(result.through.getTime()).toBeLessThan(minute(-3).getTime());
    const read = new Set(result.events.map((event) => event.event_id));
    expect(
      log.filter(
        (row) =>
          Date.parse(row.published) <= result.through.getTime() &&
          !read.has(digest(`okta:log:${row.uuid}`))
      )
    ).toEqual([]);
    expect(asked).toEqual(['logs', 'logs']);
  });

  it.each([
    ['a rate limit', refused, 'rate_limited'],
    ['a server error', failed, 'http_error'],
  ])('fails on %s when nothing was read', async (_name, stop, kind) => {
    await expect(collectOkta(feed, NOW, minute(-7), minute(-60), stop)).rejects.toMatchObject({
      kind,
    });
  });

  it('repeats an overlap that was cut short, but not for a checkpoint of 30 minutes', async () => {
    for (const [minutesBehind, repeated] of [
      [29, true],
      [30, false],
    ] as const) {
      const { asked, fetcher } = tenant([entry('new', minute(-4), 'user.session.start')]);
      const result = await collectOkta(
        feed,
        NOW,
        minute(-minutesBehind),
        minute(-60),
        (input, init) => (asked.length === 1 ? refused() : fetcher(input, init))
      );
      expect(result.events).toHaveLength(1);
      expect(result.through).toEqual(repeated ? minute(-minutesBehind) : minute(-2));
      expect(result.retryAfterMs).toBe(600_000);
    }
  });

  it('still checks the settings, on their own time, after a log read that used every page', async () => {
    const { asked, fetcher } = tenant(evenly(minute(-17), minute(-2), 500));
    const limit = vi.spyOn(AbortSignal, 'timeout');
    await collectOkta(feed, NOW, minute(-7), minute(-60), fetcher);
    expect(limit.mock.calls).toEqual([[20_000], [8_000]]);
    limit.mockRestore();
    expect(asked.filter((path) => path === 'logs' || path === 'replay')).toHaveLength(15);
    expect(asked.slice(15)).toEqual(['/api/v1/policies', '/api/v1/users']);
  });

  it('keeps the log when a settings check is rate limited', async () => {
    const { fetcher } = tenant([entry('new', minute(-4), 'user.session.start')]);
    const result = await collectOkta(feed, NOW, minute(-7), minute(-60), (input, init) =>
      urlOf(input).pathname === '/api/v1/logs' ? fetcher(input, init) : refused()
    );
    expect(result.events).toHaveLength(1);
    expect(result).toMatchObject({ through: minute(-2), retryAfterMs: 600_000 });
  });
});

describe('Okta event types', () => {
  const stored = async (rows: readonly (readonly [string, string])[]) => {
    const log = rows.map(([eventType, result], i) =>
      entry(`row-${i}`, new Date(minute(-5).getTime() + i), eventType, result)
    );
    const { events } = await collectOkta(feed, NOW, minute(-7), minute(-60), tenant(log).fetcher);
    return new Map(
      log.map((row) => {
        const event = events.find((item) => item.event_id === digest(`okta:log:${row.uuid}`));
        return [
          `${row.eventType} ${row.outcome!.result}`,
          event ? `${event.action} ${event.outcome}` : 'not stored',
        ];
      })
    );
  };

  // Names and meanings from https://developer.okta.com/docs/reference/api/event-types/
  it.each([
    // Changed: these are not policy, MFA or key changes.
    ['policy.evaluate_sign_on', 'ALLOW', 'not stored'],
    ['policy.evaluate_sign_on', 'CHALLENGE', 'not stored'],
    ['policy.evaluate_sign_on', 'DENY', 'session_refreshed denied'],
    ['policy.auth_reevaluate.enforce', 'ALLOW', 'not stored'],
    ['policy.auth_reevaluate.fail', 'FAILURE', 'session_refreshed denied'],
    ['policy.execute.user.start', 'SUCCESS', 'not stored'],
    ['application.policy.sign_on.deny_access', 'FAILURE', 'session_refreshed denied'],
    ['user.authentication.auth_via_mfa', 'SUCCESS', 'verification_requested success'],
    ['user.authentication.auth_via_mfa', 'FAILURE', 'verification_requested failure'],
    ['user.authentication.auth_via_AD_agent', 'SUCCESS', 'verification_requested success'],
    ['user.authentication.sso', 'SUCCESS', 'session_refreshed success'],
    ['app.oauth2.signon', 'SUCCESS', 'session_refreshed success'],
    ['user.authentication.universal_logout', 'SUCCESS', 'session_revoked success'],
    ['system.oauth2.token.request_outside_allowed_range', 'FAILURE', 'key_used denied'],
    ['user.authentication.slo', 'SUCCESS', 'sign_out success'],
    ['user.mfa.okta_verify', 'SUCCESS', 'verification_requested success'],
    ['user.mfa.okta_verify.deny_push', 'SUCCESS', 'verification_requested denied'],
    ['system.push.send_factor_verify_push', 'SUCCESS', 'verification_requested success'],
    ['system.sms.send_factor_verify_message', 'SUCCESS', 'verification_requested success'],
    ['system.voice.send_mfa_challenge_call', 'SUCCESS', 'verification_requested success'],
    ['system.email.challenge_factor_redeemed', 'SUCCESS', 'verification_requested success'],
    ['app.oauth2.authorize.code', 'SUCCESS', 'not stored'],
    ['app.oauth2.token.grant.access_token', 'SUCCESS', 'not stored'],
    ['app.oauth2.as.token.grant.id_token', 'SUCCESS', 'not stored'],
    ['app.oauth2.as.token.grant.access_token', 'FAILURE', 'key_used failure'],
    ['app.oauth2.as.authorize.scope_denied', 'SUCCESS', 'key_used denied'],
    ['app.oauth2.token.grant.vaulted_secret', 'SUCCESS', 'key_used success'],
    ['app.oauth2.as.token.detect_reuse', 'SUCCESS', 'key_used denied'],
    ['app.oauth2.token.revoke', 'SUCCESS', 'key_revoked success'],
    ['app.oauth2.as.token.revoke', 'SUCCESS', 'key_revoked success'],
    ['user.mfa.attempt_bypass', 'SUCCESS', 'idp_mfa_bypassed success'],
    ['user.session.end', 'SUCCESS', 'sign_out success'],
    // Unchanged.
    ['user.session.start', 'SUCCESS', 'sign_in success'],
    ['user.session.start', 'FAILURE', 'sign_in_failed failure'],
    ['policy.lifecycle.update', 'SUCCESS', 'iam_policy_changed success'],
    ['policy.rule.update', 'SUCCESS', 'iam_policy_changed success'],
    ['policy.rule.deactivate', 'SUCCESS', 'iam_policy_changed success'],
    ['application.policy.sign_on.update', 'SUCCESS', 'iam_policy_changed success'],
    ['application.policy.sign_on.rule.create', 'SUCCESS', 'iam_policy_changed success'],
    ['device.assurance.policy.update', 'SUCCESS', 'iam_policy_changed success'],
    ['user.mfa.factor.activate', 'SUCCESS', 'mfa_changed success'],
    ['user.mfa.factor.reset_all', 'SUCCESS', 'mfa_changed success'],
    ['user.mfa.factor.deactivate', 'SUCCESS', 'idp_mfa_bypassed success'],
    ['system.mfa.factor.deactivate', 'SUCCESS', 'idp_mfa_bypassed success'],
    ['user.account.privilege.grant', 'SUCCESS', 'role_change success'],
    ['group.privilege.revoke', 'SUCCESS', 'role_change success'],
    ['iam.role.update', 'SUCCESS', 'role_change success'],
    ['system.api_token.create', 'SUCCESS', 'key_created success'],
    ['system.api_token.revoke', 'SUCCESS', 'key_revoked success'],
    ['user.lifecycle.create', 'SUCCESS', 'provider_change success'],
  ])('files %s %s as %s', async (eventType, result, expected) => {
    expect([...(await stored([[eventType, result]])).values()]).toEqual([expected]);
  });

  // Five colleagues behind one office address, for example after an app starts to need a managed
  // device. Nobody entered a wrong password.
  it.each([
    ['user.session.start', 'FAILURE', 1],
    ['policy.evaluate_sign_on', 'DENY', 0],
    ['application.policy.sign_on.deny_access', 'FAILURE', 0],
    ['policy.auth_reevaluate.fail', 'FAILURE', 0],
  ])('five times %s %s opens %i password spray alerts', (eventType, result, alerts) =>
    withRuntimeTestDb(async (db) => {
      await ensureDetectionRows(db);
      await db`
        update detections set enabled = true, enabled_at = ${minute(-1_440)}
        where key = 'credential_stuffing_spray'`;
      const log = Array.from({ length: 5 }, (_, i) =>
        entry(`colleague-${i}`, minute(-20 + i), eventType, result)
      );
      await collectProviders(db, NOW, env, tenant(log).fetcher);
      const [stored] = await db`select count(*)::int as rows from events`;
      expect(stored).toEqual({ rows: 5 });
      const run = await evaluateNewEvents({ db, now: () => NOW });
      expect(run.alerts_opened).toBe(alerts);
    })
  );

  it('records no change for one ordinary sign-in to three apps', async () => {
    const app = [
      ['policy.evaluate_sign_on', 'ALLOW'],
      ['user.authentication.sso', 'SUCCESS'],
      ['app.oauth2.authorize.code', 'SUCCESS'],
      ['app.oauth2.token.grant.access_token', 'SUCCESS'],
      ['app.oauth2.token.grant.id_token', 'SUCCESS'],
    ] as const;
    const rows = await stored([
      ['system.push.send_factor_verify_push', 'SUCCESS'],
      ['user.authentication.auth_via_mfa', 'SUCCESS'],
      ['user.session.start', 'SUCCESS'],
      ...app,
      ...app,
      ...app,
      ['user.session.end', 'SUCCESS'],
    ]);
    expect(new Set(rows.values())).toEqual(
      new Set([
        'verification_requested success',
        'sign_in success',
        'session_refreshed success',
        'sign_out success',
        'not stored',
      ])
    );
  });
});
