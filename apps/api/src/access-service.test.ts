import { createServer } from 'node:net';
import { once } from 'node:events';
import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb } from '@panoptes/db';
import { mintToken } from '@panoptes/capabilities';
import { expect, it } from 'vitest';
import { createApp, type RequestLogLine } from './app.js';
import { readConfig, startServer } from './server.js';
import type { AccessIdentity, AccessRefusal, CloudflareAccess } from './cloudflare-access.js';

const site = 'https://desk.example.test';
const fixed = new Date('2026-11-05T12:00:00Z');
const headers = {
  origin: site,
  'content-type': 'application/json',
  'cf-access-jwt-assertion': 'first',
};
const login = '/api/v1/session/access';
const session = '/api/v1/session';
const ops = '/api/v1/capabilities';
function identity(name: string): AccessIdentity {
  return {
    subject: 'subject-' + name,
    email: name + '@example.test',
    issuedAt: new Date(fixed.getTime() - 5_000),
    expiresAt: new Date(fixed.getTime() + 3_600_000),
  };
}
const cloudflare: CloudflareAccess = {
  verify(assertion) {
    return Promise.resolve(
      assertion && ['first', 'second', 'unassigned'].includes(assertion)
        ? identity(assertion)
        : null
    );
  },
};

it('requires a single, explicit public origin and a distinct optional private port', () => {
  const local = { PANOPTES_APP_DATABASE_URL: 'fixture' };
  const env = {
    ...local,
    PANOPTES_ACCESS_ISSUER: 'https://work.cloudflareaccess.com',
    PANOPTES_ACCESS_AUDIENCE: '0'.repeat(64),
    PANOPTES_ACCESS_EMAILS: 'first@example.test,second@example.test',
    PANOPTES_PUBLIC_URL: site,
    PANOPTES_ACCESS_CLIENT_PORT: '58081',
  };
  expect(readConfig(env)).toMatchObject({ publicUrl: site, clientPort: 58081 });
  expect(() => readConfig({ ...env, PANOPTES_PORT: '80' })).toThrow();
  expect(() => readConfig({ ...local, PANOPTES_ACCESS_CLIENT_PORT: '58081' })).toThrow();
  for (const invalid of ['0', '80', '65536', '58080', '0584', '-10', '123.4'])
    expect(() => readConfig({ ...env, PANOPTES_ACCESS_CLIENT_PORT: invalid })).toThrow();
  expect(() =>
    readConfig({ ...env, PANOPTES_ALLOWED_ORIGINS: 'https://second.example.test' })
  ).toThrow();
  expect(readConfig({ ...env, PANOPTES_PUBLIC_URL: site + '/' })).toMatchObject({
    publicUrl: site,
    clientPort: 58081,
  });
  expect(() => readConfig({ ...env, PANOPTES_PUBLIC_URL: site + '/subpath' })).toThrow();
  expect(() => readConfig({ ...env, PANOPTES_ACCESS_ISSUER: '' })).toThrow();
});

it('offers a generic recovery document for browser denials and keeps service errors as JSON', () =>
  withRuntimeTestDb(async (db) => {
    const app = createApp({
      db,
      now: () => fixed,
      cloudflare,
      log: () => {},
      mcp: { publicUrl: new URL(site), allowedOrigins: [], port: () => 58080 },
    });
    const visit = (path: string, accept = 'text/html,application/xhtml+xml') =>
      app.request(site + path, { headers: { accept } });
    const initial = await visit('/people?detail=unavailable');
    expect(initial.status).toBe(401);
    expect(initial.headers.get('content-type')).toMatch(/^text\/html/);
    expect(initial.headers.get('cache-control')).toBe('no-store');
    expect(initial.headers.get('content-security-policy')).toContain("default-src 'none'");
    const html = await initial.text();
    expect(html).toContain('Retry');
    expect(html).toContain('/cdn-cgi/access/logout');
    expect(html).not.toMatch(/<script|detail=|example\.test|people|src=/);
    for (const path of [session, '/api', '/assets/site.js']) {
      const denied = await visit(path);
      expect(denied.status).toBe(401);
      expect(denied.headers.get('content-type')).toMatch(/^application\/json/);
    }
    expect((await visit('/', '*/*')).headers.get('content-type')).toMatch(/^application\/json/);
    for (let index = 5; index < 10; index++) await visit('/');
    const limited = await visit('/');
    expect(limited.status).toBe(429);
    expect(await limited.text()).toContain('Wait a minute');
    expect((await db`select id from audit_log where capability='auth.rate_limited'`).length).toBe(
      1
    );
  }));

it('fails closed without ending a session or recording a bad sign-in when verification is temporarily unavailable', () =>
  withRuntimeTestDb(async (db) => {
    const { AccessKeysUnavailable } = await import('./cloudflare-access.js');
    let outage = false;
    const app = createApp({
      db,
      now: () => fixed,
      log: () => {},
      cloudflare: {
        async verify(value, time) {
          if (outage) throw new AccessKeysUnavailable();
          return cloudflare.verify(value, time);
        },
      },
      mcp: { publicUrl: new URL(site), allowedOrigins: [], port: () => 58080 },
    });
    await db`insert into accounts(role,email,display_name) values('admin','first@example.test','First')`;
    const opened = await app.request(site + login, { method: 'POST', headers, body: '{}' });
    const browser = { ...headers, cookie: opened.headers.get('set-cookie')!.split(';')[0]! };
    outage = true;
    const retry = await app.request(site + session, { headers: browser });
    expect(retry.status).toBe(503);
    expect(retry.headers.has('set-cookie')).toBe(false);
    expect(await retry.json()).toMatchObject({ error: { code: 'internal' } });
    const doc = await app.request(site + '/cases', {
      headers: { ...browser, accept: 'text/html' },
    });
    expect(doc.status).toBe(503);
    expect(await doc.text()).toContain('Unable to verify access');
    expect(await db`select 1 from audit_log where capability='auth.failed'`).toHaveLength(0);
    outage = false;
    expect((await app.request(site + session, { headers: browser })).status).toBe(200);
    expect(await db`select 1 from sessions`).toHaveLength(1);
  }));

it('exchanges only the verified Access identity and binds every session read and write to it', () =>
  withRuntimeTestDb(async (db) => {
    const logs: RequestLogLine[] = [];
    const app = createApp({
      db,
      now: () => fixed,
      cloudflare,
      log: (r) => logs.push(r),
      mcp: { publicUrl: new URL(site), allowedOrigins: [], port: () => 58080 },
    });
    const id = randomUUID();
    await db`insert into accounts(id,role,email,display_name) values
      (${id},'admin','first@example.test','First'),(gen_random_uuid(),'admin','second@example.test','Second')`;
    const req = (path: string, h: Record<string, string>, method = 'GET', json?: unknown) =>
      app.request(site + path, {
        method,
        headers: h,
        ...(json !== undefined ? { body: JSON.stringify(json) } : {}),
      });
    expect((await req('/', {})).status).toBe(401);
    expect((await req('/healthz', headers)).status).toBe(403);
    expect(
      (await req(login, { ...headers, origin: 'http://desk.example.test' }, 'POST', {})).status
    ).toBe(403);
    expect((await req(login, headers, 'POST', { email: 'first@example.test' })).status).toBe(400);
    expect(
      (await req(login, { ...headers, 'cf-access-jwt-assertion': 'unassigned' }, 'POST', {})).status
    ).toBe(403);
    expect((await req(session, headers, 'POST', { signin_token: 'unused-value' })).status).toBe(
      403
    );
    expect(
      await db`select actor_kind, args->>'credential' as kind from audit_log
      where capability='auth.failed' and args->>'credential'='signin_link'`
    ).toEqual([{ actor_kind: 'system', kind: 'signin_link' }]);
    const opened = await req(login, headers, 'POST', {});
    expect(opened.status).toBe(200);
    expect(await opened.json()).toMatchObject({ account: { id, role: 'admin' } });
    const issued = opened.headers.get('set-cookie') ?? '';
    for (const value of ['HttpOnly', 'Secure', 'SameSite=Strict', 'Max-Age=3600'])
      expect(issued.includes(value)).toBe(true);
    const cookie = issued.split(';')[0]!;
    const browser = { ...headers, cookie };
    expect((await req(session, browser)).status).toBe(200);
    expect((await req(session, { cookie })).status).toBe(401);
    const stale = await req(session, { ...browser, 'cf-access-jwt-assertion': 'second' });
    expect(stale.status).toBe(401);
    // A later arrival of a refused read must never clear a newer login in another tab.
    expect(stale.headers.has('set-cookie')).toBe(false);
    expect((await req(login, browser, 'POST', {})).status).toBe(200);
    const catalogue = await req(ops, browser);
    expect(catalogue.status).toBe(200);
    expect(await catalogue.text()).not.toContain('accounts.create_signin_link');
    expect(
      (
        await req(ops + '/accounts.create_signin_link', browser, 'POST', {
          account_id: id,
          notes: 'unused-value',
        })
      ).status
    ).toBe(403);
    expect(
      await db`select actor_kind, actor_id, outcome, error_code, args from audit_log
      where capability='accounts.create_signin_link'`
    ).toEqual([
      { actor_kind: 'account', actor_id: id, outcome: 'denied', error_code: 'forbidden', args: {} },
    ]);
    expect((await req(ops + '/people.list', browser, 'POST', {})).status).toBe(200);
    expect(
      (
        await req(
          ops + '/people.list',
          { ...browser, origin: 'https://other.example.test' },
          'POST',
          {}
        )
      ).status
    ).toBe(403);
    expect((await req(session, browser, 'DELETE')).status).toBe(200);
    expect((await req(session, browser)).status).toBe(401);
    expect((await db`select id from sessions`).length).toBe(0);
    expect((await db`select id from accounts`).length).toBe(2);
    expect((await db`select id from signin_links`).length).toBe(0);
    expect((await db`select id from audit_log where capability='auth.signin'`).length).toBe(1);
    expect((await db`select id from audit_log where capability='auth.signout'`).length).toBe(1);
    expect(
      (await db`select id from audit_log where capability='auth.failed'`).length
    ).toBeGreaterThan(0);
    const output = JSON.stringify([
      logs,
      await db`select args from audit_log where capability like 'auth.%'`,
    ]);
    for (const value of [
      'unused-value',
      cookie,
      'first@example.test',
      'subject-first',
      'cf-access-jwt-assertion',
    ])
      expect(output.includes(value)).toBe(false);
  }));

it('serves only the private service grant on the second listener and shuts both down', () =>
  withRuntimeTestDb(async (db) => {
    const reservation = createServer().listen(0, '127.0.0.1');
    await once(reservation, 'listening');
    const bound = reservation.address();
    if (!bound || typeof bound === 'string') throw new Error('No private test port');
    const options = {
      db,
      cloudflare,
      publicUrl: site,
      hostname: '127.0.0.1',
      port: 0,
      clientPort: bound.port,
      log: () => {},
    };
    try {
      await expect(startServer(options)).rejects.toMatchObject({ code: 'EADDRINUSE' });
    } finally {
      reservation.close();
      await once(reservation, 'close');
    }
    const grant = mintToken();
    const id = randomUUID();
    await db`insert into accounts(id,role,email,display_name) values
      (${id},'admin','first@example.test','First')`;
    await db`insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at) values
      (${id},'Read on this computer',${grant.hash},${grant.prefix},array['read'],now()+interval '1 hour')`;
    const authorization = 'Bearer ' + grant.token;
    const browser = await startServer(options);
    const local = 'http://127.0.0.1:' + bound.port;
    const publicListener = 'http://127.0.0.1:' + browser.port;
    const read = (url: string, h: Record<string, string> = {}) =>
      fetch(url, {
        headers: { ...h, connection: 'close' },
        redirect: 'error',
        signal: AbortSignal.timeout(5000),
      });
    try {
      const browserHealth = await read(publicListener + '/healthz');
      expect(browserHealth.status).toBe(200);
      expect(await browserHealth.json()).not.toHaveProperty('client_for');
      expect((await read(publicListener + ops, { authorization })).status).toBe(403);
      const privateHealth = await read(local + '/healthz');
      expect(privateHealth.status).toBe(200);
      expect(await privateHealth.json()).toMatchObject({ ok: true, client_for: site });
      expect((await read(local + ops)).status).toBe(403);
      expect((await read(local + ops, { authorization })).status).toBe(200);
      expect((await read(local + ops, { authorization, cookie: 'other=1' })).status).toBe(403);
      expect((await read(local + ops, { authorization, ...headers })).status).toBe(403);
      for (const path of ['/', '/signin', login, session, '/api/v1/site-config', '/api/v1/chatgpt'])
        expect((await read(local + path, { authorization })).status).toBe(403);
      await db`update api_tokens set revoked_at=now() where owner_account_id=${id}`;
      expect((await read(local + ops, { authorization })).status).toBe(401);
    } finally {
      await browser.stop(500);
    }
    await expect(read(local + '/healthz')).rejects.toThrow();
    await expect(read(publicListener + '/healthz')).rejects.toThrow();
  }));

it('records why an assertion was refused for operators and never returns it', () =>
  withRuntimeTestDb(async (db) => {
    const logs: RequestLogLine[] = [];
    const injected = 'private-detail@example.test';
    const reasons: Record<string, string> = { audience: 'claim_aud_check_failed', injected };
    const mcp = { publicUrl: new URL(site), allowedOrigins: [], port: () => 58080 };
    const app = createApp({
      db,
      now: () => fixed,
      log: (line) => logs.push(line),
      cloudflare: {
        verify: cloudflare.verify,
        decide(assertion) {
          if (assertion === 'first') return Promise.resolve({ identity: identity('first') });
          if (assertion === 'ended')
            return Promise.resolve({ identity: { ...identity('first'), expiresAt: fixed } });
          const refused = assertion ? (reasons[assertion] ?? 'other') : 'missing';
          return Promise.resolve({ refused: refused as AccessRefusal });
        },
      },
      mcp,
    });
    await db`insert into accounts(role,email,display_name) values('admin','first@example.test','First')`;
    const visit = (assertion?: string, path = session, extra: Record<string, string> = {}) =>
      app.request(site + path, {
        headers: {
          ...(assertion !== undefined && { 'cf-access-jwt-assertion': assertion }),
          ...extra,
        },
      });
    const failures = async () =>
      (await db`select args from audit_log where capability='auth.failed' order by id`).map(
        (row) => row.args as unknown
      );
    const address = expect.stringMatching(/^[a-f0-9]{24}$/) as unknown;

    const refused = await visit('audience');
    expect(refused.status).toBe(401);
    const body = await refused.text();
    expect(JSON.parse(body)).toMatchObject({ error: { code: 'unauthenticated' } });
    expect(body + JSON.stringify([...refused.headers])).not.toMatch(/claim_aud|reason/);
    expect(logs.at(-1)).toMatchObject({
      surface: 'api',
      status: 401,
      reason: 'claim_aud_check_failed',
    });
    expect((await failures()).at(-1)).toEqual({
      credential: 'session',
      address,
      reason: 'claim_aud_check_failed',
    });

    const page = await visit('audience', '/cases', { accept: 'text/html' });
    expect(page.status).toBe(401);
    expect(page.headers.get('content-type')).toMatch(/^text\/html/);
    expect((await page.text()) + JSON.stringify([...page.headers])).not.toMatch(/claim_aud/);
    expect(logs.at(-1)).toMatchObject({ surface: 'site', reason: 'claim_aud_check_failed' });

    const absent = await visit();
    expect(await absent.text()).toBe(body);
    expect(logs.at(-1)).toMatchObject({ status: 401, reason: 'missing' });
    expect((await failures()).at(-1)).toMatchObject({ reason: 'missing' });

    expect((await visit('injected')).status).toBe(401);
    expect(logs.at(-1)).toMatchObject({ status: 401, reason: 'other' });
    expect((await failures()).at(-1)).toMatchObject({ reason: 'other' });

    expect((await visit('ended')).status).toBe(401);
    expect(logs.at(-1)).toMatchObject({ status: 401, reason: 'expired' });
    expect((await failures()).at(-1)).toMatchObject({ reason: 'expired' });
    expect(await failures()).toHaveLength(5);

    // An accepted assertion leaves no reason, whatever happens to the desk session afterwards.
    expect((await visit('first')).status).toBe(401);
    expect(logs.at(-1)).toEqual({
      at: fixed.toISOString(),
      surface: 'api',
      status: 401,
      duration_ms: expect.any(Number) as unknown,
    });
    expect(await failures()).toHaveLength(5);
    const opened = await app.request(site + login, { method: 'POST', headers, body: '{}' });
    expect(opened.status).toBe(200);
    expect(logs.at(-1)).not.toHaveProperty('reason');
    const cookie = opened.headers.get('set-cookie')!.split(';')[0]!;
    await db`delete from sessions`;
    expect((await visit('first', session, { cookie })).status).toBe(401);
    expect(logs.at(-1)).not.toHaveProperty('reason');
    expect((await failures()).at(-1)).toEqual({ credential: 'session', address });

    // The limiter still answers after ten refusals. The log keeps the reason; no row is added.
    for (let count = 6; count < 10; count++) expect((await visit('audience')).status).toBe(401);
    const limited = await visit('audience');
    expect(limited.status).toBe(429);
    expect((await limited.text()) + JSON.stringify([...limited.headers])).not.toMatch(/claim_aud/);
    expect(logs.at(-1)).toMatchObject({ status: 429, reason: 'claim_aud_check_failed' });
    expect(await failures()).toHaveLength(10);

    // A stand-in that gives no reason is recorded as "other".
    const plain: RequestLogLine[] = [];
    const simple = createApp({ db, now: () => fixed, cloudflare, log: (l) => plain.push(l), mcp });
    const unknown = await simple.request(site + session, {
      headers: { 'cf-access-jwt-assertion': 'unrecognized' },
    });
    expect(unknown.status).toBe(401);
    expect(plain.at(-1)).toMatchObject({ status: 401, reason: 'other' });
    expect((await failures()).at(-1)).toEqual({ credential: 'session', address, reason: 'other' });

    const output = JSON.stringify([logs, plain, await failures()]);
    for (const value of [injected, 'first@example.test', 'subject-first', 'unrecognized', cookie])
      expect(output.includes(value)).toBe(false);
  }));

it('rejects already rate-limited peers before running JWT verification, token lookup or sign-in', () =>
  withRuntimeTestDb(async (db) => {
    const id = randomUUID();
    await db`insert into accounts(id,email,role,display_name) values(${id},'first@example.test','admin','First')`;
    const token = mintToken();
    await db`
      insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
      values (${id}, 'Valid', ${token.hash}, ${token.prefix}, array['read'],
              ${new Date(fixed.getTime() + 60_000)})`;

    let verifyCalls = 0;
    const countedCloudflare: CloudflareAccess = {
      verify(assertion, now) {
        verifyCalls++;
        return cloudflare.verify(assertion, now);
      },
      decide(assertion) {
        verifyCalls++;
        return Promise.resolve(
          assertion === 'first' ? { identity: identity('first') } : { refused: 'signature' }
        );
      },
    };
    const mcp = { publicUrl: new URL(site), allowedOrigins: [], port: () => 58080 };
    const app = createApp({
      db,
      now: () => fixed,
      cloudflare: countedCloudflare,
      log: () => {},
      mcp,
    });

    // Trip the limiter on bad assertions (10 x 401 + 11th -> 429).
    for (let i = 0; i < 10; i++) {
      const res = await app.request(site + session, {
        headers: { 'cf-access-jwt-assertion': 'bad' },
      });
      expect(res.status).toBe(401);
    }
    const eleventh = await app.request(site + session, {
      headers: { 'cf-access-jwt-assertion': 'bad' },
    });
    expect(eleventh.status).toBe(429);
    const callsBeforePrecheck = verifyCalls;

    // 12th+ requests must fail 429 BEFORE verifying JWTs or accepting valid credentials.
    const blockedAccess = await app.request(site + login, {
      method: 'POST',
      headers,
      body: '{}',
    });
    expect(blockedAccess.status).toBe(429);
    expect(verifyCalls).toBe(callsBeforePrecheck);

    const blockedSession = await app.request(site + session, {
      headers: { 'cf-access-jwt-assertion': 'first' },
    });
    expect(blockedSession.status).toBe(429);
    expect(verifyCalls).toBe(callsBeforePrecheck);

    // Same pre-check protects bearer-token capabilities on a standalone (non-Access) app.
    const direct = createApp({ db, now: () => fixed, log: () => {}, mcp });
    for (let i = 0; i < 10; i++) {
      const res = await direct.request(site + ops, {
        headers: { authorization: 'Bearer evst_invalid_token_value' },
      });
      expect(res.status).toBe(401);
    }
    expect(
      (
        await direct.request(site + ops, {
          headers: { authorization: 'Bearer evst_invalid_token_value' },
        })
      ).status
    ).toBe(429);
    // Even presenting a valid bearer token or attempting sign-in is rejected immediately with 429.
    expect(
      (
        await direct.request(site + ops, {
          headers: { authorization: 'Bearer ' + token.token },
        })
      ).status
    ).toBe(429);
    expect(
      (
        await direct.request(site + session, {
          method: 'POST',
          headers: { origin: site, 'content-type': 'application/json' },
          body: JSON.stringify({ signin_token: 'pansl_anything' }),
        })
      ).status
    ).toBe(429);
  }));

it('tells a limited peer how much of the fixed window is left', () =>
  withRuntimeTestDb(async (db) => {
    const id = randomUUID();
    await db`insert into accounts(id,email,role,display_name) values(${id},'first@example.test','admin','First')`;
    const token = mintToken();
    await db`
      insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
      values (${id}, 'Valid', ${token.hash}, ${token.prefix}, array['read'],
              ${new Date(fixed.getTime() + 3_600_000)})`;
    const clock = { now: fixed };
    const options = {
      db,
      now: () => clock.now,
      log: () => {},
      mcp: { publicUrl: new URL(site), allowedOrigins: [], port: () => 58080 },
    };
    const after = (ms: number) => {
      clock.now = new Date(fixed.getTime() + ms);
    };
    const wait = (response: Response) => [response.status, response.headers.get('retry-after')];

    const app = createApp(options);
    const list = (value: string) =>
      app.request(site + ops, { headers: { authorization: 'Bearer ' + value } });
    for (let i = 0; i < 10; i++) expect(wait(await list('unknown'))).toEqual([401, null]);
    expect(wait(await list('unknown'))).toEqual([429, '60']);
    after(45_000);
    expect(wait(await list(token.token))).toEqual([429, '15']);
    after(59_500);
    expect(wait(await list(token.token))).toEqual([429, '1']);
    after(60_000);
    expect(wait(await list(token.token))).toEqual([200, null]);

    // The passkey challenge limiter counts requests in the same kind of window.
    const challenge = () =>
      app.request(site + '/api/v1/auth/passkey/login/options', {
        method: 'POST',
        headers: { origin: site, 'content-type': 'application/json' },
        body: '{}',
      });
    for (let i = 0; i < 20; i++) expect(wait(await challenge())).toEqual([200, null]);
    after(90_000);
    expect(wait(await challenge())).toEqual([429, '30']);

    // The gateway page is an HTML document with the same header.
    after(0);
    const shared = createApp({ ...options, cloudflare });
    const visit = () => shared.request(site + '/cases', { headers: { accept: 'text/html' } });
    for (let i = 0; i < 10; i++) expect(wait(await visit())).toEqual([401, null]);
    after(20_000);
    const page = await visit();
    expect(page.headers.get('content-type')).toMatch(/^text\/html/);
    expect(wait(page)).toEqual([429, '40']);
  }));
