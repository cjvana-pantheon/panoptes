import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { usageState, type UsageSignal } from '@panoptes/analytics';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { expect, it, vi } from 'vitest';
import { createApp, type RequestLogLine } from './app.js';
import { cookieName } from './session.js';
import type { UsageDestination } from './usage.js';

const origin = 'http://127.0.0.1:58080';
const path = origin + '/api/v1/usage';
const page = { event: 'security_page_viewed', screen: 'overview', layout: 'desktop' } as const;
const digest = (s: string) => createHash('sha256').update(s).digest('hex');
type Headers = Record<string, string>;

// Real application routes and isolated accounts. No listener, provider or network client.
async function desk(db: Sql) {
  const clock = { time: new Date() };
  const logs: RequestLogLine[] = [];
  const visitor = vi.fn((account: string) => digest('test/' + account));
  const deliver = vi.fn<UsageDestination['deliver']>().mockResolvedValue(undefined);
  const destination = { fingerprint: digest('test receiver'), visitor, deliver };
  function app(usage?: UsageDestination) {
    const router = createApp({
      db,
      usage,
      now: () => clock.time,
      log: (line) => logs.push(line),
      mcp: { publicUrl: new URL(origin), allowedOrigins: [], port: () => 58080 },
    });
    const get = (headers: Headers) => router.request(path, { headers });
    async function current(headers: Headers) {
      const res = await get(headers);
      expect(res.status).toBe(200);
      expect(res.headers.get('cache-control')).toBe('no-store');
      return usageState.parse(await res.json());
    }
    const post = (headers: Headers, body: unknown, suffix = '/event') =>
      router.request(path + suffix, {
        method: 'POST',
        headers: { origin, 'content-type': 'application/json', ...headers },
        body: typeof body === 'string' ? body : JSON.stringify(body),
      });
    const event = (headers: Headers, revision: string, signal: UsageSignal = page) =>
      post(headers, { revision, policy: 1, signal });
    return { get, current, post, event };
  }
  async function session(id: string) {
    const local = randomBytes(32).toString('base64url');
    await db`insert into sessions(account_id,token_hash,created_at,last_seen_at,expires_at)
      values(${id},${digest(local)},${clock.time},${clock.time},${new Date(clock.time.getTime() + 3600_000)})`;
    return { cookie: cookieName + '=' + local };
  }
  async function account(role: 'admin' | 'member' = 'member') {
    const id = randomUUID();
    await db`insert into accounts(id,email,display_name,role)
      values(${id},${id + '@example.test'},'Test operator',${role})`;
    return { id, headers: await session(id) };
  }
  const { id, headers } = await account();
  return {
    id,
    headers,
    account,
    session,
    clock,
    logs,
    visitor,
    deliver,
    destination,
    app,
    api: app(destination),
  };
}

it('has no personal preference endpoint and stays off without a valid configured receiver', () =>
  withRuntimeTestDb(async (db) => {
    const { app, headers, destination, visitor, deliver } = await desk(db);
    for (const setting of [undefined, { ...destination, fingerprint: 'unknown' }]) {
      const local = app(setting);
      const current = await local.current(headers);
      expect(current).toMatchObject({ available: false, policy: 1 });
      expect(current.revision).toMatch(/^[a-f0-9]{64}$/);
      expect((await local.event(headers, current.revision)).status).toBe(403);
      expect((await local.post(headers, { preference: 'allowed' }, '')).status).toBe(404);
    }
    expect(visitor).not.toHaveBeenCalled();
    expect(deliver).not.toHaveBeenCalled();
  }));

it('requires the active same-origin browser for discovery and every signal', () =>
  withRuntimeTestDb(async (db) => {
    const { api, headers, id, deliver, clock } = await desk(db);
    const { revision } = await api.current(headers);
    for (const [request, status] of [
      [{}, 401],
      [{ ...headers, authorization: 'unsupported' }, 400],
      [{ ...headers, origin: 'https://different.invalid' }, 403],
      [{ ...headers, 'sec-fetch-site': 'same-site' }, 403],
      [{ ...headers, 'sec-fetch-site': 'cross-site' }, 403],
    ] as const) {
      expect((await api.get(request)).status).toBe(status);
      expect((await api.event(request, revision)).status).toBe(status);
    }
    expect((await api.event({ ...headers, origin: '' }, revision)).status).toBe(403);
    expect((await api.event({ ...headers, 'content-type': 'text/plain' }, revision)).status).toBe(
      400
    );
    await db`update accounts set disabled_at=now() where id=${id}`;
    expect((await api.get(headers)).status).toBe(401);
    expect((await api.event(headers, revision)).status).toBe(401);
    await db`update accounts set disabled_at=null where id=${id}`;
    clock.time = new Date(clock.time.getTime() + 3600_000);
    expect((await api.event(headers, revision)).status).toBe(401);
    expect(deliver).not.toHaveBeenCalled();
  }));

it('honors both privacy signals for discovery and dispatch, including a change between requests', () =>
  withRuntimeTestDb(async (db) => {
    const { api, headers, visitor, deliver } = await desk(db);
    const active = await api.current({ ...headers, 'sec-fetch-site': 'same-origin', dnt: '0' });
    expect(active.available).toBe(true);
    for (const [name, value] of [
      ['sec-gpc', '1'],
      ['DNT', '1'],
      ['DNT', '0, 1'],
    ] as const) {
      const blocked = { ...headers, [name]: value };
      const inactive = await api.current(blocked);
      expect(inactive.available).toBe(false);
      expect((await api.event(blocked, active.revision)).status).toBe(403);
      expect((await api.event(headers, inactive.revision)).status).toBe(409);
    }
    expect(visitor).not.toHaveBeenCalled();
    expect(deliver).not.toHaveBeenCalled();
  }));

it('binds a revision to the exact destination, account and current browser session', () =>
  withRuntimeTestDb(async (db) => {
    const { api, app, id, session, headers, account, destination, deliver } = await desk(db);
    const other = await account('admin');
    const fresh = await session(id);
    const replaced = app({ ...destination, fingerprint: digest('second receiver') });
    const { revision } = await api.current(headers);
    expect((await api.current(headers)).revision).toBe(revision);
    for (const [client, request] of [
      [api, other.headers],
      [api, fresh],
      [replaced, headers],
    ] as const) {
      const current = await client.current(request);
      expect(current.revision).not.toBe(revision);
      expect((await client.event(request, revision)).status).toBe(409);
    }
    expect(deliver).not.toHaveBeenCalled();
    expect(
      (await api.event(other.headers, (await api.current(other.headers)).revision)).status
    ).toBe(204);
  }));

it('forwards only the opaque visitor and catalog signal, with no exposed user or request data', () =>
  withRuntimeTestDb(async (db) => {
    const { api, headers, id, destination, logs, deliver } = await desk(db);
    const state = await api.current(headers);
    expect(Object.keys(state).sort()).toEqual(['available', 'policy', 'revision']);
    const signals: UsageSignal[] = [
      page,
      { event: 'security_task_succeeded', task: 'preview_report', elapsed: 'under_250ms' },
      {
        event: 'security_task_failed',
        task: 'save_limits',
        elapsed: 'over_3s',
        reason: 'unavailable',
      },
    ];
    for (const signal of signals) {
      const response = await api.event(
        { ...headers, referer: 'https://example.invalid/path', 'user-agent': 'sample browser' },
        state.revision,
        signal
      );
      expect(response.status).toBe(204);
      expect(await response.text()).toBe('');
    }
    expect(deliver.mock.calls).toEqual(signals.map((signal) => [digest('test/' + id), signal]));
    const local = JSON.stringify({ state, logs });
    for (const privateValue of [
      id,
      headers.cookie,
      destination.fingerprint,
      digest('test/' + id),
      'overview',
      'sample browser',
      'example.invalid',
    ])
      expect(local.includes(privateValue)).toBe(false);
    expect(await db`select count(*)::int as n from audit_log`).toEqual([{ n: 0 }]);
  }));

it('refuses unregistered events, extra data, oversized JSON and incompatible policies', () =>
  withRuntimeTestDb(async (db) => {
    const { api, headers, deliver } = await desk(db);
    const { revision } = await api.current(headers);
    const base = { policy: 1, revision, signal: page };
    for (const body of [
      {},
      [],
      'not JSON',
      { ...base, policy: 2 },
      { ...base, actor: 'different' },
      { ...base, signal: { event: 'security_usage_allowed' } },
      { ...base, signal: { event: 'unknown' } },
      { ...base, signal: { ...page, screen: 'overview/123' } },
      { ...base, signal: { ...page, properties: { name: 'private example' } } },
      JSON.stringify(base).padEnd(1025, ' '),
    ])
      expect((await api.post(headers, body)).status).toBe(400);
    expect(deliver).not.toHaveBeenCalled();
    expect((await api.post(headers, JSON.stringify(base).padEnd(1024, ' '))).status).toBe(204);
  }));

it('rechecks revocation after reading the request and before starting any delivery', () =>
  withRuntimeTestDb(async (db) => {
    const { api, headers, id, deliver, visitor } = await desk(db);
    const { revision } = await api.current(headers);
    const queued = await db.begin(async (tx) => {
      await tx`update accounts set disabled_at=now() where id=${id}`;
      const request = api.event(headers, revision);
      await expect
        .poll(
          async () => {
            const [row] = await db<{ waiting: boolean }[]>`select exists (
          select 1 from pg_stat_activity where datname=current_database() and usename=current_user
          and wait_event_type='Lock') as waiting`;
            return row?.waiting;
          },
          { timeout: 1500 }
        )
        .toBe(true);
      return { request };
    });
    expect((await queued.request).status).toBe(401);
    expect(visitor).not.toHaveBeenCalled();
    expect(deliver).not.toHaveBeenCalled();
  }));

it('drops delivery errors without retrying or waiting for the receiver while holding a lock', () =>
  withRuntimeTestDb(async (db) => {
    const { api, app, id, headers, deliver, destination, logs } = await desk(db);
    const { revision } = await api.current(headers);
    const invalid = app({ ...destination, visitor: () => id });
    expect((await invalid.event(headers, revision)).status).toBe(403);
    const deferred = Promise.withResolvers<void>();
    const error = new Error('withheld optional failure');
    const failedVisitor = app({
      ...destination,
      visitor: () => {
        throw error;
      },
    });
    expect((await failedVisitor.event(headers, revision)).status).toBe(204);
    expect(deliver).not.toHaveBeenCalled();
    deliver
      .mockRejectedValueOnce(error)
      .mockImplementationOnce(() => {
        throw error;
      })
      .mockReturnValueOnce(deferred.promise);
    try {
      for (let i = 0; i < 3; i++) expect((await api.event(headers, revision)).status).toBe(204);
      await db.begin(async (tx) => {
        await tx`select id from accounts where id=${id} for update nowait`;
        await tx`delete from sessions where account_id=${id}`;
      });
      expect((await api.event(headers, revision)).status).toBe(401);
    } finally {
      deferred.resolve();
    }
    expect(deliver).toHaveBeenCalledTimes(3);
    expect(JSON.stringify(logs)).not.toContain(error.message);
  }));

it('keeps the rolling request budget per visitor across sessions', () =>
  withRuntimeTestDb(async (db) => {
    const { api, id, headers, session, account, clock, deliver } = await desk(db);
    const { revision } = await api.current(headers);
    for (let i = 0; i < 30; i++) expect((await api.event(headers, revision)).status).toBe(204);
    const second = await session(id);
    expect((await api.event(second, (await api.current(second)).revision)).status).toBe(429);
    const other = await account();
    expect(
      (await api.event(other.headers, (await api.current(other.headers)).revision)).status
    ).toBe(204);
    clock.time = new Date(clock.time.getTime() + 60_000);
    expect((await api.event(headers, revision)).status).toBe(204);
    expect(deliver).toHaveBeenCalledTimes(32);
  }));

it('accepts HTTPS origins for configured PANOPTES_ALLOWED_HOSTS and rejects cross-host mismatches on usage events', () =>
  withRuntimeTestDb(async (db) => {
    const { headers, destination, deliver, clock } = await desk(db);
    const router = createApp({
      db,
      usage: destination,
      now: () => clock.time,
      log: () => {},
      mcp: {
        publicUrl: new URL(origin),
        allowedOrigins: [],
        port: () => 58080,
      },
      allowedHosts: ['desk.northwind.example'],
    });
    const secondaryPath = 'https://desk.northwind.example/api/v1/usage';
    const stateRes = await router.request(secondaryPath, {
      headers: { ...headers, host: 'desk.northwind.example' },
    });
    expect(stateRes.status).toBe(200);
    const { revision } = usageState.parse(await stateRes.json());

    // Matching HTTPS allowedHost origin succeeds.
    const ok = await router.request(secondaryPath + '/event', {
      method: 'POST',
      headers: {
        ...headers,
        host: 'desk.northwind.example',
        origin: 'https://desk.northwind.example',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ revision, policy: 1, signal: page }),
    });
    expect(ok.status).toBe(204);
    expect(deliver).toHaveBeenCalledTimes(1);

    // Cross-host origin mismatch (loopback Origin against allowedHost Host) is refused with 403.
    const crossHost = await router.request(secondaryPath + '/event', {
      method: 'POST',
      headers: {
        ...headers,
        host: 'desk.northwind.example',
        origin,
        'content-type': 'application/json',
      },
      body: JSON.stringify({ revision, policy: 1, signal: page }),
    });
    expect(crossHost.status).toBe(403);
    expect(deliver).toHaveBeenCalledTimes(1);
  }));
