import { createHash, randomBytes } from 'node:crypto';
import { usageState } from '@panoptes/analytics';
import { posthogUsage } from '@panoptes/analytics/posthog';
import { registry } from '@panoptes/capabilities';
import { issueAdminSigninLink } from '@panoptes/capabilities/bootstrap';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { expect, it, vi } from 'vitest';
import { z } from 'zod';
import { createApp, type AppDeps } from './app.js';

const origin = 'http://127.0.0.1:58080';
const json = { origin, 'content-type': 'application/json' };
const discovery = '/api/v1/capabilities';
const browser = '/api/v1/usage';
const capture = z.object({
  distinct_id: z.string(),
  event: z.string(),
  properties: z.record(z.string(), z.unknown()),
});

function desk(db: Sql, usage?: AppDeps['usage']) {
  const statuses: number[] = [];
  const router = createApp({
    db,
    usage,
    mcp: { publicUrl: new URL(origin), port: () => 58080, allowedOrigins: [] },
    log: ({ status }) => {
      statuses.push(status);
    },
  });
  const get = (path: string, headers: Record<string, string> = {}) =>
    router.request(origin + path, { headers });
  const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
    router.request(origin + path, {
      method: 'POST',
      headers: { ...json, ...headers },
      body: JSON.stringify(body),
    });
  return { get, post, router, statuses };
}

function receiver() {
  const request = vi.fn<typeof fetch>().mockResolvedValue(new Response(null, { status: 204 }));
  const key = 'phc_' + randomBytes(24).toString('hex');
  const usage = posthogUsage(
    {
      PANOPTES_USAGE_ENABLED: 'true',
      PANOPTES_POSTHOG_HOST: 'https://us.i.posthog.com',
      PANOPTES_POSTHOG_KEY: key,
      PANOPTES_POSTHOG_FINGERPRINT: createHash('sha256').update(key).digest('hex'),
      PANOPTES_USAGE_SECRET: randomBytes(32).toString('hex'),
    },
    { request, operations: registry.map((entry) => entry.name) }
  );
  if (!usage) throw new Error('Missing fixture destination.');
  const payloads = () =>
    request.mock.calls.flatMap(([url, init]) => {
      const body: unknown = JSON.parse(z.string().parse(init?.body));
      if (url === 'https://us.i.posthog.com/i/v0/e/') return [capture.parse(body)];
      expect(url).toBe('https://us.i.posthog.com/batch/');
      const { batch } = z
        .strictObject({
          api_key: z.literal(key),
          batch: z.array(capture.strict()).min(2).max(32),
        })
        .parse(body);
      expect(batch.every((row) => row.event === 'security_http_request')).toBe(true);
      return batch;
    });
  return { request, usage, payloads };
}

const blocked: typeof fetch = (_, init) =>
  new Promise((_, reject) =>
    init?.signal?.addEventListener('abort', () => reject(new Error('closed')), { once: true })
  );

it('reports a browser event and service observations separately without forwarding request data', () =>
  withRuntimeTestDb(async (db) => {
    const { request, usage, payloads } = receiver();
    const { get, post } = desk(db, usage);
    const email = 'operator@example.test';
    const identity = await issueAdminSigninLink(db, () => new Date(), {
      email,
      display_name: 'Desk fixture',
    });
    const login = await post('/api/v1/session', { signin_token: identity.signin_token });
    expect(login.status).toBe(200);
    const cookie = login.headers.get('set-cookie')?.split(';')[0];
    if (!cookie) throw new Error('No fixture session.');
    const headers = { cookie };
    const current = usageState.parse(await (await get(browser, headers)).json());
    expect(current.available).toBe(true);
    expect((await get('/api/v1/session', headers)).status).toBe(200);
    expect((await get('/api/v1/site-config', headers)).status).toBe(200);
    expect((await get('/healthz')).status).toBe(200);
    await get('/private-filename?context=hidden', headers);
    await get('/api/v1/plan/status', headers);
    for (const veto of ['dnt', 'sec-gpc']) {
      const skip = { ...headers, [veto]: '0, 1' };
      expect((await get(discovery, skip)).status).toBe(200);
      expect((await post(discovery + '/response.catalog', {}, skip)).status).toBe(200);
    }
    expect(request).not.toHaveBeenCalled();
    const signal = { event: 'security_page_viewed', screen: 'response', layout: 'desktop' };
    const envelope = { revision: current.revision, policy: 1, signal };
    // A waiting API delivery must leave room for an immediate browser signal.
    request.mockImplementationOnce(blocked);
    expect((await get(discovery, headers)).status).toBe(200);
    expect(request).toHaveBeenCalledTimes(1);
    expect((await post(browser + '/event', envelope, headers)).status).toBe(204);
    expect(request).toHaveBeenCalledTimes(2);
    expect(
      (await post(discovery + '/response.catalog?name=private-marker', {}, headers)).status
    ).toBe(200);
    expect(
      (await post(discovery + '/private-marker', { key: 'private-value' }, headers)).status
    ).toBe(404);
    expect((await post('/mcp', { method: 'private-method' })).status).toBe(401);
    expect((await post('/v1/logs', { message: 'private-output' })).status).toBe(401);
    await vi.waitFor(() => expect(payloads()).toHaveLength(6));
    const [first, view, ...remaining] = payloads();
    const service = [first!, ...remaining];
    expect(view).toMatchObject({
      distinct_id: usage.visitor(identity.account_id),
      event: signal.event,
      properties: { screen: signal.screen, layout: signal.layout },
    });
    expect(new Set(service.map((event) => event.distinct_id)).size).toBe(1);
    expect(service[0]?.distinct_id).not.toBe(view?.distinct_id);
    expect(
      service.map((event) => [
        event.event,
        event.properties.surface,
        event.properties.operation,
        event.properties.status_class,
      ])
    ).toEqual([
      ['security_http_request', 'capabilities', 'capabilities.list', '2xx'],
      ['security_http_request', 'capabilities', 'response.catalog', '2xx'],
      ['security_http_request', 'capabilities', 'unknown', '4xx'],
      ['security_http_request', 'mcp', 'mcp.request', '4xx'],
      ['security_http_request', 'logs', 'logs.ingest', '4xx'],
    ]);
    const wire = JSON.stringify(request.mock.calls.map(([, init]) => init?.body));
    for (const value of [
      identity.account_id,
      email,
      identity.signin_token,
      cookie,
      current.revision,
      origin,
      'Desk fixture',
      'private-',
    ]) {
      expect(wire.includes(value)).toBe(false);
    }
    usage.close();
  }));

it('does not wait for a blocked receiver or change API errors when reporting fails', () =>
  withRuntimeTestDb(async (db) => {
    const { usage, request } = receiver();
    let pending = false;
    request.mockImplementationOnce(
      (_, init) =>
        new Promise((_, reject) => {
          pending = true;
          init?.signal?.addEventListener(
            'abort',
            () => {
              pending = false;
              reject(new Error('stopped'));
            },
            { once: true }
          );
        })
    );
    const result = await desk(db, usage).get(discovery);
    expect(result.status).toBe(401);
    expect(pending).toBe(true);
    usage.close();
    expect(pending).toBe(false);
    const broken = desk(db, {
      ...usage,
      http() {
        throw new Error('offline');
      },
    });
    const disabled = desk(db);
    expect(await (await broken.get(discovery)).json()).toEqual(
      await (await disabled.get(discovery)).json()
    );
    expect(request).toHaveBeenCalledTimes(1);
  }));

it('separates an abandoned transaction from rejected requests without changing responses or audits', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { usage, payloads } = receiver();
    const { post, router, statuses } = desk(db, usage);
    const identity = await issueAdminSigninLink(db, () => new Date(), {
      email: 'reader@example.test',
      display_name: 'Desk reader',
    });
    const login = await post('/api/v1/session', { signin_token: identity.signin_token });
    const cookie = login.headers.get('set-cookie')?.split(';')[0];
    if (!cookie) throw new Error('No fixture session.');
    const path = discovery + '/overview.get';
    function interrupted(app: typeof router, headers: Record<string, string>, body: unknown = {}) {
      return app.request(origin + path, {
        method: 'POST',
        headers: { ...json, ...headers },
        body: JSON.stringify(body),
        signal: AbortSignal.abort('private-interruption'),
      });
    }

    const response = await interrupted(router, { cookie });
    expect(response.status).toBe(500);
    expect(await response.json()).toEqual({
      error: { code: 'internal', message: 'The request could not be completed.' },
    });
    expect(
      await db`select outcome,error_code from audit_log where capability='overview.get'`
    ).toEqual([{ outcome: 'error', error_code: 'internal' }]);
    expect(statuses.at(-1)).toBe(499);
    expect((await interrupted(router, {})).status).toBe(401);
    expect((await interrupted(router, { cookie }, { days: 9 })).status).toBe(400);
    expect((await post(path, {}, { cookie })).status).toBe(200);
    expect(statuses.slice(-4)).toEqual([499, 401, 400, 200]);
    for (const veto of ['dnt', 'sec-gpc']) {
      await interrupted(router, { cookie, [veto]: '1' });
      expect(statuses.at(-1)).toBe(499);
    }
    const disabled = desk(db);
    await interrupted(disabled.router, { cookie });
    expect(disabled.statuses).toEqual([499]);
    const data = payloads();
    expect(data.map(({ properties }) => properties.status_class)).toEqual([
      'cancelled',
      '4xx',
      '4xx',
      '2xx',
    ]);
    expect(data[0]?.properties.operation).toBe('overview.get');
    expect(JSON.stringify(data)).not.toContain('private-interruption');

    // This constraint only affects this test's disposable database.
    await owner`alter table audit_log add constraint fixture_reject_audit
      check (capability <> 'overview.get') not valid`;
    expect((await interrupted(router, { cookie })).status).toBe(500);
    expect(statuses.at(-1)).toBe(500);
    expect(payloads().at(-1)?.properties.status_class).toBe('5xx');
    usage.close();
  }));

it('groups overlapping service responses into a single capture request', () =>
  withRuntimeTestDb(async (db) => {
    const { usage, request, payloads } = receiver();
    const { get } = desk(db, usage);
    vi.useFakeTimers();
    try {
      request.mockImplementationOnce(blocked);
      for (let i = 0; i < 12; i++) expect((await get(discovery)).status).toBe(401);
      expect((await get(discovery, { dnt: '1' })).status).toBe(401);
      expect((await get(discovery, { 'sec-gpc': '1' })).status).toBe(401);
      expect(request).toHaveBeenCalledTimes(1);
      await vi.advanceTimersByTimeAsync(25);
      expect(request.mock.calls.map(([url]) => url)).toEqual([
        'https://us.i.posthog.com/i/v0/e/',
        'https://us.i.posthog.com/batch/',
      ]);
      const records = payloads();
      expect(records).toHaveLength(12);
      expect(
        records.every(
          (item) =>
            item.properties.operation === 'capabilities.list' &&
            item.properties.status_class === '4xx' &&
            item.distinct_id === records[0]?.distinct_id
        )
      ).toBe(true);
    } finally {
      usage.close();
      vi.useRealTimers();
    }
  }));
