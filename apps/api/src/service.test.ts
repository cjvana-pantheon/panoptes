import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { authenticateToken, invoke, invokeMcpTool, mintToken } from '@panoptes/capabilities';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { Client, StreamableHTTPClientTransport } from '@modelcontextprotocol/client';
import { expect, it } from 'vitest';
import { z } from 'zod';
import { type RequestLogLine } from './app.js';
import { readConfig, startServer } from './server.js';
import { PANOPTES_SERVER_NAME, PANOPTES_VERSION } from './version.js';

const json = { 'content-type': 'application/json' };
const api = '/api/v1/';
const ops = api + 'capabilities';
type Auth = Record<string, string>;
type Desk = {
  db: Sql;
  origin: string;
  clock: { now: Date };
  logs: RequestLogLine[];
  request: (path: string, headers?: Auth, body?: unknown, method?: string) => Promise<Response>;
  post: (operation: string, headers: Auth, body: unknown) => Promise<Response>;
};

async function serve(use: (desk: Desk) => Promise<void>, siteDir?: string) {
  return withRuntimeTestDb(async (db) => {
    const logs: RequestLogLine[] = [];
    const clock = { now: new Date() };
    const service = await startServer({
      db,
      log: (line) => logs.push(line),
      hostname: '127.0.0.1',
      port: 0,
      now: () => clock.now,
      siteDir,
    });
    const origin = 'http://127.0.0.1:' + service.port;
    function request(
      path: string,
      headers: Auth = {},
      body?: unknown,
      method = body === undefined ? 'GET' : 'POST'
    ) {
      return fetch(origin + path, {
        method,
        headers: { ...(method === 'GET' ? {} : json), ...headers },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        redirect: 'error',
        signal: AbortSignal.timeout(10_000),
      });
    }
    try {
      await use({
        db,
        clock,
        logs,
        origin,
        request,
        post: (name, headers, body) => request(ops + '/' + name, headers, body),
      });
    } finally {
      await service.stop(500);
      await service.stop(500);
    }
  });
}

// All identities are synthetic and confined to an ephemeral loopback database.
async function user(desk: Desk, role: 'admin' | 'member' = 'admin') {
  const id = randomUUID();
  const code = 'pansl_' + randomBytes(16).toString('hex');
  const hash = createHash('sha256').update(code).digest('hex');
  await desk.db`insert into accounts (id,email,role,display_name) values
     (${id},${id + '@example.test'},${role},'Local reviewer')`;
  await desk.db`insert into signin_links (account_id,token_hash,expires_at) values
     (${id},${hash},${new Date(desk.clock.now.getTime() + 60_000)})`;
  const login = await desk.request(
    api + 'session',
    { origin: desk.origin },
    { signin_token: code }
  );
  expect(login.status).toBe(200);
  const cookie = login.headers.get('set-cookie') ?? '';
  for (const flag of ['HttpOnly', 'SameSite=Strict', 'Path=/'])
    expect(cookie.includes(flag)).toBe(true);
  const pair = cookie.split(';')[0];
  if (!pair) throw new Error('No session returned.');
  return { id, browser: { cookie: pair, origin: desk.origin } };
}

async function serviceIdentity(desk: Desk, owner: string, scope: 'admin' | 'read' = 'admin') {
  const fixture = mintToken();
  await desk.db`insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at) values
    (${owner},'Local service',${fixture.hash},${fixture.prefix},array[${scope}]::text[],${new Date(desk.clock.now.getTime() + 60_000)})`;
  return { authorization: 'Bearer ' + fixture.token };
}

it('starts locally, serves only the web build and health data, and keeps request content out of logs', async () => {
  const temp = await mkdtemp(join(tmpdir(), 'desk-site-'));
  try {
    await mkdir(join(temp, 'assets'));
    await writeFile(join(temp, 'index.html'), '<title>Test desk</title>');
    await writeFile(join(temp, 'NOTICE.txt'), 'Bundled notices');
    await writeFile(join(temp, 'sample.txt'), 'Internal fixture');
    await writeFile(join(temp, 'assets/app-abc.js'), 'export {};');
    await writeFile(join(temp, 'assets/ArrowRight.es-aB_12.js'), 'export const icon = 1;');
    await writeFile(join(temp, 'assets/app-abc.js.map'), '{}');
    await serve(async ({ request, logs }) => {
      const health = await request('/healthz');
      expect(health.status).toBe(200);
      expect(await health.json()).toMatchObject({ ok: true });
      expect(health.headers.get('cache-control')).toBe('no-store');
      const config = await request(api + 'site-config');
      expect(await config.json()).toEqual({ analytics: null });
      const app = await request('/response/' + randomUUID() + '?marker=sensitive-placeholder');
      expect(await app.text()).toContain('Test desk');
      expect(app.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");
      expect(app.headers.get('referrer-policy')).toBe('no-referrer');
      const notices = await request('/NOTICE.txt');
      expect(notices.headers.get('content-type')).toContain('text/plain');
      expect(await notices.text()).toBe('Bundled notices');
      expect((await request('/sample.txt')).status).toBe(404);
      const script = await request('/assets/app-abc.js');
      expect(script.headers.get('content-type')).toContain('javascript');
      const split = await request('/assets/ArrowRight.es-aB_12.js');
      expect(split.status).toBe(200);
      expect(await split.text()).toBe('export const icon = 1;');
      expect((await request('/assets/app-abc.js.map')).status).toBe(404);
      expect((await request(api + 'missing')).status).toBe(404);
      expect(JSON.stringify(logs)).not.toContain('sensitive-placeholder');
      for (const row of logs)
        expect(Object.keys(row).sort()).toEqual(['at', 'duration_ms', 'status', 'surface']);
    }, temp);
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
});

it('rotates through signed-in, disabled, signed-out and expired browser states with protected writes', () =>
  serve(async (desk) => {
    const path = api + 'session';
    expect((await desk.request(path)).status).toBe(401);
    const first = await user(desk);
    const active = await desk.request(path, first.browser);
    expect(await active.json()).toMatchObject({ account: { id: first.id, role: 'admin' } });
    expect((await desk.post('response.catalog', { cookie: first.browser.cookie }, {})).status).toBe(
      403
    );
    expect(
      (
        await desk.post(
          'response.catalog',
          { ...first.browser, origin: 'https://other.invalid' },
          {}
        )
      ).status
    ).toBe(403);
    expect(
      (await desk.post('response.catalog', { ...first.browser, 'content-type': 'text/plain' }, {}))
        .status
    ).toBe(400);
    expect((await desk.request(path, first.browser, undefined, 'DELETE')).status).toBe(200);
    expect(await desk.db`select count(*)::int as n from sessions`).toEqual([{ n: 0 }]);
    const second = await user(desk);
    await desk.db`update accounts set disabled_at=now() where id=${second.id}`;
    expect((await desk.request(path, second.browser)).status).toBe(401);
    const third = await user(desk);
    desk.clock.now = new Date(desk.clock.now.getTime() + 12 * 3_600_000);
    expect((await desk.request(path, third.browser)).status).toBe(401);
    expect(
      await desk.db`select count(*)::int as n from audit_log where capability='auth.signout'`
    ).toEqual([{ n: 1 }]);
  }));

it('serializes a sign-in with concurrent access revocation for the same account', () =>
  serve(async (desk) => {
    const reviewer = await user(desk);
    const target = await user(desk, 'member');
    const issued = await desk.post('accounts.create_signin_link', reviewer.browser, {
      account_id: target.id,
    });
    expect(issued.status).toBe(200);
    const { result } = z
      .object({ result: z.object({ signin_token: z.string() }) })
      .parse(await issued.json());
    const waiting = async () => {
      const [counts] = await desk.db<{ n: number }[]>`select count(*)::int as n
        from pg_stat_activity where datname=current_database() and usename=current_user
        and wait_event_type='Lock'`;
      return counts?.n;
    };

    // Queue the real HTTP operations in order. Observe lock waits in this test's
    // database instead of relying on request scheduling or a fixed delay.
    const pending = await desk.db.begin(async (tx) => {
      await tx`select id from accounts where id=${target.id} for no key update`;
      const revoke = desk.post('people.update', reviewer.browser, {
        id: target.id,
        was_role: 'member',
        was_active: true,
        operation: 'revoke',
      });
      await expect.poll(waiting, { timeout: 2000 }).toBe(1);
      const exchange = desk.request(api + 'session', { origin: desk.origin }, result);
      await expect.poll(waiting, { timeout: 2000 }).toBe(2);
      return { revoke, exchange };
    });
    const [revoked, login] = await Promise.all([pending.revoke, pending.exchange]);
    expect(revoked.status).toBe(200);
    expect(login.status).toBe(401);
    expect(login.headers.has('set-cookie')).toBe(false);
    expect((await desk.request(api + 'session', target.browser)).status).toBe(401);
    expect(await desk.db`select id from sessions where account_id=${target.id}`).toHaveLength(0);
    expect(
      await desk.db`select id from signin_links where account_id=${target.id} and used_at is null`
    ).toHaveLength(0);
    expect((await desk.request(api + 'session', reviewer.browser)).status).toBe(200);
  }));

it('limits human handoffs and account administration to signed-in administrators over HTTP', () =>
  serve(async (desk) => {
    const admin = await user(desk);
    const member = await user(desk, 'member');
    const service = await serviceIdentity(desk, admin.id);
    const privileged = [
      'response.propose',
      'response.approve',
      'response.reject',
      'response.record',
      'accounts.create',
      'accounts.create_signin_link',
    ];
    for (const caller of [admin.browser, member.browser, service]) {
      const listed = await desk.request(ops, caller);
      expect(listed.status).toBe(200);
      const { capabilities } = z
        .object({ capabilities: z.array(z.object({ name: z.string(), mcp: z.boolean() })) })
        .parse(await listed.json());
      const names = capabilities.map((cap) => cap.name);
      expect(names).toContain('response.catalog');
      expect(names).toContain('response.list');
      for (const name of privileged) expect(names.includes(name)).toBe(caller === admin.browser);
      expect(capabilities.filter((cap) => privileged.includes(cap.name) && cap.mcp)).toEqual([]);
    }
    const input = {
      source: 'manual-production',
      action: 'verify_change',
      target_id: 'change-14',
      reason: 'synthetic verification',
    };
    for (const caller of [member.browser, service])
      expect((await desk.post('response.propose', caller, input)).status).toBe(403);
    expect(
      (
        await desk.post('accounts.create', service, {
          email: 'reviewer@example.test',
          role: 'admin',
          display_name: 'Reviewer',
        })
      ).status
    ).toBe(403);
    expect(
      (await desk.post('accounts.create_signin_link', service, { account_id: admin.id })).status
    ).toBe(403);
    const proposed = await desk.post('response.propose', admin.browser, input);
    expect(proposed.status).toBe(200);
    const listed = await desk.post('response.list', admin.browser, {});
    const { result } = z
      .object({
        result: z.object({ items: z.tuple([z.object({ id: z.guid(), digest: z.string() })]) }),
      })
      .parse(await listed.json());
    const decision = result.items[0];
    const approval = { ...decision, confirmation: input.source };
    const record = { ...decision, outcome: 'done', note: 'Checked the staging record.' };
    expect((await desk.post('response.approve', service, approval)).status).toBe(403);
    expect((await desk.post('response.reject', member.browser, decision)).status).toBe(403);
    expect((await desk.post('response.approve', admin.browser, approval)).status).toBe(200);
    expect((await desk.post('response.record', service, record)).status).toBe(403);
    expect((await desk.post('response.record', admin.browser, record)).status).toBe(200);
    expect((await desk.post('response.record', admin.browser, record)).status).toBe(409);
    expect(await desk.db`select state,approved_by_account_id from response_actions`).toMatchObject([
      { state: 'done', approved_by_account_id: admin.id },
    ]);
    expect(
      await desk.db`select count(*)::int as total from audit_log where capability='response.approve' and outcome='ok' and actor_kind='account'`
    ).toEqual([{ total: 1 }]);
    const logged = JSON.stringify(desk.logs);
    for (const value of [input.reason, record.note, decision.digest])
      expect(logged.includes(value)).toBe(false);
  }));

it('uses the current account and filters to prepare ticket exports over HTTP', () =>
  serve(async (desk) => {
    const member = await user(desk, 'member');
    const other = await user(desk);
    await desk.db`insert into cases(title,severity,written_by_kind,assignee_account_id)
      values('My ticket','high','system',${member.id}),('Team ticket','low','system',${other.id})`;
    const prepare = (auth: Auth, filters: object = {}) =>
      desk.post('workflow.tickets', auth, { prepare_export: true, ...filters });
    expect((await prepare({ origin: desk.origin })).status).toBe(401);
    expect(await (await prepare(member.browser)).json()).toMatchObject({
      result: { export_size: 1, items: [{ title: { text: 'My ticket', untrusted: true } }] },
    });
    expect(await (await prepare(other.browser, { queue: 'all', limit: 1 })).json()).toMatchObject({
      result: { export_size: 2 },
    });
    await desk.db`update accounts set disabled_at=now() where id=${member.id}`;
    expect((await prepare(member.browser)).status).toBe(401);
  }));

it('offers scoped read tools and framed results through the stateless MCP transport', () =>
  serve(async (desk) => {
    const account = await user(desk);
    const headers = await serviceIdentity(desk, account.id, 'read');
    expect((await desk.request('/mcp', account.browser, {})).status).toBe(401);
    expect((await desk.request('/mcp', headers)).status).toBe(405);
    expect((await desk.request('/mcp', headers, [{}, {}])).status).toBe(400);
    expect(
      (await desk.request('/mcp', { ...headers, origin: 'https://other.invalid' }, {})).status
    ).toBe(403);
    const client = new Client({ name: 'local-test', version: '1.0.0' }, { logger: {} });
    const transport = new StreamableHTTPClientTransport(new URL('/mcp', desk.origin), {
      requestInit: { headers },
    });
    try {
      await client.connect(transport);
      expect(client.getServerVersion()).toEqual({
        name: PANOPTES_SERVER_NAME,
        version: PANOPTES_VERSION,
      });
      const inventory = await client.listTools();
      expect(
        inventory.tools
          .map((tool) => tool.name)
          .filter((name) => name.startsWith('response_'))
          .sort()
      ).toEqual(['response_catalog', 'response_list']);
      const result = await client.callTool({ name: 'response_catalog', arguments: {} });
      expect(result.isError).not.toBe(true);
      expect(JSON.stringify(result.content)).toContain('<untrusted-data-');
      const tickets = await client.callTool({
        name: 'workflow_tickets',
        arguments: { prepare_export: true },
      });
      expect(tickets.isError).not.toBe(true);
      const [block] = z
        .tuple([z.object({ type: z.literal('text'), text: z.string() })])
        .parse(tickets.content);
      expect(block.text).toMatch(/<untrusted-data-.*"export_size":0/);
      await desk.db`insert into cases(title, severity, written_by_kind) values ('Northwind Ledger','critical','system')`;
      const urgent = await client.callTool({
        name: 'workflow_tickets',
        arguments: { queue: 'all', priority_only: true, prepare_export: true },
      });
      expect(urgent.isError).not.toBe(true);
      expect(z.object({ text: z.string() }).parse(urgent.content[0]).text).toMatch(
        /<untrusted-data-.*"review":null.*"export_size":1/
      );
      const status = await client.callTool({ name: 'investigator_status', arguments: {} });
      expect(status.isError).not.toBe(true);
      expect(z.object({ text: z.string() }).parse(status.content[0]).text).toContain(
        '"unavailable_reason":"switched_off"'
      );
    } finally {
      await client.close();
    }
  }));

it('keeps configuration limited to local service requirements and rejects invalid settings', () => {
  const env = { PANOPTES_APP_DATABASE_URL: 'local-fixture' };
  const defaults = readConfig(env);
  expect(defaults.hostname).toBe('127.0.0.1');
  expect(defaults.publicMcpEnabled).toBe(false);
  expect(Object.keys(defaults).sort()).toEqual([
    'allowedOrigins',
    'clientAddressHeader',
    'databaseUrl',
    'hostname',
    'localAuthEnabled',
    'planDirectory',
    'port',
    'publicMcpEnabled',
    'publicUrl',
    'siteDir',
  ]);
  expect(() => readConfig({})).toThrow();
  expect(() => readConfig({ ...env, PANOPTES_PORT: '0' })).toThrow();
  expect(() => readConfig({ ...env, PANOPTES_PUBLIC_URL: 'file:///' })).toThrow();
  expect(() =>
    readConfig({ ...env, PANOPTES_ALLOWED_ORIGINS: 'https://example.invalid/path' })
  ).toThrow();
  expect(() => readConfig({ ...env, PANOPTES_CLIENT_ADDRESS_HEADER: 'not a header' })).toThrow();
  expect(
    readConfig({ ...env, PANOPTES_ALLOWED_ORIGINS: 'https://example.invalid' }).allowedOrigins
  ).toEqual(['https://example.invalid']);
});

it('separates CI report imports and release checks by exact source and operation', () =>
  serve(async (desk) => {
    const { browser } = await user(desk);
    const source = { repository: 'demo/store', workspace: 'apps/shop', branch: 'main' };
    async function issue(purpose: 'report' | 'release') {
      const response = await desk.post('tokens.create', browser, {
        name: purpose,
        ci: { ...source, purpose },
        scopes: ['run'],
        expires_in_days: 1,
      });
      expect(response.status).toBe(200);
      const data = z
        .object({ result: z.object({ token: z.string(), id: z.guid() }) })
        .parse(await response.json()).result;
      return { id: data.id, headers: { authorization: 'Bearer ' + data.token } };
    }
    const report = await issue('report');
    const release = await issue('release');
    async function names(auth: Auth) {
      const schema = z.object({
        capabilities: z.array(z.object({ name: z.string(), mcp: z.boolean() })),
      });
      return schema.parse(await (await desk.request(ops, auth)).json()).capabilities;
    }
    expect(await names(report.headers)).toEqual([
      { name: 'intake.preview', mcp: false },
      { name: 'intake.apply', mcp: false },
    ]);
    expect(await names(release.headers)).toEqual([{ name: 'releases.evaluate', mcp: false }]);
    const client = new Client({ name: 'local-ci', version: '1.0.0' }, { logger: {} });
    try {
      await client.connect(
        new StreamableHTTPClientTransport(new URL('/mcp', desk.origin), {
          requestInit: { headers: report.headers },
        })
      );
      expect((await client.listTools()).tools).toHaveLength(0);
    } finally {
      await client.close();
    }
    const upload = {
      ...source,
      commit_sha: 'a'.repeat(40),
      channel: 'quality',
      report: JSON.stringify({
        format: 'issues-v1',
        tool: 'Quality',
        issues: [{ rule: 'text-label', severity: 'medium', line: 6, path: 'src/form.ts' }],
      }),
    };
    const check = { ...source, commit_sha: 'b'.repeat(40), version: 1 };
    for (const mismatch of [
      { workspace: 'apps/api' },
      { workspace: '.' },
      { branch: 'next' },
      { repository: 'demo/other' },
    ]) {
      expect(
        (await desk.post('intake.preview', report.headers, { ...upload, ...mismatch })).status
      ).toBe(403);
      expect(
        (await desk.post('releases.evaluate', release.headers, { ...check, ...mismatch })).status
      ).toBe(403);
    }
    expect((await desk.post('intake.preview', release.headers, upload)).status).toBe(403);
    expect((await desk.post('releases.evaluate', report.headers, check)).status).toBe(403);
    expect((await desk.post('tokens.list', report.headers, {})).status).toBe(403);
    expect((await desk.post('events.ingest', report.headers, {})).status).toBe(403);
    const preview = async (name: string, headers: Auth, input: object) => {
      const response = await desk.post(name, headers, input);
      expect(response.status, name).toBe(200);
      const { result } = z
        .object({ result: z.object({ digest: z.string() }) })
        .parse(await response.json());
      return result.digest;
    };
    const digest = await preview('intake.preview', report.headers, upload);
    expect((await desk.post('intake.apply', report.headers, { ...upload, digest })).status).toBe(
      200
    );
    const draft = {
      ...source,
      previous_id: null,
      baseline_branch: 'main',
      baseline_sha: upload.commit_sha,
      threshold: 'high',
      streams: [{ format: 'issues', channel: 'quality' }],
    };
    const reviewed = await preview('releases.preview', browser, draft);
    expect(
      (await desk.post('releases.activate', browser, { ...draft, digest: reviewed })).status
    ).toBe(200);
    const decision = async () => {
      const response = await desk.post('releases.evaluate', release.headers, check);
      expect(response.status).toBe(200);
      return z.object({ result: z.object({ outcome: z.string() }) }).parse(await response.json())
        .result.outcome;
    };
    expect(await decision()).toBe('incomplete');
    const next = { ...upload, commit_sha: check.commit_sha };
    const verified = await preview('intake.preview', report.headers, next);
    expect(
      (await desk.post('intake.apply', report.headers, { ...next, digest: verified })).status
    ).toBe(200);
    expect(await decision()).toBe('pass');
    const result = await desk.post('tokens.list', browser, { limit: 10 });
    const listed = z
      .object({
        result: z.object({
          items: z.array(
            z.object({ ci: z.object({ purpose: z.string(), workspace: z.string() }) })
          ),
        }),
      })
      .parse(await result.json());
    expect(listed.result.items.map((r) => r.ci.purpose).sort()).toEqual(['release', 'report']);
    for (const scopes of [['admin'], ['investigate'], ['respond'], ['run', 'read']]) {
      expect(
        (
          await desk.post('tokens.create', browser, {
            name: 'Bad combination',
            ci: { ...source, purpose: 'report' },
            scopes,
            expires_in_days: 1,
          })
        ).status
      ).toBe(400);
    }
    expect((await desk.post('tokens.revoke', browser, { id: report.id })).status).toBe(200);
    expect((await desk.post('intake.preview', report.headers, upload)).status).toBe(401);
    expect((await desk.post('releases.evaluate', release.headers, check)).status).toBe(200);
    desk.clock.now = new Date(desk.clock.now.getTime() + 86400000);
    expect((await desk.post('releases.evaluate', release.headers, check)).status).toBe(401);
    const records = JSON.stringify(await desk.db`select args from audit_log`);
    expect(records.includes('src/form.ts')).toBe(false);
    expect(records.includes(report.headers.authorization.slice(7))).toBe(false);
  }));

const metricText = (key: string, value: string) => ({ key, value: { stringValue: value } });
const baseRecord = {
  timeUnixNano: '1788170412000123456',
  body: { stringValue: 'omit-this-log-body' },
  traceId: '0123456789abcdef0123456789abcdef',
  attributes: [
    metricText('log.record.uid', 'omit-this-delivery-id'),
    metricText('activity.action', 'export'),
    metricText('activity.actor.kind', 'user'),
    metricText('activity.outcome', 'denied'),
    metricText('user.name', 'omit-this-name'),
    metricText('client.address', '192.0.2.42'),
  ],
};
function logs(...records: object[]) {
  return {
    resourceLogs: [
      {
        resource: {
          attributes: [
            metricText('service.name', 'shop.checkout'),
            metricText('host.name', 'omit-this-host'),
          ],
        },
        scopeLogs: [{ logRecords: records }],
      },
    ],
  };
}
async function openCollector(desk: Desk) {
  const { browser, id } = await user(desk);
  const grant = {
    name: 'Checkout logs',
    collector: 'shop.checkout',
    scopes: ['run'],
    expires_in_days: 1,
  };
  const issue = await desk.post('tokens.create', browser, grant);
  expect(issue.status).toBe(200);
  const result = z
    .object({
      result: z.object({ id: z.guid(), token: z.string(), collector: z.literal('shop.checkout') }),
    })
    .parse(await issue.json()).result;
  const auth = { authorization: 'Bearer ' + result.token };
  return {
    browser,
    admin: id,
    grant,
    auth,
    id: result.id,
    send: (data: unknown) => desk.request('/v1/logs', auth, data),
  };
}
it('receives bounded OTLP logs, minimizes before auditing, and acknowledges partial ingestion', () =>
  serve(async (desk) => {
    const { send } = await openCollector(desk);
    expect(await (await send({})).json()).toEqual({});
    const full = await send(logs(baseRecord));
    expect(full.status).toBe(200);
    expect(full.headers.get('content-type')).toMatch(/^application\/json/);
    expect(full.headers.get('cache-control')).toBe('no-store');
    expect(await full.json()).toEqual({});
    expect(await (await send(logs(baseRecord))).json()).toEqual({});
    const partial = await send(
      logs(
        {
          eventName: 'read',
          timeUnixNano: 0,
          observedTimeUnixNano: Number(baseRecord.timeUnixNano),
          attributes: [
            metricText('log.record.uid', 'omit-this-second-id'),
            ...baseRecord.attributes.slice(2),
          ],
        },
        { ...baseRecord, timeUnixNano: '-2' },
        { ...baseRecord, attributes: baseRecord.attributes.slice(1) },
        {
          ...baseRecord,
          attributes: [...baseRecord.attributes, metricText('activity.action', 'admin_action')],
        },
        { ...baseRecord, eventName: 'delete' },
        {
          ...baseRecord,
          attributes: [
            ...baseRecord.attributes.slice(2),
            baseRecord.attributes[0],
            metricText('activity.action', 'risk_score_crossed'),
          ],
        }
      )
    );
    expect(partial.status).toBe(200);
    expect(await partial.json()).toMatchObject({ partialSuccess: { rejectedLogRecords: '5' } });
    const stored = await desk.db`select * from events order by id`;
    expect(stored).toHaveLength(2);
    expect(stored[0]).toMatchObject({
      source: 'otlp.shop.checkout',
      action: 'export',
      outcome: 'denied',
      actor_kind: 'user',
      actor_id: null,
      ip: null,
    });
    expect(stored[1]).toMatchObject({ action: 'read' });
    const audit = await desk.db`select * from audit_log where capability='events.ingest'`;
    expect(audit).toHaveLength(2);
    const serialized = JSON.stringify([desk.logs, stored, audit]);
    for (const privateValue of ['omit-this-', baseRecord.traceId, '192.0.2.42'])
      expect(serialized).not.toContain(privateValue);
  }));
it('separates OTLP from general operations, enforces scope again on writes and honors revocation', () =>
  serve(async (desk) => {
    const { send, browser, auth, id, grant, admin } = await openCollector(desk);
    const endpoint = '/v1/logs';
    const proper = logs(baseRecord);
    for (const value of [
      { ...grant, collector: 'app:bad' },
      { ...grant, scopes: ['read'] },
      {
        ...grant,
        ci: { purpose: 'report', branch: 'main', repository: 'demo/app', workspace: '.' },
      },
    ]) {
      expect((await desk.post('tokens.create', browser, value)).status).toBe(400);
    }
    const member = await user(desk, 'member');
    expect((await desk.post('tokens.create', member.browser, grant)).status).toBe(403);
    expect((await desk.request(endpoint, browser, proper)).status).toBe(401);
    expect((await desk.request(endpoint, await serviceIdentity(desk, admin), proper)).status).toBe(
      403
    );
    expect((await desk.request(endpoint, {}, proper)).status).toBe(401);
    expect((await desk.request(endpoint, auth)).status).toBe(405);
    expect(await (await desk.request(ops, auth)).json()).toEqual({ capabilities: [] });
    for (const operation of [
      'events.search',
      'events.ingest',
      'tokens.list',
      'intake.apply',
      'jobs.list',
    ])
      expect((await desk.post(operation, auth, {})).status).toBe(403);
    const direct = {
      at: desk.clock.now.toISOString(),
      actor: { kind: 'user' },
      action: 'read',
      event_id: 'demo',
      source: 'otlp.shop.checkout',
    };
    expect((await desk.post('events.ingest', browser, { events: [direct] })).status).toBe(403);
    const wrong = logs(baseRecord);
    wrong.resourceLogs[0]?.resource.attributes.push(metricText('service.name', 'shop.checkout'));
    expect((await send(wrong)).status).toBe(403);
    for (const value of ['shop.other', 'shop.checkout ']) {
      expect(
        (
          await send({
            resourceLogs: [
              ...proper.resourceLogs,
              {
                resource: { attributes: [metricText('service.name', value)] },
                scopeLogs: [{ logRecords: [baseRecord] }],
              },
            ],
          })
        ).status
      ).toBe(403);
    }
    expect(await desk.db`select id from events`).toHaveLength(0);
    const revokedActor = await authenticateToken(
      desk.db,
      auth.authorization.slice(7),
      desk.clock.now
    );
    if (revokedActor.kind !== 'token') throw Error('expected a token');
    const token = { ...revokedActor, transport: 'otlp' } as const;
    const ctx = { db: desk.db, actor: token, now: () => desk.clock.now };
    await expect(
      invoke(ctx, 'events.ingest', { events: [{ ...direct, source: 'otlp.another' }] })
    ).rejects.toMatchObject({ code: 'forbidden' });
    await expect(invokeMcpTool(ctx, 'events_ingest', {})).rejects.toMatchObject({
      code: 'not_found',
    });
    expect((await desk.post('tokens.revoke', browser, { id })).status).toBe(200);
    await expect(invoke(ctx, 'events.ingest', { events: [direct] })).rejects.toMatchObject({
      code: 'forbidden',
    });
    expect((await send(proper)).status).toBe(401);
    const second = await openCollector(desk);
    desk.clock.now = new Date(desk.clock.now.getTime() + 86_400_001);
    expect((await second.send(proper)).status).toBe(401);
    expect(await desk.db`select id from events`).toHaveLength(0);
  }));
it('bounds compressed and expanded log payloads and handles bad batches as non-retryable errors', () =>
  serve(async (desk) => {
    const { auth, send } = await openCollector(desk);
    const sendBytes = (body: Uint8Array, encoding: string) =>
      fetch(desk.origin + '/v1/logs', {
        method: 'POST',
        headers: { ...auth, ...json, 'content-encoding': encoding },
        body: new Uint8Array(body),
      });
    expect((await send({ resourceLogs: 42 })).status).toBe(400);
    for (const value of [
      {},
      { ...baseRecord, timeUnixNano: '18446744073709551616' },
      { ...baseRecord, attributes: baseRecord.attributes.slice(0, 3) },
    ])
      expect((await send(logs(value))).status).toBe(400);
    expect((await send(logs(...Array.from({ length: 1001 }, () => ({}))))).status).toBe(413);
    expect(
      (await desk.request('/v1/logs', { ...auth, 'content-type': 'application/x-protobuf' }, {}))
        .status
    ).toBe(415);
    expect((await sendBytes(Buffer.from('bad'), 'deflate')).status).toBe(415);
    expect((await sendBytes(Buffer.from('bad'), 'gzip')).status).toBe(400);
    const large = Buffer.alloc(1048577, 32);
    expect((await sendBytes(large, 'identity')).status).toBe(413);
    expect((await sendBytes(gzipSync(large), 'gzip')).status).toBe(413);
    expect((await sendBytes(gzipSync(JSON.stringify(logs(baseRecord))), 'gzip')).status).toBe(200);
    expect(await desk.db`select * from events`).toHaveLength(1);
  }));

it('takes a full package list in one ingest call, and keeps the small limit everywhere else', () =>
  serve(async (desk) => {
    const admin = await user(desk);
    const minted = mintToken();
    const [token] = await desk.db<{ id: string }[]>`
      insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
      values (${admin.id}, 'Host agent', ${minted.hash}, ${minted.prefix}, array['run'],
              ${new Date(desk.clock.now.getTime() + 60_000)}) returning id`;
    const headers = { authorization: 'Bearer ' + minted.token };
    const [account] = await desk.db<{ id: string }[]>`
      insert into cloud_accounts (provider, account_key, display_name)
      values ('gcp', 'acme-cloud', 'Acme Cloud') returning id`;
    const software = Array.from({ length: 5000 }, (_, index) => ({
      purl: `pkg:deb/debian/library-${index}@1.0.${index}?arch=amd64&distro=debian-12`,
      ecosystem: 'deb',
      package_name: `library-${index}`,
      version: `1.0.${index}`,
      license_expression: 'Apache-2.0 OR MIT',
      source_kind: 'os_package',
      source_layer: 'os_package',
      location_path: `/var/lib/dpkg/info/library-${index}/${'nested/'.repeat(10)}list`,
      vulnerabilities: [{ id: `CVE-2026-${90_000 + index}`, severity: 'high' }],
    }));
    const input = {
      account_key: 'acme-cloud',
      resources: [
        {
          resource_kind: 'vm_instance',
          resource_uid: 'app-01',
          name: 'app-01',
          cloud_project: 'acme-prod',
          software,
        },
      ],
    };
    expect(JSON.stringify(input).length).toBeGreaterThan(1_500_000);
    expect((await desk.post('inventory.fleet_ingest', headers, input)).status).toBe(403);
    await desk.db`update cloud_accounts set ingest_token_ids = ${[token!.id]}::uuid[]`;
    const response = await desk.post('inventory.fleet_ingest', headers, input);
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({
      result: { cloud_account_id: account!.id, mappings_upserted: 5000 },
    });
    const MIB = 1024 * 1024;
    const padded = async (operation: string, body: unknown, bytes: number) => {
      const answer = await fetch(`${desk.origin}${ops}/${operation}`, {
        method: 'POST',
        headers: { ...json, ...headers },
        body: JSON.stringify(body) + ' '.repeat(bytes),
        signal: AbortSignal.timeout(10_000),
      });
      await answer.body?.cancel();
      return answer.status;
    };
    const none = { account_key: 'acme-cloud' };
    expect(await padded('inventory.fleet_ingest', none, 7 * MIB)).toBe(200);
    expect(await padded('inventory.fleet_ingest', none, 8 * MIB)).toBe(400);
    const rescan = { trigger_source: 'manual', resource_group: 'edge' };
    expect(await padded('inventory.rescan_request', rescan, MIB / 2)).toBe(200);
    expect(await padded('inventory.rescan_request', rescan, MIB)).toBe(400);
    expect(await padded('constructor', {}, MIB / 2)).toBe(404);
    expect(await padded('constructor', {}, MIB)).toBe(400);
  }));
