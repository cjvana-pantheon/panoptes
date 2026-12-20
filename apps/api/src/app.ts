import type { InternalUsage } from '@panoptes/analytics/posthog';
import {
  permitsOperation,
  invoke,
  invokeRemediationBrief,
  isAbandonedCall,
  registry,
  writeAudit,
} from '@panoptes/capabilities';
import { ERROR_STATUS, PanoptesError, type ModelProvider } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { getConnInfo } from '@hono/node-server/conninfo';
import { type Context, Hono } from 'hono';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';
import { z } from 'zod';
import { Access } from './auth.js';
import { accessPage } from './access-page.js';
import {
  AccessKeysUnavailable,
  type AccessRefusal,
  type CloudflareAccess,
} from './cloudflare-access.js';
import {
  OIDC_STATE_COOKIE,
  OIDC_STATE_TTL_SECONDS,
  OidcUnavailableError,
  type OidcProvider,
} from './oidc.js';
import {
  CLOUDFLARE_GATEWAY_META,
  type AccessGateway,
  type AccessGatewayMeta,
  type CidrEntry,
  type GatewayRefusal,
  isIpInCidrAllowlist,
  parseCidrAllowlist,
} from './trusted-proxy.js';
import { serveMcp, type McpSettings } from './mcp.js';
import { publicError, inputJsonSchema, jsonObject } from './request.js';
import {
  cookieName,
  lifetimeSeconds,
  signOut,
  signIn,
  signInWithAccess,
  signInWithOidc,
} from './session.js';
import { planRoutes } from './plan/routes.js';
import type { LocalPlan } from './plan/service.js';
import { receiveLogs } from './otlp.js';
import { siteResponse } from './static.js';
import { usageRoutes, type UsageDestination } from './usage.js';

export interface RequestLogLine {
  at: string;
  surface: 'api' | 'mcp' | 'health' | 'site';
  status: number;
  duration_ms: number;
  // Present only when the shared desk refused this request's Access assertion.
  reason?: AccessRefusal | GatewayRefusal;
}
export interface AppDeps {
  cloudflare?: CloudflareAccess;
  oidc?: OidcProvider | undefined;
  trustedProxy?: AccessGateway | undefined;
  gatewayJwt?: AccessGateway | undefined;
  gateway?: AccessGateway | undefined;
  allowedHosts?: readonly string[] | undefined;
  clientsOnly?:
    { browserOrigin: string; blockedHeaders?: readonly string[] | undefined } | undefined;
  clientPort?: number | undefined;
  allowPrivateLocalPeers?: boolean | undefined;
  trustedProxyCidrs?: readonly CidrEntry[] | undefined;
  usage?: (UsageDestination & Partial<Pick<InternalUsage, 'http'>>) | undefined;
  plan?: LocalPlan | undefined;
  db: Sql;
  now?: () => Date;
  log?: (record: RequestLogLine) => void;
  mcp: McpSettings;
  siteDir?: string | undefined;
  clientAddressHeader?: string | undefined;
  env?: Readonly<Record<string, string | undefined>> | undefined;
  modelProvider?: ModelProvider | undefined;
}

const DEFAULT_BLOCKED_CLIENT_HEADERS = [
  'cf-access-jwt-assertion',
  'x-pomerium-jwt-assertion',
  'x-goog-iap-jwt-assertion',
  'x-amzn-oidc-data',
  'tailscale-user-login',
  'remote-email',
  'x-authentik-email',
  'x-auth-request-email',
  'x-forwarded-email',
  'x-panoptes-proxy-secret',
] as const;

const LOOPBACK_PEER_CIDRS = parseCidrAllowlist('127.0.0.0/8,::1', 'loopback');
// Private bridge/pod peer ranges for Docker host-loopback port maps and Kubernetes kubelet probes.
// Explicitly excludes public IPs and Tailscale CGNAT (100.64.0.0/10).
const CONTAINER_LOCAL_PEER_CIDRS = parseCidrAllowlist(
  '127.0.0.0/8,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7,fe80::/10',
  'container-local'
);
const PROXY_FORWARDED_HEADERS = [
  'x-forwarded-for',
  'forwarded',
  'cf-connecting-ip',
  'x-real-ip',
  'true-client-ip',
  'x-forwarded-host',
  'cf-access-jwt-assertion',
] as const;

function isLoopbackHostPort(hostPort: string): boolean {
  const parsed = URL.parse(`http://${hostPort}`);
  if (!parsed) return false;
  const bare = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  return bare === 'localhost' || bare === '127.0.0.1' || bare === '::1';
}

function isLocalPeer(c: Context, allowPrivatePeers: boolean): boolean {
  if (PROXY_FORWARDED_HEADERS.some((header) => c.req.header(header) !== undefined)) {
    return false;
  }
  const hasIncoming = Boolean((c.env as { incoming?: unknown } | undefined)?.incoming);
  let remoteAddress: string | undefined;
  try {
    remoteAddress = getConnInfo(c).remote.address;
  } catch {
    remoteAddress = undefined;
  }
  if (!remoteAddress) {
    // Direct in-memory app.fetch() tests have no Node socket (c.env.incoming absent).
    // When an HTTP socket is present, a missing remoteAddress fails closed.
    return !hasIncoming;
  }
  return isIpInCidrAllowlist(
    remoteAddress,
    allowPrivatePeers ? CONTAINER_LOCAL_PEER_CIDRS : LOOPBACK_PEER_CIDRS
  );
}

// Match only fixed routes, and turn any unknown operation into one label.
const names = new Set(registry.map((entry) => entry.name));
function operation(path: string, method: string) {
  if (method === 'GET' && path === '/api/v1/capabilities') return 'capabilities.list';
  if (method !== 'POST') return;
  if (path === '/mcp') return 'mcp.request';
  if (path === '/v1/logs') return 'logs.ingest';
  const route = '/api/v1/capabilities/';
  if (!path.startsWith(route)) return;
  const name = path.slice(route.length);
  return names.has(name) ? name : 'unknown';
}

export function createApp(deps: AppDeps) {
  const app = new Hono();
  const { db, mcp } = deps;
  const now = deps.now ?? (() => new Date());
  const gateway = deps.gateway ?? deps.trustedProxy ?? deps.gatewayJwt;
  const hasGateway = Boolean(deps.cloudflare || gateway);
  const gatewayMeta: AccessGatewayMeta | undefined = deps.cloudflare
    ? CLOUDFLARE_GATEWAY_META
    : gateway?.meta;

  const allowedHosts = new Set<string>([
    mcp.publicUrl.host.toLowerCase(),
    ...(deps.allowedHosts ?? []).map((host) => host.toLowerCase()),
  ]);
  const allowedBrowserOriginsSet = new Set<string>([mcp.publicUrl.origin]);
  for (const host of allowedHosts) {
    if (isLoopbackHostPort(host)) {
      allowedBrowserOriginsSet.add(`${mcp.publicUrl.protocol}//${host}`);
    } else {
      allowedBrowserOriginsSet.add(`https://${host}`);
      if (mcp.publicUrl.protocol === 'http:' && !hasGateway) {
        allowedBrowserOriginsSet.add(`http://${host}`);
      }
    }
  }
  const allowedBrowserOrigins = [...allowedBrowserOriginsSet];
  const blockedClientHeaders = new Set<string>([
    ...DEFAULT_BLOCKED_CLIENT_HEADERS,
    ...(deps.clientsOnly?.blockedHeaders ?? []).map((h) => h.toLowerCase()),
  ]);

  const allowPrivateLocalPeers = Boolean(deps.allowPrivateLocalPeers);
  const access = new Access({
    db,
    now,
    publicOrigin: mcp.publicUrl.origin,
    allowedBrowserOrigins,
    cloudflare: deps.cloudflare,
    gateway,
    trustedAddressHeader: deps.clientAddressHeader,
    trustedProxyCidrs:
      deps.trustedProxyCidrs ?? (allowPrivateLocalPeers ? CONTAINER_LOCAL_PEER_CIDRS : undefined),
    env: deps.env,
  });
  const log =
    deps.log ?? ((line: RequestLogLine) => process.stdout.write(JSON.stringify(line) + '\n'));

  app.onError((error, c) => {
    const problem = publicError(error);
    const unavailable =
      error instanceof AccessKeysUnavailable || error instanceof OidcUnavailableError;
    const prefersHtml =
      c.req.method === 'GET' &&
      c.req
        .header('accept')
        ?.split(',')
        .some((type) => type.trim().split(';')[0]?.toLowerCase() === 'text/html');
    if (
      hasGateway &&
      prefersHtml &&
      (unavailable || problem.code === 'unauthenticated' || problem.code === 'rate_limited') &&
      !/^\/(?:api|auth|mcp|healthz|v1|assets)(?:\/|$)/.test(c.req.path) &&
      (c.req.path === '/index.html' || /^\/[a-zA-Z0-9_/-]*$/.test(c.req.path))
    )
      return accessPage(
        unavailable ? 503 : problem.code === 'rate_limited' ? 429 : 401,
        gatewayMeta
      );
    if (unavailable) return c.json({ error: problem }, 503);
    if (problem.code === 'unauthenticated') c.header('www-authenticate', 'Bearer');
    return c.json({ error: problem }, ERROR_STATUS[problem.code]);
  });
  app.notFound((c) =>
    c.json({ error: publicError(new PanoptesError('not_found', 'Not found.')) }, 404)
  );
  app.use('*', async (c: Context, next) => {
    const started = performance.now();
    const path = c.req.path;
    const surface =
      path.startsWith('/api/') || path.startsWith('/auth/') || path === '/v1/logs'
        ? 'api'
        : path === '/healthz'
          ? 'health'
          : path === '/mcp'
            ? 'mcp'
            : 'site';
    const port = mcp.port();
    const host = (c.req.header('host') ?? new URL(c.req.url).host).toLowerCase();
    if (
      !allowedHosts.has(host) &&
      !['localhost:' + port, '127.0.0.1:' + port, '[::1]:' + port].includes(host)
    ) {
      c.res = c.json(
        { error: publicError(new PanoptesError('forbidden', 'Unknown server.')) },
        403
      );
    } else {
      await next();
    }
    c.header('x-content-type-options', 'nosniff');
    c.header('referrer-policy', 'no-referrer');
    c.header('x-frame-options', 'DENY');
    if (surface !== 'site' || c.res.status >= 400) c.header('cache-control', 'no-store');
    const elapsed = performance.now() - started;
    // A disconnected client has no response to receive. Only classify a confirmed
    // pre-commit abort, leaving the API response and the failure audit intact.
    const status =
      c.res.status === 500 &&
      path.startsWith('/api/v1/capabilities/') &&
      isAbandonedCall(c.error) &&
      c.req.raw.signal.aborted
        ? 499
        : c.res.status;
    // The reason stays in the operator's log. The response and its headers never carry it.
    const reason = access.refusal(c);
    log({
      at: now().toISOString(),
      surface,
      status,
      duration_ms: Math.round(elapsed),
      ...(reason && { reason }),
    });
    const report = deps.usage?.http;
    if (!report) return;
    const name = operation(path, c.req.method);
    if (
      !name ||
      ['sec-gpc', 'dnt'].some((header) =>
        c.req
          .header(header)
          ?.split(',')
          .some((value) => value.trim() === '1')
      )
    )
      return;
    try {
      report({ operation: name, status, durationMs: elapsed });
    } catch {
      // Optional measurements never change the response.
    }
  });

  // The browser listener never accepts service grants when separated. The optional private
  // listener is a separate socket and serves no site, links or session routes.
  if (hasGateway || deps.clientsOnly || (deps.oidc && deps.clientPort))
    app.use('*', async (c: Context, next) => {
      const path = c.req.path;
      const host = (c.req.header('host') ?? new URL(c.req.url).host).toLowerCase();
      const localHost = ['localhost:', '127.0.0.1:', '[::1]:'].some(
        (name) => host === name + mcp.port()
      );
      const local = localHost && isLocalPeer(c, allowPrivateLocalPeers);
      if (local && path === '/healthz' && c.req.method === 'GET') return next();
      if (deps.clientsOnly) {
        const serviceRoute =
          path === '/mcp' ||
          path === '/v1/logs' ||
          path === '/api/v1/capabilities' ||
          path.startsWith('/api/v1/capabilities/');
        const hasBlockedHeader = [...blockedClientHeaders].some(
          (header) => c.req.header(header) !== undefined
        );
        if (
          !serviceRoute ||
          !local ||
          c.req.header('cookie') !== undefined ||
          hasBlockedHeader ||
          c.req.header('authorization') === undefined
        )
          throw new PanoptesError('forbidden', 'A private service grant is required.');
      } else if (hasGateway) {
        if (
          !allowedHosts.has(host) ||
          path === '/healthz' ||
          c.req.header('authorization') !== undefined ||
          path === '/mcp' ||
          path === '/v1/logs'
        )
          throw new PanoptesError('forbidden', 'Use the browser origin.');
        await access.checkAssertion(c);
      } else if (deps.oidc && deps.clientPort) {
        if (c.req.header('authorization') !== undefined || path === '/mcp' || path === '/v1/logs')
          throw new PanoptesError(
            'forbidden',
            'Use the private client listener for service grants.'
          );
      }
      return next();
    });

  planRoutes(app, access, () => mcp.publicUrl, deps.plan);
  usageRoutes(app, access, deps.usage);
  app.get('/healthz', async (c) => {
    const rows = await db<{ name: string }[]>`select name from schema_migrations order by name`;
    return c.json({
      ok: true,
      migrations: rows.map((row) => row.name),
      // A private client must confirm it is connected to the desired desk
      // before prompting a person to replace their existing pairing.
      ...(deps.clientsOnly && { client_for: deps.clientsOnly.browserOrigin }),
    });
  });

  app.post('/v1/logs', (c) => receiveLogs(c, access, db, now));
  app.all('/v1/logs', (c) => c.json({ message: 'Use POST to export logs.' }, 405));

  const oidcCookieOptions = (c: Context) => ({
    path: '/auth/oidc',
    httpOnly: true,
    sameSite: 'Lax' as const,
    secure: access.cookieOptions(c).secure,
  });

  app.get('/auth/oidc/status', (c) => {
    const active = !hasGateway && deps.oidc !== undefined;
    return c.json({
      enabled: active,
      label: active ? deps.oidc!.label : 'SSO',
    });
  });

  app.get('/auth/oidc/start', async (c) => {
    access.assertNotLimited(c);
    if (hasGateway || !deps.oidc) {
      throw new PanoptesError('not_found', 'OIDC SSO is not enabled.');
    }
    const { authorizeUrl, cookieValue } = await deps.oidc.startAuthorization(now());
    setCookie(c, OIDC_STATE_COOKIE, cookieValue, {
      ...oidcCookieOptions(c),
      maxAge: OIDC_STATE_TTL_SECONDS,
    });
    return c.redirect(authorizeUrl, 302);
  });

  app.get('/auth/oidc/callback', async (c) => {
    access.assertNotLimited(c);
    const stateCookie = getCookie(c, OIDC_STATE_COOKIE);
    deleteCookie(c, OIDC_STATE_COOKIE, oidcCookieOptions(c));
    if (hasGateway || !deps.oidc) {
      throw new PanoptesError('not_found', 'OIDC SSO is not enabled.');
    }
    const decision = await deps.oidc.completeCallback({
      code: c.req.query('code'),
      state: c.req.query('state'),
      error: c.req.query('error'),
      cookieValue: stateCookie,
      now: now(),
    });
    if (decision.refused) {
      return access.denied(
        c,
        'session',
        decision.forbidden ? 'forbidden' : 'unauthenticated',
        decision.refused
      );
    }
    const current = await signInWithOidc(
      db,
      now,
      decision.identity,
      getCookie(c, cookieName),
      access.peer(c)
    );
    if (!current) {
      deleteCookie(c, cookieName, access.cookieOptions(c));
      return access.denied(c, 'session', 'forbidden', 'account_disabled');
    }
    setCookie(c, cookieName, current.value, {
      ...access.cookieOptions(c),
      maxAge: lifetimeSeconds,
    });
    return c.redirect('/', 302);
  });

  const prefix = '/api/v1';
  app.get(prefix + '/site-config', (c) => c.json({ analytics: null }));
  if (hasGateway)
    app.post(prefix + '/session/access', async (c) => {
      access.assertNotLimited(c);
      access.assertBrowserWrite(c);
      if (Object.keys(await jsonObject(c, 1024)).length)
        throw new PanoptesError('invalid_input', 'No login details are accepted.');
      const current = await signInWithAccess(
        db,
        now,
        access.identity(c),
        getCookie(c, cookieName),
        access.peer(c)
      );
      if (!current) {
        deleteCookie(c, cookieName, access.cookieOptions(c));
        return access.denied(c, 'session', 'forbidden');
      }
      setCookie(c, cookieName, current.value, {
        ...access.cookieOptions(c),
        maxAge: current.maxAge,
      });
      return c.json({ account: current.account, app_version: '1.0.0' });
    });

  app.post(prefix + '/session', async (c) => {
    access.assertNotLimited(c);
    access.assertBrowserWrite(c);
    if (hasGateway) return access.denied(c, 'signin_link', 'forbidden');
    if (c.req.header('authorization') !== undefined)
      throw new PanoptesError('invalid_input', 'Sign in using one method.');
    const parsed = z
      .strictObject({ signin_token: z.string().min(1).max(200) })
      .safeParse(await jsonObject(c, 16_384));
    if (!parsed.success) throw new PanoptesError('invalid_input', 'A sign-in link is required.');
    const current = await signIn(
      db,
      now,
      parsed.data.signin_token,
      getCookie(c, cookieName),
      access.peer(c)
    );
    if (!current) return access.denied(c, 'signin_link');
    setCookie(c, cookieName, current.value, {
      ...access.cookieOptions(c),
      maxAge: lifetimeSeconds,
    });
    return c.json({ account: current.account });
  });
  app.get(prefix + '/session', async (c) => {
    const session = await access.session(c);
    return c.json({ account: session.account, app_version: '1.0.0' });
  });
  app.delete(prefix + '/session', async (c) => {
    await signOut(db, await access.session(c), access.peer(c));
    deleteCookie(c, cookieName, access.cookieOptions(c));
    return c.json({ ok: true });
  });

  app.get(prefix + '/capabilities', async (c) => {
    const actor = await access.actor(c);
    const capabilities = registry
      .filter(
        (entry) =>
          !(hasGateway && entry.name === 'accounts.create_signin_link') &&
          (!entry.accountOnly || actor.kind === 'account') &&
          permitsOperation(actor, entry)
      )
      .map((entry) => ({
        name: entry.name,
        title: entry.title,
        description: entry.description,
        scope: entry.scope,
        write: entry.write,
        mcp:
          !entry.accountOnly &&
          entry.mcp !== false &&
          !(actor.kind === 'token' && (actor.ci || actor.collector)),
        input_schema: inputJsonSchema(entry),
      }));
    return c.json({ capabilities });
  });
  app.post('/api/v1/capabilities/:name', async (c) => {
    const actor = await access.actor(c);
    if (hasGateway && c.req.param('name') === 'accounts.create_signin_link') {
      await writeAudit(db, {
        actor,
        capability: 'accounts.create_signin_link',
        args: {},
        outcome: 'denied',
        errorCode: 'forbidden',
      });
      throw new PanoptesError('forbidden', 'Sign-in links are disabled.');
    }
    const args = await jsonObject(c);
    if (c.req.param('name') === 'findings.remediation_brief') {
      const result = await invokeRemediationBrief(
        {
          db,
          actor,
          now,
          signal: c.req.raw.signal,
          ...(deps.env !== undefined && { env: deps.env }),
          ...(deps.modelProvider !== undefined && { provider: deps.modelProvider }),
        },
        args
      );
      return c.json({ result });
    }
    const result = await invoke(
      {
        db,
        actor,
        now,
        signal: c.req.raw.signal,
        ...(deps.env !== undefined && { env: deps.env }),
      },
      c.req.param('name'),
      args
    );
    return c.json({ result });
  });
  app.all('/mcp', (c) => serveMcp(c, access, mcp));
  app.get('*', (c) =>
    siteResponse(deps.siteDir, c.req.path, gatewayMeta ?? false, deps.clientPort)
  );
  return app;
}
