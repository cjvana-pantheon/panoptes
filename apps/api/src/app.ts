import type { InternalUsage } from '@panoptes/analytics/posthog';
import {
  hashPassword,
  isEnvOidcConfigured,
  isGatewayEnvActive,
  loadRuntimeOidcSettings,
  permitsOperation,
  invoke,
  invokeLiteLlmModelsDiscovery,
  invokeRemediationBrief,
  invokeTelemetryIngestCapability,
  isAbandonedCall,
  isTelemetryIngestCapability,
  permitsTelemetryIngestActor,
  registry,
  validatePasswordPolicy,
  verifyPassword,
  writeAudit,
} from '@panoptes/capabilities';
import { ERROR_STATUS, PanoptesError, type ModelProvider } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { getConnInfo } from '@hono/node-server/conninfo';
import { type Context, Hono } from 'hono';
import { getCookie, setCookie, deleteCookie } from 'hono/cookie';
import { z } from 'zod';
import { Access } from './auth.js';
import { PAGE_HEADERS, accessPage, ssoPage } from './access-page.js';
import { inputError } from './input-errors.js';
import {
  AccessKeysUnavailable,
  type AccessRefusal,
  type CloudflareAccess,
} from './cloudflare-access.js';
import {
  OIDC_STATE_COOKIE,
  OIDC_STATE_TTL_SECONDS,
  OidcUnavailableError,
  createOidcServiceFromConfig,
  testOidcDiscovery,
  type OidcConfigOptions,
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
import { buildMcpOnboarding, serveMcp, type McpSettings } from './mcp.js';
import { PANOPTES_VERSION } from './version.js';
import {
  PublicError,
  RateLimitedError,
  boundedBody,
  publicError,
  inputJsonSchema,
  jsonObject,
} from './request.js';
import {
  cookieName,
  issuePasskeySession,
  lifetimeSeconds,
  signOut,
  signIn,
  signInWithAccess,
  signInWithOidc,
  signInWithPassword,
} from './session.js';
import {
  extractChallengeFromClientData,
  generateWebAuthnChallenge,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from './webauthn.js';
import { planRoutes } from './plan/routes.js';
import type { LocalPlan } from './plan/service.js';
import { receiveLogs } from './otlp.js';
import {
  EDR_MAX_BYTES,
  HEARTBEAT_MAX_BYTES,
  SIEM_MAX_BYTES,
  authenticateTelemetryActor,
  consumeTelemetryRateLimit,
  receiveEdrHeartbeat,
  receiveEdrIngest,
  receiveSiemIngest,
} from './telemetry-ingest.js';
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
  oidcOptions?: OidcConfigOptions | undefined;
  trustedProxy?: AccessGateway | undefined;
  gatewayJwt?: AccessGateway | undefined;
  gateway?: AccessGateway | undefined;
  allowedHosts?: readonly string[] | undefined;
  localAuthEnabled?: boolean | undefined;
  publicMcpEnabled?: boolean | undefined;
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

/** Request bytes for operations that take a whole document or package list. Others get 1 MiB. */
const LARGE_INPUTS: ReadonlyMap<string, number> = new Map([
  ['vex.import', 3 * 1024 * 1024],
  ['inventory.fleet_ingest', 8 * 1024 * 1024],
]);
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

// The browser listener refuses bearer traffic with this text on every route. Keep the word "origin"
// out of it: `panoptes mcp test` reads a 403 with that word as a refused Origin header.
const WRONG_LISTENER = 'Use the private client listener for service grants.';

// Match only fixed routes, and turn any unknown operation into one label.
const names = new Set(registry.map((entry) => entry.name));
function isTelemetryIntakePath(path: string): boolean {
  if (
    path === '/v1/logs' ||
    path === '/v1/siem/ingest' ||
    path === '/v1/edr/ingest' ||
    path === '/v1/edr/heartbeat'
  ) {
    return true;
  }
  const capabilityPrefix = '/api/v1/capabilities/';
  if (!path.startsWith(capabilityPrefix)) return false;
  const rawName = path.slice(capabilityPrefix.length);
  if (isTelemetryIngestCapability(rawName)) return true;
  try {
    return isTelemetryIngestCapability(decodeURIComponent(rawName));
  } catch {
    return false;
  }
}
function operation(path: string, method: string) {
  if (method === 'GET' && path === '/api/v1/capabilities') return 'capabilities.list';
  if (method !== 'POST') return;
  if (path === '/mcp') return 'mcp.request';
  if (path === '/v1/logs') return 'logs.ingest';
  if (path === '/v1/siem/ingest') return 'siem.ingest';
  if (path === '/v1/edr/ingest') return 'edr.ingest';
  if (path === '/v1/edr/heartbeat') return 'edr.heartbeat';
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
  const localAuthEnabled = !hasGateway && (deps.localAuthEnabled ?? true);
  const publicMcpEnabled = Boolean(deps.publicMcpEnabled);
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
    const retryAfter =
      error instanceof RateLimitedError ? String(error.retryAfterSeconds) : undefined;
    if (retryAfter) c.header('retry-after', retryAfter);
    // The browser opens these two routes as documents, so a refusal needs a way back.
    if (
      prefersHtml &&
      !hasGateway &&
      !deps.clientsOnly &&
      ['/auth/oidc/start', '/auth/oidc/callback'].includes(c.req.path)
    ) {
      const status = unavailable ? 503 : ERROR_STATUS[problem.code];
      return c.body(ssoPage(status), status, PAGE_HEADERS);
    }
    if (
      hasGateway &&
      prefersHtml &&
      (unavailable || problem.code === 'unauthenticated' || problem.code === 'rate_limited') &&
      !/^\/(?:api|auth|mcp|healthz|v1|assets)(?:\/|$)/.test(c.req.path) &&
      (c.req.path === '/index.html' || /^\/[a-zA-Z0-9_/-]*$/.test(c.req.path))
    ) {
      const page = accessPage(
        unavailable ? 503 : problem.code === 'rate_limited' ? 429 : 401,
        gatewayMeta
      );
      if (retryAfter) page.headers.set('retry-after', retryAfter);
      return page;
    }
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
      path.startsWith('/api/') || path.startsWith('/auth/') || isTelemetryIntakePath(path)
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
        {
          error: publicError(
            new PublicError(
              'forbidden',
              'Unknown host. Check PANOPTES_PUBLIC_URL and PANOPTES_ALLOWED_HOSTS.'
            )
          ),
        },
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

  // Opt-in carve-out for proxied POST /mcp on the public listener when PANOPTES_PUBLIC_MCP_ENABLED=true.
  // Fails closed on wrong Host, any browser Cookie header, or missing/non-Bearer Authorization.
  // Never trusts gateway identity headers; serveMcp still enforces Origin checks and Bearer token auth.
  function isPublicMcpRequest(c: Context, host: string): boolean {
    if (!publicMcpEnabled || c.req.method !== 'POST' || c.req.path !== '/mcp') return false;
    if (!allowedHosts.has(host)) return false;
    if (c.req.header('cookie') !== undefined) return false;
    const auth = c.req.header('authorization');
    return auth !== undefined && /^Bearer +[^\s]+$/i.test(auth);
  }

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
          isTelemetryIntakePath(path) ||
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
          throw new PublicError('forbidden', 'A private service grant is required.');
      } else if (hasGateway) {
        if (isPublicMcpRequest(c, host)) return next();
        if (
          c.req.header('authorization') !== undefined ||
          path === '/mcp' ||
          isTelemetryIntakePath(path)
        )
          throw new PublicError('forbidden', WRONG_LISTENER);
        if (!allowedHosts.has(host))
          throw new PublicError('forbidden', 'Open the desk at its public address.');
        if (path === '/healthz') throw new PanoptesError('forbidden', 'Health checks are private.');
        await access.checkAssertion(c);
      } else if (deps.oidc && deps.clientPort) {
        if (isPublicMcpRequest(c, host)) return next();
        if (
          c.req.header('authorization') !== undefined ||
          path === '/mcp' ||
          isTelemetryIntakePath(path)
        )
          throw new PublicError('forbidden', WRONG_LISTENER);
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
  app.post('/v1/siem/ingest', (c) => receiveSiemIngest(c, access, db, now));
  app.all('/v1/siem/ingest', (c) => c.json({ message: 'Use POST to ingest SIEM telemetry.' }, 405));
  app.post('/v1/edr/ingest', (c) => receiveEdrIngest(c, access, db, now));
  app.all('/v1/edr/ingest', (c) => c.json({ message: 'Use POST to ingest EDR telemetry.' }, 405));
  app.post('/v1/edr/heartbeat', (c) => receiveEdrHeartbeat(c, access, db, now));
  app.all('/v1/edr/heartbeat', (c) =>
    c.json({ message: 'Use POST to send EDR sensor heartbeats.' }, 405)
  );

  const oidcCookieOptions = (c: Context) => ({
    path: '/auth/oidc',
    httpOnly: true,
    sameSite: 'Lax' as const,
    secure: access.cookieOptions(c).secure,
  });

  let cachedDbOidc: { key: string; provider: OidcProvider } | null = null;

  async function resolveOidc(): Promise<OidcProvider | undefined> {
    const effectiveEnv = deps.env ?? process.env;
    if (hasGateway || isGatewayEnvActive(effectiveEnv)) return undefined;
    if (deps.oidc) return deps.oidc;
    if (isEnvOidcConfigured(effectiveEnv)) return undefined;
    const settings = await loadRuntimeOidcSettings(db, effectiveEnv);
    if (!settings || !settings.enabled) {
      cachedDbOidc = null;
      return undefined;
    }
    if (settings.secretDecryptionFailed) {
      cachedDbOidc = null;
      throw new OidcUnavailableError();
    }
    if (cachedDbOidc && cachedDbOidc.key === settings.cacheKey) {
      return cachedDbOidc.provider;
    }
    let provider: OidcProvider;
    try {
      provider = createOidcServiceFromConfig(
        {
          issuer: settings.issuer,
          clientId: settings.clientId,
          ...(settings.clientSecret !== undefined ? { clientSecret: settings.clientSecret } : {}),
          stateCookieKey: settings.stateCookieKey,
          label: settings.label,
          trustMode: settings.trustMode,
          allowedDomains: settings.allowedDomains,
          allowedEmails: settings.allowedEmails,
          allowedGroups: settings.allowedGroups,
          adminGroups: settings.adminGroups,
          scopes: settings.scopes,
          publicUrl: mcp.publicUrl.origin,
        },
        deps.oidcOptions
      );
    } catch {
      cachedDbOidc = null;
      throw new OidcUnavailableError();
    }
    cachedDbOidc = { key: settings.cacheKey, provider };
    return provider;
  }

  async function resolveOidcForStatus(): Promise<OidcProvider | undefined> {
    try {
      return await resolveOidc();
    } catch (error) {
      if (error instanceof OidcUnavailableError) return undefined;
      throw error;
    }
  }

  function oidcCapabilityEnv(): Readonly<Record<string, string | undefined>> {
    const base = deps.env ?? process.env;
    const overrides: Record<string, string | undefined> = {};
    if (!base.PANOPTES_PUBLIC_URL?.trim()) {
      overrides.PANOPTES_PUBLIC_URL = mcp.publicUrl.origin;
    }
    if (deps.oidc && !base.PANOPTES_OIDC_ISSUER?.trim()) {
      overrides.PANOPTES_OIDC_ISSUER = deps.oidc.issuer;
      overrides.PANOPTES_OIDC_LABEL = deps.oidc.label;
      if (deps.oidc.summary) {
        overrides.PANOPTES_OIDC_CLIENT_ID = deps.oidc.summary.clientId;
        overrides.PANOPTES_OIDC_TRUST_MODE = deps.oidc.summary.trustMode;
        overrides.PANOPTES_OIDC_ALLOWED_DOMAINS = deps.oidc.summary.allowedDomains.join(',');
        overrides.PANOPTES_OIDC_ALLOWED_EMAILS = deps.oidc.summary.allowedEmails.join(',');
        overrides.PANOPTES_OIDC_ALLOWED_GROUPS = deps.oidc.summary.allowedGroups.join(',');
        overrides.PANOPTES_OIDC_ADMIN_GROUPS = deps.oidc.summary.adminGroups.join(',');
        overrides.PANOPTES_OIDC_SCOPES = deps.oidc.summary.scopes;
        if (deps.oidc.summary.hasClientSecret) {
          overrides.PANOPTES_OIDC_CLIENT_SECRET_FILE = 'configured';
        }
      }
    }
    if (hasGateway && !isGatewayEnvActive(base)) {
      if (deps.cloudflare) overrides.PANOPTES_ACCESS_ISSUER = 'configured';
      else if (deps.trustedProxy) overrides.PANOPTES_TRUSTED_PROXY_PRESET = 'configured';
      else overrides.PANOPTES_GATEWAY_JWT_PROVIDER = 'configured';
    }
    return Object.keys(overrides).length > 0 ? { ...base, ...overrides } : base;
  }

  app.get('/auth/oidc/status', async (c) => {
    const activeOidc = await resolveOidcForStatus();
    return c.json({
      enabled: activeOidc !== undefined,
      label: activeOidc ? activeOidc.label : 'SSO',
    });
  });

  app.get('/auth/oidc/start', async (c) => {
    access.assertNotLimited(c);
    const activeOidc = await resolveOidc();
    if (!activeOidc) {
      throw new PanoptesError('not_found', 'OIDC SSO is not enabled.');
    }
    const { authorizeUrl, cookieValue } = await activeOidc.startAuthorization(now());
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
    const activeOidc = await resolveOidc();
    if (!activeOidc) {
      throw new PanoptesError('not_found', 'OIDC SSO is not enabled.');
    }
    const decision = await activeOidc.completeCallback({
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
      return access.denied(
        c,
        'session',
        'forbidden',
        decision.identity.autoProvision === false ? 'not_allowed' : 'account_disabled'
      );
    }
    setCookie(c, cookieName, current.value, {
      ...access.cookieOptions(c),
      maxAge: lifetimeSeconds,
    });
    return c.redirect('/', 302);
  });

  const prefix = '/api/v1';
  const WEBAUTHN_CHALLENGE_TTL_MS = 5 * 60_000;
  const MAX_PASSKEYS_PER_ACCOUNT = 10;
  const ALLOWED_WEBAUTHN_TRANSPORTS = new Set([
    'usb',
    'nfc',
    'ble',
    'smart-card',
    'hybrid',
    'internal',
  ]);
  const challengeLimits = new Map<string, { end: number; count: number }>();

  function assertChallengeNotLimited(c: Context) {
    const tag = access.peer(c);
    const currentMs = now().getTime();
    const existing = challengeLimits.get(tag);
    const bucket =
      existing && existing.end > currentMs ? existing : { count: 0, end: currentMs + 60_000 };
    bucket.count += 1;
    challengeLimits.delete(tag);
    challengeLimits.set(tag, bucket);
    if (challengeLimits.size > 10_000) {
      const oldest = challengeLimits.keys().next().value;
      if (oldest !== undefined) challengeLimits.delete(oldest);
    }
    if (bucket.count > 20) {
      throw new RateLimitedError(bucket.end, currentMs);
    }
  }

  function assertLocalAuthAllowed() {
    if (hasGateway || !localAuthEnabled) {
      throw new PanoptesError('forbidden', 'Local authentication is disabled.');
    }
  }

  async function expectEmptyJsonBody(c: Context) {
    if (!c.req.raw.body) return;
    let raw: Buffer;
    try {
      raw = await boundedBody(c, 1024);
    } catch {
      throw new PanoptesError('invalid_input', 'Expected a bounded JSON object.');
    }
    if (raw.length === 0) return;
    let parsed: unknown;
    try {
      parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
    } catch {
      throw new PanoptesError('invalid_input', 'Expected a bounded JSON object.');
    }
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      Array.isArray(parsed) ||
      Object.keys(parsed).length > 0
    ) {
      throw new PanoptesError('invalid_input', 'Expected an empty JSON object.');
    }
  }

  function resolveWebAuthnContext(c: Context) {
    const requestOrigin = c.req.header('origin');
    const urlOrigin = new URL(c.req.url).origin;
    const requestAllowedOrigins = [...new Set([...allowedBrowserOrigins, urlOrigin])];
    const effectiveOrigin = requestOrigin ?? mcp.publicUrl.origin;
    const parsedOrigin = URL.parse(effectiveOrigin) ?? mcp.publicUrl;
    const rpId = parsedOrigin.hostname.replace(/^\[|\]$/g, '').toLowerCase();
    return { requestOrigin, requestAllowedOrigins, rpId };
  }

  const oidcTestLimits = new Map<string, { end: number; count: number }>();

  function assertOidcTestNotLimited(c: Context) {
    const tag = access.peer(c);
    const currentMs = now().getTime();
    const existing = oidcTestLimits.get(tag);
    const bucket =
      existing && existing.end > currentMs ? existing : { count: 0, end: currentMs + 60_000 };
    bucket.count += 1;
    oidcTestLimits.delete(tag);
    oidcTestLimits.set(tag, bucket);
    if (oidcTestLimits.size > 10_000) {
      const oldest = oidcTestLimits.keys().next().value;
      if (oldest !== undefined) oidcTestLimits.delete(oldest);
    }
    if (bucket.count > 30) {
      throw new RateLimitedError(bucket.end, currentMs);
    }
  }

  app.get(prefix + '/site-config', (c) => c.json({ analytics: null }));
  app.get(prefix + '/mcp/onboarding', async (c) => {
    if (deps.clientsOnly) {
      throw new PanoptesError('forbidden', 'A private service grant is required.');
    }
    await access.session(c);
    return c.json(
      buildMcpOnboarding({
        settings: mcp,
        clientPort: deps.clientPort,
        hasGateway,
        publicMcpEnabled,
      })
    );
  });
  app.get(prefix + '/auth/methods', async (c) => {
    const activeOidc = await resolveOidcForStatus();
    return c.json({
      password: localAuthEnabled,
      passkey: localAuthEnabled,
      gateway: hasGateway,
      oidc: {
        enabled: activeOidc !== undefined,
        label: activeOidc ? activeOidc.label : 'SSO',
      },
    });
  });

  app.post(prefix + '/auth/oidc/test', async (c) => {
    if (deps.clientsOnly) {
      throw new PanoptesError('forbidden', 'A private service grant is required.');
    }
    const session = await access.session(c);
    if (session.account.role !== 'admin') {
      await writeAudit(db, {
        actor: session.actor,
        capability: 'oidc.config_test',
        args: {},
        outcome: 'denied',
        errorCode: 'forbidden',
      });
      throw new PanoptesError('forbidden', 'Administrator access is required.');
    }
    if (hasGateway || isGatewayEnvActive(deps.env ?? process.env)) {
      throw new PanoptesError(
        'forbidden',
        'OIDC is disabled while an upstream access gateway is active.'
      );
    }
    assertOidcTestNotLimited(c);
    let bodyObj: Record<string, unknown> = {};
    if (c.req.raw.body) {
      let raw: Buffer;
      try {
        raw = await boundedBody(c, 4096);
      } catch {
        throw new PanoptesError('invalid_input', 'Expected a bounded JSON object.');
      }
      if (raw.length > 0) {
        let decoded: unknown;
        try {
          decoded = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
        } catch {
          throw new PanoptesError('invalid_input', 'Expected a bounded JSON object.');
        }
        if (!decoded || typeof decoded !== 'object' || Array.isArray(decoded)) {
          throw new PanoptesError('invalid_input', 'Expected a bounded JSON object.');
        }
        bodyObj = decoded as Record<string, unknown>;
      }
    }
    const parsed = z
      .strictObject({
        issuer: z.string().max(2048).optional(),
      })
      .safeParse(bodyObj);
    if (!parsed.success) {
      throw new PanoptesError('invalid_input', 'Invalid OIDC discovery test payload.');
    }
    let targetIssuer = parsed.data.issuer?.trim();
    if (!targetIssuer) {
      const effectiveEnv = deps.env ?? process.env;
      targetIssuer =
        deps.oidc?.issuer ??
        effectiveEnv.PANOPTES_OIDC_ISSUER?.trim() ??
        (await loadRuntimeOidcSettings(db, effectiveEnv))?.issuer;
    }
    if (!targetIssuer) {
      return c.json({ ok: false, error: 'No OIDC issuer URL is configured.' });
    }
    const result = await testOidcDiscovery(targetIssuer, deps.oidcOptions);
    return c.json(result);
  });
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
      return c.json({ account: current.account, app_version: PANOPTES_VERSION });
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
    return c.json({ account: session.account, app_version: PANOPTES_VERSION });
  });
  app.delete(prefix + '/session', async (c) => {
    await signOut(db, await access.session(c), access.peer(c));
    deleteCookie(c, cookieName, access.cookieOptions(c));
    return c.json({ ok: true });
  });

  app.post(prefix + '/session/password', async (c) => {
    access.assertNotLimited(c);
    access.assertBrowserWrite(c);
    assertLocalAuthAllowed();
    if (c.req.header('authorization') !== undefined)
      throw new PanoptesError('invalid_input', 'Sign in using one method.');
    const parsed = z
      .strictObject({
        email: z.string().min(1).max(254),
        password: z.string().min(1).max(128),
      })
      .safeParse(await jsonObject(c, 16_384));
    if (!parsed.success) {
      throw new PanoptesError('invalid_input', 'Email and password are required.');
    }
    const current = await signInWithPassword(
      db,
      now,
      parsed.data.email,
      parsed.data.password,
      getCookie(c, cookieName),
      access.peer(c)
    );
    if (!current) return access.denied(c, 'password');
    setCookie(c, cookieName, current.value, {
      ...access.cookieOptions(c),
      maxAge: lifetimeSeconds,
    });
    return c.json({ account: current.account });
  });

  app.post(prefix + '/auth/passkey/login/options', async (c) => {
    access.assertNotLimited(c);
    access.assertBrowserWrite(c);
    assertLocalAuthAllowed();
    if (c.req.header('authorization') !== undefined)
      throw new PanoptesError('invalid_input', 'Sign in using one method.');
    assertChallengeNotLimited(c);
    await expectEmptyJsonBody(c);
    const { rpId } = resolveWebAuthnContext(c);
    const time = now();
    await db`delete from webauthn_challenges where expires_at <= ${time}`;
    const challenge = generateWebAuthnChallenge();
    const expiresAt = new Date(time.getTime() + WEBAUTHN_CHALLENGE_TTL_MS);
    await db`
      insert into webauthn_challenges (challenge, kind, account_id, expires_at, created_at)
      values (${challenge}, 'authenticate', null, ${expiresAt}, ${time})`;
    return c.json({
      challenge,
      rpId,
      timeout: WEBAUTHN_CHALLENGE_TTL_MS,
      userVerification: 'preferred',
      allowCredentials: [],
    });
  });

  app.post(prefix + '/auth/passkey/login/verify', async (c) => {
    access.assertNotLimited(c);
    access.assertBrowserWrite(c);
    assertLocalAuthAllowed();
    if (c.req.header('authorization') !== undefined)
      throw new PanoptesError('invalid_input', 'Sign in using one method.');
    const parsed = z
      .strictObject({
        id: z.string().min(1).max(1400),
        response: z.strictObject({
          clientDataJSON: z.string().min(1).max(8192),
          authenticatorData: z.string().min(1).max(8192),
          signature: z.string().min(1).max(2048),
          userHandle: z.string().max(1024).nullable().optional(),
        }),
      })
      .safeParse(await jsonObject(c, 16_384));
    if (!parsed.success) {
      throw new PanoptesError('invalid_input', 'Passkey assertion payload is invalid.');
    }
    const candidateChallenge = extractChallengeFromClientData(parsed.data.response.clientDataJSON);
    if (!candidateChallenge) return access.denied(c, 'passkey');

    const time = now();
    // Atomically consume the single-use challenge before verifying signature so replays cannot retry.
    const [consumed] = await db<{ id: string; challenge: string }[]>`
      delete from webauthn_challenges
      where challenge = ${candidateChallenge}
        and kind = 'authenticate'
        and account_id is null
        and expires_at > ${time}
      returning id, challenge`;
    if (!consumed) return access.denied(c, 'passkey');

    const { requestOrigin, requestAllowedOrigins, rpId } = resolveWebAuthnContext(c);
    const previous = getCookie(c, cookieName);
    const peer = access.peer(c);
    const signedIn = await db.begin(async (tx) => {
      await tx`set local lock_timeout='5s'`;
      const [row] = await tx<
        {
          id: string;
          account_id: string;
          public_key_spki: Uint8Array;
          algorithm: number;
          sign_count: string;
        }[]
      >`
        select pk.id, pk.account_id, pk.public_key_spki, pk.algorithm, pk.sign_count
        from account_passkeys pk
        join accounts a on a.id = pk.account_id
        where pk.credential_id = ${parsed.data.id}
          and a.disabled_at is null
        for update of pk, a`;
      if (!row) return null;
      let verified: { newSignCount: number };
      try {
        verified = verifyAuthenticationResponse({
          clientDataJSON: parsed.data.response.clientDataJSON,
          authenticatorData: parsed.data.response.authenticatorData,
          signature: parsed.data.response.signature,
          expectedChallenge: consumed.challenge,
          expectedOrigins: requestAllowedOrigins,
          ...(requestOrigin !== undefined && { expectedOrigin: requestOrigin }),
          expectedRpId: rpId,
          publicKeySpki: row.public_key_spki,
          algorithm: row.algorithm,
          storedSignCount: Number(row.sign_count),
        });
      } catch {
        return null;
      }
      const clock = now();
      await tx`
        update account_passkeys
        set sign_count = ${verified.newSignCount}, last_used_at = ${clock}
        where id = ${row.id}`;
      return issuePasskeySession(tx, () => clock, row.account_id, previous, peer);
    });
    if (!signedIn) return access.denied(c, 'passkey');
    setCookie(c, cookieName, signedIn.value, {
      ...access.cookieOptions(c),
      maxAge: lifetimeSeconds,
    });
    return c.json({ account: signedIn.account });
  });

  app.get(prefix + '/account/security', async (c) => {
    const session = await access.session(c);
    assertLocalAuthAllowed();
    const [passwordRow] = await db<{ updated_at: Date }[]>`
      select updated_at from account_passwords where account_id = ${session.account.id}`;
    const passkeys = await db<
      { id: string; label: string; created_at: Date; last_used_at: Date | null }[]
    >`
      select id, label, created_at, last_used_at
      from account_passkeys
      where account_id = ${session.account.id}
      order by created_at desc`;
    return c.json({
      local_auth_enabled: true,
      has_password: passwordRow !== undefined,
      password_updated_at: passwordRow?.updated_at ?? null,
      passkeys,
    });
  });

  app.put(prefix + '/account/password', async (c) => {
    const session = await access.session(c);
    assertLocalAuthAllowed();
    const parsed = z
      .strictObject({
        current_password: z.string().min(1).max(128).optional(),
        new_password: z.string().min(1).max(128),
        revoke_other_sessions: z.boolean().optional(),
      })
      .safeParse(await jsonObject(c, 16_384));
    if (!parsed.success) {
      throw new PanoptesError('invalid_input', 'Check the supplied password fields.');
    }
    validatePasswordPolicy(parsed.data.new_password);
    const [existing] = await db<{ password_hash: string }[]>`
      select password_hash from account_passwords where account_id = ${session.account.id}`;
    if (existing !== undefined) {
      const valid =
        parsed.data.current_password !== undefined &&
        (await verifyPassword(parsed.data.current_password, existing.password_hash));
      if (!valid) return access.denied(c, 'password');
    }
    const newHash = await hashPassword(parsed.data.new_password);
    const revokeOther = parsed.data.revoke_other_sessions === true;
    const updatedAt = await db.begin(async (tx) => {
      await tx`set local lock_timeout='5s'`;
      const [acct] = await tx<{ id: string }[]>`
        select id from accounts where id = ${session.account.id} and disabled_at is null for update`;
      if (!acct) throw new PanoptesError('unauthenticated', 'Account is unavailable.');
      const [currentPw] = await tx<{ password_hash: string }[]>`
        select password_hash from account_passwords where account_id = ${session.account.id} for update`;
      if ((existing?.password_hash ?? null) !== (currentPw?.password_hash ?? null)) {
        throw new PanoptesError('conflict', 'Password changed concurrently. Retry.');
      }
      const clock = now();
      await tx`
        insert into account_passwords (account_id, password_hash, updated_at)
        values (${session.account.id}, ${newHash}, ${clock})
        on conflict (account_id) do update
          set password_hash = excluded.password_hash,
              updated_at = excluded.updated_at`;
      if (revokeOther) {
        await tx`delete from sessions where account_id = ${session.account.id} and id <> ${session.session_id}`;
      }
      await writeAudit(tx, {
        actor: session.actor,
        capability: 'account.password_set',
        args: { replaced: existing !== undefined, revoke_other_sessions: revokeOther },
        outcome: 'ok',
        errorCode: null,
      });
      return clock;
    });
    return c.json({ ok: true, updated_at: updatedAt });
  });

  app.delete(prefix + '/account/password', async (c) => {
    const session = await access.session(c);
    assertLocalAuthAllowed();
    const parsed = z
      .strictObject({
        current_password: z.string().min(1).max(128),
      })
      .safeParse(await jsonObject(c, 16_384));
    if (!parsed.success) {
      throw new PanoptesError('invalid_input', 'Current password is required.');
    }
    const [existing] = await db<{ password_hash: string }[]>`
      select password_hash from account_passwords where account_id = ${session.account.id}`;
    const valid = await verifyPassword(
      parsed.data.current_password,
      existing?.password_hash ?? null
    );
    if (!existing || !valid) return access.denied(c, 'password');
    await db.begin(async (tx) => {
      await tx`set local lock_timeout='5s'`;
      const [acct] = await tx<{ id: string }[]>`
        select id from accounts where id = ${session.account.id} and disabled_at is null for update`;
      if (!acct) throw new PanoptesError('unauthenticated', 'Account is unavailable.');
      const deleted = await tx<{ account_id: string }[]>`
        delete from account_passwords
        where account_id = ${session.account.id} and password_hash = ${existing.password_hash}
        returning account_id`;
      if (!deleted.length) {
        throw new PanoptesError('conflict', 'Password changed concurrently. Retry.');
      }
      await writeAudit(tx, {
        actor: session.actor,
        capability: 'account.password_clear',
        args: {},
        outcome: 'ok',
        errorCode: null,
      });
    });
    return c.json({ ok: true });
  });

  app.post(prefix + '/account/passkeys/options', async (c) => {
    const session = await access.session(c);
    assertLocalAuthAllowed();
    assertChallengeNotLimited(c);
    await expectEmptyJsonBody(c);
    const existing = await db<{ credential_id: string; transports: string[] }[]>`
      select credential_id, transports
      from account_passkeys
      where account_id = ${session.account.id}
      order by created_at desc`;
    if (existing.length >= MAX_PASSKEYS_PER_ACCOUNT) {
      throw new PanoptesError('conflict', 'Maximum number of passkeys reached.');
    }
    const { rpId } = resolveWebAuthnContext(c);
    const time = now();
    await db`delete from webauthn_challenges where expires_at <= ${time}`;
    const challenge = generateWebAuthnChallenge();
    const expiresAt = new Date(time.getTime() + WEBAUTHN_CHALLENGE_TTL_MS);
    await db`
      insert into webauthn_challenges (challenge, kind, account_id, expires_at, created_at)
      values (${challenge}, 'register', ${session.account.id}, ${expiresAt}, ${time})`;
    return c.json({
      challenge,
      rp: { id: rpId, name: 'Panoptes' },
      user: {
        id: Buffer.from(session.account.id, 'utf8').toString('base64url'),
        name: session.account.email,
        displayName: session.account.display_name,
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -8 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: {
        residentKey: 'required',
        requireResidentKey: true,
        userVerification: 'preferred',
      },
      excludeCredentials: existing.map((row) => ({
        type: 'public-key',
        id: row.credential_id,
        ...(row.transports.length > 0 && { transports: row.transports }),
      })),
      timeout: WEBAUTHN_CHALLENGE_TTL_MS,
      attestation: 'none',
    });
  });

  app.post(prefix + '/account/passkeys/verify', async (c) => {
    const session = await access.session(c);
    assertLocalAuthAllowed();
    const NUL = String.fromCharCode(0);
    const parsed = z
      .strictObject({
        label: z
          .string()
          .min(1)
          .max(80)
          .refine(
            (value) => value.trim().length >= 1 && !value.includes(NUL) && value.isWellFormed()
          ),
        response: z.strictObject({
          clientDataJSON: z.string().min(1).max(8192),
          attestationObject: z.string().min(1).max(24_576),
          transports: z.array(z.string().min(1).max(32)).max(16).optional(),
        }),
      })
      .safeParse(await jsonObject(c, 32_768));
    if (!parsed.success) {
      throw new PanoptesError('invalid_input', 'Check the supplied passkey registration fields.');
    }
    const candidateChallenge = extractChallengeFromClientData(parsed.data.response.clientDataJSON);
    if (!candidateChallenge) {
      throw new PanoptesError('invalid_input', 'Passkey registration challenge is invalid.');
    }
    const time = now();
    const [consumed] = await db<{ id: string; challenge: string }[]>`
      delete from webauthn_challenges
      where challenge = ${candidateChallenge}
        and kind = 'register'
        and account_id = ${session.account.id}
        and expires_at > ${time}
      returning id, challenge`;
    if (!consumed) {
      throw new PanoptesError(
        'invalid_input',
        'Passkey registration challenge expired or invalid.'
      );
    }
    const { requestOrigin, requestAllowedOrigins, rpId } = resolveWebAuthnContext(c);
    const verified = verifyRegistrationResponse({
      clientDataJSON: parsed.data.response.clientDataJSON,
      attestationObject: parsed.data.response.attestationObject,
      expectedChallenge: consumed.challenge,
      expectedOrigins: requestAllowedOrigins,
      ...(requestOrigin !== undefined && { expectedOrigin: requestOrigin }),
      expectedRpId: rpId,
    });
    const transports = [
      ...new Set(
        (parsed.data.response.transports ?? []).filter((entry) =>
          ALLOWED_WEBAUTHN_TRANSPORTS.has(entry)
        )
      ),
    ];
    const label = parsed.data.label.trim();
    const passkey = await db.begin(async (tx) => {
      await tx`set local lock_timeout='5s'`;
      const [acct] = await tx<{ id: string }[]>`
        select id from accounts where id = ${session.account.id} and disabled_at is null for update`;
      if (!acct) throw new PanoptesError('unauthenticated', 'Account is unavailable.');
      const [countRow] = await tx<{ n: number }[]>`
        select count(*)::int as n from account_passkeys where account_id = ${session.account.id}`;
      if ((countRow?.n ?? 0) >= MAX_PASSKEYS_PER_ACCOUNT) {
        throw new PanoptesError('conflict', 'Maximum number of passkeys reached.');
      }
      const clock = now();
      const [inserted] = await tx<
        { id: string; label: string; created_at: Date; last_used_at: Date | null }[]
      >`
        insert into account_passkeys
          (account_id, credential_id, public_key_spki, algorithm, sign_count, transports, label, created_at)
        values
          (${session.account.id}, ${verified.credentialId}, ${verified.publicKeySpki},
           ${verified.algorithm}, ${verified.signCount}, ${transports}, ${label}, ${clock})
        on conflict (credential_id) do nothing
        returning id, label, created_at, last_used_at`;
      if (!inserted) {
        throw new PanoptesError('conflict', 'This passkey is already registered.');
      }
      await writeAudit(tx, {
        actor: session.actor,
        capability: 'account.passkey_register',
        args: { passkey_id: inserted.id, algorithm: verified.algorithm },
        outcome: 'ok',
        errorCode: null,
      });
      return inserted;
    });
    return c.json({ passkey });
  });

  app.delete(prefix + '/account/passkeys/:id', async (c) => {
    const session = await access.session(c);
    assertLocalAuthAllowed();
    const parsedId = z.guid().safeParse(c.req.param('id'));
    if (!parsedId.success) {
      throw new PanoptesError('invalid_input', 'Invalid passkey id.');
    }
    await db.begin(async (tx) => {
      const [deleted] = await tx<{ id: string }[]>`
        delete from account_passkeys
        where id = ${parsedId.data} and account_id = ${session.account.id}
        returning id`;
      if (!deleted) throw new PanoptesError('not_found', 'Passkey not found.');
      await writeAudit(tx, {
        actor: session.actor,
        capability: 'account.passkey_delete',
        args: { passkey_id: deleted.id },
        outcome: 'ok',
        errorCode: null,
      });
    });
    return c.json({ ok: true });
  });

  app.get(prefix + '/capabilities', async (c) => {
    const actor = await access.actor(c);
    const capabilities = registry
      .filter(
        (entry) =>
          !(hasGateway && entry.name === 'accounts.create_signin_link') &&
          !(isTelemetryIngestCapability(entry.name) && !permitsTelemetryIngestActor(actor)) &&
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
  const runCapability = async (c: Context, capabilityName: string) => {
    if (isTelemetryIngestCapability(capabilityName)) {
      if (hasGateway || (deps.oidc && deps.clientPort)) {
        throw new PublicError('forbidden', WRONG_LISTENER);
      }
      const telemetryActor = await authenticateTelemetryActor(c, access, db, capabilityName);
      const rateLimitScope =
        capabilityName === 'siem.ingest'
          ? 'siem_ingest'
          : capabilityName === 'edr.ingest'
            ? 'edr_ingest'
            : 'edr_heartbeat';
      const limitDecision = consumeTelemetryRateLimit(rateLimitScope, telemetryActor, now());
      if (!limitDecision.allowed) {
        c.header('retry-after', String(limitDecision.retryAfterSeconds));
        throw new PanoptesError(
          'rate_limited',
          'Telemetry ingest rate limit exceeded. Please wait before retrying.'
        );
      }
      const maxBytes =
        capabilityName === 'siem.ingest'
          ? SIEM_MAX_BYTES
          : capabilityName === 'edr.ingest'
            ? EDR_MAX_BYTES
            : HEARTBEAT_MAX_BYTES;
      const args = await jsonObject(c, maxBytes);
      const result = await invokeTelemetryIngestCapability(
        {
          db,
          actor: telemetryActor,
          now,
          signal: c.req.raw.signal,
        },
        capabilityName,
        args
      );
      return c.json({ result });
    }
    const actor = await access.actor(c);
    if (hasGateway && capabilityName === 'accounts.create_signin_link') {
      await writeAudit(db, {
        actor,
        capability: 'accounts.create_signin_link',
        args: {},
        outcome: 'denied',
        errorCode: 'forbidden',
      });
      throw new PanoptesError('forbidden', 'Sign-in links are disabled.');
    }
    const args = await jsonObject(c, LARGE_INPUTS.get(capabilityName));
    if (capabilityName === 'findings.remediation_brief') {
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
    if (capabilityName === 'models.provider_models_list') {
      const result = await invokeLiteLlmModelsDiscovery(
        {
          db,
          actor,
          now,
          signal: c.req.raw.signal,
          ...(deps.env !== undefined && { env: deps.env }),
        },
        args
      );
      return c.json({ result });
    }
    const isOidcConfigCap =
      capabilityName === 'oidc.config_get' ||
      capabilityName === 'oidc.config_save' ||
      capabilityName === 'oidc.config_clear';
    const baseEnv = deps.env ?? process.env;
    const defaultCapabilityEnv: Readonly<Record<string, string | undefined>> =
      baseEnv.PANOPTES_PUBLIC_URL?.trim()
        ? baseEnv
        : { ...baseEnv, PANOPTES_PUBLIC_URL: mcp.publicUrl.origin };
    const invokeEnv = isOidcConfigCap ? oidcCapabilityEnv() : defaultCapabilityEnv;
    const result = await invoke(
      {
        db,
        actor,
        now,
        signal: c.req.raw.signal,
        env: invokeEnv,
      },
      capabilityName,
      args
    );
    return c.json({ result });
  };
  app.post('/api/v1/capabilities/:name', async (c) => {
    const name = c.req.param('name');
    try {
      return await runCapability(c, name);
    } catch (error) {
      throw inputError(
        error,
        registry.find((entry) => entry.name === name)
      );
    }
  });
  app.all('/mcp', (c) => serveMcp(c, access, mcp));
  app.get('*', (c) => {
    const effectiveEnv = deps.env ?? process.env;
    return siteResponse(deps.siteDir, c.req.path, gatewayMeta ?? false, deps.clientPort, {
      instanceName: effectiveEnv.PANOPTES_INSTANCE_NAME,
      publicOrigin: effectiveEnv.PANOPTES_PUBLIC_URL?.trim() || mcp.publicUrl.origin,
    });
  });
  return app;
}
