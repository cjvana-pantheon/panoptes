import type { PlanTransport } from './plan/wire.js';
import { existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { isIP } from 'node:net';
import type { Sql } from '@panoptes/db';
import { getRequestListener } from '@hono/node-server';
import { z } from 'zod';
import { readAccessConfig, type CloudflareAccess } from './cloudflare-access.js';
import { readOidcConfig, type OidcConfigOptions, type OidcProvider } from './oidc.js';
import {
  readGatewayJwtConfig,
  readTrustedProxyConfig,
  type AccessGateway,
} from './trusted-proxy.js';
import { createApp, type AppDeps, type RequestLogLine } from './app.js';
import type { McpSettings } from './mcp.js';

export const DEFAULT_PORT = 58080;
export const DEFAULT_BIND = '127.0.0.1';

export function isContainerRuntime(
  env: Readonly<Record<string, string | undefined>> = process.env
): boolean {
  return (
    existsSync('/.dockerenv') ||
    existsSync('/run/.containerenv') ||
    Boolean(env.KUBERNETES_SERVICE_HOST)
  );
}

export function isLoopbackBindHost(host: string): boolean {
  return ['127.0.0.1', '::1', 'localhost'].includes(host.toLowerCase());
}

export function isWildcardBindHost(host: string): boolean {
  return host === '0.0.0.0' || host === '::';
}

// eslint-disable-next-line no-control-regex
const CONTROL_OR_SPACE_RE = /[\x00-\x20\x7f]/;

function origin(value: string) {
  const parsed = URL.parse(value);
  if (
    !parsed ||
    !['http:', 'https:'].includes(parsed.protocol) ||
    parsed.username ||
    parsed.password ||
    parsed.pathname !== '/' ||
    parsed.search ||
    parsed.hash
  )
    throw new Error('Expected an HTTP origin.');
  return parsed.origin;
}

/**
 * Parses and strictly validates comma-separated additional allowed Host header values
 * (`hostname` or `hostname:port`, plus IPv4 / bracketed IPv6 literals) for multi-host access.
 */
export function parseAllowedHosts(raw: string | undefined): string[] {
  if (!raw || raw.trim() === '') return [];
  const entries = raw.split(',');
  const result: string[] = [];
  const seen = new Set<string>();

  for (const part of entries) {
    const entry = part.trim();
    if (
      entry === '' ||
      entry.length > 255 ||
      CONTROL_OR_SPACE_RE.test(entry) ||
      entry.includes('*') ||
      entry.includes('/') ||
      entry.includes('?') ||
      entry.includes('#') ||
      entry.includes('@')
    ) {
      throw new Error('Invalid PANOPTES_ALLOWED_HOSTS entry.');
    }
    const parsed = URL.parse('https://' + entry);
    if (
      !parsed ||
      parsed.username !== '' ||
      parsed.password !== '' ||
      parsed.pathname !== '/' ||
      parsed.search !== '' ||
      parsed.hash !== '' ||
      parsed.host.toLowerCase() !== entry.toLowerCase()
    ) {
      throw new Error('Invalid PANOPTES_ALLOWED_HOSTS entry.');
    }
    const hostNoBrackets =
      parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']')
        ? parsed.hostname.slice(1, -1)
        : parsed.hostname;
    if (
      hostNoBrackets.endsWith('.') ||
      (isIP(hostNoBrackets) === 0 && !z.hostname().safeParse(hostNoBrackets).success)
    ) {
      throw new Error('Invalid PANOPTES_ALLOWED_HOSTS entry.');
    }
    if (parsed.port) {
      if (!/^[1-9][0-9]{0,4}$/.test(parsed.port) || Number(parsed.port) > 65535) {
        throw new Error('Invalid PANOPTES_ALLOWED_HOSTS entry.');
      }
    }
    const normalized = parsed.host.toLowerCase();
    if (!seen.has(normalized)) {
      seen.add(normalized);
      result.push(normalized);
    }
  }
  return result;
}

export function readConfig(env: Readonly<Record<string, string | undefined>>) {
  const databaseUrl = env.PANOPTES_APP_DATABASE_URL;
  if (!databaseUrl) throw new Error('Set the application database URL.');
  const raw = env.PANOPTES_PORT || String(DEFAULT_PORT);
  if (!/^[1-9][0-9]{0,4}$/.test(raw) || Number(raw) > 65535) throw new Error('Invalid API port.');
  const port = Number(raw);
  const publicUrl = origin(env.PANOPTES_PUBLIC_URL || 'http://' + DEFAULT_BIND + ':' + port);
  const allowedOrigins =
    env.PANOPTES_ALLOWED_ORIGINS?.split(',')
      .map((s) => s.trim())
      .filter(Boolean)
      .map(origin) ?? [];
  const allowedHosts = parseAllowedHosts(env.PANOPTES_ALLOWED_HOSTS);
  const header = env.PANOPTES_CLIENT_ADDRESS_HEADER || undefined;
  if (header && !/^[a-z0-9-]{1,64}$/i.test(header))
    throw new Error('Invalid client address header.');

  const cloudflare = readAccessConfig(env, publicUrl);
  const oidc = readOidcConfig(env, publicUrl);
  const trustedProxy = readTrustedProxyConfig(env, publicUrl);
  const gatewayJwt = readGatewayJwtConfig(env, publicUrl);

  const activeModes: string[] = [];
  if (cloudflare) activeModes.push('Cloudflare Access');
  if (oidc) activeModes.push('OIDC SSO');
  if (trustedProxy) activeModes.push('Trusted Proxy');
  if (gatewayJwt) activeModes.push('Gateway JWT');
  if (activeModes.length > 1) {
    if (activeModes.length === 2 && cloudflare && oidc) {
      throw new Error('Choose either Cloudflare Access or OIDC SSO, not both.');
    }
    throw new Error(
      `Enable at most one access gateway mode, not multiple (${activeModes.join(', ')}).`
    );
  }

  const hasGateway = Boolean(cloudflare || trustedProxy || gatewayJwt);
  const hasAnyAccessMode = Boolean(hasGateway || oidc);
  const localAuthEnabled = env.PANOPTES_LOCAL_AUTH_ENABLED?.trim().toLowerCase() !== 'false';
  const publicMcpEnabled = env.PANOPTES_PUBLIC_MCP_ENABLED?.trim().toLowerCase() === 'true';
  const clientPort = env.PANOPTES_ACCESS_CLIENT_PORT || undefined;
  const clientHostname = env.PANOPTES_ACCESS_CLIENT_BIND?.trim() || undefined;
  if (hasGateway && port === 80) throw new Error('Use a non-default HTTP port for Access.');
  if (hasGateway && allowedOrigins.length > 0)
    throw new Error('Access requires a single public origin.');
  if (
    clientPort &&
    (!hasAnyAccessMode ||
      !/^[1-9][0-9]{0,4}$/.test(clientPort) ||
      Number(clientPort) === 80 ||
      Number(clientPort) > 65535 ||
      Number(clientPort) === port)
  )
    throw new Error('Use a distinct private client port with Access.');
  if (clientHostname && !isLoopbackBindHost(clientHostname) && !isWildcardBindHost(clientHostname))
    throw new Error('Invalid private client bind address.');
  return {
    ...(cloudflare && { cloudflare }),
    ...(oidc && { oidc }),
    ...(trustedProxy && { trustedProxy }),
    ...(gatewayJwt && { gatewayJwt }),
    ...(clientPort && { clientPort: Number(clientPort) }),
    ...(clientHostname && { clientHostname }),
    ...(allowedHosts.length > 0 && { allowedHosts }),
    databaseUrl,
    planDirectory: env.PANOPTES_CHATGPT_LOCAL_DIR || undefined,
    hostname: env.PANOPTES_BIND || DEFAULT_BIND,
    port,
    siteDir: env.PANOPTES_SITE_DIR || undefined,
    publicUrl,
    allowedOrigins,
    localAuthEnabled,
    publicMcpEnabled,
    clientAddressHeader: header?.toLowerCase(),
  };
}

export interface ServerOptions {
  cloudflare?: CloudflareAccess;
  oidc?: OidcProvider | undefined;
  oidcOptions?: OidcConfigOptions | undefined;
  trustedProxy?: AccessGateway | undefined;
  gatewayJwt?: AccessGateway | undefined;
  gateway?: AccessGateway | undefined;
  clientPort?: number;
  clientHostname?: string | undefined;
  allowContainerBridgeBind?: boolean | undefined;
  allowPrivateLocalPeers?: boolean | undefined;
  clientsOnly?: AppDeps['clientsOnly'];
  usage?: AppDeps['usage'];
  planDirectory?: string | undefined;
  planTransport?: PlanTransport;
  // Synthetic plan transports can observe scheduling without replacing the real clock.
  schedulePlan?: (run: () => void, delay: number) => NodeJS.Timeout;
  planMode?: 'browser' | 'device';
  db: Sql;
  port: number;
  hostname: string;
  publicUrl?: string;
  allowedOrigins?: readonly string[];
  allowedHosts?: readonly string[];
  localAuthEnabled?: boolean | undefined;
  publicMcpEnabled?: boolean | undefined;
  clientAddressHeader?: string | undefined;
  siteDir?: string | undefined;
  log?: (line: RequestLogLine) => void;
  now?: () => Date;
  env?: Readonly<Record<string, string | undefined>> | undefined;
  modelProvider?: AppDeps['modelProvider'];
}
export interface RunningServer {
  port: number;
  stop: (graceMs?: number) => Promise<void>;
}

export async function startServer(options: ServerOptions): Promise<RunningServer> {
  const configuredGateways = [
    options.cloudflare,
    options.oidc,
    options.trustedProxy,
    options.gatewayJwt,
    options.gateway,
  ].filter(Boolean);
  if (configuredGateways.length > 1) {
    throw new Error('Enable at most one access gateway mode per server.');
  }
  const activeGateway = options.gateway ?? options.trustedProxy ?? options.gatewayJwt;
  const hasGateway = Boolean(options.cloudflare || activeGateway);
  const hasAnyAccessMode = Boolean(hasGateway || options.oidc);
  const containerBridge =
    options.allowContainerBridgeBind ?? isContainerRuntime(options.env ?? process.env);

  if (
    options.clientsOnly &&
    (hasAnyAccessMode ||
      options.siteDir ||
      options.planDirectory ||
      options.publicUrl ||
      options.publicMcpEnabled)
  )
    throw new Error('The private client listener cannot serve a browser application.');
  if (
    options.clientsOnly &&
    !isLoopbackBindHost(options.hostname) &&
    !(containerBridge && isWildcardBindHost(options.hostname))
  )
    throw new Error('The private client listener must bind to a loopback address.');
  if (options.clientPort && !hasAnyAccessMode)
    throw new Error('The private client listener requires an Access installation.');
  let port = options.port;
  const mcp: McpSettings = {
    publicUrl: new URL(
      options.publicUrl ? origin(options.publicUrl) : 'http://' + DEFAULT_BIND + ':' + port
    ),
    allowedOrigins: options.allowedOrigins ?? [],
    port: () => port,
  };
  const plan =
    !hasGateway &&
    !options.clientsOnly &&
    options.planDirectory &&
    mcp.publicUrl.protocol === 'http:' &&
    mcp.publicUrl.hostname === '127.0.0.1' &&
    !options.clientAddressHeader
      ? new (await import('./plan/service.js')).LocalPlan({
          mode: options.planMode ?? (options.hostname === '127.0.0.1' ? 'browser' : 'device'),
          db: options.db,
          directory: options.planDirectory,
          now: options.now ?? (() => new Date()),
          ...(options.planTransport ? { transport: options.planTransport } : {}),
        })
      : undefined;
  await plan?.initialize();
  const allowPrivateLocalPeers =
    options.allowPrivateLocalPeers ?? (containerBridge && !isLoopbackBindHost(options.hostname));
  const app = createApp({ ...options, allowPrivateLocalPeers, mcp, plan });
  const route = getRequestListener(app.fetch, {
    overrideGlobalObjects: false,
    autoCleanupIncoming: true,
    errorHandler: () => new Response(null, { status: 400 }),
  });
  const server = createServer({ headersTimeout: 15_000, requestTimeout: 30_000 }, (req, res) => {
    void route(req, res).catch(() => {
      if (!res.headersSent) res.writeHead(500);
      res.end();
    });
  });
  server.on('clientError', (_, stream) => {
    if (stream.writable)
      stream.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n');
    else stream.destroy();
  });
  await new Promise<void>((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, options.hostname, () => {
      server.off('error', reject);
      resolve();
    });
  });
  const bound = server.address();
  if (!bound || typeof bound === 'string') throw new Error('No HTTP port available.');
  port = bound.port;
  if (!options.publicUrl) mcp.publicUrl.port = String(port);

  plan?.startLoop(options.planTransport ? options.schedulePlan : undefined);
  let closing: Promise<void> | undefined;
  function stop(graceMs = 10_000) {
    closing ??= new Promise<void>((resolve) => {
      const timer = setTimeout(() => server.closeAllConnections(), Math.max(0, graceMs));
      timer.unref();
      server.close(() => {
        clearTimeout(timer);
        resolve();
      });
    });
    return Promise.all([closing, plan?.stop()]).then(() => undefined);
  }
  if (!options.clientPort) return { port, stop };
  const clientHostname =
    options.clientHostname ??
    (containerBridge && isWildcardBindHost(options.hostname) ? options.hostname : DEFAULT_BIND);
  // Independent dispatcher. A request's Host header never selects a less restrictive mode.
  let clients: RunningServer;
  try {
    clients = await startServer({
      clientsOnly: {
        browserOrigin: mcp.publicUrl.origin,
        ...(activeGateway ? { blockedHeaders: activeGateway.assertionHeaders } : {}),
      },
      localAuthEnabled: false,
      db: options.db,
      hostname: clientHostname,
      port: options.clientPort,
      allowContainerBridgeBind: containerBridge,
      allowPrivateLocalPeers:
        options.allowPrivateLocalPeers ?? (containerBridge && !isLoopbackBindHost(clientHostname)),
      usage: options.usage,
      ...(options.log && { log: options.log }),
      ...(options.now && { now: options.now }),
      ...(options.env !== undefined && { env: options.env }),
      ...(options.modelProvider !== undefined && { modelProvider: options.modelProvider }),
    });
  } catch (error) {
    await stop();
    throw error;
  }
  return {
    port,
    async stop(graceMs) {
      await Promise.all([stop(graceMs), clients.stop(graceMs)]);
    },
  };
}
