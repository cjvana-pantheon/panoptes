import type { PlanTransport } from './plan/wire.js';
import { createServer } from 'node:http';
import type { Sql } from '@panoptes/db';
import { getRequestListener } from '@hono/node-server';
import { readAccessConfig, type CloudflareAccess } from './cloudflare-access.js';
import { readOidcConfig, type OidcProvider } from './oidc.js';
import { createApp, type AppDeps, type RequestLogLine } from './app.js';
import type { McpSettings } from './mcp.js';

export const DEFAULT_PORT = 58080;
export const DEFAULT_BIND = '127.0.0.1';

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
  const header = env.PANOPTES_CLIENT_ADDRESS_HEADER || undefined;
  if (header && !/^[a-z0-9-]{1,64}$/i.test(header))
    throw new Error('Invalid client address header.');
  const cloudflare = readAccessConfig(env, env.PANOPTES_PUBLIC_URL ?? publicUrl);
  const oidc = readOidcConfig(env, env.PANOPTES_PUBLIC_URL ?? publicUrl);
  if (cloudflare && oidc) {
    throw new Error('Choose either Cloudflare Access or OIDC SSO, not both.');
  }
  const clientPort = env.PANOPTES_ACCESS_CLIENT_PORT || undefined;
  if (cloudflare && port === 80) throw new Error('Use a non-default HTTP port for Access.');
  if (cloudflare && allowedOrigins.length > 0)
    throw new Error('Access requires a single public origin.');
  if (
    clientPort &&
    (!cloudflare ||
      !/^[1-9][0-9]{0,4}$/.test(clientPort) ||
      Number(clientPort) === 80 ||
      Number(clientPort) > 65535 ||
      Number(clientPort) === port)
  )
    throw new Error('Use a distinct private client port with Access.');
  return {
    ...(cloudflare && { cloudflare }),
    ...(oidc && { oidc }),
    ...(clientPort && { clientPort: Number(clientPort) }),
    databaseUrl,
    planDirectory: env.PANOPTES_CHATGPT_LOCAL_DIR || undefined,
    hostname: env.PANOPTES_BIND || DEFAULT_BIND,
    port,
    siteDir: env.PANOPTES_SITE_DIR || undefined,
    publicUrl,
    allowedOrigins,
    clientAddressHeader: header?.toLowerCase(),
  };
}

export interface ServerOptions {
  cloudflare?: CloudflareAccess;
  oidc?: OidcProvider | undefined;
  clientPort?: number;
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
  if (
    options.clientsOnly &&
    (options.cloudflare ||
      options.oidc ||
      options.siteDir ||
      options.planDirectory ||
      options.publicUrl)
  )
    throw new Error('The private client listener cannot serve a browser application.');
  if (options.clientPort && !options.cloudflare)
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
    !options.cloudflare &&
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
  const app = createApp({ ...options, mcp, plan });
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
  // Independent dispatcher. A request's Host header never selects a less restrictive mode.
  let clients: RunningServer;
  try {
    clients = await startServer({
      clientsOnly: { browserOrigin: mcp.publicUrl.origin },
      db: options.db,
      hostname: options.hostname,
      port: options.clientPort,
      usage: options.usage,
      ...(options.log && { log: options.log }),
      ...(options.now && { now: options.now }),
      ...(options.env !== undefined && { env: options.env }),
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
