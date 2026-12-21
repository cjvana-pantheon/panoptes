import { writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LATEST_PROTOCOL_VERSION } from '@modelcontextprotocol/server';
import { mintToken } from '@panoptes/capabilities';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { createApp } from './app.js';
import type { OidcProvider } from './oidc.js';
import { readConfig, startServer } from './server.js';
import { readTrustedProxyConfig } from './trusted-proxy.js';
import { PANOPTES_SERVER_NAME, PANOPTES_VERSION } from './version.js';

const SITE_ORIGIN = 'https://desk.example.test';
const FIXED_NOW = new Date('2026-12-15T12:00:00Z');

const INIT_BODY = JSON.stringify({
  jsonrpc: '2.0',
  id: 1,
  method: 'initialize',
  params: {
    protocolVersion: LATEST_PROTOCOL_VERSION,
    capabilities: {},
    clientInfo: { name: 'panoptes-public-mcp-test', version: '1.0.0' },
  },
});

const LIST_BODY = JSON.stringify({
  jsonrpc: '2.0',
  id: 2,
  method: 'tools/list',
  params: {},
});

function mcpHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    'content-type': 'application/json',
    accept: 'application/json, text/event-stream',
    'mcp-protocol-version': LATEST_PROTOCOL_VERSION,
    ...extra,
  };
}

interface HttpResult {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  text: string;
  json: <T = unknown>() => T;
}

/**
 * Sends a real HTTP/1.1 request over loopback TCP preserving the exact Host header
 * (Node fetch / undici silently overrides forbidden Host headers).
 */
function rawHttp(
  port: number,
  path: string,
  options: { method?: string; headers?: Record<string, string>; body?: string } = {}
): Promise<HttpResult> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        hostname: '127.0.0.1',
        port,
        path,
        method: options.method ?? 'GET',
        headers: options.headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            text,
            json: <T = unknown>() => JSON.parse(text) as T,
          });
        });
      }
    );
    req.on('error', reject);
    if (options.body !== undefined) req.write(options.body);
    req.end();
  });
}

function makeStubOidc(): OidcProvider {
  return {
    label: 'Authentik',
    issuer: 'https://id.example.test/application/o/panoptes/',
    startAuthorization() {
      return Promise.resolve({
        authorizeUrl: 'https://id.example.test/authorize?state=stub',
        cookieValue: 'stub-state',
      });
    },
    completeCallback() {
      return Promise.resolve({ refused: 'state_mismatch' });
    },
  };
}

function withPangolinSecretFile<T>(run: (secretFile: string, secret: string) => Promise<T>) {
  const dir = mkdtempSync(join(tmpdir(), 'panoptes-public-mcp-'));
  const secretFile = join(dir, 'proxy.secret');
  const secret = 'a'.repeat(64);
  writeFileSync(secretFile, secret, { mode: 0o400 });
  return run(secretFile, secret).finally(() => {
    rmSync(dir, { recursive: true, force: true });
  });
}

describe('PANOPTES_PUBLIC_MCP_ENABLED configuration parsing', () => {
  it('defaults strictly to false and enables only on exact true', () => {
    const base = { PANOPTES_APP_DATABASE_URL: 'postgresql://app@127.0.0.1:5432/panoptes' };
    expect(readConfig(base).publicMcpEnabled).toBe(false);
    for (const falsy of ['', 'false', 'FALSE', '0', '1', 'yes', 'on']) {
      expect(
        readConfig({ ...base, PANOPTES_PUBLIC_MCP_ENABLED: falsy }).publicMcpEnabled,
        `value=${falsy}`
      ).toBe(false);
    }
    expect(readConfig({ ...base, PANOPTES_PUBLIC_MCP_ENABLED: 'true' }).publicMcpEnabled).toBe(
      true
    );
    expect(readConfig({ ...base, PANOPTES_PUBLIC_MCP_ENABLED: ' TRUE ' }).publicMcpEnabled).toBe(
      true
    );
  });

  it('refuses starting a clientsOnly listener with publicMcpEnabled', () =>
    withRuntimeTestDb(async (db) => {
      await expect(
        startServer({
          db,
          hostname: '127.0.0.1',
          port: 0,
          clientsOnly: { browserOrigin: SITE_ORIGIN },
          publicMcpEnabled: true,
        })
      ).rejects.toThrow(/cannot serve a browser application/);
    }));
});

describe('opt-in public proxied MCP under Pangolin trusted proxy', () => {
  it('keeps POST /mcp rejected by default when publicMcpEnabled is false', () =>
    withPangolinSecretFile((secretFile, secret) =>
      withRuntimeTestDb(async (db) => {
        const [acct] = await db<{ id: string }[]>`
          insert into accounts (email, display_name, role)
          values ('alice@example.test', 'Alice', 'admin')
          returning id`;
        if (!acct) throw new Error('Account insert failed');

        const token = mintToken();
        await db`
          insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
          values (${acct.id}, 'public-mcp-default-off', ${token.hash}, ${token.prefix}, array['read'],
                  ${new Date(FIXED_NOW.getTime() + 86_400_000)})`;

        const pangolin = readTrustedProxyConfig(
          {
            PANOPTES_TRUSTED_PROXY_PRESET: 'pangolin',
            PANOPTES_TRUSTED_PROXY_IPS: '127.0.0.1/32,::1/128',
            PANOPTES_TRUSTED_PROXY_SECRET_FILE: secretFile,
            PANOPTES_TRUSTED_PROXY_DOMAINS: 'example.test',
            PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP: 'admin',
          },
          SITE_ORIGIN
        );
        if (!pangolin) throw new Error('Pangolin config failed');

        const app = createApp({
          db,
          now: () => FIXED_NOW,
          log: () => {},
          trustedProxy: pangolin,
          mcp: {
            publicUrl: new URL(SITE_ORIGIN),
            allowedOrigins: [],
            port: () => 58080,
          },
        });

        const res = await app.request(`${SITE_ORIGIN}/mcp`, {
          method: 'POST',
          headers: mcpHeaders({
            authorization: `Bearer ${token.token}`,
            'x-panoptes-proxy-secret': secret,
          }),
          body: INIT_BODY,
        });
        expect(res.status).toBe(403);
      })
    ));

  it('serves strictly Bearer-authenticated POST /mcp while preserving every Pangolin gateway guard', () =>
    withPangolinSecretFile((secretFile, secret) =>
      withRuntimeTestDb(async (db) => {
        const [acct] = await db<{ id: string }[]>`
          insert into accounts (email, display_name, role)
          values ('alice@example.test', 'Alice Admin', 'admin')
          returning id`;
        if (!acct) throw new Error('Account insert failed');

        const readToken = mintToken();
        await db`
          insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
          values (${acct.id}, 'public-mcp-read', ${readToken.hash}, ${readToken.prefix}, array['read'],
                  ${new Date(FIXED_NOW.getTime() + 86_400_000)})`;

        const pangolin = readTrustedProxyConfig(
          {
            PANOPTES_TRUSTED_PROXY_PRESET: 'pangolin',
            PANOPTES_TRUSTED_PROXY_IPS: '127.0.0.1/32,::1/128',
            PANOPTES_TRUSTED_PROXY_SECRET_FILE: secretFile,
            PANOPTES_TRUSTED_PROXY_DOMAINS: 'example.test',
            PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP: 'admin',
          },
          SITE_ORIGIN
        );
        if (!pangolin) throw new Error('Pangolin config failed');

        const server = await startServer({
          db,
          now: () => FIXED_NOW,
          log: () => {},
          hostname: '127.0.0.1',
          port: 0,
          publicUrl: SITE_ORIGIN,
          trustedProxy: pangolin,
          publicMcpEnabled: true,
        });

        const hostHeader = 'desk.example.test';
        const pangolinAdminHeaders = {
          host: hostHeader,
          'x-panoptes-proxy-secret': secret,
          'remote-email': 'alice@example.test',
          'remote-name': 'Alice Admin',
          'remote-user': 'alice',
          'remote-role': 'admin',
        };

        try {
          // 1. POST /mcp initialize succeeds with valid read-scoped Bearer token and NO Pangolin headers.
          const initRes = await rawHttp(server.port, '/mcp', {
            method: 'POST',
            headers: mcpHeaders({
              host: hostHeader,
              authorization: `Bearer ${readToken.token}`,
            }),
            body: INIT_BODY,
          });
          expect(initRes.status).toBe(200);
          expect(initRes.json()).toMatchObject({
            jsonrpc: '2.0',
            id: 1,
            result: {
              serverInfo: {
                name: PANOPTES_SERVER_NAME,
                version: PANOPTES_VERSION,
              },
            },
          });

          // 2. POST /mcp tools/list returns 100+ strictly read-only tools and 0 write tools.
          const listRes = await rawHttp(server.port, '/mcp', {
            method: 'POST',
            headers: mcpHeaders({
              host: hostHeader,
              authorization: `Bearer ${readToken.token}`,
            }),
            body: LIST_BODY,
          });
          expect(listRes.status).toBe(200);
          const listBody = listRes.json<{
            result: { tools: Array<{ name: string; annotations?: { readOnlyHint?: boolean } }> };
          }>();
          expect(listBody.result.tools.length).toBeGreaterThanOrEqual(100);
          expect(listBody.result.tools.every((t) => t.annotations?.readOnlyHint === true)).toBe(
            true
          );

          // 3. Matching Origin header is permitted.
          const validOriginRes = await rawHttp(server.port, '/mcp', {
            method: 'POST',
            headers: mcpHeaders({
              host: hostHeader,
              origin: SITE_ORIGIN,
              authorization: `Bearer ${readToken.token}`,
            }),
            body: INIT_BODY,
          });
          expect(validOriginRes.status).toBe(200);

          // 4. Even if Pangolin admin headers are supplied alongside a read token, MCP never elevates scope.
          const headerWithReadRes = await rawHttp(server.port, '/mcp', {
            method: 'POST',
            headers: mcpHeaders({
              ...pangolinAdminHeaders,
              authorization: `Bearer ${readToken.token}`,
            }),
            body: LIST_BODY,
          });
          expect(headerWithReadRes.status).toBe(200);
          const headerListBody = headerWithReadRes.json<{
            result: { tools: Array<{ annotations?: { readOnlyHint?: boolean } }> };
          }>();
          expect(
            headerListBody.result.tools.every((t) => t.annotations?.readOnlyHint === true)
          ).toBe(true);

          // 5. Cookie header MUST fail closed with 403.
          const withCookie = await rawHttp(server.port, '/mcp', {
            method: 'POST',
            headers: mcpHeaders({
              host: hostHeader,
              authorization: `Bearer ${readToken.token}`,
              cookie: 'panoptes_session=forged',
            }),
            body: INIT_BODY,
          });
          expect(withCookie.status).toBe(403);

          // 6. Missing Authorization MUST fail closed with 403 (even with valid Pangolin admin headers!).
          const noAuth = await rawHttp(server.port, '/mcp', {
            method: 'POST',
            headers: mcpHeaders({ host: hostHeader }),
            body: INIT_BODY,
          });
          expect(noAuth.status).toBe(403);

          const pangolinOnlyNoAuth = await rawHttp(server.port, '/mcp', {
            method: 'POST',
            headers: mcpHeaders(pangolinAdminHeaders),
            body: INIT_BODY,
          });
          expect(pangolinOnlyNoAuth.status).toBe(403);

          // Non-Bearer Authorization fails closed with 403.
          const basicAuth = await rawHttp(server.port, '/mcp', {
            method: 'POST',
            headers: mcpHeaders({
              host: hostHeader,
              authorization: 'Basic dXNlcjpwYXNz',
            }),
            body: INIT_BODY,
          });
          expect(basicAuth.status).toBe(403);

          // Invalid Bearer token reaches serveMcp and is rejected with 401.
          const badBearer = await rawHttp(server.port, '/mcp', {
            method: 'POST',
            headers: mcpHeaders({
              host: hostHeader,
              authorization: 'Bearer panoptes_invalid0_00000000000000000000000000000000',
            }),
            body: INIT_BODY,
          });
          expect(badBearer.status).toBe(401);

          // 7. Wrong Host (both unknown host and loopback host) MUST be rejected with 403.
          const wrongHost = await rawHttp(server.port, '/mcp', {
            method: 'POST',
            headers: mcpHeaders({
              host: 'evil.example.test',
              authorization: `Bearer ${readToken.token}`,
            }),
            body: INIT_BODY,
          });
          expect(wrongHost.status).toBe(403);

          const loopbackHost = await rawHttp(server.port, '/mcp', {
            method: 'POST',
            headers: mcpHeaders({
              host: `127.0.0.1:${server.port}`,
              authorization: `Bearer ${readToken.token}`,
            }),
            body: INIT_BODY,
          });
          expect(loopbackHost.status).toBe(403);

          // 8. Untrusted Origin MUST be rejected with static 403 without echoing input.
          const badOrigin = await rawHttp(server.port, '/mcp', {
            method: 'POST',
            headers: mcpHeaders({
              host: hostHeader,
              origin: 'https://untrusted-origin.example.test',
              authorization: `Bearer ${readToken.token}`,
            }),
            body: INIT_BODY,
          });
          expect(badOrigin.status).toBe(403);
          expect(badOrigin.text).not.toContain('untrusted-origin.example.test');

          // 9. GET /mcp is rejected with 403 (carve-out is strictly POST-only).
          const getMcp = await rawHttp(server.port, '/mcp', {
            method: 'GET',
            headers: {
              host: hostHeader,
              authorization: `Bearer ${readToken.token}`,
            },
          });
          expect(getMcp.status).toBe(403);

          // 10. Every OTHER route on the SAME listener WITHOUT Pangolin headers stays rejected!
          for (const [method, path, body] of [
            ['GET', '/', undefined],
            ['GET', '/api/v1/session', undefined],
            ['POST', '/api/v1/capabilities/findings.search', '{}'],
            ['POST', '/v1/logs', '{}'],
            ['GET', '/healthz', undefined],
          ] as const) {
            const withBearer = await rawHttp(server.port, path, {
              method,
              headers: {
                host: hostHeader,
                authorization: `Bearer ${readToken.token}`,
                ...(body ? { 'content-type': 'application/json' } : {}),
              },
              ...(body ? { body } : {}),
            });
            expect(withBearer.status, `Bearer ${method} ${path}`).toBe(403);
          }

          for (const [method, path, body] of [
            ['GET', '/', undefined],
            ['GET', '/api/v1/session', undefined],
            ['POST', '/api/v1/capabilities/findings.search', '{}'],
            ['POST', '/api/v1/session/password', '{"email":"alice@example.test","password":"x"}'],
          ] as const) {
            const withoutPangolin = await rawHttp(server.port, path, {
              method,
              headers: {
                host: hostHeader,
                ...(body ? { 'content-type': 'application/json', origin: SITE_ORIGIN } : {}),
              },
              ...(body ? { body } : {}),
            });
            expect(withoutPangolin.status, `Unauth ${method} ${path}`).toBe(401);
          }

          // 11. Browser Pangolin login + GET /api/v1/mcp/onboarding still works and reports public_mcp_enabled: true.
          const loginRes = await rawHttp(server.port, '/api/v1/session/access', {
            method: 'POST',
            headers: {
              ...pangolinAdminHeaders,
              origin: SITE_ORIGIN,
              'content-type': 'application/json',
            },
            body: '{}',
          });
          expect(loginRes.status).toBe(200);
          const rawSetCookie = loginRes.headers['set-cookie'];
          const firstCookie = Array.isArray(rawSetCookie) ? rawSetCookie[0] : rawSetCookie;
          const sessionCookie = firstCookie?.split(';')[0] ?? '';
          expect(sessionCookie).not.toBe('');

          const onboardingRes = await rawHttp(server.port, '/api/v1/mcp/onboarding', {
            headers: {
              ...pangolinAdminHeaders,
              cookie: sessionCookie,
            },
          });
          expect(onboardingRes.status).toBe(200);
          expect(onboardingRes.json()).toMatchObject({
            server_name: PANOPTES_SERVER_NAME,
            server_version: PANOPTES_VERSION,
            mcp_path: '/mcp',
            public_url: SITE_ORIGIN,
            private_client_port: null,
            separate_client_listener: false,
            public_mcp_enabled: true,
            mcp_available: true,
          });
        } finally {
          await server.stop(500);
        }
      })
    ));
});

describe('opt-in public proxied MCP under OIDC + separated PANOPTES_ACCESS_CLIENT_PORT', () => {
  it('blocks public POST /mcp by default and enables strictly guarded POST /mcp when opted in', () =>
    withRuntimeTestDb(async (db) => {
      const [acct] = await db<{ id: string }[]>`
        insert into accounts (email, display_name, role)
        values ('oidc-admin@example.test', 'OIDC Admin', 'admin')
        returning id`;
      if (!acct) throw new Error('Account insert failed');

      const readToken = mintToken();
      await db`
        insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
        values (${acct.id}, 'oidc-public-mcp-read', ${readToken.hash}, ${readToken.prefix}, array['read'],
                ${new Date(FIXED_NOW.getTime() + 86_400_000)})`;

      const oidc = makeStubOidc();

      // Default (publicMcpEnabled: false): public listener rejects POST /mcp with 403.
      const defaultApp = createApp({
        db,
        now: () => FIXED_NOW,
        log: () => {},
        oidc,
        clientPort: 58091,
        mcp: {
          publicUrl: new URL(SITE_ORIGIN),
          allowedOrigins: [],
          port: () => 58080,
        },
      });
      const defaultBlocked = await defaultApp.request(`${SITE_ORIGIN}/mcp`, {
        method: 'POST',
        headers: mcpHeaders({ authorization: `Bearer ${readToken.token}` }),
        body: INIT_BODY,
      });
      expect(defaultBlocked.status).toBe(403);

      // Opt-in (publicMcpEnabled: true): public listener serves guarded POST /mcp alongside clientPort.
      const server = await startServer({
        db,
        now: () => FIXED_NOW,
        log: () => {},
        hostname: '127.0.0.1',
        port: 0,
        publicUrl: SITE_ORIGIN,
        oidc,
        clientPort: 58891,
        publicMcpEnabled: true,
      });

      const hostHeader = 'desk.example.test';

      try {
        const initRes = await rawHttp(server.port, '/mcp', {
          method: 'POST',
          headers: mcpHeaders({
            host: hostHeader,
            authorization: `Bearer ${readToken.token}`,
          }),
          body: INIT_BODY,
        });
        expect(initRes.status).toBe(200);
        expect(initRes.json()).toMatchObject({
          jsonrpc: '2.0',
          id: 1,
          result: { serverInfo: { name: PANOPTES_SERVER_NAME } },
        });

        const listRes = await rawHttp(server.port, '/mcp', {
          method: 'POST',
          headers: mcpHeaders({
            host: hostHeader,
            authorization: `Bearer ${readToken.token}`,
          }),
          body: LIST_BODY,
        });
        expect(listRes.status).toBe(200);
        const listBody = listRes.json<{
          result: { tools: Array<{ annotations?: { readOnlyHint?: boolean } }> };
        }>();
        expect(listBody.result.tools.length).toBeGreaterThanOrEqual(100);
        expect(listBody.result.tools.every((t) => t.annotations?.readOnlyHint === true)).toBe(true);

        // Guard checks on OIDC public listener: Cookie, missing Auth, wrong Host, untrusted Origin, GET /mcp.
        expect(
          (
            await rawHttp(server.port, '/mcp', {
              method: 'POST',
              headers: mcpHeaders({
                host: hostHeader,
                authorization: `Bearer ${readToken.token}`,
                cookie: 'panoptes_session=abc',
              }),
              body: INIT_BODY,
            })
          ).status
        ).toBe(403);

        expect(
          (
            await rawHttp(server.port, '/mcp', {
              method: 'POST',
              headers: mcpHeaders({ host: hostHeader }),
              body: INIT_BODY,
            })
          ).status
        ).toBe(403);

        expect(
          (
            await rawHttp(server.port, '/mcp', {
              method: 'POST',
              headers: mcpHeaders({
                host: 'evil.example.test',
                authorization: `Bearer ${readToken.token}`,
              }),
              body: INIT_BODY,
            })
          ).status
        ).toBe(403);

        expect(
          (
            await rawHttp(server.port, '/mcp', {
              method: 'POST',
              headers: mcpHeaders({
                host: `127.0.0.1:${server.port}`,
                authorization: `Bearer ${readToken.token}`,
              }),
              body: INIT_BODY,
            })
          ).status
        ).toBe(403);

        expect(
          (
            await rawHttp(server.port, '/mcp', {
              method: 'POST',
              headers: mcpHeaders({
                host: hostHeader,
                origin: 'https://evil.example.test',
                authorization: `Bearer ${readToken.token}`,
              }),
              body: INIT_BODY,
            })
          ).status
        ).toBe(403);

        expect(
          (
            await rawHttp(server.port, '/mcp', {
              method: 'GET',
              headers: {
                host: hostHeader,
                authorization: `Bearer ${readToken.token}`,
              },
            })
          ).status
        ).toBe(403);

        // Non-MCP Bearer routes on public listener remain strictly rejected with 403!
        for (const [method, path, body] of [
          ['GET', '/api/v1/session', undefined],
          ['POST', '/api/v1/capabilities/findings.search', '{}'],
          ['POST', '/v1/logs', '{}'],
        ] as const) {
          const res = await rawHttp(server.port, path, {
            method,
            headers: {
              host: hostHeader,
              authorization: `Bearer ${readToken.token}`,
              ...(body ? { 'content-type': 'application/json' } : {}),
            },
            ...(body ? { body } : {}),
          });
          expect(res.status, `OIDC public Bearer ${method} ${path}`).toBe(403);
        }

        // Separated private client listener continues working independently on port 58891.
        const privateInit = await rawHttp(58891, '/mcp', {
          method: 'POST',
          headers: mcpHeaders({
            host: '127.0.0.1:58891',
            authorization: `Bearer ${readToken.token}`,
          }),
          body: INIT_BODY,
        });
        expect(privateInit.status).toBe(200);
      } finally {
        await server.stop(500);
      }
    }));
});
