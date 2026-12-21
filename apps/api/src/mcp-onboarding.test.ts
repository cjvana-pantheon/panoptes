import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LATEST_PROTOCOL_VERSION } from '@modelcontextprotocol/server';
import { mintToken } from '@panoptes/capabilities';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { createApp } from './app.js';
import { buildMcpOnboarding } from './mcp.js';
import { PANOPTES_SERVER_NAME, PANOPTES_VERSION, resolvePanoptesVersion } from './version.js';

describe('Panoptes version resolution', () => {
  it('prefers the build-time define when provided', () => {
    expect(resolvePanoptesVersion('/nonexistent/dir', '2.4.1')).toBe('2.4.1');
  });

  it('reads version from workspace package.json and falls back safely when absent', () => {
    const dir = mkdtempSync(join(tmpdir(), 'panoptes-ver-'));
    try {
      const nested = join(dir, 'apps', 'api', 'src');
      writeFileSync(
        join(dir, 'package.json'),
        JSON.stringify({ name: 'panoptes', version: '3.1.0' })
      );
      expect(resolvePanoptesVersion(nested, undefined)).toBe('3.1.0');

      const emptyDir = mkdtempSync(join(tmpdir(), 'panoptes-ver-empty-'));
      try {
        expect(resolvePanoptesVersion(join(emptyDir, 'a', 'b', 'c'), undefined)).toBe('1.0.0');
      } finally {
        rmSync(emptyDir, { recursive: true, force: true });
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('MCP onboarding metadata builder', () => {
  it('surfaces single-listener port and boolean allowed-origins flag without leaking allowlist entries', () => {
    const info = buildMcpOnboarding({
      settings: {
        publicUrl: new URL('http://127.0.0.1:58080'),
        allowedOrigins: ['https://secret-internal.example.test'],
        port: () => 58080,
      },
      hasGateway: false,
    });

    expect(info).toEqual({
      server_name: PANOPTES_SERVER_NAME,
      server_version: PANOPTES_VERSION,
      mcp_path: '/mcp',
      protocol_version: LATEST_PROTOCOL_VERSION,
      public_url: 'http://127.0.0.1:58080',
      private_client_port: 58080,
      separate_client_listener: false,
      public_mcp_enabled: false,
      mcp_available: true,
      origin_check_required: expect.stringContaining('403') as string,
      has_allowed_origins: true,
    });
    expect(JSON.stringify(info)).not.toContain('secret-internal.example.test');
  });

  it('surfaces the actual configured private client port in dual-listener mode', () => {
    const info = buildMcpOnboarding({
      settings: {
        publicUrl: new URL('https://desk.example.test'),
        allowedOrigins: [],
        port: () => 58080,
      },
      clientPort: 8090,
      hasGateway: true,
    });

    expect(info.private_client_port).toBe(8090);
    expect(info.separate_client_listener).toBe(true);
    expect(info.mcp_available).toBe(true);
    expect(info.origin_check_required).toContain('8090');
    expect(info.origin_check_required).toContain('403');
  });

  it('reports mcp_available false when a gateway runs without PANOPTES_ACCESS_CLIENT_PORT', () => {
    const info = buildMcpOnboarding({
      settings: {
        publicUrl: new URL('https://desk.example.test'),
        allowedOrigins: [],
        port: () => 58080,
      },
      hasGateway: true,
    });

    expect(info.private_client_port).toBeNull();
    expect(info.separate_client_listener).toBe(false);
    expect(info.public_mcp_enabled).toBe(false);
    expect(info.mcp_available).toBe(false);
  });

  it('reports public_mcp_enabled and mcp_available accurately when opt-in public MCP is enabled', () => {
    const publicOnly = buildMcpOnboarding({
      settings: {
        publicUrl: new URL('https://desk.example.test'),
        allowedOrigins: [],
        port: () => 58080,
      },
      hasGateway: true,
      publicMcpEnabled: true,
    });

    expect(publicOnly.private_client_port).toBeNull();
    expect(publicOnly.separate_client_listener).toBe(false);
    expect(publicOnly.public_mcp_enabled).toBe(true);
    expect(publicOnly.mcp_available).toBe(true);
    expect(publicOnly.origin_check_required).toContain('https://desk.example.test/mcp');
    expect(publicOnly.origin_check_required).toContain('403');

    const dualAndPublic = buildMcpOnboarding({
      settings: {
        publicUrl: new URL('https://desk.example.test'),
        allowedOrigins: [],
        port: () => 58080,
      },
      clientPort: 8090,
      hasGateway: true,
      publicMcpEnabled: true,
    });

    expect(dualAndPublic.private_client_port).toBe(8090);
    expect(dualAndPublic.separate_client_listener).toBe(true);
    expect(dualAndPublic.public_mcp_enabled).toBe(true);
    expect(dualAndPublic.mcp_available).toBe(true);
    expect(dualAndPublic.origin_check_required).toContain('8090');
    expect(dualAndPublic.origin_check_required).toContain('https://desk.example.test/mcp');
  });
});

describe('MCP onboarding HTTP endpoint and read-only JSON-RPC probe', () => {
  it('requires authentication on /api/v1/mcp/onboarding, blocks clientsOnly, and serves panoptes identity on /mcp', () =>
    withRuntimeTestDb(async (db) => {
      const fixed = new Date('2026-12-01T12:00:00Z');
      const [acct] = await db<{ id: string }[]>`
        insert into accounts (email, display_name, role)
        values ('mcp-admin@example.test', 'MCP Admin', 'admin')
        returning id`;
      if (!acct) throw new Error('Account fixture failed');

      const app = createApp({
        db,
        now: () => fixed,
        log: () => {},
        clientPort: 8090,
        cloudflare: {
          verify(assertion) {
            return Promise.resolve(
              assertion === 'valid-admin'
                ? {
                    subject: 'sub-admin',
                    email: 'mcp-admin@example.test',
                    issuedAt: new Date(fixed.getTime() - 5_000),
                    expiresAt: new Date(fixed.getTime() + 3_600_000),
                  }
                : null
            );
          },
        },
        mcp: {
          publicUrl: new URL('https://desk.example.test'),
          allowedOrigins: [],
          port: () => 58080,
        },
      });

      // Unauthenticated request fails closed.
      const unauth = await app.request('https://desk.example.test/api/v1/mcp/onboarding');
      expect(unauth.status).toBe(401);

      // Establish authenticated gateway session.
      const login = await app.request('https://desk.example.test/api/v1/session/access', {
        method: 'POST',
        headers: {
          origin: 'https://desk.example.test',
          'content-type': 'application/json',
          'cf-access-jwt-assertion': 'valid-admin',
        },
        body: '{}',
      });
      expect(login.status).toBe(200);
      const cookie = login.headers.get('set-cookie')?.split(';')[0] ?? '';
      expect(cookie).not.toBe('');

      const onboardingRes = await app.request('https://desk.example.test/api/v1/mcp/onboarding', {
        headers: {
          cookie,
          'cf-access-jwt-assertion': 'valid-admin',
        },
      });
      expect(onboardingRes.status).toBe(200);
      expect(await onboardingRes.json()).toMatchObject({
        server_name: 'panoptes',
        server_version: PANOPTES_VERSION,
        mcp_path: '/mcp',
        protocol_version: LATEST_PROTOCOL_VERSION,
        public_url: 'https://desk.example.test',
        private_client_port: 8090,
        separate_client_listener: true,
        public_mcp_enabled: false,
        mcp_available: true,
        has_allowed_origins: false,
      });

      // Private clientsOnly listener rejects /api/v1/mcp/onboarding and serves panoptes identity on /mcp.
      const clientsApp = createApp({
        db,
        now: () => fixed,
        log: () => {},
        clientsOnly: { browserOrigin: 'https://desk.example.test' },
        mcp: {
          publicUrl: new URL('http://127.0.0.1:8090'),
          allowedOrigins: [],
          port: () => 8090,
        },
      });

      const token = mintToken();
      await db`
        insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
        values (${acct.id}, 'mcp-read-smoke', ${token.hash}, ${token.prefix}, array['read'],
                ${new Date(fixed.getTime() + 86_400_000)})`;

      const blockedOnboarding = await clientsApp.request(
        'http://127.0.0.1:8090/api/v1/mcp/onboarding',
        { headers: { authorization: `Bearer ${token.token}` } }
      );
      expect(blockedOnboarding.status).toBe(403);

      // Unexpected Origin header is rejected with 403.
      const badOrigin = await clientsApp.request('http://127.0.0.1:8090/mcp', {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token.token}`,
          origin: 'https://desk.example.test',
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'mcp-protocol-version': LATEST_PROTOCOL_VERSION,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: LATEST_PROTOCOL_VERSION,
            capabilities: {},
            clientInfo: { name: 'panoptes-smoke', version: '1.0.0' },
          },
        }),
      });
      expect(badOrigin.status).toBe(403);
      expect(await badOrigin.json()).toEqual({
        error: { code: 'forbidden', message: 'Unexpected request origin.' },
      });

      // Documented read-only initialize probe succeeds with panoptes identity.
      const initRes = await clientsApp.request('http://127.0.0.1:8090/mcp', {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token.token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'mcp-protocol-version': LATEST_PROTOCOL_VERSION,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'initialize',
          params: {
            protocolVersion: LATEST_PROTOCOL_VERSION,
            capabilities: {},
            clientInfo: { name: 'panoptes-smoke', version: '1.0.0' },
          },
        }),
      });
      expect(initRes.status).toBe(200);
      expect(await initRes.json()).toMatchObject({
        jsonrpc: '2.0',
        id: 1,
        result: {
          serverInfo: {
            name: 'panoptes',
            version: PANOPTES_VERSION,
          },
        },
      });

      // Documented read-only tools/list probe returns only read-permitted tools.
      const listRes = await clientsApp.request('http://127.0.0.1:8090/mcp', {
        method: 'POST',
        headers: {
          authorization: `Bearer ${token.token}`,
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          'mcp-protocol-version': LATEST_PROTOCOL_VERSION,
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/list',
          params: {},
        }),
      });
      expect(listRes.status).toBe(200);
      const listPayload = (await listRes.json()) as {
        result: { tools: Array<{ name: string; annotations?: { readOnlyHint?: boolean } }> };
      };
      expect(listPayload.result.tools.length).toBeGreaterThan(0);
      expect(listPayload.result.tools.every((t) => t.annotations?.readOnlyHint === true)).toBe(
        true
      );
    }));
});
