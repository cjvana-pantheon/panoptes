// End-to-end regression tests for one-time sign-in link lifecycle, origin/cookie rules,
// and built-in vs external gateway auth behavior.
// Never logs, prints, or persists any real sign-in token value.
import { issueAdminAccount, issueAdminSigninLink } from '@panoptes/capabilities/bootstrap';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { createApp } from './app.js';
import { type AccessGateway, readTrustedProxyConfig } from './trusted-proxy.js';

function makeApp(
  db: Parameters<typeof createApp>[0]['db'],
  options: {
    publicOrigin: string;
    now: () => Date;
    allowedHosts?: string[];
    localAuthEnabled?: boolean;
    trustedProxy?: AccessGateway;
  }
) {
  const publicUrl = new URL(options.publicOrigin);
  return createApp({
    db,
    now: options.now,
    log: () => undefined,
    localAuthEnabled: options.localAuthEnabled,
    allowedHosts: options.allowedHosts,
    trustedProxy: options.trustedProxy,
    mcp: {
      publicUrl,
      port: () => Number(publicUrl.port || (publicUrl.protocol === 'https:' ? 443 : 80)),
      allowedOrigins: [],
    },
  });
}

function cookiePair(setCookie: string | null): string {
  return (setCookie ?? '').split(';', 1)[0] ?? '';
}

describe('one-time sign-in link lifecycle and auth mode boundaries', () => {
  it('redeems a fresh link once, rejects reuse, expiry (>15m), and superseded links without burning on GET', () =>
    withRuntimeTestDb(async (db) => {
      let current = new Date('2026-12-20T12:00:00Z');
      const now = () => current;
      const origin = 'http://127.0.0.1:58080';
      const app = makeApp(db, { publicOrigin: origin, now });

      const first = await issueAdminSigninLink(db, now, {
        email: 'admin@acme.example',
        display_name: 'Desk Admin',
      });
      // GET /signin?token=... (such as a link preview crawler) never redeems or burns the token.
      const getRes = await app.request(
        new Request(`${origin}/signin?token=${encodeURIComponent(first.signin_token)}`, {
          method: 'GET',
        })
      );
      expect(getRes.status).not.toBe(500);

      // Issuing a second link immediately supersedes the first unused link.
      const second = await issueAdminSigninLink(db, now, {
        email: 'admin@acme.example',
        display_name: 'Desk Admin',
      });
      const supersededRes = await app.request(
        new Request(`${origin}/api/v1/session`, {
          method: 'POST',
          headers: { origin, 'content-type': 'application/json' },
          body: JSON.stringify({ signin_token: first.signin_token }),
        })
      );
      expect(supersededRes.status).toBe(401);

      // Fresh second link redeems cleanly once and issues an HttpOnly SameSite=Strict cookie.
      const redeemRes = await app.request(
        new Request(`${origin}/api/v1/session`, {
          method: 'POST',
          headers: { origin, 'content-type': 'application/json' },
          body: JSON.stringify({ signin_token: second.signin_token }),
        })
      );
      expect(redeemRes.status).toBe(200);
      const setCookie = redeemRes.headers.get('set-cookie') ?? '';
      expect(setCookie).toContain('panoptes_session=');
      expect(setCookie).toContain('HttpOnly');
      expect(setCookie).toContain('SameSite=Strict');
      expect(setCookie).not.toContain('Secure');

      const sessionRes = await app.request(
        new Request(`${origin}/api/v1/session`, {
          method: 'GET',
          headers: { cookie: cookiePair(setCookie) },
        })
      );
      expect(sessionRes.status).toBe(200);
      expect(await sessionRes.json()).toMatchObject({
        account: { email: 'admin@acme.example', role: 'admin' },
      });

      // Re-using the already-consumed link fails cleanly with 401.
      const replayRes = await app.request(
        new Request(`${origin}/api/v1/session`, {
          method: 'POST',
          headers: { origin, 'content-type': 'application/json' },
          body: JSON.stringify({ signin_token: second.signin_token }),
        })
      );
      expect(replayRes.status).toBe(401);

      // An unused link expired past the 15-minute TTL fails cleanly with 401.
      const third = await issueAdminSigninLink(db, now, {
        email: 'admin@acme.example',
        display_name: 'Desk Admin',
      });
      current = new Date(current.getTime() + 15 * 60_000 + 1_000);
      const expiredRes = await app.request(
        new Request(`${origin}/api/v1/session`, {
          method: 'POST',
          headers: { origin, 'content-type': 'application/json' },
          body: JSON.stringify({ signin_token: third.signin_token }),
        })
      );
      expect(expiredRes.status).toBe(401);
    }));

  it('enforces public origin / Host / Origin checks and Secure cookie posture for remote browsers', () =>
    withRuntimeTestDb(async (db) => {
      const now = () => new Date('2026-12-20T12:00:00Z');
      const localOrigin = 'http://127.0.0.1:58080';
      const localApp = makeApp(db, { publicOrigin: localOrigin, now });
      const issued = await issueAdminSigninLink(db, now, {
        email: 'remote@acme.example',
        display_name: 'Remote Admin',
      });

      // Unknown remote Host not in PANOPTES_PUBLIC_URL / PANOPTES_ALLOWED_HOSTS fails with 403.
      const wrongHostRes = await localApp.request(
        new Request('http://198.51.100.10:58080/api/v1/session', {
          method: 'POST',
          headers: {
            host: '198.51.100.10:58080',
            origin: 'http://198.51.100.10:58080',
            'content-type': 'application/json',
          },
          body: JSON.stringify({ signin_token: issued.signin_token }),
        })
      );
      expect(wrongHostRes.status).toBe(403);

      // Cross-origin POST with allowed Host fails CSRF Origin check with 403 without burning token.
      const wrongOriginRes = await localApp.request(
        new Request(`${localOrigin}/api/v1/session`, {
          method: 'POST',
          headers: {
            origin: 'https://untrusted.example.test',
            'content-type': 'application/json',
          },
          body: JSON.stringify({ signin_token: issued.signin_token }),
        })
      );
      expect(wrongOriginRes.status).toBe(403);

      // Non-loopback plain HTTP still emits Secure cookie (which browsers refuse to persist on HTTP).
      const lanOrigin = 'http://198.51.100.10:58080';
      const lanApp = makeApp(db, { publicOrigin: lanOrigin, now });
      const lanRes = await lanApp.request(
        new Request(`${lanOrigin}/api/v1/session`, {
          method: 'POST',
          headers: { origin: lanOrigin, 'content-type': 'application/json' },
          body: JSON.stringify({ signin_token: issued.signin_token }),
        })
      );
      expect(lanRes.status).toBe(200);
      const lanSetCookie = lanRes.headers.get('set-cookie') ?? '';
      expect(lanSetCookie).toContain('panoptes_session=');
      expect(lanSetCookie).toContain('HttpOnly');
      expect(lanSetCookie).toContain('SameSite=Strict');
      expect(lanSetCookie).toContain('Secure');

      // Reproduces the exact remote plain-HTTP browser drop: the one-time link is already burned,
      // the browser drops the Secure cookie over http://, and immediate GET /api/v1/session gets 401.
      const lanPostDropRes = await lanApp.request(
        new Request(`${lanOrigin}/api/v1/session`, {
          method: 'GET',
        })
      );
      expect(lanPostDropRes.status).toBe(401);
      expect(await lanPostDropRes.json()).toMatchObject({
        error: { code: 'unauthenticated' },
      });
      const lanReplayRes = await lanApp.request(
        new Request(`${lanOrigin}/api/v1/session`, {
          method: 'POST',
          headers: { origin: lanOrigin, 'content-type': 'application/json' },
          body: JSON.stringify({ signin_token: issued.signin_token }),
        })
      );
      expect(lanReplayRes.status).toBe(401);

      // Matching HTTPS public origin emits Secure cookie, persists on immediate GET /api/v1/session,
      // and surfaces 401 on GET /api/v1/session if a misconfigured proxy strips the Cookie header.
      const httpsOrigin = 'https://panoptes.northwind.example';
      const httpsApp = makeApp(db, { publicOrigin: httpsOrigin, now });
      const httpsLink = await issueAdminSigninLink(db, now, {
        email: 'remote@acme.example',
        display_name: 'Remote Admin',
      });
      const httpsRes = await httpsApp.request(
        new Request(`${httpsOrigin}/api/v1/session`, {
          method: 'POST',
          headers: { origin: httpsOrigin, 'content-type': 'application/json' },
          body: JSON.stringify({ signin_token: httpsLink.signin_token }),
        })
      );
      expect(httpsRes.status).toBe(200);
      const httpsSetCookie = httpsRes.headers.get('set-cookie') ?? '';
      expect(httpsSetCookie).toContain('panoptes_session=');
      expect(httpsSetCookie).toContain('HttpOnly');
      expect(httpsSetCookie).toContain('SameSite=Strict');
      expect(httpsSetCookie).toContain('Secure');

      const httpsPersistRes = await httpsApp.request(
        new Request(`${httpsOrigin}/api/v1/session`, {
          method: 'GET',
          headers: { cookie: cookiePair(httpsSetCookie) },
        })
      );
      expect(httpsPersistRes.status).toBe(200);
      expect(await httpsPersistRes.json()).toMatchObject({
        account: { email: 'remote@acme.example', role: 'admin' },
      });

      const httpsProxyStrippedRes = await httpsApp.request(
        new Request(`${httpsOrigin}/api/v1/session`, {
          method: 'GET',
        })
      );
      expect(httpsProxyStrippedRes.status).toBe(401);
      expect(await httpsProxyStrippedRes.json()).toMatchObject({
        error: { code: 'unauthenticated' },
      });

      // Local password login also preserves Secure cookies on HTTPS and persists on immediate GET /api/v1/session.
      const pw = 'northwind-https-session-test-2026!';
      await issueAdminAccount(db, now, {
        email: 'remote@acme.example',
        display_name: 'Remote Admin',
        password: pw,
      });
      const pwRes = await httpsApp.request(
        new Request(`${httpsOrigin}/api/v1/session/password`, {
          method: 'POST',
          headers: { origin: httpsOrigin, 'content-type': 'application/json' },
          body: JSON.stringify({ email: 'remote@acme.example', password: pw }),
        })
      );
      expect(pwRes.status).toBe(200);
      const pwSetCookie = pwRes.headers.get('set-cookie') ?? '';
      expect(pwSetCookie).toContain('Secure');
      const pwPersistRes = await httpsApp.request(
        new Request(`${httpsOrigin}/api/v1/session`, {
          method: 'GET',
          headers: { cookie: cookiePair(pwSetCookie) },
        })
      );
      expect(pwPersistRes.status).toBe(200);
      expect(await pwPersistRes.json()).toMatchObject({
        account: { email: 'remote@acme.example', role: 'admin' },
      });
    }));

  it('allows links in built-in / localAuthEnabled=false mode but refuses them under an external gateway', () =>
    withRuntimeTestDb(async (db) => {
      const now = () => new Date('2026-12-20T12:00:00Z');
      const httpsOrigin = 'https://desk.northwind.example';

      // Built-in mode with PANOPTES_LOCAL_AUTH_ENABLED=false disables passwords but keeps break-glass links.
      const breakGlassApp = makeApp(db, {
        publicOrigin: httpsOrigin,
        now,
        localAuthEnabled: false,
      });
      const link = await issueAdminSigninLink(db, now, {
        email: 'gateway-admin@northwind.example',
        display_name: 'Gateway Admin',
      });
      const breakGlassRes = await breakGlassApp.request(
        new Request(`${httpsOrigin}/api/v1/session`, {
          method: 'POST',
          headers: { origin: httpsOrigin, 'content-type': 'application/json' },
          body: JSON.stringify({ signin_token: link.signin_token }),
        })
      );
      expect(breakGlassRes.status).toBe(200);

      // External trusted-proxy gateway (e.g., Pangolin/Authelia) disables POST /api/v1/session (403)
      // and authenticates exclusively through POST /api/v1/session/access.
      const trustedProxy = readTrustedProxyConfig(
        {
          PANOPTES_TRUSTED_PROXY_PRESET: 'pangolin',
          PANOPTES_TRUSTED_PROXY_IPS: '127.0.0.1,::1',
          PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
        },
        httpsOrigin
      );
      expect(trustedProxy).toBeDefined();
      const gatewayApp = makeApp(db, {
        publicOrigin: httpsOrigin,
        now,
        ...(trustedProxy ? { trustedProxy } : {}),
      });
      const gwLink = await issueAdminAccount(db, now, {
        email: 'gateway-admin@northwind.example',
        display_name: 'Gateway Admin',
        issueSigninLink: true,
      });
      const trustedPeerEnv = {
        incoming: { socket: { remoteAddress: '127.0.0.1', remotePort: 50001 } },
      };
      const gatewayLinkRes = await gatewayApp.fetch(
        new Request(`${httpsOrigin}/api/v1/session`, {
          method: 'POST',
          headers: {
            origin: httpsOrigin,
            'content-type': 'application/json',
            'remote-email': 'gateway-admin@northwind.example',
            'remote-name': 'Gateway Admin',
          },
          body: JSON.stringify({ signin_token: gwLink.signin_token }),
        }),
        trustedPeerEnv
      );
      expect(gatewayLinkRes.status).toBe(403);

      const gatewayAccessRes = await gatewayApp.fetch(
        new Request(`${httpsOrigin}/api/v1/session/access`, {
          method: 'POST',
          headers: {
            origin: httpsOrigin,
            'content-type': 'application/json',
            'remote-email': 'gateway-admin@northwind.example',
            'remote-name': 'Gateway Admin',
          },
          body: '{}',
        }),
        trustedPeerEnv
      );
      expect(gatewayAccessRes.status).toBe(200);
    }));
});
