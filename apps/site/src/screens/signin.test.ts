import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { localMetrics } from '../analytics.js';
import { ApiError, confirmSessionCookiePersisted, createApi } from '../api.js';
import {
  HTTP_COOKIE_BLOCKED_SENTENCE,
  PROXY_COOKIE_BLOCKED_SENTENCE,
  REMOTE_HTTP_WARNING_SENTENCE,
  SessionCookieBlockedError,
  isRemotePlainHttp,
  sessionCookieBlockedReason,
} from '../errors.js';
import { SigninScreen, fetchAuthMethods, fetchOidcStatus } from './signin.js';

const analytics = localMetrics();

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('SigninScreen OIDC SSO and local authentication integration', () => {
  it('hides the SSO button and keeps one-time link primary when OIDC is disabled', () => {
    const html = renderToStaticMarkup(
      createElement(SigninScreen, {
        reason: null,
        analytics,
        oidcStatus: { enabled: false, label: 'SSO' },
      })
    );
    expect(html).not.toContain('/auth/oidc/start');
    expect(html).not.toContain('Sign in with');
    expect(html).toContain('data-variant="primary"');
    expect(html).toContain('Copy access request');
  });

  it('shows the configured OIDC SSO button as primary when OIDC is enabled', () => {
    const html = renderToStaticMarkup(
      createElement(SigninScreen, {
        reason: null,
        analytics,
        oidcStatus: { enabled: true, label: 'Northwind SSO' },
      })
    );
    expect(html).toContain('href="/auth/oidc/start"');
    expect(html).toContain('Sign in with Northwind SSO');
    expect(html).toContain('primary-action');
    expect(html).toContain('Or use a one-time link');
    expect(html).toContain('data-variant="secondary"');
  });

  it('renders email/password, passkey, and SSO together when authMethods enables them', () => {
    const html = renderToStaticMarkup(
      createElement(SigninScreen, {
        reason: null,
        analytics,
        authMethods: {
          password: true,
          passkey: true,
          gateway: false,
          oidc: { enabled: true, label: 'Authentik' },
        },
      })
    );
    expect(html).toContain('id="signin-email"');
    expect(html).toContain('id="signin-password"');
    expect(html).toContain('ph-no-capture');
    expect(html).toContain('Sign in with Passkey');
    expect(html).toContain('Sign in with Authentik');
    expect(html).toContain('Copy access request');
    expect(html).toContain('Local checkout');
    expect(html).toContain('Docker Compose');
    expect(html).toContain('Kubernetes');
  });

  it('never renders local password, passkey, or access request controls when gateway is active', () => {
    const html = renderToStaticMarkup(
      createElement(SigninScreen, {
        reason: 'expired',
        analytics,
        authMethods: {
          password: false,
          passkey: false,
          gateway: true,
          oidc: { enabled: false, label: 'SSO' },
        },
      })
    );
    expect(html).not.toContain('signin-email');
    expect(html).not.toContain('Sign in with Passkey');
    expect(html).not.toContain('Copy access request');
    expect(html).toContain('Your session has ended');
  });

  it('parses /auth/oidc/status and fails closed on invalid or failed responses', async () => {
    const okFetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValue(Response.json({ enabled: true, label: 'Okta' }));
    await expect(fetchOidcStatus(undefined, okFetcher)).resolves.toEqual({
      enabled: true,
      label: 'Okta',
    });

    const failFetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValue(new Response(null, { status: 503 }));
    await expect(fetchOidcStatus(undefined, failFetcher)).resolves.toEqual({
      enabled: false,
      label: 'SSO',
    });

    const badJsonFetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValue(Response.json({ enabled: 'yes', label: '' }));
    await expect(fetchOidcStatus(undefined, badJsonFetcher)).resolves.toEqual({
      enabled: false,
      label: 'SSO',
    });

    const throwFetcher = vi.fn<typeof fetch>().mockRejectedValue(new Error('offline'));
    await expect(fetchOidcStatus(undefined, throwFetcher)).resolves.toEqual({
      enabled: false,
      label: 'SSO',
    });
  });

  it('parses /api/v1/auth/methods and fails closed on invalid or failed responses', async () => {
    const okFetcher = vi.fn<typeof fetch>().mockResolvedValue(
      Response.json({
        password: true,
        passkey: true,
        gateway: false,
        oidc: { enabled: true, label: 'Authentik' },
      })
    );
    await expect(fetchAuthMethods(undefined, okFetcher)).resolves.toEqual({
      password: true,
      passkey: true,
      gateway: false,
      oidc: { enabled: true, label: 'Authentik' },
    });

    const failFetcher = vi
      .fn<typeof fetch>()
      .mockResolvedValue(new Response(null, { status: 503 }));
    await expect(fetchAuthMethods(undefined, failFetcher)).resolves.toEqual({
      password: false,
      passkey: false,
      gateway: false,
      oidc: { enabled: false, label: 'SSO' },
    });
  });

  it('classifies remote plain HTTP vs loopback/HTTPS and surfaces targeted cookie diagnostics', async () => {
    expect(isRemotePlainHttp({ protocol: 'https:', hostname: 'panoptes.example.com' })).toBe(false);
    expect(isRemotePlainHttp({ protocol: 'http:', hostname: '127.0.0.1' })).toBe(false);
    expect(isRemotePlainHttp({ protocol: 'http:', hostname: 'localhost' })).toBe(false);
    expect(isRemotePlainHttp({ protocol: 'http:', hostname: '[::1]' })).toBe(false);
    expect(isRemotePlainHttp({ protocol: 'http:', hostname: '198.51.100.10' })).toBe(true);
    expect(isRemotePlainHttp({ protocol: 'http:', hostname: 'panoptes.lan' })).toBe(true);

    expect(sessionCookieBlockedReason({ protocol: 'http:', hostname: '198.51.100.10' })).toBe(
      'http_cookie_blocked'
    );
    expect(
      sessionCookieBlockedReason({ protocol: 'https:', hostname: 'panoptes.example.com' })
    ).toBe('proxy_cookie_blocked');
    expect(sessionCookieBlockedReason({ protocol: 'http:', hostname: '127.0.0.1' })).toBe(
      'proxy_cookie_blocked'
    );

    const account = {
      id: 'admin-1',
      email: 'admin@northwind.example',
      display_name: 'Desk Admin',
      role: 'admin' as const,
    };

    // 1. Over HTTPS / loopback HTTP: POST /api/v1/session succeeds and immediate GET /api/v1/session persists.
    const okTransport = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ account }))
      .mockResolvedValueOnce(Response.json({ account, app_version: '1.0.0' }));
    vi.stubGlobal('fetch', okTransport);
    const onUnauthenticated = vi.fn();
    const okApi = createApi({ onUnauthenticated });
    await expect(okApi.exchange('synthetic-token')).resolves.toEqual(account);
    await expect(
      confirmSessionCookiePersisted(() => okApi.session(), {
        protocol: 'https:',
        hostname: 'panoptes.example.com',
      })
    ).resolves.toEqual(account);
    expect(onUnauthenticated).not.toHaveBeenCalled();

    // 2. Remote plain HTTP where browser drops Secure cookie: immediate GET returns 401 -> http_cookie_blocked.
    const httpBlockedTransport = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ account }))
      .mockResolvedValueOnce(
        Response.json({ error: { code: 'unauthenticated' } }, { status: 401 })
      );
    vi.stubGlobal('fetch', httpBlockedTransport);
    const httpApi = createApi({ onUnauthenticated });
    await expect(httpApi.exchange('synthetic-token')).resolves.toEqual(account);
    await expect(
      confirmSessionCookiePersisted(() => httpApi.session(), {
        protocol: 'http:',
        hostname: '198.51.100.10',
      })
    ).rejects.toMatchObject({
      name: 'SessionCookieBlockedError',
      reason: 'http_cookie_blocked',
    });
    expect(onUnauthenticated).not.toHaveBeenCalled();

    // 3. HTTPS behind a misconfigured reverse proxy stripping Cookie/Set-Cookie -> proxy_cookie_blocked.
    const proxyBlockedTransport = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(Response.json({ account }))
      .mockResolvedValueOnce(
        Response.json({ error: { code: 'unauthenticated' } }, { status: 401 })
      );
    vi.stubGlobal('fetch', proxyBlockedTransport);
    const proxyApi = createApi({ onUnauthenticated });
    await expect(proxyApi.exchange('synthetic-token')).resolves.toEqual(account);
    await expect(
      confirmSessionCookiePersisted(() => proxyApi.session(), {
        protocol: 'https:',
        hostname: 'panoptes.example.com',
      })
    ).rejects.toEqual(new SessionCookieBlockedError('proxy_cookie_blocked'));
    expect(onUnauthenticated).not.toHaveBeenCalled();

    // 4. Transient network/5xx errors during probe remain ApiError('internal') for offline retry.
    const offlineTransport = vi
      .fn<typeof fetch>()
      .mockResolvedValueOnce(new Response('unavailable', { status: 503 }));
    vi.stubGlobal('fetch', offlineTransport);
    const offlineApi = createApi({ onUnauthenticated });
    await expect(
      confirmSessionCookiePersisted(() => offlineApi.session(), {
        protocol: 'https:',
        hostname: 'panoptes.example.com',
      })
    ).rejects.toBeInstanceOf(ApiError);
  });

  it('renders pre-login remote HTTP warning and distinct http/proxy cookie-blocked alerts', () => {
    // Loopback HTTP shows no remote-HTTP warning.
    vi.stubGlobal('window', { location: { protocol: 'http:', hostname: '127.0.0.1' } });
    const loopbackHtml = renderToStaticMarkup(
      createElement(SigninScreen, {
        reason: null,
        analytics,
        oidcStatus: { enabled: false, label: 'SSO' },
      })
    );
    expect(loopbackHtml).not.toContain('signin-warning');

    // Remote plain HTTP shows calm pre-login warning BEFORE burning a one-time link.
    vi.stubGlobal('window', { location: { protocol: 'http:', hostname: '198.51.100.10' } });
    const preLoginHttpHtml = renderToStaticMarkup(
      createElement(SigninScreen, {
        reason: null,
        analytics,
        oidcStatus: { enabled: false, label: 'SSO' },
      })
    );
    const escapeHtml = (text: string) => text.replaceAll('<', '&lt;').replaceAll('>', '&gt;');
    expect(preLoginHttpHtml).toContain('signin-warning');
    expect(preLoginHttpHtml).toContain(escapeHtml(REMOTE_HTTP_WARNING_SENTENCE));
    expect(preLoginHttpHtml).not.toContain('role="alert"');

    // http_cookie_blocked renders crisp remote-HTTP alert without duplicate pre-login banner or expired text.
    const httpBlockedHtml = renderToStaticMarkup(
      createElement(SigninScreen, {
        reason: 'http_cookie_blocked',
        analytics,
        oidcStatus: { enabled: false, label: 'SSO' },
      })
    );
    expect(httpBlockedHtml).toContain('role="alert"');
    expect(httpBlockedHtml).toContain(escapeHtml(HTTP_COOKIE_BLOCKED_SENTENCE));
    expect(httpBlockedHtml).not.toContain('signin-warning');
    expect(httpBlockedHtml).not.toContain('Your session has ended');

    // proxy_cookie_blocked on HTTPS renders reverse-proxy Cookie/Set-Cookie guidance instead of expired text.
    vi.stubGlobal('window', { location: { protocol: 'https:', hostname: 'panoptes.example.com' } });
    const proxyBlockedHtml = renderToStaticMarkup(
      createElement(SigninScreen, {
        reason: 'proxy_cookie_blocked',
        analytics,
        oidcStatus: { enabled: false, label: 'SSO' },
      })
    );
    expect(proxyBlockedHtml).toContain('role="alert"');
    expect(proxyBlockedHtml).toContain(escapeHtml(PROXY_COOKIE_BLOCKED_SENTENCE));
    expect(proxyBlockedHtml).not.toContain('signin-warning');
    expect(proxyBlockedHtml).not.toContain('Your session has ended');
  });
});
