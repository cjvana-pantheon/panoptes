import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { localMetrics } from '../analytics.js';
import { SigninScreen, fetchAuthMethods, fetchOidcStatus } from './signin.js';

const analytics = localMetrics();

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
});
