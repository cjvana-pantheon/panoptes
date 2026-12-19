import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { localMetrics } from '../analytics.js';
import { SigninScreen, fetchOidcStatus } from './signin.js';

const analytics = localMetrics();

describe('SigninScreen OIDC SSO integration', () => {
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
});
