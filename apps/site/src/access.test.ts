import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import * as lease from './access-lease.js';
import { accessProblem, gatewayMetaInfo, signOutOfAccess } from './access.js';
import { ApiError, createApi } from './api.js';
import { takeSigninToken } from './navigation.js';
import { AccessProblemScreen } from './screens/signin.js';

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function setup() {
  const transport = vi.fn<typeof fetch>();
  vi.stubGlobal('fetch', transport);
  const onUnauthenticated = vi.fn();
  const onTaskStart = vi.fn();
  const api = createApi({ cloudflareAccess: true, onUnauthenticated, onTaskStart });
  return { api, transport, onUnauthenticated, onTaskStart };
}

describe('shared desk sign-in', () => {
  it('scrubs the link before opening without using it and keeps local sign-in available', () => {
    const replaceState = vi.fn();
    const location = { pathname: '/signin', search: '?token=unused', hash: '#discard' };
    vi.stubGlobal('window', { location, history: { replaceState } });
    expect(takeSigninToken(true)).toBeNull();
    expect(replaceState).toHaveBeenCalledExactlyOnceWith(null, '', '/signin');
    expect(takeSigninToken(false)).toBe('unused');
    location.pathname = '/cases/example';
    expect(takeSigninToken(true)).toBeNull();
    expect(replaceState).toHaveBeenLastCalledWith(null, '', '/cases/example');
  });

  it('opens once with an empty body, checks by GET and signs out locally before leaving Access', async () => {
    const { api, transport, onUnauthenticated, onTaskStart } = setup();
    const setItem = vi.fn();
    vi.stubGlobal('localStorage', { getItem: () => null, setItem });
    const replace = vi.fn();
    const postMessage = vi.fn();
    const close = vi.fn();
    vi.stubGlobal(
      'BroadcastChannel',
      class {
        postMessage = postMessage;
        close = close;
      }
    );
    vi.stubGlobal('window', { location: { replace } });
    const session = {
      account: { id: 'one', email: 'one@example.test', role: 'admin', display_name: 'One' },
      app_version: '1.0.0',
    };
    transport
      .mockResolvedValueOnce(Response.json(session))
      .mockResolvedValueOnce(Response.json(session))
      .mockResolvedValueOnce(Response.json({ ok: true }));
    await expect(api.openAccess()).resolves.toEqual(session);
    await expect(api.session()).resolves.toEqual(session);
    await api.signOut();
    expect(replace).not.toHaveBeenCalled();
    vi.stubGlobal('navigator', {
      locks: { request: (_name: string, run: () => Promise<void>) => run() },
    });
    await signOutOfAccess();
    expect(setItem).toHaveBeenCalledExactlyOnceWith('desk.signouts', '1');
    expect(postMessage).toHaveBeenCalledExactlyOnceWith('signed-out');
    expect(postMessage).toHaveBeenCalledBefore(replace);
    expect(close).toHaveBeenCalledTimes(1);
    expect(replace).toHaveBeenCalledExactlyOnceWith('/cdn-cgi/access/logout');
    expect(transport.mock.calls).toEqual([
      [
        '/api/v1/session/access',
        expect.objectContaining({
          method: 'POST',
          body: '{}',
          credentials: 'same-origin',
          redirect: 'manual',
          headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
        }),
      ],
      ['/api/v1/session', expect.objectContaining({ method: 'GET' })],
      ['/api/v1/session', expect.objectContaining({ method: 'DELETE' })],
    ]);
    expect(onTaskStart).not.toHaveBeenCalled();
    expect(onUnauthenticated).not.toHaveBeenCalled();
  });

  it.each([
    [401, 'expired', 'Your session has ended'],
    [403, 'denied', 'Workspace access denied'],
    [429, 'limited', 'Too many sign-in attempts'],
    [503, 'offline', 'Unable to verify access'],
    [200, 'offline', 'Unable to verify access'],
    [0, 'offline', 'Unable to verify access'],
  ] as const)('gives a safe recovery screen for status %i', async (status, reason, title) => {
    const { api, transport, onUnauthenticated } = setup();
    if (status) transport.mockResolvedValue(new Response('unexpected content', { status }));
    else transport.mockRejectedValue(new TypeError('offline'));
    const error = await api.openAccess().catch((e: unknown) => e);
    expect(error).toBeInstanceOf(ApiError);
    expect(accessProblem(error)).toBe(reason);
    const html = renderToStaticMarkup(createElement(AccessProblemScreen, { reason }));
    expect(html).toContain(title);
    expect(html).toContain('Retry');
    expect(html).toContain('Signing out also ends your other Cloudflare Access sessions');
    expect(html).toContain('Sign out of Cloudflare Access');
    expect(html).not.toMatch(/sign-in link|Copy access request|unexpected content|admin:create/i);
    expect(onUnauthenticated).not.toHaveBeenCalled();
    expect(transport).toHaveBeenCalledTimes(1);
  });

  it('recognizes an Access redirect without following it or repeating the request', async () => {
    const { api, transport, onUnauthenticated } = setup();
    const redirect = () =>
      Object.defineProperty(new Response(), 'type', { value: 'opaqueredirect' });
    transport.mockResolvedValueOnce(redirect()).mockResolvedValueOnce(redirect());
    await expect(api.openAccess()).rejects.toMatchObject({ status: 401 });
    expect(onUnauthenticated).not.toHaveBeenCalled();
    await expect(api.call('people.list', {}, z.unknown())).rejects.toMatchObject({ status: 401 });
    expect(onUnauthenticated).toHaveBeenCalledExactlyOnceWith(401);
    expect(transport).toHaveBeenCalledTimes(2);
  });

  it('keeps the desk open for a role refusal and closes it on a gateway denial', async () => {
    const { api, transport, onUnauthenticated } = setup();
    transport
      .mockResolvedValueOnce(Response.json({ error: { code: 'forbidden' } }, { status: 403 }))
      .mockResolvedValueOnce(new Response('Access denied', { status: 403 }));
    const read = () => api.call('people.list', {}, z.unknown());
    await expect(read()).rejects.toMatchObject({ status: 403 });
    expect(onUnauthenticated).not.toHaveBeenCalled();
    await expect(read()).rejects.toMatchObject({ status: 403 });
    expect(onUnauthenticated).toHaveBeenCalledExactlyOnceWith(403);
  });

  it('starts Access logout after revocation even while the fallback is releasing storage', async () => {
    const release = Promise.withResolvers<void>();
    const cleanup = Promise.withResolvers<void>();
    const replace = vi.fn();
    const revoke = vi.fn(() => Promise.resolve());
    vi.stubGlobal('navigator', {});
    vi.stubGlobal('localStorage', {
      setItem: vi.fn(),
      removeItem: vi.fn(),
      getItem: () => null,
    });
    vi.stubGlobal('window', { location: { replace } });
    vi.stubGlobal('BroadcastChannel', undefined);
    vi.spyOn(lease, 'withTabLease').mockImplementationOnce(async <T>(work: () => Promise<T>) => {
      const result = await work();
      cleanup.resolve();
      await release.promise;
      return result;
    });
    const leaving = signOutOfAccess(revoke);
    try {
      await cleanup.promise;
      expect(revoke).toHaveBeenCalledBefore(replace);
      expect(replace).toHaveBeenCalledExactlyOnceWith('/cdn-cgi/access/logout');
    } finally {
      release.resolve();
      await leaving;
    }
  });

  it('requires a confirmed sign-out and never offers sign-in links to other tabs', async () => {
    const { api, transport } = setup();
    transport.mockResolvedValue(Response.json({ ok: false }));
    await expect(api.signOut()).rejects.toMatchObject({ responseMissing: true });
    const html = renderToStaticMarkup(createElement(AccessProblemScreen, { reason: 'signed-out' }));
    expect(html).toContain('Signed out');
    expect(html).toContain('Retry');
    expect(html).not.toMatch(/sign-in link|Sign out of Cloudflare Access/i);
  });

  it('allows only known gateway logout paths and ignores untrusted DOM attribute values', () => {
    const attrs = new Map<string, string>([
      ['content', 'gateway-access'],
      ['data-provider', 'Pomerium'],
      ['data-logout-url', '/.pomerium/sign_out'],
      ['data-logout-note', 'Ends Pomerium session.'],
    ]);
    vi.stubGlobal('document', {
      head: {
        querySelector: () => ({
          getAttribute: (name: string) => attrs.get(name) ?? null,
        }),
      },
    });
    expect(gatewayMetaInfo()).toEqual({
      providerName: 'Pomerium',
      logoutUrl: '/.pomerium/sign_out',
      logoutNote: 'Ends Pomerium session.',
    });

    attrs.set('data-logout-url', 'https://untrusted.example/logout');
    expect(gatewayMetaInfo().logoutUrl).toBeNull();
    attrs.set('data-logout-url', '//evil.example/logout');
    expect(gatewayMetaInfo().logoutUrl).toBeNull();
  });
});
