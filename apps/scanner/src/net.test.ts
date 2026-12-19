import { describe, expect, it } from 'vitest';
import {
  SafeRedirectError,
  fetchWithSafeRedirects,
  isPrivateAddress,
  pinnedLookup,
} from './net.js';

describe('isPrivateAddress (unified IANA IPv4 + IPv6 BlockList)', () => {
  it('blocks all private, loopback, link-local, CGNAT, multicast, broadcast, and IPv6 transition/special ranges', () => {
    const blocked = [
      // IPv4 special ranges
      '0.0.0.0',
      '0.1.2.3',
      '10.0.0.1',
      '100.64.0.1',
      '100.127.255.254',
      '127.0.0.1',
      '127.255.255.254',
      '169.254.169.254',
      '172.16.0.1',
      '172.31.255.254',
      '192.0.0.1',
      '192.0.2.1',
      '192.88.99.1',
      '192.168.1.1',
      '198.18.0.1',
      '198.19.255.254',
      '198.51.100.1',
      '203.0.113.1',
      '224.0.0.1',
      '240.0.0.1',
      '255.255.255.255',
      // IPv6 loopback, unspecified, IPv4-compatible (::/96)
      '::',
      '::1',
      '::127.0.0.1',
      '::7f00:1',
      // IPv4-mapped IPv6 (::ffff:0:0/96) dotted, hex, and expanded
      '::ffff:127.0.0.1',
      '::ffff:10.0.0.1',
      '::ffff:169.254.169.254',
      '::ffff:7f00:1',
      '::ffff:a9fe:a9fe',
      '0:0:0:0:0:ffff:7f00:1',
      // IPv4-translated SIIT (::ffff:0:0:0/96)
      '::ffff:0:127.0.0.1',
      '::ffff:0:7f00:1',
      // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
      '64:ff9b::10.0.0.1',
      '64:ff9b::169.254.169.254',
      '64:ff9b:1::1',
      '64:ff9b:1:abcd::127.0.0.1',
      // Discard-only (100::/64)
      '100::1',
      // Teredo (2001::/32) and IETF protocol assignments (2001::/23)
      '2001::1',
      '2001:0:4136:e378:8000:63bf:3fff:fdd2',
      '2001:2::1',
      // Documentation (2001:db8::/32, 3fff::/20)
      '2001:db8::1',
      '3fff::1',
      // 6to4 (2002::/16)
      '2002:7f00:0001::1',
      '2002:a9fe:a9fe::1',
      // ULA, link-local, deprecated site-local, multicast
      'fc00::1',
      'fd12:3456:789a::1',
      'fe80::1',
      'fe80::1%eth0',
      'fec0::1',
      'ff02::1',
      // Bracketed & malformed fail-closed
      '[::1]',
      '[::ffff:127.0.0.1]',
      '2606:4700:4700::1111%eth0',
      '',
      'not-an-ip',
    ];
    for (const addr of blocked) {
      expect(isPrivateAddress(addr), addr).toBe(true);
    }
  });

  it('allows global public IPv4 and IPv6 addresses', () => {
    const allowed = [
      '1.1.1.1',
      '8.8.8.8',
      '93.184.216.34',
      '104.16.132.229',
      '2606:4700:4700::1111',
      '2001:4860:4860::8888',
      '2606:2800:220:1:248:1893:25c8:1946',
      '[2606:4700:4700::1111]',
    ];
    for (const addr of allowed) {
      expect(isPrivateAddress(addr), addr).toBe(false);
    }
  });
});

describe('pinnedLookup', () => {
  it('returns all pre-validated addresses when options.all is true and respects family filters', async () => {
    const fn = pinnedLookup([
      { address: '2606:4700:4700::1111', family: 6 },
      { address: '1.1.1.1', family: 4 },
    ]);
    const all = await new Promise((resolve, reject) => {
      fn('example.com', { all: true }, (err, list) => (err ? reject(err) : resolve(list)));
    });
    expect(all).toEqual([
      { address: '2606:4700:4700::1111', family: 6 },
      { address: '1.1.1.1', family: 4 },
    ]);
    const v4 = await new Promise((resolve, reject) => {
      fn('example.com', { family: 4 }, (err, addr, fam) =>
        err ? reject(err) : resolve({ addr, fam })
      );
    });
    expect(v4).toEqual({ addr: '1.1.1.1', fam: 4 });
  });
});

describe('fetchWithSafeRedirects', () => {
  const publicResolve = () => Promise.resolve([{ address: '93.184.216.34', family: 4 }]);

  it('follows valid HTTPS redirects up to maxRedirects and strips cross-origin auth headers', async () => {
    const seen: {
      url: string;
      method: string;
      auth: string | null;
      redirect: string | undefined;
    }[] = [];
    const fetcher = (url: string, init: RequestInit): Promise<Response> => {
      const headers = new Headers(init.headers);
      seen.push({
        url,
        method: init.method ?? 'GET',
        auth: headers.get('authorization'),
        redirect: init.redirect,
      });
      if (url === 'https://a.example.test/start') {
        return Promise.resolve(
          new Response(null, {
            status: 302,
            headers: { location: 'https://b.example.test/final' },
          })
        );
      }
      return Promise.resolve(new Response('ok', { status: 200 }));
    };

    const res = await fetchWithSafeRedirects(
      fetcher,
      'https://a.example.test/start',
      {
        method: 'POST',
        headers: { authorization: 'Bearer secret', 'content-type': 'application/json' },
        body: '{}',
      },
      { resolve: publicResolve }
    );
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('ok');
    expect(seen).toEqual([
      {
        url: 'https://a.example.test/start',
        method: 'POST',
        auth: 'Bearer secret',
        redirect: 'manual',
      },
      {
        url: 'https://b.example.test/final',
        method: 'GET',
        auth: null,
        redirect: 'manual',
      },
    ]);
  });

  it('refuses redirects to HTTP, IP literals, non-443 ports, local hosts, credentials, private DNS, or loops', async () => {
    const badTargets: [string, string][] = [
      ['http://b.example.test/x', 'non_https'],
      ['https://169.254.169.254/latest/meta-data/', 'ip_literal'],
      ['https://b.example.test:8443/x', 'non_standard_port'],
      ['https://user:pass@b.example.test/x', 'embedded_credentials'],
      ['https://metadata.google.internal/x', 'local_host'],
      ['https://localhost/x', 'local_host'],
    ];

    for (const [location, code] of badTargets) {
      const fetcher = (url: string): Promise<Response> => {
        if (url === 'https://a.example.test/start') {
          return Promise.resolve(new Response(null, { status: 302, headers: { location } }));
        }
        throw new Error(`unexpected fetch to ${url}`);
      };
      await expect(
        fetchWithSafeRedirects(
          fetcher,
          'https://a.example.test/start',
          {},
          { resolve: publicResolve }
        )
      ).rejects.toMatchObject({ name: 'SafeRedirectError', code });
    }

    // Redirect to hostname resolving to private / transition IPv6
    const privateFetcher = (url: string): Promise<Response> => {
      if (url === 'https://a.example.test/start') {
        return Promise.resolve(
          new Response(null, {
            status: 302,
            headers: { location: 'https://evil.example.test/secret' },
          })
        );
      }
      throw new Error(`unexpected fetch to ${url}`);
    };
    await expect(
      fetchWithSafeRedirects(
        privateFetcher,
        'https://a.example.test/start',
        {},
        {
          resolve: (host) =>
            Promise.resolve(
              host === 'evil.example.test'
                ? [{ address: '64:ff9b:1::1', family: 6 }]
                : [{ address: '93.184.216.34', family: 4 }]
            ),
        }
      )
    ).rejects.toMatchObject({ name: 'SafeRedirectError', code: 'private_ip' });

    // Too many redirects
    let hop = 0;
    const loopFetcher = (): Promise<Response> => {
      hop += 1;
      return Promise.resolve(
        new Response(null, {
          status: 302,
          headers: { location: `https://a.example.test/hop-${hop}` },
        })
      );
    };
    await expect(
      fetchWithSafeRedirects(
        loopFetcher,
        'https://a.example.test/start',
        {},
        { maxRedirects: 3, resolve: publicResolve }
      )
    ).rejects.toBeInstanceOf(SafeRedirectError);
  });

  it('enforces allowedHosts before DNS resolution without needing a custom resolve wrapper', async () => {
    const resolvedHosts: string[] = [];
    const trackingResolve = (host: string) => {
      resolvedHosts.push(host);
      return publicResolve();
    };
    const redirectFetcher = (url: string): Promise<Response> => {
      if (url === 'https://a.example.test/start') {
        return Promise.resolve(
          new Response(null, {
            status: 302,
            headers: { location: 'https://unpinned.example.test/evil' },
          })
        );
      }
      throw new Error(`unexpected fetch to ${url}`);
    };

    await expect(
      fetchWithSafeRedirects(
        redirectFetcher,
        'https://a.example.test/start',
        {},
        {
          resolve: trackingResolve,
          allowedHosts: new Set(['a.example.test']),
        }
      )
    ).rejects.toMatchObject({ name: 'SafeRedirectError', code: 'redirect_host_refused' });
    // DNS lookup was called for the allowed initial host, never for the refused redirect host.
    expect(resolvedHosts).toEqual(['a.example.test']);

    // Works even when options.resolve is omitted (production socket-pinned path uses allowedHosts alone).
    await expect(
      fetchWithSafeRedirects(
        redirectFetcher,
        'https://a.example.test/start',
        {},
        {
          allowedHosts: new Set(['a.example.test']),
        }
      )
    ).rejects.toMatchObject({ name: 'SafeRedirectError', code: 'redirect_host_refused' });

    // Permits redirects when the target host is in allowedHosts.
    const okFetcher = (url: string): Promise<Response> => {
      if (url === 'https://a.example.test/start') {
        return Promise.resolve(
          new Response(null, {
            status: 302,
            headers: { location: 'https://b.example.test/final' },
          })
        );
      }
      return Promise.resolve(new Response('pinned-ok', { status: 200 }));
    };
    const res = await fetchWithSafeRedirects(
      okFetcher,
      'https://a.example.test/start',
      {},
      { allowedHosts: new Set(['a.example.test', 'b.example.test']) }
    );
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('pinned-ok');
  });
});
