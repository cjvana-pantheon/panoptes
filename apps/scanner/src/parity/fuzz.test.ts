import * as fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { SsrfRefusedError, isPrivateIp, parseHostAllowlist, validateExternalUrl } from './net.js';

const FUZZ_OPTIONS = { numRuns: 200, seed: 20261219 } as const;
const ALLOWLIST = ['api.example.test', '*.svc.example.test'] as const;
const PUBLIC_DNS = async (): Promise<readonly string[]> => Promise.resolve(['93.184.216.34']);

const privateIpv4 = fc
  .oneof(
    fc.tuple(
      fc.constant(10),
      fc.integer({ min: 0, max: 255 }),
      fc.integer({ min: 0, max: 255 }),
      fc.integer({ min: 0, max: 255 })
    ),
    fc.tuple(
      fc.constant(127),
      fc.integer({ min: 0, max: 255 }),
      fc.integer({ min: 0, max: 255 }),
      fc.integer({ min: 0, max: 255 })
    ),
    fc.tuple(
      fc.constant(0),
      fc.integer({ min: 0, max: 255 }),
      fc.integer({ min: 0, max: 255 }),
      fc.integer({ min: 0, max: 255 })
    ),
    fc.tuple(
      fc.constant(169),
      fc.constant(254),
      fc.integer({ min: 0, max: 255 }),
      fc.integer({ min: 0, max: 255 })
    ),
    fc.tuple(
      fc.constant(172),
      fc.integer({ min: 16, max: 31 }),
      fc.integer({ min: 0, max: 255 }),
      fc.integer({ min: 0, max: 255 })
    ),
    fc.tuple(
      fc.constant(192),
      fc.constant(168),
      fc.integer({ min: 0, max: 255 }),
      fc.integer({ min: 0, max: 255 })
    ),
    fc.tuple(
      fc.constant(100),
      fc.integer({ min: 64, max: 127 }),
      fc.integer({ min: 0, max: 255 }),
      fc.integer({ min: 0, max: 255 })
    ),
    fc.tuple(
      fc.integer({ min: 224, max: 255 }),
      fc.integer({ min: 0, max: 255 }),
      fc.integer({ min: 0, max: 255 }),
      fc.integer({ min: 0, max: 255 })
    )
  )
  .map((octets) => octets.join('.'));

const privateIpv6 = fc.oneof(
  fc.constantFrom(
    '::',
    '::1',
    '0:0:0:0:0:0:0:1',
    'fe80::1',
    'febf::ffff',
    'fc00::1',
    'fd12:3456:789a::1',
    'ff02::1'
  ),
  privateIpv4.map((v4) => `::ffff:${v4}`)
);

const nonHttpsScheme = fc.constantFrom(
  'http:',
  'ftp:',
  'file:',
  'javascript:',
  'data:',
  'gopher:',
  'ws:',
  'wss:'
);

describe('scanner SSRF guard fuzzing', () => {
  it('always refuses arbitrary fuzz URLs unless strictly allowlisted https:443 with no credentials, fragments, or IP literals', async () => {
    const fuzzUrls = fc.oneof(
      fc.string({ unit: 'binary', maxLength: 240 }),
      fc.webUrl({ withFragments: true, withQueryParameters: true }),
      fc
        .tuple(
          nonHttpsScheme,
          fc.constantFrom('api.example.test', 'a.svc.example.test'),
          fc.webPath()
        )
        .map(([scheme, host, path]) => `${scheme}//${host}${path}`),
      privateIpv4.map((ip) => `https://${ip}/`),
      privateIpv6.map((ip) => `https://[${ip}]/`),
      fc.ipV4().map((ip) => `https://${ip}/`),
      fc.ipV6().map((ip) => `https://[${ip}]/`),
      fc.constantFrom(
        'https://localhost/',
        'https://sub.localhost/',
        'https://host.local/',
        'https://metadata.google.internal/',
        'https://api.example.test:8443/',
        'https://user:pass@api.example.test/',
        'https://api.example.test/#frag',
        'https://evil.example.test/'
      )
    );

    await fc.assert(
      fc.asyncProperty(fuzzUrls, async (candidate) => {
        try {
          const validated = await validateExternalUrl(candidate, ALLOWLIST, PUBLIC_DNS);
          expect(validated.url.protocol).toBe('https:');
          expect(validated.url.port === '' || validated.url.port === '443').toBe(true);
          expect(validated.url.username).toBe('');
          expect(validated.url.password).toBe('');
          expect(validated.url.hash).toBe('');
          const host = validated.url.hostname.toLowerCase().replace(/\.$/, '');
          expect(host === 'api.example.test' || host.endsWith('.svc.example.test')).toBe(true);
          expect(validated.addresses.every((entry) => !isPrivateIp(entry.address))).toBe(true);
        } catch (err) {
          expect(err).toBeInstanceOf(SsrfRefusedError);
        }
      }),
      FUZZ_OPTIONS
    );
  });

  it('always rejects private, loopback, link-local, metadata, ULA, and IPv4-mapped IPv6 DNS resolutions', async () => {
    const badIp = fc.oneof(privateIpv4, privateIpv6);
    await fc.assert(
      fc.asyncProperty(badIp, async (ip) => {
        expect(isPrivateIp(ip)).toBe(true);
        await expect(
          validateExternalUrl('https://api.example.test/health', ALLOWLIST, async () =>
            Promise.resolve([ip])
          )
        ).rejects.toMatchObject({ name: 'SsrfRefusedError', code: 'private_ip' });
      }),
      FUZZ_OPTIONS
    );
  });

  it('fuzzes parseHostAllowlist so IP literals and local/internal names are never accepted', async () => {
    const fuzzEntry = fc.oneof(
      fc.string({ unit: 'binary', maxLength: 100 }),
      privateIpv4,
      privateIpv6,
      fc.ipV4(),
      fc.constantFrom('localhost', 'a.localhost', 'printer.local', 'db.internal', '*.local')
    );

    await fc.assert(
      fc.property(fuzzEntry, (raw) => {
        try {
          const parsed = parseHostAllowlist(raw, 'TEST_ALLOWLIST');
          for (const host of parsed) {
            const bare = host.startsWith('*.') ? host.slice(2) : host;
            expect(bare).not.toBe('localhost');
            expect(bare.endsWith('.localhost')).toBe(false);
            expect(bare.endsWith('.local')).toBe(false);
            expect(bare.endsWith('.internal')).toBe(false);
            expect(isPrivateIp(bare)).toBe(false);
          }
        } catch (err) {
          expect(err).toBeInstanceOf(Error);
        }
      }),
      FUZZ_OPTIONS
    );
  });
});
