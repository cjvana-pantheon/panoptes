import {
  createHmac,
  generateKeyPairSync,
  type KeyObject,
  randomInt,
  randomUUID,
  sign as cryptoSign,
} from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http';
import { connect as netConnect, createServer as createNetServer } from 'node:net';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mintToken } from '@panoptes/capabilities';
import { withRuntimeTestDb } from '@panoptes/db';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { accessPage } from './access-page.js';
import { createApp } from './app.js';
import { AccessKeysUnavailable } from './cloudflare-access.js';
import {
  isContainerRuntime,
  isLoopbackBindHost,
  isWildcardBindHost,
  parseAllowedHosts,
  readConfig,
  startServer,
} from './server.js';
import { siteResponse } from './static.js';
import {
  GATEWAY_REFUSALS,
  isIpInCidrAllowlist,
  normalizeIpAddress,
  parseCidrAllowlist,
  readGatewayJwtConfig,
  readTrustedProxyConfig,
  readTrustedProxySecretFile,
  type GatewayRequestInfo,
} from './trusted-proxy.js';

type SigningAlg = 'RS256' | 'ES256' | 'EdDSA';

interface TestKey {
  kid: string;
  alg: SigningAlg;
  privateKey: KeyObject;
  publicKeyPem: string;
  publicJwk: Record<string, unknown>;
}

function makeKey(kid: string, alg: SigningAlg): TestKey {
  const pair =
    alg === 'RS256'
      ? generateKeyPairSync('rsa', { modulusLength: 2048 })
      : alg === 'ES256'
        ? generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
        : generateKeyPairSync('ed25519');
  const publicJwk = {
    ...(pair.publicKey.export({ format: 'jwk' }) as Record<string, unknown>),
    kid,
    use: 'sig',
    alg,
  };
  const publicKeyPem = pair.publicKey.export({ format: 'pem', type: 'spki' }).toString();
  return { kid, alg, privateKey: pair.privateKey, publicKeyPem, publicJwk };
}

function signJwt(
  claims: Record<string, unknown>,
  key: TestKey,
  headerOverrides: Record<string, unknown> = {}
): string {
  const header = { alg: key.alg, typ: 'JWT', kid: key.kid, ...headerOverrides };
  const h = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
  const p = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
  const input = Buffer.from(`${h}.${p}`, 'ascii');
  const sig =
    key.alg === 'RS256'
      ? cryptoSign('sha256', input, key.privateKey)
      : key.alg === 'ES256'
        ? cryptoSign('sha256', input, { key: key.privateKey, dsaEncoding: 'ieee-p1363' })
        : cryptoSign(null, input, key.privateKey);
  return `${h}.${p}.${sig.toString('base64url')}`;
}

function signHs256Jwt(
  claims: Record<string, unknown>,
  secret: string,
  headerOverrides: Record<string, unknown> = {}
): string {
  const header = { alg: 'HS256', typ: 'JWT', kid: 'k1', ...headerOverrides };
  const h = Buffer.from(JSON.stringify(header), 'utf8').toString('base64url');
  const p = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
  const sig = createHmac('sha256', secret).update(`${h}.${p}`).digest();
  return `${h}.${p}.${sig.toString('base64url')}`;
}

function reqInfo(
  remoteAddress: string | undefined,
  headers: Record<string, string | string[]> = {}
): GatewayRequestInfo {
  const lowered = new Map<string, string[]>();
  for (const [k, v] of Object.entries(headers)) {
    lowered.set(k.toLowerCase(), Array.isArray(v) ? v : [v]);
  }
  return {
    remoteAddress,
    getHeader: (name) => {
      const vals = lowered.get(name.toLowerCase());
      return vals && vals.length > 0 ? vals.join(', ') : undefined;
    },
    getRawHeaderValues: (name) => lowered.get(name.toLowerCase()) ?? [],
  };
}

// Below the range that systems hand out for port 0, so nothing takes it before the server listens.
async function freePort(): Promise<number> {
  for (let attempt = 0; attempt < 50; attempt++) {
    const port = randomInt(20_000, 30_000);
    const srv = createNetServer();
    const free = await new Promise<boolean>((resolve) => {
      srv.once('error', () => resolve(false));
      srv.listen(port, '127.0.0.1', () => srv.close(() => resolve(true)));
    });
    if (free) return port;
  }
  throw new Error('No free test port');
}

function sendHttp(
  port: number,
  path: string,
  options: { method?: string; headers?: Record<string, string>; body?: string } = {}
): Promise<{
  status: number;
  headers: Record<string, string | string[] | undefined>;
  text: string;
}> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: '127.0.0.1',
        port,
        path,
        method: options.method ?? 'GET',
        headers: { connection: 'close', ...options.headers },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('end', () => {
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            text: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    if (options.body !== undefined) req.end(options.body);
    else req.end();
  });
}

function sendRawHttp(port: number, rawRequest: string): Promise<{ status: number; raw: string }> {
  return new Promise((resolve, reject) => {
    const socket = netConnect({ host: '127.0.0.1', port }, () => {
      socket.write(rawRequest);
    });
    const chunks: Buffer[] = [];
    socket.on('data', (chunk) => chunks.push(chunk));
    socket.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const status = Number(/^HTTP\/1\.[01] (\d{3})/.exec(raw)?.[1] ?? 0);
      resolve({ status, raw });
    });
    socket.on('error', reject);
  });
}

describe('strict IPv4/IPv6 CIDR parser and IPv4-mapped IPv6 normalization', () => {
  it('defaults to strict loopback (127.0.0.1,::1) and normalizes ::ffff: mapped addresses', () => {
    const defaults = parseCidrAllowlist(undefined);
    expect(isIpInCidrAllowlist('127.0.0.1', defaults)).toBe(true);
    expect(isIpInCidrAllowlist('::1', defaults)).toBe(true);
    expect(isIpInCidrAllowlist('::ffff:127.0.0.1', defaults)).toBe(true);
    expect(isIpInCidrAllowlist('::ffff:7f00:1', defaults)).toBe(true);
    expect(isIpInCidrAllowlist('127.0.0.2', defaults)).toBe(false);
    expect(isIpInCidrAllowlist('10.0.0.1', defaults)).toBe(false);
    expect(isIpInCidrAllowlist(undefined, defaults)).toBe(false);
    expect(isIpInCidrAllowlist('', defaults)).toBe(false);
    expect(normalizeIpAddress('::ffff:10.20.30.40')).toEqual({
      family: 4,
      value: (10n << 24n) | (20n << 16n) | (30n << 8n) | 40n,
    });
  });

  it('performs exact bitwise CIDR matching across IPv4, IPv6, and mapped subnets', () => {
    const allowlist = parseCidrAllowlist(
      '10.0.0.0/8, 172.16.0.0/12, 100.64.0.0/10, 192.168.10.4/31, ::ffff:198.51.100.0/120, fd7a:115c:a1e0::/48'
    );
    expect(isIpInCidrAllowlist('10.255.255.254', allowlist)).toBe(true);
    expect(isIpInCidrAllowlist('11.0.0.1', allowlist)).toBe(false);
    expect(isIpInCidrAllowlist('172.16.0.1', allowlist)).toBe(true);
    expect(isIpInCidrAllowlist('172.31.255.254', allowlist)).toBe(true);
    expect(isIpInCidrAllowlist('172.32.0.1', allowlist)).toBe(false);
    expect(isIpInCidrAllowlist('::ffff:172.18.0.5', allowlist)).toBe(true);
    expect(isIpInCidrAllowlist('100.64.0.1', allowlist)).toBe(true);
    expect(isIpInCidrAllowlist('100.127.255.254', allowlist)).toBe(true);
    expect(isIpInCidrAllowlist('100.128.0.1', allowlist)).toBe(false);
    expect(isIpInCidrAllowlist('192.168.10.4', allowlist)).toBe(true);
    expect(isIpInCidrAllowlist('192.168.10.5', allowlist)).toBe(true);
    expect(isIpInCidrAllowlist('192.168.10.6', allowlist)).toBe(false);
    expect(isIpInCidrAllowlist('198.51.100.42', allowlist)).toBe(true);
    expect(isIpInCidrAllowlist('198.51.101.1', allowlist)).toBe(false);
    expect(isIpInCidrAllowlist('fd7a:115c:a1e0::1234', allowlist)).toBe(true);
    expect(isIpInCidrAllowlist('fd7a:115c:a1e1::1', allowlist)).toBe(false);
  });

  it('hard-refuses wildcards, 0.0.0.0/0, ::/0, ::ffff:0:0/96, and invalid CIDRs at startup', () => {
    for (const bad of [
      '*',
      'any',
      '0.0.0.0/0',
      '::/0',
      '10.0.0.0/0',
      'fe80::/0',
      '::ffff:0:0/96',
      '::ffff:0:0/80',
      '::ffff:10.0.0.0/95',
      '::ffff:0.0.0.0/96',
      '0.0.0.0',
      '::',
      '10.0.0.1/33',
      '10.0.0.1/-1',
      '10.0.0.1/08',
      '::1/129',
      '127.0.0.1,',
      '127.0.0.1/24/8',
      '010.0.0.1',
      '999.0.0.1',
      'not-an-ip',
      'fe80::1%eth0',
    ]) {
      expect(() => parseCidrAllowlist(bad), bad).toThrow();
    }
  });
});

describe('Trusted Forward-Auth Proxy presets, shared secret, and header injection hardening', () => {
  const now = new Date('2026-11-05T12:00:00Z');
  const origin = 'https://desk.northwind.example';
  let tempDir: string;
  let secretFile: string;
  const proxySecret = 'northwind-proxy-secret-0123456789abcdef';

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'panoptes-trusted-proxy-'));
    secretFile = join(tempDir, 'trusted_proxy_secret');
    writeFileSync(secretFile, proxySecret + '\n', { mode: 0o400 });
    chmodSync(secretFile, 0o400);
  });

  afterAll(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  it('stays disabled when no PANOPTES_TRUSTED_PROXY_* variables are set', () => {
    expect(readTrustedProxyConfig({}, origin)).toBeUndefined();
  });

  it('enforces 0400 regular secret file, rejects symlinks and raw env secrets, and requires an allowlist', () => {
    const loose = join(tempDir, 'loose-secret');
    writeFileSync(loose, proxySecret + '\n', { mode: 0o644 });
    chmodSync(loose, 0o644);
    const link = join(tempDir, 'link-secret');
    symlinkSync(secretFile, link);

    expect(() => readTrustedProxySecretFile('relative/secret')).toThrow(/absolute path/);
    if (process.platform !== 'win32') {
      expect(() => readTrustedProxySecretFile(loose)).toThrow(/0400/);
    }
    expect(() => readTrustedProxySecretFile(link)).toThrow(/could not be read/);

    // Group-readable 0440 and Kubernetes projected ..data/<key> symlinks are accepted;
    // group-writable 0660, secrets with commas, and escaping symlinks are rejected.
    const groupRead = join(tempDir, 'group-read-secret');
    writeFileSync(groupRead, proxySecret + '\n', { mode: 0o440 });
    chmodSync(groupRead, 0o440);
    expect(readTrustedProxySecretFile(groupRead)).toBe(proxySecret);

    const groupWrite = join(tempDir, 'group-write-secret');
    writeFileSync(groupWrite, proxySecret + '\n', { mode: 0o660 });
    chmodSync(groupWrite, 0o660);
    if (process.platform !== 'win32') {
      expect(() => readTrustedProxySecretFile(groupWrite)).toThrow(/0400/);
    }

    const commaSecret = join(tempDir, 'comma-secret');
    writeFileSync(commaSecret, 'part-one,part-two-secret-012345\n', { mode: 0o400 });
    chmodSync(commaSecret, 0o400);
    expect(() => readTrustedProxySecretFile(commaSecret)).toThrow(/invalid secret value/);

    const k8sDir = join(tempDir, 'k8s-secret');
    const k8sSnap = join(k8sDir, '..2026_12_19_00_00_00.123456');
    mkdirSync(k8sSnap, { recursive: true });
    const k8sLeaf = join(k8sSnap, 'proxy_secret');
    writeFileSync(k8sLeaf, proxySecret + '\n', { mode: 0o440 });
    chmodSync(k8sLeaf, 0o440);
    symlinkSync('..2026_12_19_00_00_00.123456', join(k8sDir, '..data'));
    const k8sMount = join(k8sDir, 'proxy_secret');
    symlinkSync('..data/proxy_secret', k8sMount);
    expect(readTrustedProxySecretFile(k8sMount)).toBe(proxySecret);

    // Escaping ..data symlink pointing outside the mount dir must still be refused.
    const k8sEscapeDir = join(tempDir, 'k8s-escape');
    mkdirSync(k8sEscapeDir, { recursive: true });
    symlinkSync(tempDir, join(k8sEscapeDir, '..data'));
    const k8sEscapeMount = join(k8sEscapeDir, 'trusted_proxy_secret');
    symlinkSync('..data/trusted_proxy_secret', k8sEscapeMount);
    expect(() => readTrustedProxySecretFile(k8sEscapeMount)).toThrow(/could not be read/);

    expect(() =>
      readTrustedProxyConfig(
        {
          PANOPTES_TRUSTED_PROXY_PRESET: 'authelia',
          PANOPTES_TRUSTED_PROXY_SECRET: proxySecret,
          PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
        },
        origin
      )
    ).toThrow(/PANOPTES_TRUSTED_PROXY_SECRET_FILE/);

    // Fail-closed: no emails, no domains, no required group -> startup error.
    expect(() =>
      readTrustedProxyConfig({ PANOPTES_TRUSTED_PROXY_PRESET: 'tailscale' }, origin)
    ).toThrow(/Configure at least one/);

    // Required group without a groups header (tailscale default) -> startup error.
    expect(() =>
      readTrustedProxyConfig(
        {
          PANOPTES_TRUSTED_PROXY_PRESET: 'tailscale',
          PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP: 'secops',
        },
        origin
      )
    ).toThrow(/groups header/);

    // Non-loopback HTTP public URL refused.
    expect(() =>
      readTrustedProxyConfig(
        {
          PANOPTES_TRUSTED_PROXY_PRESET: 'tailscale',
          PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
        },
        'http://desk.northwind.example'
      )
    ).toThrow(/HTTPS/);
  });

  it('supports tailscale, authelia, authentik, oauth2-proxy, and custom presets with strict allowlists', async () => {
    // 1. Tailscale preset
    const ts = readTrustedProxyConfig(
      {
        PANOPTES_TRUSTED_PROXY_PRESET: 'tailscale',
        PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
      },
      'https://panoptes.tail1234.ts.net'
    )!;
    expect(ts.meta.providerName).toBe('Tailscale');
    expect(ts.meta.logoutUrl).toBeUndefined();
    const tsOk = await ts.decide(
      reqInfo('::ffff:127.0.0.1', {
        'tailscale-user-login': 'Alice@Northwind.Example',
        'tailscale-user-name': 'Alice Ops',
        'tailscale-user-profile-pic': 'https://ignored.example/pic.png',
      }),
      now
    );
    expect(tsOk.identity).toMatchObject({
      email: 'alice@northwind.example',
      subject: 'proxy:tailscale:alice@northwind.example',
    });
    expect(
      await ts.decide(
        reqInfo('127.0.0.1', { 'tailscale-user-login': 'outsider@other.example' }),
        now
      )
    ).toEqual({ refused: 'not_allowed' });

    // 2. Authelia preset with shared secret + comma groups
    const authelia = readTrustedProxyConfig(
      {
        PANOPTES_TRUSTED_PROXY_PRESET: 'authelia',
        PANOPTES_TRUSTED_PROXY_IPS: '172.18.0.0/16',
        PANOPTES_TRUSTED_PROXY_SECRET_FILE: secretFile,
        PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP: 'secops',
      },
      origin
    )!;
    expect(
      await authelia.decide(
        reqInfo('172.18.0.10', {
          'x-panoptes-proxy-secret': proxySecret,
          'remote-email': 'bob@northwind.example',
          'remote-user': 'bob',
          'remote-name': 'Bob Reviewer',
          'remote-groups': 'engineering, secops, auditors',
        }),
        now
      )
    ).toMatchObject({
      identity: { email: 'bob@northwind.example', subject: 'proxy:authelia:bob' },
    });
    // Missing or wrong shared secret fails closed even from a trusted Docker bridge IP!
    expect(
      await authelia.decide(
        reqInfo('172.18.0.10', {
          'remote-email': 'bob@northwind.example',
          'remote-groups': 'secops',
        }),
        now
      )
    ).toEqual({ refused: 'missing_secret' });
    expect(
      await authelia.decide(
        reqInfo('172.18.0.10', {
          'x-panoptes-proxy-secret': 'wrong-secret',
          'remote-email': 'bob@northwind.example',
          'remote-groups': 'secops',
        }),
        now
      )
    ).toEqual({ refused: 'invalid_secret' });
    // Substring group match MUST fail (must be exact group token)
    expect(
      await authelia.decide(
        reqInfo('172.18.0.10', {
          'x-panoptes-proxy-secret': proxySecret,
          'remote-email': 'bob@northwind.example',
          'remote-groups': 'super-secops-extra',
        }),
        now
      )
    ).toEqual({ refused: 'missing_group' });

    // 3. Authentik preset with pipe-delimited groups
    const authentik = readTrustedProxyConfig(
      {
        PANOPTES_TRUSTED_PROXY_PRESET: 'authentik',
        PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP: 'panoptes-admins',
      },
      origin
    )!;
    expect(authentik.meta.logoutUrl).toBe('/outpost.goauthentik.io/sign_out');
    expect(
      await authentik.decide(
        reqInfo('127.0.0.1', {
          'x-authentik-email': 'claire@northwind.example',
          'x-authentik-username': 'claire',
          'x-authentik-groups': 'staff|panoptes-admins|devs',
        }),
        now
      )
    ).toMatchObject({
      identity: { email: 'claire@northwind.example', subject: 'proxy:authentik:claire' },
    });

    // 4. oauth2-proxy preset (supports x-auth-request-email, fallback x-forwarded-email, blocks mismatch)
    const o2p = readTrustedProxyConfig(
      {
        PANOPTES_TRUSTED_PROXY_PRESET: 'oauth2-proxy',
        PANOPTES_TRUSTED_PROXY_EMAILS: 'dan@northwind.example',
      },
      origin
    )!;
    expect(o2p.meta.logoutUrl).toBe('/oauth2/sign_out');
    expect(
      await o2p.decide(
        reqInfo('127.0.0.1', {
          'x-forwarded-email': 'dan@northwind.example',
          'x-auth-request-user': 'dan-id',
        }),
        now
      )
    ).toMatchObject({
      identity: { email: 'dan@northwind.example', subject: 'proxy:oauth2-proxy:dan-id' },
    });
    expect(
      await o2p.decide(
        reqInfo('127.0.0.1', {
          'x-auth-request-email': 'dan@northwind.example',
          'x-forwarded-email': 'spoofed@northwind.example',
        }),
        now
      )
    ).toEqual({ refused: 'duplicate_header' });

    // 5. Custom preset
    const custom = readTrustedProxyConfig(
      {
        PANOPTES_TRUSTED_PROXY_PRESET: 'custom',
        PANOPTES_TRUSTED_PROXY_EMAIL_HEADER: 'x-corp-email',
        PANOPTES_TRUSTED_PROXY_NAME_HEADER: 'x-corp-name',
        PANOPTES_TRUSTED_PROXY_GROUPS_HEADER: 'x-corp-roles',
        PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP: 'desk-users',
        PANOPTES_TRUSTED_PROXY_LABEL: 'Corp Gateway',
      },
      origin
    )!;
    expect(custom.meta.providerName).toBe('Corp Gateway');
    expect(
      await custom.decide(
        reqInfo('127.0.0.1', {
          'x-corp-email': 'eva@northwind.example',
          'x-corp-name': 'Eva, Lead',
          'x-corp-roles': 'desk-users',
        }),
        now
      )
    ).toMatchObject({
      identity: { email: 'eva@northwind.example', subject: 'proxy:custom:eva@northwind.example' },
    });
  });

  it('supports pangolin preset with Remote-Email/Name/User/Role, email-only OTP fallback, required group, peer CIDR, and shared secret', async () => {
    // Fail-closed startup invariants identical to authelia/authentik.
    expect(() =>
      readTrustedProxyConfig({ PANOPTES_TRUSTED_PROXY_PRESET: 'pangolin' }, origin)
    ).toThrow(/Configure at least one/);
    expect(() =>
      readTrustedProxyConfig(
        {
          PANOPTES_TRUSTED_PROXY_PRESET: 'pangolin',
          PANOPTES_TRUSTED_PROXY_SECRET: proxySecret,
          PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
        },
        origin
      )
    ).toThrow(/PANOPTES_TRUSTED_PROXY_SECRET_FILE/);

    const pangolin = readTrustedProxyConfig(
      {
        PANOPTES_TRUSTED_PROXY_PRESET: 'pangolin',
        PANOPTES_TRUSTED_PROXY_IPS: '172.18.0.0/16',
        PANOPTES_TRUSTED_PROXY_SECRET_FILE: secretFile,
        PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
        PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP: 'admin',
      },
      origin
    )!;

    expect(pangolin.meta).toEqual({
      kind: 'trusted-proxy',
      providerName: 'Pangolin',
      logoutUrl: undefined,
      logoutNote: 'Sign out of Pangolin to end your upstream proxy session.',
    });
    expect(pangolin.assertionHeaders).toEqual(
      expect.arrayContaining([
        'remote-email',
        'remote-name',
        'remote-user',
        'remote-role',
        'x-panoptes-proxy-secret',
      ])
    );

    // Full header extraction: Remote-Email, Remote-Name, Remote-User, Remote-Role.
    expect(
      await pangolin.decide(
        reqInfo('172.18.0.25', {
          'x-panoptes-proxy-secret': proxySecret,
          'remote-email': 'Alice@Northwind.Example',
          'remote-name': 'Alice Operator',
          'remote-user': 'Alice-01',
          'remote-role': 'viewer, admin',
        }),
        now
      )
    ).toMatchObject({
      identity: {
        email: 'alice@northwind.example',
        subject: 'proxy:pangolin:alice-01',
      },
    });

    // Email-only OTP fallback: missing or blank Remote-User derives subject from Remote-Email.
    expect(
      await pangolin.decide(
        reqInfo('172.18.0.25', {
          'x-panoptes-proxy-secret': proxySecret,
          'remote-email': 'OTP.User@Northwind.Example',
          'remote-name': 'OTP User',
          'remote-role': 'admin',
        }),
        now
      )
    ).toMatchObject({
      identity: {
        email: 'otp.user@northwind.example',
        subject: 'proxy:pangolin:otp.user@northwind.example',
      },
    });
    expect(
      await pangolin.decide(
        reqInfo('172.18.0.25', {
          'x-panoptes-proxy-secret': proxySecret,
          'remote-email': 'otp.user@northwind.example',
          'remote-user': '   ',
          'remote-role': 'admin',
        }),
        now
      )
    ).toMatchObject({
      identity: {
        email: 'otp.user@northwind.example',
        subject: 'proxy:pangolin:otp.user@northwind.example',
      },
    });

    // PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP enforces exact role match against Remote-Role.
    expect(
      await pangolin.decide(
        reqInfo('172.18.0.25', {
          'x-panoptes-proxy-secret': proxySecret,
          'remote-email': 'alice@northwind.example',
          'remote-user': 'alice',
        }),
        now
      )
    ).toEqual({ refused: 'missing_group' });
    expect(
      await pangolin.decide(
        reqInfo('172.18.0.25', {
          'x-panoptes-proxy-secret': proxySecret,
          'remote-email': 'alice@northwind.example',
          'remote-user': 'alice',
          'remote-role': 'super-admin-extra',
        }),
        now
      )
    ).toEqual({ refused: 'missing_group' });

    // Email/domain allowlist rejection.
    expect(
      await pangolin.decide(
        reqInfo('172.18.0.25', {
          'x-panoptes-proxy-secret': proxySecret,
          'remote-email': 'outsider@other.example',
          'remote-role': 'admin',
        }),
        now
      )
    ).toEqual({ refused: 'not_allowed' });

    // Untrusted TCP peer IP rejected fail-closed even when X-Forwarded-For spoofs a trusted IP.
    expect(
      await pangolin.decide(
        reqInfo('203.0.113.9', {
          'x-forwarded-for': '172.18.0.25',
          'x-panoptes-proxy-secret': proxySecret,
          'remote-email': 'alice@northwind.example',
          'remote-user': 'alice',
          'remote-role': 'admin',
        }),
        now
      )
    ).toEqual({ refused: 'untrusted_peer' });

    // Shared secret verification when PANOPTES_TRUSTED_PROXY_SECRET_FILE is configured.
    expect(
      await pangolin.decide(
        reqInfo('172.18.0.25', {
          'remote-email': 'alice@northwind.example',
          'remote-role': 'admin',
        }),
        now
      )
    ).toEqual({ refused: 'missing_secret' });
    expect(
      await pangolin.decide(
        reqInfo('172.18.0.25', {
          'x-panoptes-proxy-secret': 'wrong-secret-value',
          'remote-email': 'alice@northwind.example',
          'remote-role': 'admin',
        }),
        now
      )
    ).toEqual({ refused: 'invalid_secret' });

    // Header override and label/logout URL customization continue to work cleanly.
    const overridden = readTrustedProxyConfig(
      {
        PANOPTES_TRUSTED_PROXY_PRESET: 'pangolin',
        PANOPTES_TRUSTED_PROXY_EMAILS: 'alice@northwind.example',
        PANOPTES_TRUSTED_PROXY_GROUPS_HEADER: 'x-pangolin-roles',
        PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP: 'secops',
        PANOPTES_TRUSTED_PROXY_LABEL: 'Pangolin Edge',
        PANOPTES_TRUSTED_PROXY_LOGOUT_URL: 'https://auth.northwind.example/logout',
      },
      origin
    )!;
    expect(overridden.meta).toMatchObject({
      providerName: 'Pangolin Edge',
      logoutUrl: 'https://auth.northwind.example/logout',
    });
    expect(
      await overridden.decide(
        reqInfo('127.0.0.1', {
          'remote-email': 'alice@northwind.example',
          'x-pangolin-roles': 'secops',
        }),
        now
      )
    ).toMatchObject({
      identity: {
        email: 'alice@northwind.example',
        subject: 'proxy:pangolin:alice@northwind.example',
      },
    });
  });

  it('blocks untrusted peers, duplicate headers, control chars, oversize headers, and malformed emails', async () => {
    const gw = readTrustedProxyConfig(
      {
        PANOPTES_TRUSTED_PROXY_PRESET: 'authelia',
        PANOPTES_TRUSTED_PROXY_IPS: '127.0.0.1',
        PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
      },
      origin
    )!;

    // Untrusted peer refused even with X-Forwarded-For spoofing 127.0.0.1
    expect(
      await gw.decide(
        reqInfo('203.0.113.9', {
          'x-forwarded-for': '127.0.0.1',
          'remote-email': 'alice@northwind.example',
        }),
        now
      )
    ).toEqual({ refused: 'untrusted_peer' });

    // Duplicate raw email header
    expect(
      await gw.decide(
        reqInfo('127.0.0.1', {
          'remote-email': ['alice@northwind.example', 'bob@northwind.example'],
        }),
        now
      )
    ).toEqual({ refused: 'duplicate_header' });

    // Comma-coalesced email header
    expect(
      await gw.decide(
        reqInfo('127.0.0.1', {
          'remote-email': 'alice@northwind.example, bob@northwind.example',
        }),
        now
      )
    ).toEqual({ refused: 'duplicate_header' });

    // Control characters in email or name header
    expect(
      await gw.decide(reqInfo('127.0.0.1', { 'remote-email': 'alice@northwind.example\r\n' }), now)
    ).toEqual({ refused: 'invalid_header' });
    expect(
      await gw.decide(
        reqInfo('127.0.0.1', {
          'remote-email': 'alice@northwind.example',
          'remote-name': 'Alice\x00Admin',
        }),
        now
      )
    ).toEqual({ refused: 'invalid_header' });

    // Oversize header (>512 bytes)
    expect(
      await gw.decide(
        reqInfo('127.0.0.1', {
          'remote-email': 'alice@northwind.example',
          'remote-name': 'A'.repeat(513),
        }),
        now
      )
    ).toEqual({ refused: 'invalid_header' });

    // Missing or malformed email
    expect(await gw.decide(reqInfo('127.0.0.1', {}), now)).toEqual({ refused: 'missing_header' });
    expect(await gw.decide(reqInfo('127.0.0.1', { 'remote-email': 'not-an-email' }), now)).toEqual({
      refused: 'invalid_email',
    });
  });
});

describe('Cloud & Zero-Trust Gateway JWT Verifier (Pomerium, Google IAP, AWS ALB, custom-jwt)', () => {
  const nowSec = 1_800_000_000;
  const now = new Date(nowSec * 1000);
  const origin = 'https://desk.northwind.example';
  const esKey1 = makeKey('11111111-2222-4333-8444-555555555555', 'ES256');
  const esKey2 = makeKey('22222222-3333-4444-8555-666666666666', 'ES256');
  const rsKey = makeKey('rsa-key-1', 'RS256');
  const edKey = makeKey('ed-key-1', 'EdDSA');

  it('verifies Pomerium JWTs (ES256, RS256, EdDSA), handles key rotation, and blocks alg none / HS256', async () => {
    let activeKeys = [esKey1.publicJwk, rsKey.publicJwk, edKey.publicJwk];
    let jwksCalls = 0;
    const fetcher: typeof fetch = () => {
      jwksCalls++;
      return Promise.resolve(Response.json({ keys: activeKeys }));
    };
    const gw = readGatewayJwtConfig(
      {
        PANOPTES_GATEWAY_JWT_PROVIDER: 'pomerium',
        PANOPTES_GATEWAY_JWT_ISSUER: 'https://authenticate.northwind.example',
        PANOPTES_GATEWAY_JWT_AUDIENCE: 'desk.northwind.example',
        PANOPTES_GATEWAY_JWT_DOMAINS: 'northwind.example',
      },
      origin,
      {
        fetcher,
        resolveHost: () => Promise.resolve(['93.184.216.34']),
        jwksRefreshCooldownMs: 0,
      }
    )!;
    expect(gw.meta.providerName).toBe('Pomerium');
    expect(gw.meta.logoutUrl).toBe('/.pomerium/sign_out');

    const baseClaims = {
      iss: 'https://authenticate.northwind.example',
      aud: 'desk.northwind.example',
      sub: 'user-pomerium-1',
      email: 'alice@northwind.example',
      iat: nowSec - 10,
      nbf: nowSec - 10,
      exp: nowSec + 300,
    };

    for (const key of [esKey1, rsKey, edKey]) {
      const token = signJwt(baseClaims, key);
      const res = await gw.decide(reqInfo('127.0.0.1', { 'x-pomerium-jwt-assertion': token }), now);
      expect(res.identity, key.alg).toMatchObject({
        email: 'alice@northwind.example',
        subject: 'user-pomerium-1',
      });
    }
    expect(jwksCalls).toBe(1);

    // Key rotation triggers refresh on unknown kid
    activeKeys = [esKey2.publicJwk];
    const rotated = signJwt(baseClaims, esKey2);
    expect(
      await gw.decide(reqInfo('127.0.0.1', { 'x-pomerium-jwt-assertion': rotated }), now)
    ).toMatchObject({ identity: { email: 'alice@northwind.example' } });
    expect(jwksCalls).toBe(2);

    // Reject alg: none and HS256 algorithm confusion
    const noneToken = [
      Buffer.from(JSON.stringify({ alg: 'none', kid: esKey2.kid })).toString('base64url'),
      Buffer.from(JSON.stringify(baseClaims)).toString('base64url'),
      'sig',
    ].join('.');
    expect(
      await gw.decide(reqInfo('127.0.0.1', { 'x-pomerium-jwt-assertion': noneToken }), now)
    ).toEqual({ refused: 'alg' });

    const hsToken = signHs256Jwt(baseClaims, esKey2.publicKeyPem, { kid: esKey2.kid });
    expect(
      await gw.decide(reqInfo('127.0.0.1', { 'x-pomerium-jwt-assertion': hsToken }), now)
    ).toEqual({ refused: 'alg' });

    // Reject expired, future nbf, future iat, wrong aud, wrong iss, unlisted domain
    expect(
      await gw.decide(
        reqInfo('127.0.0.1', {
          'x-pomerium-jwt-assertion': signJwt({ ...baseClaims, exp: nowSec }, esKey2),
        }),
        now
      )
    ).toEqual({ refused: 'claim_exp' });
    expect(
      await gw.decide(
        reqInfo('127.0.0.1', {
          'x-pomerium-jwt-assertion': signJwt({ ...baseClaims, nbf: nowSec + 120 }, esKey2),
        }),
        now
      )
    ).toEqual({ refused: 'claim_nbf' });
    expect(
      await gw.decide(
        reqInfo('127.0.0.1', {
          'x-pomerium-jwt-assertion': signJwt({ ...baseClaims, iat: nowSec + 120 }, esKey2),
        }),
        now
      )
    ).toEqual({ refused: 'issued_ahead' });
    expect(
      await gw.decide(
        reqInfo('127.0.0.1', {
          'x-pomerium-jwt-assertion': signJwt({ ...baseClaims, aud: 'other.example' }, esKey2),
        }),
        now
      )
    ).toEqual({ refused: 'claim_aud' });
    expect(
      await gw.decide(
        reqInfo('127.0.0.1', {
          'x-pomerium-jwt-assertion': signJwt({ ...baseClaims, email: 'x@evil.example' }, esKey2),
        }),
        now
      )
    ).toEqual({ refused: 'not_allowed' });
  });

  it('verifies Google Cloud IAP ES256 assertions and enforces strict IAP audience + issuer', async () => {
    expect(() =>
      readGatewayJwtConfig(
        {
          PANOPTES_GATEWAY_JWT_PROVIDER: 'google-iap',
          PANOPTES_GATEWAY_JWT_AUDIENCE: 'invalid-aud',
          PANOPTES_GATEWAY_JWT_DOMAINS: 'northwind.example',
        },
        origin
      )
    ).toThrow(/Google Cloud IAP/);

    const requestedUrls: string[] = [];
    const gw = readGatewayJwtConfig(
      {
        PANOPTES_GATEWAY_JWT_PROVIDER: 'google-iap',
        PANOPTES_GATEWAY_JWT_AUDIENCE: '/projects/123456789/global/backendServices/987654321',
        PANOPTES_GATEWAY_JWT_EMAILS: 'ops@northwind.example',
      },
      origin,
      {
        resolveHost: () => Promise.resolve(['93.184.216.34']),
        fetcher: (input) => {
          requestedUrls.push(
            typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
          );
          return Promise.resolve(Response.json({ keys: [esKey1.publicJwk, rsKey.publicJwk] }));
        },
      }
    )!;

    const iapClaims = {
      iss: 'https://cloud.google.com/iap',
      aud: '/projects/123456789/global/backendServices/987654321',
      sub: 'accounts.google.com:10987654321',
      email: 'ops@northwind.example',
      iat: nowSec - 5,
      exp: nowSec + 600,
    };
    const okToken = signJwt(iapClaims, esKey1);
    const res = await gw.decide(reqInfo('127.0.0.1', { 'x-goog-iap-jwt-assertion': okToken }), now);
    expect(res.identity).toMatchObject({
      email: 'ops@northwind.example',
      subject: 'accounts.google.com:10987654321',
    });
    expect(requestedUrls).toEqual(['https://www.gstatic.com/iap/verify/public_key-jwk']);

    // RS256 is refused for Google IAP (ES256 only!)
    const rsToken = signJwt(iapClaims, rsKey);
    expect(
      await gw.decide(reqInfo('127.0.0.1', { 'x-goog-iap-jwt-assertion': rsToken }), now)
    ).toEqual({ refused: 'alg' });
  });

  it('verifies AWS ALB x-amzn-oidc-data ES256 PEM keys with strict region regex and UUID kid validation (zero SSRF)', async () => {
    // Invalid AWS regions must be refused at startup (prevents host injection / SSRF)
    for (const badRegion of [
      'us-east-1.evil.example',
      'US-EAST-1',
      'us-east-1/foo',
      'us-east',
      'us_east_1',
    ]) {
      expect(
        () =>
          readGatewayJwtConfig(
            {
              PANOPTES_GATEWAY_JWT_PROVIDER: 'aws-alb',
              PANOPTES_GATEWAY_JWT_AWS_REGION: badRegion,
              PANOPTES_GATEWAY_JWT_DOMAINS: 'northwind.example',
            },
            origin
          ),
        badRegion
      ).toThrow(/PANOPTES_GATEWAY_JWT_AWS_REGION/);
    }

    const albArn =
      'arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/panoptes-alb/0123456789abcdef';
    const fetchedUrls: string[] = [];
    const gw = readGatewayJwtConfig(
      {
        PANOPTES_GATEWAY_JWT_PROVIDER: 'aws-alb',
        PANOPTES_GATEWAY_JWT_AWS_REGION: 'us-east-1',
        PANOPTES_GATEWAY_JWT_AWS_SIGNER: albArn,
        PANOPTES_GATEWAY_JWT_DOMAINS: 'northwind.example',
      },
      origin,
      {
        resolveHost: () => Promise.resolve(['93.184.216.34']),
        fetcher: (input) => {
          fetchedUrls.push(
            typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
          );
          return Promise.resolve(new Response(esKey1.publicKeyPem, { status: 200 }));
        },
      }
    )!;

    // AWS ALB OIDC payload (typically omits iat)
    const albClaims = {
      sub: 'aws-sub-1',
      email: 'alice@northwind.example',
      exp: nowSec + 300,
    };
    const validAlbToken = signJwt(albClaims, esKey1, { signer: albArn });
    const res = await gw.decide(reqInfo('127.0.0.1', { 'x-amzn-oidc-data': validAlbToken }), now);
    expect(res.identity).toMatchObject({
      email: 'alice@northwind.example',
      subject: 'aws-sub-1',
    });
    expect(fetchedUrls).toEqual([
      `https://public-keys.auth.elb.us-east-1.amazonaws.com/${esKey1.kid}`,
    ]);

    // Second call hits PEM cache without re-fetching
    expect(
      await gw.decide(reqInfo('127.0.0.1', { 'x-amzn-oidc-data': validAlbToken }), now)
    ).toMatchObject({ identity: { email: 'alice@northwind.example' } });
    expect(fetchedUrls).toHaveLength(1);

    // Path-traversal or non-UUID kid is rejected BEFORE any network call!
    const ssrfToken = signJwt(albClaims, esKey1, {
      kid: '../../latest/meta-data',
      signer: albArn,
    });
    expect(await gw.decide(reqInfo('127.0.0.1', { 'x-amzn-oidc-data': ssrfToken }), now)).toEqual({
      refused: 'kid',
    });
    expect(fetchedUrls).toHaveLength(1);

    // Mismatched ALB signer ARN is rejected before network fetch
    const wrongSignerToken = signJwt(albClaims, esKey2, {
      signer:
        'arn:aws:elasticloadbalancing:us-east-1:999999999999:loadbalancer/app/other/fedcba9876543210',
    });
    expect(
      await gw.decide(reqInfo('127.0.0.1', { 'x-amzn-oidc-data': wrongSignerToken }), now)
    ).toEqual({ refused: 'signer' });
    expect(fetchedUrls).toHaveLength(1);

    // Missing signer header is also rejected fail-closed before any fetch
    const noSignerToken = signJwt(albClaims, esKey1);
    expect(
      await gw.decide(reqInfo('127.0.0.1', { 'x-amzn-oidc-data': noSignerToken }), now)
    ).toEqual({ refused: 'signer' });
    expect(fetchedUrls).toHaveLength(1);

    // Missing iat on AWS ALB sets hasIssuedAt=false and derives conservative issuedAt (never now)
    expect(res.identity?.hasIssuedAt).toBe(false);
    expect(res.identity!.issuedAt.getTime()).toBeLessThan(now.getTime());
    const withIatToken = signJwt({ ...albClaims, iat: nowSec - 20 }, esKey1, { signer: albArn });
    const withIatRes = await gw.decide(
      reqInfo('127.0.0.1', { 'x-amzn-oidc-data': withIatToken }),
      now
    );
    expect(withIatRes.identity).toMatchObject({
      issuedAt: new Date((nowSec - 20) * 1000),
    });
    expect(withIatRes.identity?.hasIssuedAt).not.toBe(false);

    // Explicit email_verified: false is refused even on valid signature
    const unverifiedToken = signJwt({ ...albClaims, email_verified: false }, esKey1, {
      signer: albArn,
    });
    expect(
      await gw.decide(reqInfo('127.0.0.1', { 'x-amzn-oidc-data': unverifiedToken }), now)
    ).toEqual({ refused: 'claim_email' });
  });

  it('requires valid PANOPTES_GATEWAY_JWT_AWS_SIGNER for aws-alb and bounds unknown-kid 403/404 fetches without evicting valid keys', async () => {
    const albArn =
      'arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/panoptes-alb/0123456789abcdef';
    // Missing or malformed AWS ALB signer ARN fails closed at startup
    expect(() =>
      readGatewayJwtConfig(
        {
          PANOPTES_GATEWAY_JWT_PROVIDER: 'aws-alb',
          PANOPTES_GATEWAY_JWT_AWS_REGION: 'us-east-1',
          PANOPTES_GATEWAY_JWT_DOMAINS: 'northwind.example',
        },
        origin
      )
    ).toThrow(/PANOPTES_GATEWAY_JWT_AWS_SIGNER/);
    expect(() =>
      readGatewayJwtConfig(
        {
          PANOPTES_GATEWAY_JWT_PROVIDER: 'aws-alb',
          PANOPTES_GATEWAY_JWT_AWS_REGION: 'us-east-1',
          PANOPTES_GATEWAY_JWT_AWS_SIGNER: 'not-an-alb-arn',
          PANOPTES_GATEWAY_JWT_DOMAINS: 'northwind.example',
        },
        origin
      )
    ).toThrow(/PANOPTES_GATEWAY_JWT_AWS_SIGNER/);

    const fetchedKids: string[] = [];
    const gw = readGatewayJwtConfig(
      {
        PANOPTES_GATEWAY_JWT_PROVIDER: 'aws-alb',
        PANOPTES_GATEWAY_JWT_AWS_REGION: 'us-east-1',
        PANOPTES_GATEWAY_JWT_AWS_SIGNER: albArn,
        PANOPTES_GATEWAY_JWT_DOMAINS: 'northwind.example',
      },
      origin,
      {
        resolveHost: () => Promise.resolve(['93.184.216.34']),
        jwksRefreshCooldownMs: 60_000,
        fetcher: (input) => {
          const url =
            typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
          const kid = url.split('/').at(-1) ?? '';
          fetchedKids.push(kid);
          if (kid === esKey1.kid) {
            return Promise.resolve(new Response(esKey1.publicKeyPem, { status: 200 }));
          }
          if (kid.startsWith('44444444')) {
            return Promise.resolve(new Response('Forbidden', { status: 403 }));
          }
          return Promise.resolve(new Response('Not Found', { status: 404 }));
        },
      }
    )!;

    const claims = { sub: 'aws-sub-1', email: 'alice@northwind.example', exp: nowSec + 300 };
    const goodToken = signJwt(claims, esKey1, { signer: albArn });
    expect(
      (await gw.decide(reqInfo('127.0.0.1', { 'x-amzn-oidc-data': goodToken }), now)).identity
        ?.email
    ).toBe('alice@northwind.example');
    expect(fetchedKids).toEqual([esKey1.kid]);

    // Unknown kid returning 403 is negative-cached on repeat without re-fetching
    const forbiddenKid = '44444444-1111-4111-8111-111111111111';
    const forbiddenToken = signJwt(claims, esKey1, { kid: forbiddenKid, signer: albArn });
    expect(
      await gw.decide(reqInfo('127.0.0.1', { 'x-amzn-oidc-data': forbiddenToken }), now)
    ).toEqual({ refused: 'no_key' });
    expect(
      await gw.decide(reqInfo('127.0.0.1', { 'x-amzn-oidc-data': forbiddenToken }), now)
    ).toEqual({ refused: 'no_key' });
    expect(fetchedKids.filter((k) => k === forbiddenKid)).toHaveLength(1);

    // Unknown kid returning 404 is negative-cached too
    const notFoundKid = '55555555-1111-4111-8111-111111111111';
    const notFoundToken = signJwt(claims, esKey1, { kid: notFoundKid, signer: albArn });
    expect(
      await gw.decide(reqInfo('127.0.0.1', { 'x-amzn-oidc-data': notFoundToken }), now)
    ).toEqual({ refused: 'no_key' });
    expect(
      await gw.decide(reqInfo('127.0.0.1', { 'x-amzn-oidc-data': notFoundToken }), now)
    ).toEqual({ refused: 'no_key' });
    expect(fetchedKids.filter((k) => k === notFoundKid)).toHaveLength(1);

    // Flooding distinct unknown kids hits per-peer and global cooldown budgets
    const fetchesBeforeFlood = fetchedKids.length;
    for (let i = 0; i < 20; i++) {
      const floodKid = `66666666-1111-4111-8111-${String(i).padStart(12, '0')}`;
      const floodToken = signJwt(claims, esKey1, { kid: floodKid, signer: albArn });
      expect(
        await gw.decide(reqInfo(`10.0.0.${(i % 6) + 1}`, { 'x-amzn-oidc-data': floodToken }), now)
      ).toEqual({ refused: 'no_key' });
    }
    // Global budget caps unknown-kid fetches at 10 within the cooldown window (2 already spent).
    expect(fetchedKids.length - fetchesBeforeFlood).toBeLessThanOrEqual(8);

    // Genuine cached key was NEVER evicted by negative-cached unknown kids
    const fetchesBeforeGood = fetchedKids.length;
    expect(
      (await gw.decide(reqInfo('127.0.0.1', { 'x-amzn-oidc-data': goodToken }), now)).identity
        ?.email
    ).toBe('alice@northwind.example');
    expect(fetchedKids.length).toBe(fetchesBeforeGood);
  });

  it('enforces SSRF guards, redirect refusal, outage 503 signaling, and optional peer IP pinning on custom-jwt', async () => {
    // Reject HTTP, IP literal, and internal JWKS URLs by default
    for (const badJwks of [
      'http://keys.northwind.example/jwks.json',
      'https://169.254.169.254/jwks.json',
      'https://127.0.0.1/jwks.json',
      'https://auth.internal/jwks.json',
    ]) {
      expect(
        () =>
          readGatewayJwtConfig(
            {
              PANOPTES_GATEWAY_JWT_PROVIDER: 'custom-jwt',
              PANOPTES_GATEWAY_JWT_HEADER: 'x-edge-jwt',
              PANOPTES_GATEWAY_JWT_JWKS_URL: badJwks,
              PANOPTES_GATEWAY_JWT_ISSUER: 'https://edge.northwind.example',
              PANOPTES_GATEWAY_JWT_AUDIENCE: 'panoptes',
              PANOPTES_GATEWAY_JWT_DOMAINS: 'northwind.example',
            },
            origin
          ),
        badJwks
      ).toThrow();
    }

    // DNS resolving to private IP blocks outbound fetch with AccessKeysUnavailable
    const dnsBlocked = readGatewayJwtConfig(
      {
        PANOPTES_GATEWAY_JWT_PROVIDER: 'custom-jwt',
        PANOPTES_GATEWAY_JWT_HEADER: 'x-edge-jwt',
        PANOPTES_GATEWAY_JWT_JWKS_URL: 'https://keys.northwind.example/jwks.json',
        PANOPTES_GATEWAY_JWT_ISSUER: 'https://edge.northwind.example',
        PANOPTES_GATEWAY_JWT_AUDIENCE: 'panoptes',
        PANOPTES_GATEWAY_JWT_DOMAINS: 'northwind.example',
        PANOPTES_GATEWAY_JWT_TRUSTED_IPS: '10.42.0.0/16',
      },
      origin,
      {
        resolveHost: () => Promise.resolve(['169.254.169.254']),
        fetcher: () => Promise.resolve(Response.json({ keys: [esKey1.publicJwk] })),
      }
    )!;
    const token = signJwt(
      {
        iss: 'https://edge.northwind.example',
        aud: 'panoptes',
        sub: 'u1',
        email: 'alice@northwind.example',
        iat: nowSec - 5,
        exp: nowSec + 300,
      },
      esKey1
    );
    // Untrusted peer IP rejected before JWKS fetch
    expect(await dnsBlocked.decide(reqInfo('10.99.0.1', { 'x-edge-jwt': token }), now)).toEqual({
      refused: 'untrusted_peer',
    });
    // Trusted peer IP proceeds to JWKS fetch -> DNS SSRF guard throws AccessKeysUnavailable
    await expect(
      dnsBlocked.decide(reqInfo('10.42.1.5', { 'x-edge-jwt': token }), now)
    ).rejects.toThrow(AccessKeysUnavailable);

    // Redirect on JWKS fetch fails closed with AccessKeysUnavailable
    const redirectGw = readGatewayJwtConfig(
      {
        PANOPTES_GATEWAY_JWT_PROVIDER: 'custom-jwt',
        PANOPTES_GATEWAY_JWT_HEADER: 'x-edge-jwt',
        PANOPTES_GATEWAY_JWT_JWKS_URL: 'https://keys.northwind.example/jwks.json',
        PANOPTES_GATEWAY_JWT_ISSUER: 'https://edge.northwind.example',
        PANOPTES_GATEWAY_JWT_AUDIENCE: 'panoptes',
        PANOPTES_GATEWAY_JWT_DOMAINS: 'northwind.example',
      },
      origin,
      {
        resolveHost: () => Promise.resolve(['93.184.216.34']),
        fetcher: () => Promise.resolve(Response.redirect('https://elsewhere.example/jwks.json')),
      }
    )!;
    await expect(
      redirectGw.decide(reqInfo('127.0.0.1', { 'x-edge-jwt': token }), now)
    ).rejects.toThrow(AccessKeysUnavailable);
  });
});

describe('Server configuration, mutual exclusion, PANOPTES_ALLOWED_HOSTS, and generalized recovery page', () => {
  it('validates PANOPTES_ALLOWED_HOSTS strictly and rejects wildcards or malformed hosts', () => {
    expect(parseAllowedHosts(undefined)).toEqual([]);
    expect(parseAllowedHosts('')).toEqual([]);
    expect(
      parseAllowedHosts('Panoptes.Tail1234.ts.net, panoptes.corp.internal:8443, 100.64.0.5:8080')
    ).toEqual(['panoptes.tail1234.ts.net', 'panoptes.corp.internal:8443', '100.64.0.5:8080']);

    for (const bad of [
      '*.northwind.example',
      'https://desk.northwind.example',
      'desk.northwind.example/path',
      'desk.northwind.example.',
      'desk.northwind.example:443',
      'desk.northwind.example:08080',
      'desk.northwind.example:70000',
      'desk.northwind.example,',
      'user@desk.northwind.example',
      'bad host.example',
    ]) {
      expect(() => parseAllowedHosts(bad), bad).toThrow(/PANOPTES_ALLOWED_HOSTS/);
    }
  });

  it('enforces mutual exclusion across cloudflare, oidc, trustedProxy, and gatewayJwt and generalizes PANOPTES_ACCESS_CLIENT_PORT', () => {
    const dir = mkdtempSync(join(tmpdir(), 'panoptes-server-cfg-'));
    const oidcSecret = join(dir, 'oidc.secret');
    writeFileSync(oidcSecret, 'synthetic-oidc-secret-123456\n', { mode: 0o400 });
    chmodSync(oidcSecret, 0o400);
    try {
      const base = {
        PANOPTES_APP_DATABASE_URL: 'postgresql://fixture',
        PANOPTES_PUBLIC_URL: 'https://desk.northwind.example',
      };
      const cf = {
        PANOPTES_ACCESS_ISSUER: 'https://northwind.cloudflareaccess.com',
        PANOPTES_ACCESS_AUDIENCE: 'a'.repeat(64),
        PANOPTES_ACCESS_EMAILS: 'admin@northwind.example',
      };
      const oidc = {
        PANOPTES_OIDC_ISSUER: 'https://id.northwind.example',
        PANOPTES_OIDC_CLIENT_ID: 'panoptes',
        PANOPTES_OIDC_CLIENT_SECRET_FILE: oidcSecret,
        PANOPTES_OIDC_ALLOWED_DOMAINS: 'northwind.example',
      };
      const proxy = {
        PANOPTES_TRUSTED_PROXY_PRESET: 'tailscale',
        PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
      };
      const jwt = {
        PANOPTES_GATEWAY_JWT_PROVIDER: 'google-iap',
        PANOPTES_GATEWAY_JWT_AUDIENCE: '/projects/12345/global/backendServices/67890',
        PANOPTES_GATEWAY_JWT_DOMAINS: 'northwind.example',
      };

      // All cross-combinations must fail closed
      expect(() => readConfig({ ...base, ...cf, ...proxy })).toThrow(/at most one/);
      expect(() => readConfig({ ...base, ...cf, ...jwt })).toThrow(/at most one/);
      expect(() => readConfig({ ...base, ...oidc, ...proxy })).toThrow(/at most one/);
      expect(() => readConfig({ ...base, ...oidc, ...jwt })).toThrow(/at most one/);
      expect(() => readConfig({ ...base, ...proxy, ...jwt })).toThrow(/at most one/);

      // Generalized clientPort works for trustedProxy, gatewayJwt, AND oidc!
      expect(readConfig({ ...base, ...proxy, PANOPTES_ACCESS_CLIENT_PORT: '58081' })).toMatchObject(
        { clientPort: 58081 }
      );
      expect(readConfig({ ...base, ...jwt, PANOPTES_ACCESS_CLIENT_PORT: '58081' })).toMatchObject({
        clientPort: 58081,
      });
      expect(readConfig({ ...base, ...oidc, PANOPTES_ACCESS_CLIENT_PORT: '58081' })).toMatchObject({
        clientPort: 58081,
      });

      // Empty PANOPTES_PUBLIC_URL falls back cleanly without failing readOidc/gateway parsers.
      expect(
        readConfig({
          PANOPTES_APP_DATABASE_URL: base.PANOPTES_APP_DATABASE_URL,
          PANOPTES_PUBLIC_URL: '',
        })
      ).toMatchObject({
        publicUrl: 'http://127.0.0.1:58080',
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('renders generalized accessPage() and siteResponse() metadata safely with HTML escaping', async () => {
    const cfHtml = await accessPage(401).text();
    expect(cfHtml).toContain('/cdn-cgi/access/logout');
    expect(cfHtml).toContain('Sign out of Access');
    expect(cfHtml).toContain('Cloudflare Access');

    const tsHtml = await accessPage(401, {
      providerName: 'Tailscale',
      logoutNote: 'Identity is managed by your Tailscale client.',
    }).text();
    expect(tsHtml).toContain('Retry');
    expect(tsHtml).not.toContain('/cdn-cgi/access/logout');
    expect(tsHtml).not.toContain('Sign out of');
    expect(tsHtml).toContain('Tailscale client');

    const xssHtml = await accessPage(503, {
      providerName: 'Acme <script>alert(1)</script>',
      logoutUrl: '/logout?x="y"',
      logoutNote: '<b>note</b>',
    }).text();
    expect(xssHtml).not.toContain('<script>');
    expect(xssHtml).not.toContain('<b>note</b>');
    expect(xssHtml).toContain('&lt;script&gt;');
    expect(xssHtml).toContain('href="/logout?x=&quot;y&quot;"');

    // siteResponse emits gateway-access meta for non-Cloudflare gateways and preserves cloudflare-access for Cloudflare
    const siteDir = mkdtempSync(join(tmpdir(), 'panoptes-site-meta-'));
    try {
      writeFileSync(
        join(siteDir, 'index.html'),
        '<!doctype html><html><head></head><body></body></html>'
      );
      const gwRes = await siteResponse(
        siteDir,
        '/',
        {
          kind: 'trusted-proxy',
          providerName: 'Authelia',
          logoutUrl: '/authelia/logout',
          logoutNote: 'Ends Authelia session.',
        },
        58081
      );
      const gwHtml = await gwRes.text();
      expect(gwHtml).toContain('content="gateway-access"');
      expect(gwHtml).toContain('data-provider="Authelia"');
      expect(gwHtml).toContain('data-logout-url="/authelia/logout"');
      expect(gwHtml).toContain('data-client-port="58081"');
      expect(gwRes.headers.get('cache-control')).toBe('no-store');

      // Replacement patterns like $& and $' in provider metadata must not corrupt <head> injection.
      const dollarRes = await siteResponse(siteDir, '/', {
        kind: 'trusted-proxy',
        providerName: "Corp $& $'",
        logoutUrl: '/logout?x=$&',
      });
      const dollarHtml = await dollarRes.text();
      expect(dollarHtml.match(/<head>/g)).toHaveLength(1);
      expect(dollarHtml).toContain('data-provider="Corp $&amp; $\'"');
    } finally {
      rmSync(siteDir, { recursive: true, force: true });
    }
  });

  it('keeps GATEWAY_REFUSALS unique lowercase fixed codes', () => {
    const unique = new Set<string>(GATEWAY_REFUSALS);
    expect(unique.size).toBe(GATEWAY_REFUSALS.length);
    for (const code of GATEWAY_REFUSALS) {
      expect(code).toMatch(/^[a-z]+(?:_[a-z]+)*$/);
    }
  });
});

describe('End-to-end TCP socket + PostgreSQL gateway flows', () => {
  it('verifies real socket peer IP (ignoring forged X-Forwarded-For), blocks duplicate wire headers, binds sessions, supports PANOPTES_ALLOWED_HOSTS, and separates clientPort', () =>
    withRuntimeTestDb(async (db) => {
      const tempDir = mkdtempSync(join(tmpdir(), 'panoptes-gw-e2e-'));
      const secretPath = join(tempDir, 'trusted_proxy_secret');
      const secretVal = 'e2e-shared-proxy-secret-9876543210';
      writeFileSync(secretPath, secretVal + '\n', { mode: 0o400 });
      chmodSync(secretPath, 0o400);

      const adminId = randomUUID();
      await db`insert into accounts(id,role,email,display_name) values
        (${adminId},'admin','alice@northwind.example','Alice')`;
      const grant = mintToken();
      await db`insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at) values
        (${adminId},'CLI Reader',${grant.hash},${grant.prefix},array['read'],now()+interval '1 hour')`;

      const fixed = new Date('2026-11-05T12:00:00Z');
      const primaryOrigin = 'https://desk.northwind.example';
      const tailnetHost = 'panoptes.tail1234.ts.net';
      const clientPort = await freePort();

      const trustedProxy = readTrustedProxyConfig(
        {
          PANOPTES_TRUSTED_PROXY_PRESET: 'authelia',
          PANOPTES_TRUSTED_PROXY_IPS: '127.0.0.1,::1',
          PANOPTES_TRUSTED_PROXY_SECRET_FILE: secretPath,
          PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
          PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP: 'secops',
        },
        primaryOrigin
      )!;

      const running = await startServer({
        db,
        hostname: '127.0.0.1',
        port: 0,
        clientPort,
        publicUrl: primaryOrigin,
        allowedHosts: [tailnetHost],
        trustedProxy,
        now: () => fixed,
        log: () => {},
      });

      try {
        const proxyHeaders = {
          host: tailnetHost,
          origin: `https://${tailnetHost}`,
          'content-type': 'application/json',
          'x-panoptes-proxy-secret': secretVal,
          'remote-email': 'alice@northwind.example',
          'remote-user': 'alice',
          'remote-groups': 'secops,ops',
        };

        // 1. Exchange verified proxy identity on additional allowed host (Tailnet MagicDNS)
        const opened = await sendHttp(running.port, '/api/v1/session/access', {
          method: 'POST',
          headers: proxyHeaders,
          body: '{}',
        });
        expect(opened.status).toBe(200);
        expect(JSON.parse(opened.text)).toMatchObject({
          account: { id: adminId, email: 'alice@northwind.example', role: 'admin' },
        });
        const setCookieHeader = opened.headers['set-cookie'];
        const firstCookie = Array.isArray(setCookieHeader) ? setCookieHeader[0] : setCookieHeader;
        const cookie = firstCookie!.split(';')[0]!;

        // 2. Session read succeeds when identity matches and fails when group/secret missing
        const sessionOk = await sendHttp(running.port, '/api/v1/session', {
          headers: { ...proxyHeaders, cookie },
        });
        expect(sessionOk.status).toBe(200);

        const missingSecret = await sendHttp(running.port, '/api/v1/session', {
          headers: {
            host: tailnetHost,
            'remote-email': 'alice@northwind.example',
            'remote-groups': 'secops',
            cookie,
          },
        });
        expect(missingSecret.status).toBe(401);

        // 3. HTML recovery page uses Authelia metadata (not Cloudflare Access!)
        const recovery = await sendHttp(running.port, '/cases', {
          headers: { host: tailnetHost, accept: 'text/html' },
        });
        expect(recovery.status).toBe(401);
        expect(recovery.text).toContain('Authelia');
        expect(recovery.text).not.toContain('/cdn-cgi/access/logout');

        // 4. Duplicate wire headers sent over raw TCP socket are rejected fail-closed!
        const dupRes = await sendRawHttp(
          running.port,
          [
            'GET /api/v1/session HTTP/1.1',
            `Host: ${tailnetHost}`,
            `X-Panoptes-Proxy-Secret: ${secretVal}`,
            'Remote-Email: alice@northwind.example',
            'Remote-Email: bob@northwind.example',
            'Remote-Groups: secops',
            `Cookie: ${cookie}`,
            'Connection: close',
            '',
            '',
          ].join('\r\n')
        );
        expect(dupRes.status).toBe(401);

        // 5. Private clientPort listener accepts bearer tokens and blocks proxy headers + cookies!
        const bearerOk = await sendHttp(clientPort, '/api/v1/capabilities', {
          headers: { authorization: `Bearer ${grant.token}` },
        });
        expect(bearerOk.status).toBe(200);

        const blockedProxyHeader = await sendHttp(clientPort, '/api/v1/capabilities', {
          headers: {
            authorization: `Bearer ${grant.token}`,
            'remote-email': 'alice@northwind.example',
          },
        });
        expect(blockedProxyHeader.status).toBe(403);

        // 6. Browser listener rejects bearer tokens and sign-in link creation
        const bearerOnPublic = await sendHttp(running.port, '/api/v1/capabilities', {
          headers: { host: tailnetHost, authorization: `Bearer ${grant.token}` },
        });
        expect(bearerOnPublic.status).toBe(403);

        const signinLinkBlocked = await sendHttp(
          running.port,
          '/api/v1/capabilities/accounts.create_signin_link',
          {
            method: 'POST',
            headers: { ...proxyHeaders, cookie },
            body: JSON.stringify({ account_id: adminId }),
          }
        );
        expect(signinLinkBlocked.status).toBe(403);
      } finally {
        await running.stop(500);
        rmSync(tempDir, { recursive: true, force: true });
      }

      // 7. Verify X-Forwarded-For NEVER bypasses real socket peer IP allowlist!
      const strictOnlyOtherIp = readTrustedProxyConfig(
        {
          PANOPTES_TRUSTED_PROXY_PRESET: 'tailscale',
          PANOPTES_TRUSTED_PROXY_IPS: '10.250.0.1/32',
          PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
        },
        primaryOrigin
      )!;
      const isolated = await startServer({
        db,
        hostname: '127.0.0.1',
        port: 0,
        publicUrl: primaryOrigin,
        trustedProxy: strictOnlyOtherIp,
        now: () => fixed,
        log: () => {},
      });
      try {
        const spoofed = await sendHttp(isolated.port, '/api/v1/session/access', {
          method: 'POST',
          headers: {
            host: 'desk.northwind.example',
            origin: primaryOrigin,
            'content-type': 'application/json',
            'x-forwarded-for': '10.250.0.1',
            'tailscale-user-login': 'alice@northwind.example',
          },
          body: '{}',
        });
        expect(spoofed.status).toBe(401);
      } finally {
        await isolated.stop(500);
      }
    }));

  it('completes end-to-end Gateway JWT session exchange via local JWKS server and separates clientPort', () =>
    withRuntimeTestDb(async (db) => {
      const esKey = makeKey('pomerium-e2e-1', 'ES256');
      const jwksServer = createServer((_req: IncomingMessage, res: ServerResponse) => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ keys: [esKey.publicJwk] }));
      });
      jwksServer.listen(0, '127.0.0.1');
      await once(jwksServer, 'listening');
      const jwksAddr = jwksServer.address();
      if (!jwksAddr || typeof jwksAddr === 'string') throw new Error('No JWKS port');
      const jwksUrl = `http://127.0.0.1:${jwksAddr.port}/.well-known/pomerium/jwks.json`;

      const adminId = randomUUID();
      await db`insert into accounts(id,role,email,display_name) values
        (${adminId},'admin','ops@northwind.example','Ops Admin')`;

      const nowSec = 1_800_000_000;
      const fixed = new Date(nowSec * 1000);
      const origin = 'https://desk.northwind.example';
      const gatewayJwt = readGatewayJwtConfig(
        {
          PANOPTES_GATEWAY_JWT_PROVIDER: 'pomerium',
          PANOPTES_GATEWAY_JWT_ISSUER: 'https://authenticate.northwind.example',
          PANOPTES_GATEWAY_JWT_AUDIENCE: 'desk.northwind.example',
          PANOPTES_GATEWAY_JWT_JWKS_URL: jwksUrl,
          PANOPTES_GATEWAY_JWT_DOMAINS: 'northwind.example',
        },
        origin,
        { allowInsecureLoopback: true }
      )!;

      const running = await startServer({
        db,
        hostname: '127.0.0.1',
        port: 0,
        publicUrl: origin,
        gatewayJwt,
        now: () => fixed,
        log: () => {},
      });

      try {
        const jwt = signJwt(
          {
            iss: 'https://authenticate.northwind.example',
            aud: 'desk.northwind.example',
            sub: 'pomerium-ops-sub',
            email: 'ops@northwind.example',
            iat: nowSec - 15,
            nbf: nowSec - 15,
            exp: nowSec + 600,
          },
          esKey
        );
        const opened = await sendHttp(running.port, '/api/v1/session/access', {
          method: 'POST',
          headers: {
            host: 'desk.northwind.example',
            origin,
            'content-type': 'application/json',
            'x-pomerium-jwt-assertion': jwt,
          },
          body: '{}',
        });
        expect(opened.status).toBe(200);
        const setCookieHeader = opened.headers['set-cookie'];
        const firstCookie = Array.isArray(setCookieHeader) ? setCookieHeader[0] : setCookieHeader;
        const cookie = firstCookie!.split(';')[0]!;

        const check = await sendHttp(running.port, '/api/v1/session', {
          headers: {
            host: 'desk.northwind.example',
            'x-pomerium-jwt-assertion': jwt,
            cookie,
          },
        });
        expect(check.status).toBe(200);
        expect(JSON.parse(check.text)).toMatchObject({
          account: { id: adminId, email: 'ops@northwind.example' },
        });
      } finally {
        await running.stop(500);
        jwksServer.close();
        await once(jwksServer, 'close');
      }
    }));

  it('enforces real loopback TCP peer on /healthz and clientsOnly, rejects non-loopback clientsOnly bind, and gates PANOPTES_CLIENT_ADDRESS_HEADER by trusted proxy peer', () =>
    withRuntimeTestDb(async (db) => {
      await expect(
        startServer({
          db,
          hostname: '0.0.0.0',
          port: 0,
          clientsOnly: { browserOrigin: 'https://desk.northwind.example' },
          log: () => {},
        })
      ).rejects.toThrow(/loopback/);

      const gatewayApp = createApp({
        db,
        log: () => {},
        trustedProxy: readTrustedProxyConfig(
          {
            PANOPTES_TRUSTED_PROXY_PRESET: 'tailscale',
            PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
          },
          'https://desk.northwind.example'
        ),
        mcp: {
          publicUrl: new URL('https://desk.northwind.example'),
          allowedOrigins: [],
          port: () => 58080,
        },
      });

      // Spoofed Host: 127.0.0.1:58080 from a remote TCP peer must NOT pass loopback-only /healthz!
      const remoteHealth = await gatewayApp.fetch(
        new Request('http://127.0.0.1:58080/healthz', {
          headers: { host: '127.0.0.1:58080' },
        }),
        { incoming: { socket: { remoteAddress: '203.0.113.55', remotePort: 44321 } } }
      );
      expect(remoteHealth.status).toBe(403);

      // Genuine loopback TCP peer succeeds on /healthz.
      const localHealth = await gatewayApp.fetch(
        new Request('http://127.0.0.1:58080/healthz', {
          headers: { host: '127.0.0.1:58080' },
        }),
        { incoming: { socket: { remoteAddress: '127.0.0.1', remotePort: 44322 } } }
      );
      expect(localHealth.status).toBe(200);

      // Spoofed Host on clientsOnly app from non-loopback peer is rejected with 403.
      const clientsApp = createApp({
        db,
        clientsOnly: { browserOrigin: 'https://desk.northwind.example' },
        log: () => {},
        mcp: {
          publicUrl: new URL('https://desk.northwind.example'),
          allowedOrigins: [],
          port: () => 58081,
        },
      });
      const spoofedClient = await clientsApp.fetch(
        new Request('http://127.0.0.1:58081/healthz', {
          headers: { host: '127.0.0.1:58081' },
        }),
        { incoming: { socket: { remoteAddress: '198.51.100.9', remotePort: 50000 } } }
      );
      expect(spoofedClient.status).toBe(403);

      const app = createApp({
        db,
        log: () => {},
        allowedHosts: ['desk.northwind.example'],
        mcp: {
          publicUrl: new URL('http://127.0.0.1:58080'),
          allowedOrigins: [],
          port: () => 58080,
        },
        clientAddressHeader: 'x-forwarded-for',
      });

      // PANOPTES_CLIENT_ADDRESS_HEADER is ignored when TCP peer is untrusted (203.0.113.99),
      // and honored right-to-left when TCP peer is a trusted loopback proxy (127.0.0.1).
      const remoteSignInFail = await app.fetch(
        new Request('http://desk.northwind.example/api/v1/session', {
          method: 'POST',
          headers: {
            host: 'desk.northwind.example',
            origin: 'https://desk.northwind.example',
            'content-type': 'application/json',
            'x-forwarded-for': '198.51.100.77',
          },
          body: JSON.stringify({ signin_token: 'bad-token' }),
        }),
        { incoming: { socket: { remoteAddress: '203.0.113.99', remotePort: 50001 } } }
      );
      expect(remoteSignInFail.status).toBe(401);

      const remoteSignInFail2 = await app.fetch(
        new Request('http://desk.northwind.example/api/v1/session', {
          method: 'POST',
          headers: {
            host: 'desk.northwind.example',
            origin: 'https://desk.northwind.example',
            'content-type': 'application/json',
            'x-forwarded-for': '198.51.100.222',
          },
          body: JSON.stringify({ signin_token: 'bad-token' }),
        }),
        { incoming: { socket: { remoteAddress: '203.0.113.99', remotePort: 50003 } } }
      );
      expect(remoteSignInFail2.status).toBe(401);

      const proxySignInFail = await app.fetch(
        new Request('http://desk.northwind.example/api/v1/session', {
          method: 'POST',
          headers: {
            host: 'desk.northwind.example',
            origin: 'https://desk.northwind.example',
            'content-type': 'application/json',
            'x-forwarded-for': '192.0.2.10, 198.51.100.88, 127.0.0.1',
          },
          body: JSON.stringify({ signin_token: 'bad-token' }),
        }),
        { incoming: { socket: { remoteAddress: '127.0.0.1', remotePort: 50002 } } }
      );
      expect(proxySignInFail.status).toBe(401);

      const proxySignInFailDirect = await app.fetch(
        new Request('http://desk.northwind.example/api/v1/session', {
          method: 'POST',
          headers: {
            host: 'desk.northwind.example',
            origin: 'https://desk.northwind.example',
            'content-type': 'application/json',
            'x-forwarded-for': '198.51.100.88',
          },
          body: JSON.stringify({ signin_token: 'bad-token' }),
        }),
        { incoming: { socket: { remoteAddress: '127.0.0.1', remotePort: 50004 } } }
      );
      expect(proxySignInFailDirect.status).toBe(401);

      const failedAudits = await db<{ address: string | null }[]>`
        select args->>'address' as address from audit_log
        where capability = 'auth.failed' order by id asc`;
      const addrs = failedAudits.map((r) => r.address);
      expect(addrs).toHaveLength(4);
      // Both untrusted requests ignored spoofed X-Forwarded-For and hashed the real peer IP.
      expect(addrs[0]).toBe(addrs[1]);
      // Both trusted-proxy requests resolved the same client IP right-to-left (198.51.100.88),
      // distinct from the untrusted peer.
      expect(addrs[2]).toBe(addrs[3]);
      expect(addrs[0]).not.toBe(addrs[2]);
    }));

  it('supports container-bridge local peers for /healthz, clientsOnly, and cf-connecting-ip while rejecting forwarded headers, public IPs, and Tailscale CGNAT', () =>
    withRuntimeTestDb(async (db) => {
      // Helper contract checks
      expect(isLoopbackBindHost('127.0.0.1')).toBe(true);
      expect(isLoopbackBindHost('::1')).toBe(true);
      expect(isLoopbackBindHost('LOCALHOST')).toBe(true);
      expect(isLoopbackBindHost('0.0.0.0')).toBe(false);
      expect(isLoopbackBindHost('192.168.1.50')).toBe(false);
      expect(isWildcardBindHost('0.0.0.0')).toBe(true);
      expect(isWildcardBindHost('::')).toBe(true);
      expect(isWildcardBindHost('127.0.0.1')).toBe(false);
      expect(isContainerRuntime({ KUBERNETES_SERVICE_HOST: '10.96.0.1' })).toBe(true);

      // readConfig backward compatibility and optional PANOPTES_ACCESS_CLIENT_BIND validation
      const baseCfg = {
        PANOPTES_APP_DATABASE_URL: 'postgresql://fixture',
        PANOPTES_PUBLIC_URL: 'https://desk.northwind.example',
        PANOPTES_ACCESS_ISSUER: 'https://northwind.cloudflareaccess.com',
        PANOPTES_ACCESS_AUDIENCE: 'a'.repeat(64),
        PANOPTES_ACCESS_EMAILS: 'admin@northwind.example',
        PANOPTES_ACCESS_CLIENT_PORT: '58081',
      };
      expect(readConfig(baseCfg)).not.toHaveProperty('clientHostname');
      expect(readConfig({ ...baseCfg, PANOPTES_ACCESS_CLIENT_BIND: '' })).not.toHaveProperty(
        'clientHostname'
      );
      expect(readConfig({ ...baseCfg, PANOPTES_ACCESS_CLIENT_BIND: '127.0.0.1' })).toMatchObject({
        clientHostname: '127.0.0.1',
      });
      expect(readConfig({ ...baseCfg, PANOPTES_ACCESS_CLIENT_BIND: '0.0.0.0' })).toMatchObject({
        clientHostname: '0.0.0.0',
      });
      expect(readConfig({ ...baseCfg, PANOPTES_ACCESS_CLIENT_BIND: '::' })).toMatchObject({
        clientHostname: '::',
      });
      for (const badBind of ['192.168.1.50', '203.0.113.10', 'desk.northwind.example']) {
        expect(
          () => readConfig({ ...baseCfg, PANOPTES_ACCESS_CLIENT_BIND: badBind }),
          badBind
        ).toThrow(/bind address/i);
      }

      const adminId = randomUUID();
      await db`insert into accounts(id,role,email,display_name) values
        (${adminId},'admin','ops@northwind.example','Ops Admin')`;
      const grant = mintToken();
      await db`insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at) values
        (${adminId},'Container CLI',${grant.hash},${grant.prefix},array['read'],now()+interval '1 hour')`;
      const authorization = `Bearer ${grant.token}`;

      const gateway = readTrustedProxyConfig(
        {
          PANOPTES_TRUSTED_PROXY_PRESET: 'tailscale',
          PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
        },
        'https://desk.northwind.example'
      )!;

      // 1. Container mode (allowPrivateLocalPeers: true)
      const containerGatewayApp = createApp({
        db,
        log: () => {},
        trustedProxy: gateway,
        allowPrivateLocalPeers: true,
        mcp: {
          publicUrl: new URL('https://desk.northwind.example'),
          allowedOrigins: [],
          port: () => 58080,
        },
      });
      const containerClientsApp = createApp({
        db,
        log: () => {},
        clientsOnly: { browserOrigin: 'https://desk.northwind.example' },
        allowPrivateLocalPeers: true,
        mcp: {
          publicUrl: new URL('https://desk.northwind.example'),
          allowedOrigins: [],
          port: () => 58081,
        },
      });

      // Docker bridge and Kubernetes kubelet private peers pass /healthz and clientsOnly
      for (const peer of [
        '127.0.0.1',
        '::1',
        '172.18.0.1',
        '::ffff:172.18.0.1',
        '10.244.0.1',
        '192.168.1.50',
        'fd00::1',
        'fe80::1',
      ]) {
        const gwHealth = await containerGatewayApp.fetch(
          new Request('http://127.0.0.1:58080/healthz', {
            headers: { host: '127.0.0.1:58080' },
          }),
          { incoming: { socket: { remoteAddress: peer, remotePort: 45000 } } }
        );
        expect(gwHealth.status, `gateway /healthz from ${peer}`).toBe(200);

        const cliHealth = await containerClientsApp.fetch(
          new Request('http://127.0.0.1:58081/healthz', {
            headers: { host: '127.0.0.1:58081' },
          }),
          { incoming: { socket: { remoteAddress: peer, remotePort: 45001 } } }
        );
        expect(cliHealth.status, `clientsOnly /healthz from ${peer}`).toBe(200);

        const cliCaps = await containerClientsApp.fetch(
          new Request('http://127.0.0.1:58081/api/v1/capabilities', {
            headers: { host: '127.0.0.1:58081', authorization },
          }),
          { incoming: { socket: { remoteAddress: peer, remotePort: 45002 } } }
        );
        expect(cliCaps.status, `clientsOnly /api/v1/capabilities from ${peer}`).toBe(200);
      }

      // Public IPs and Tailscale CGNAT (100.64.0.0/10) are rejected with 403 even in container mode
      for (const blockedPeer of ['203.0.113.55', '198.51.100.9', '100.64.0.12']) {
        const gwHealth = await containerGatewayApp.fetch(
          new Request('http://127.0.0.1:58080/healthz', {
            headers: { host: '127.0.0.1:58080' },
          }),
          { incoming: { socket: { remoteAddress: blockedPeer, remotePort: 45100 } } }
        );
        expect(gwHealth.status, `gateway /healthz blocked for ${blockedPeer}`).toBe(403);

        const cliCaps = await containerClientsApp.fetch(
          new Request('http://127.0.0.1:58081/api/v1/capabilities', {
            headers: { host: '127.0.0.1:58081', authorization },
          }),
          { incoming: { socket: { remoteAddress: blockedPeer, remotePort: 45101 } } }
        );
        expect(cliCaps.status, `clientsOnly blocked for ${blockedPeer}`).toBe(403);
      }

      // Any proxy-forwarded header fails closed (403) even from 127.0.0.1 or Docker bridge 172.18.0.1
      for (const forwardedHeader of [
        'x-forwarded-for',
        'forwarded',
        'cf-connecting-ip',
        'x-real-ip',
        'true-client-ip',
        'x-forwarded-host',
        'cf-access-jwt-assertion',
      ]) {
        for (const peer of ['127.0.0.1', '172.18.0.1']) {
          const gwSpoof = await containerGatewayApp.fetch(
            new Request('http://127.0.0.1:58080/healthz', {
              headers: {
                host: '127.0.0.1:58080',
                [forwardedHeader]: '203.0.113.10',
              },
            }),
            { incoming: { socket: { remoteAddress: peer, remotePort: 45200 } } }
          );
          expect(gwSpoof.status, `gateway /healthz rejects ${forwardedHeader} from ${peer}`).toBe(
            403
          );

          const cliSpoof = await containerClientsApp.fetch(
            new Request('http://127.0.0.1:58081/api/v1/capabilities', {
              headers: {
                host: '127.0.0.1:58081',
                authorization,
                [forwardedHeader]: '203.0.113.10',
              },
            }),
            { incoming: { socket: { remoteAddress: peer, remotePort: 45201 } } }
          );
          expect(cliSpoof.status, `clientsOnly rejects ${forwardedHeader} from ${peer}`).toBe(403);
        }
      }

      // 2. Bare-metal mode (allowPrivateLocalPeers: false / default): rejects LAN/bridge peers and forwarded headers
      const bareMetalGatewayApp = createApp({
        db,
        log: () => {},
        trustedProxy: gateway,
        allowPrivateLocalPeers: false,
        mcp: {
          publicUrl: new URL('https://desk.northwind.example'),
          allowedOrigins: [],
          port: () => 58080,
        },
      });
      const bareMetalClientsApp = createApp({
        db,
        log: () => {},
        clientsOnly: { browserOrigin: 'https://desk.northwind.example' },
        mcp: {
          publicUrl: new URL('https://desk.northwind.example'),
          allowedOrigins: [],
          port: () => 58081,
        },
      });
      for (const lanPeer of ['172.18.0.1', '192.168.1.50', '10.244.0.1']) {
        expect(
          (
            await bareMetalGatewayApp.fetch(
              new Request('http://127.0.0.1:58080/healthz', {
                headers: { host: '127.0.0.1:58080' },
              }),
              { incoming: { socket: { remoteAddress: lanPeer, remotePort: 45300 } } }
            )
          ).status
        ).toBe(403);
        expect(
          (
            await bareMetalClientsApp.fetch(
              new Request('http://127.0.0.1:58081/api/v1/capabilities', {
                headers: { host: '127.0.0.1:58081', authorization },
              }),
              { incoming: { socket: { remoteAddress: lanPeer, remotePort: 45301 } } }
            )
          ).status
        ).toBe(403);
      }
      for (const localPeer of ['127.0.0.1', '::1']) {
        expect(
          (
            await bareMetalGatewayApp.fetch(
              new Request('http://127.0.0.1:58080/healthz', {
                headers: { host: '127.0.0.1:58080' },
              }),
              { incoming: { socket: { remoteAddress: localPeer, remotePort: 45302 } } }
            )
          ).status
        ).toBe(200);
      }
      expect(
        (
          await bareMetalGatewayApp.fetch(
            new Request('http://127.0.0.1:58080/healthz', {
              headers: { host: '127.0.0.1:58080', 'x-forwarded-for': '198.51.100.1' },
            }),
            { incoming: { socket: { remoteAddress: '127.0.0.1', remotePort: 45303 } } }
          )
        ).status
      ).toBe(403);

      // 3. startServer container-bridge bind vs bare-metal loopback enforcement
      await expect(
        startServer({
          db,
          hostname: '0.0.0.0',
          port: 0,
          allowContainerBridgeBind: false,
          clientsOnly: { browserOrigin: 'https://desk.northwind.example' },
          log: () => {},
        })
      ).rejects.toThrow(/loopback/);

      // Even inside a container, non-wildcard non-loopback binds on clientsOnly are refused.
      await expect(
        startServer({
          db,
          hostname: '192.0.2.1',
          port: 0,
          allowContainerBridgeBind: true,
          clientsOnly: { browserOrigin: 'https://desk.northwind.example' },
          log: () => {},
        })
      ).rejects.toThrow(/loopback/);

      const bridgeClientPort = await freePort();
      const bridgeServer = await startServer({
        db,
        hostname: '0.0.0.0',
        port: 0,
        clientPort: bridgeClientPort,
        allowContainerBridgeBind: true,
        publicUrl: 'https://desk.northwind.example',
        trustedProxy: gateway,
        log: () => {},
      });
      try {
        const pubHealth = await sendHttp(bridgeServer.port, '/healthz');
        expect(pubHealth.status).toBe(200);
        const privHealth = await sendHttp(bridgeClientPort, '/healthz');
        expect(privHealth.status).toBe(200);
        expect(JSON.parse(privHealth.text)).toMatchObject({
          ok: true,
          client_for: 'https://desk.northwind.example',
        });
        const privCaps = await sendHttp(bridgeClientPort, '/api/v1/capabilities', {
          headers: { authorization },
        });
        expect(privCaps.status).toBe(200);
        const privForwarded = await sendHttp(bridgeClientPort, '/api/v1/capabilities', {
          headers: { authorization, 'x-forwarded-for': '203.0.113.10' },
        });
        expect(privForwarded.status).toBe(403);
      } finally {
        await bridgeServer.stop(500);
      }

      // 4. PANOPTES_CLIENT_ADDRESS_HEADER=cf-connecting-ip with allowPrivateLocalPeers: true
      const cfContainerApp = createApp({
        db,
        log: () => {},
        allowPrivateLocalPeers: true,
        clientAddressHeader: 'cf-connecting-ip',
        cloudflare: {
          verify: () => Promise.resolve(null),
        },
        mcp: {
          publicUrl: new URL('https://desk.northwind.example'),
          allowedOrigins: [],
          port: () => 58080,
        },
      });
      const triggerCfFail = (remoteAddress: string, cfIp: string) =>
        cfContainerApp.fetch(
          new Request('https://desk.northwind.example/api/v1/session', {
            headers: {
              host: 'desk.northwind.example',
              'cf-connecting-ip': cfIp,
            },
          }),
          { incoming: { socket: { remoteAddress, remotePort: 45400 } } }
        );

      expect((await triggerCfFail('172.18.0.1', '198.51.100.41')).status).toBe(401);
      expect((await triggerCfFail('172.19.0.1', '198.51.100.41')).status).toBe(401);
      expect((await triggerCfFail('172.18.0.1', '198.51.100.42')).status).toBe(401);
      expect((await triggerCfFail('203.0.113.99', '198.51.100.41')).status).toBe(401);
      expect((await triggerCfFail('203.0.113.99', '198.51.100.99')).status).toBe(401);
      expect((await triggerCfFail('100.64.0.12', '198.51.100.41')).status).toBe(401);
      expect((await triggerCfFail('100.64.0.12', '198.51.100.99')).status).toBe(401);

      const cfAudits = await db<{ address: string | null }[]>`
        select args->>'address' as address from audit_log
        where capability = 'auth.failed' order by id asc`;
      const cfAddrs = cfAudits.map((r) => r.address);
      expect(cfAddrs).toHaveLength(7);
      // Same cf-connecting-ip from Docker bridge peers hashes identically; different client IP differs.
      expect(cfAddrs[0]).toBe(cfAddrs[1]);
      expect(cfAddrs[0]).not.toBe(cfAddrs[2]);
      // Public IP peer ignores cf-connecting-ip and hashes its real socket peer IP.
      expect(cfAddrs[3]).toBe(cfAddrs[4]);
      expect(cfAddrs[3]).not.toBe(cfAddrs[0]);
      // Tailscale CGNAT peer also ignores cf-connecting-ip.
      expect(cfAddrs[5]).toBe(cfAddrs[6]);
      expect(cfAddrs[5]).not.toBe(cfAddrs[0]);
      expect(cfAddrs[5]).not.toBe(cfAddrs[3]);

      // 5. Explicit gateway.trustedProxyCidrs retains precedence over allowPrivateLocalPeers
      const pinnedGateway = readTrustedProxyConfig(
        {
          PANOPTES_TRUSTED_PROXY_PRESET: 'tailscale',
          PANOPTES_TRUSTED_PROXY_IPS: '10.250.0.1/32',
          PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
        },
        'https://desk.northwind.example'
      )!;
      const pinnedContainerApp = createApp({
        db,
        log: () => {},
        trustedProxy: pinnedGateway,
        allowPrivateLocalPeers: true,
        clientAddressHeader: 'cf-connecting-ip',
        mcp: {
          publicUrl: new URL('https://desk.northwind.example'),
          allowedOrigins: [],
          port: () => 58080,
        },
      });
      const triggerPinnedFail = (remoteAddress: string, cfIp: string) =>
        pinnedContainerApp.fetch(
          new Request('https://desk.northwind.example/api/v1/session', {
            headers: {
              host: 'desk.northwind.example',
              'cf-connecting-ip': cfIp,
            },
          }),
          { incoming: { socket: { remoteAddress, remotePort: 45500 } } }
        );
      expect((await triggerPinnedFail('172.18.0.1', '198.51.100.51')).status).toBe(401);
      expect((await triggerPinnedFail('172.18.0.1', '198.51.100.52')).status).toBe(401);
      expect((await triggerPinnedFail('10.250.0.1', '198.51.100.51')).status).toBe(401);
      expect((await triggerPinnedFail('10.250.0.1', '198.51.100.52')).status).toBe(401);

      const pinnedAudits = await db<{ address: string | null }[]>`
        select args->>'address' as address from audit_log
        where capability = 'auth.failed' order by id asc`;
      const pinnedAddrs = pinnedAudits.slice(7).map((r) => r.address);
      expect(pinnedAddrs).toHaveLength(4);
      // 172.18.0.1 is NOT in gateway.trustedProxyCidrs (10.250.0.1/32), so header is ignored.
      expect(pinnedAddrs[0]).toBe(pinnedAddrs[1]);
      // 10.250.0.1 IS in gateway.trustedProxyCidrs, so distinct cf-connecting-ip values hash distinctly.
      expect(pinnedAddrs[2]).not.toBe(pinnedAddrs[3]);
    }));

  it('completes end-to-end Pangolin session exchange (including email-only OTP), rejects untrusted peers, and blocks Remote-Role on clientsOnly', () =>
    withRuntimeTestDb(async (db) => {
      const tempDir = mkdtempSync(join(tmpdir(), 'panoptes-pangolin-e2e-'));
      const secretPath = join(tempDir, 'trusted_proxy_secret');
      const secretVal = 'pangolin-e2e-shared-secret-0123456789';
      writeFileSync(secretPath, secretVal + '\n', { mode: 0o400 });
      chmodSync(secretPath, 0o400);

      const adminId = randomUUID();
      await db`insert into accounts(id,role,email,display_name) values
        (${adminId},'admin','alice@northwind.example','Alice')`;
      const grant = mintToken();
      await db`insert into api_tokens(owner_account_id,name,token_hash,prefix,scopes,expires_at) values
        (${adminId},'Pangolin CLI',${grant.hash},${grant.prefix},array['read'],now()+interval '1 hour')`;

      const fixed = new Date('2026-11-05T12:00:00Z');
      const primaryOrigin = 'https://desk.northwind.example';
      const clientPort = await freePort();

      const pangolin = readTrustedProxyConfig(
        {
          PANOPTES_TRUSTED_PROXY_PRESET: 'pangolin',
          PANOPTES_TRUSTED_PROXY_IPS: '127.0.0.1,::1',
          PANOPTES_TRUSTED_PROXY_SECRET_FILE: secretPath,
          PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
          PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP: 'admin',
        },
        primaryOrigin
      )!;

      const running = await startServer({
        db,
        hostname: '127.0.0.1',
        port: 0,
        clientPort,
        publicUrl: primaryOrigin,
        trustedProxy: pangolin,
        now: () => fixed,
        log: () => {},
      });

      try {
        // 1. Exchange verified Pangolin identity with email-only OTP (no Remote-User header).
        const otpOpen = await sendHttp(running.port, '/api/v1/session/access', {
          method: 'POST',
          headers: {
            host: 'desk.northwind.example',
            origin: primaryOrigin,
            'content-type': 'application/json',
            'x-panoptes-proxy-secret': secretVal,
            'remote-email': 'alice@northwind.example',
            'remote-name': 'Alice',
            'remote-role': 'admin',
          },
          body: '{}',
        });
        expect(otpOpen.status).toBe(200);
        expect(JSON.parse(otpOpen.text)).toMatchObject({
          account: { id: adminId, email: 'alice@northwind.example', role: 'admin' },
        });

        // 2. Missing Remote-Role fails closed.
        const missingRole = await sendHttp(running.port, '/api/v1/session/access', {
          method: 'POST',
          headers: {
            host: 'desk.northwind.example',
            origin: primaryOrigin,
            'content-type': 'application/json',
            'x-panoptes-proxy-secret': secretVal,
            'remote-email': 'alice@northwind.example',
          },
          body: '{}',
        });
        expect(missingRole.status).toBe(401);

        // 3. HTML recovery page displays Pangolin metadata.
        const recovery = await sendHttp(running.port, '/cases', {
          headers: { host: 'desk.northwind.example', accept: 'text/html' },
        });
        expect(recovery.status).toBe(401);
        expect(recovery.text).toContain('Pangolin');
        expect(recovery.text).toContain('Sign out of Pangolin to end your upstream proxy session.');

        // 4. Private clientsOnly listener blocks Pangolin's Remote-Role header with 403.
        const blockedRoleHeader = await sendHttp(clientPort, '/api/v1/capabilities', {
          headers: {
            authorization: `Bearer ${grant.token}`,
            'remote-role': 'admin',
          },
        });
        expect(blockedRoleHeader.status).toBe(403);
      } finally {
        await running.stop(500);
        rmSync(tempDir, { recursive: true, force: true });
      }

      // 5. Untrusted TCP peer fails closed on both session exchange and /healthz.
      const pangolinApp = createApp({
        db,
        log: () => {},
        trustedProxy: readTrustedProxyConfig(
          {
            PANOPTES_TRUSTED_PROXY_PRESET: 'pangolin',
            PANOPTES_TRUSTED_PROXY_IPS: '10.250.0.1/32',
            PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
          },
          primaryOrigin
        ),
        mcp: {
          publicUrl: new URL(primaryOrigin),
          allowedOrigins: [],
          port: () => 58080,
        },
      });
      const untrustedSession = await pangolinApp.fetch(
        new Request(`${primaryOrigin}/api/v1/session/access`, {
          method: 'POST',
          headers: {
            host: 'desk.northwind.example',
            origin: primaryOrigin,
            'content-type': 'application/json',
            'x-forwarded-for': '10.250.0.1',
            'remote-email': 'alice@northwind.example',
            'remote-role': 'admin',
          },
          body: '{}',
        }),
        { incoming: { socket: { remoteAddress: '203.0.113.42', remotePort: 54321 } } }
      );
      expect(untrustedSession.status).toBe(401);

      const untrustedHealth = await pangolinApp.fetch(
        new Request('http://127.0.0.1:58080/healthz', {
          headers: { host: '127.0.0.1:58080' },
        }),
        { incoming: { socket: { remoteAddress: '203.0.113.42', remotePort: 54322 } } }
      );
      expect(untrustedHealth.status).toBe(403);
    }));
});
