import { createHash, generateKeyPairSync, type KeyObject, sign as cryptoSign } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { withRuntimeTestDb } from '@panoptes/db';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  isPrivateOidcIp,
  OIDC_STATE_COOKIE,
  readOidcConfig,
  readOidcSecretFile,
  type OidcConfigOptions,
} from './oidc.js';
import { readConfig, startServer } from './server.js';

type SigningAlg = 'RS256' | 'ES256' | 'EdDSA';

interface TestKey {
  kid: string;
  alg: SigningAlg;
  privateKey: KeyObject;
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
  return { kid, alg, privateKey: pair.privateKey, publicJwk };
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

interface MockTokenPlan {
  claims?: Record<string, unknown>;
  key?: TestKey;
  tamperSignature?: boolean;
  headerOverrides?: Record<string, unknown>;
  rawToken?: string;
  status?: number;
}

async function startMockOidcIdp(initialKeys: TestKey[]) {
  let activeKeys = [...initialKeys];
  let tokenPlan: MockTokenPlan = {};
  let expectedClientId = 'panoptes-demo-client';
  let expectedClientSecret = 'oidc-secret-northwind-0001';
  let lastAuthorizeParams: URLSearchParams | null = null;
  let tokenHits = 0;
  let jwksHits = 0;

  async function readBody(req: IncomingMessage): Promise<string> {
    const chunks: Buffer[] = [];
    for await (const chunk of req as AsyncIterable<Buffer | string>) {
      chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
    }
    return Buffer.concat(chunks).toString('utf8');
  }

  let issuer = '';
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      const url = new URL(req.url ?? '/', issuer);
      if (req.method === 'GET' && url.pathname === '/.well-known/openid-configuration') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            issuer,
            authorization_endpoint: `${issuer}/authorize`,
            token_endpoint: `${issuer}/token`,
            jwks_uri: `${issuer}/jwks`,
          })
        );
        return;
      }
      if (req.method === 'GET' && url.pathname === '/jwks') {
        jwksHits++;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ keys: activeKeys.map((k) => k.publicJwk) }));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/token') {
        tokenHits++;
        const form = new URLSearchParams(await readBody(req));
        if (
          form.get('grant_type') !== 'authorization_code' ||
          form.get('client_id') !== expectedClientId ||
          form.get('client_secret') !== expectedClientSecret
        ) {
          res.writeHead(401, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_client' }));
          return;
        }
        const verifier = form.get('code_verifier') ?? '';
        const challenge = createHash('sha256').update(verifier).digest('base64url');
        if (
          lastAuthorizeParams &&
          lastAuthorizeParams.get('code_challenge_method') === 'S256' &&
          challenge !== lastAuthorizeParams.get('code_challenge')
        ) {
          res.writeHead(400, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'invalid_grant' }));
          return;
        }
        if (tokenPlan.status && tokenPlan.status !== 200) {
          res.writeHead(tokenPlan.status, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'server_error' }));
          return;
        }
        const signingKey = tokenPlan.key ?? activeKeys[0]!;
        let idToken =
          tokenPlan.rawToken ??
          signJwt(tokenPlan.claims ?? {}, signingKey, tokenPlan.headerOverrides ?? {});
        if (tokenPlan.tamperSignature) {
          const parts = idToken.split('.');
          const sigBytes = Buffer.from(parts[2]!, 'base64url');
          sigBytes[0] = (sigBytes[0]! ^ 0xff) & 0xff;
          idToken = `${parts[0]}.${parts[1]}.${sigBytes.toString('base64url')}`;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({ access_token: 'mock-access', token_type: 'Bearer', id_token: idToken })
        );
        return;
      }
      res.writeHead(404);
      res.end();
    })();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('Failed to bind mock OIDC server');
  issuer = `http://127.0.0.1:${address.port}`;

  return {
    issuer,
    setKeys(next: TestKey[]) {
      activeKeys = [...next];
    },
    setTokenPlan(next: MockTokenPlan) {
      tokenPlan = next;
    },
    setExpectedClient(id: string, secret: string) {
      expectedClientId = id;
      expectedClientSecret = secret;
    },
    recordAuthorize(url: URL) {
      lastAuthorizeParams = url.searchParams;
    },
    get tokenHits() {
      return tokenHits;
    },
    get jwksHits() {
      return jwksHits;
    },
    resetCounters() {
      tokenHits = 0;
      jwksHits = 0;
    },
    async close() {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function extractCookie(setCookies: readonly string[], name: string): string | undefined {
  for (const raw of setCookies) {
    const first = raw.split(';')[0]?.trim();
    if (first?.startsWith(`${name}=`)) {
      return first.slice(name.length + 1);
    }
  }
  return undefined;
}

describe('OIDC SSO config and SSRF validation', () => {
  let tempDir: string;
  let secretFile: string;
  let wideFile: string;
  let linkFile: string;

  beforeAll(() => {
    tempDir = mkdtempSync(join(tmpdir(), 'panoptes-oidc-test-'));
    secretFile = join(tempDir, 'client-secret');
    writeFileSync(secretFile, 'oidc-secret-northwind-0001\n', { mode: 0o400 });
    chmodSync(secretFile, 0o400);

    wideFile = join(tempDir, 'wide-secret');
    writeFileSync(wideFile, 'oidc-secret-wide\n', { mode: 0o644 });
    chmodSync(wideFile, 0o644);

    linkFile = join(tempDir, 'symlink-secret');
    symlinkSync(secretFile, linkFile);
  });

  afterAll(() => {
    rmSync(tempDir, { recursive: true, force: true });
  });

  const baseEnv = () => ({
    PANOPTES_OIDC_ISSUER: 'https://id.northwind.example',
    PANOPTES_OIDC_CLIENT_ID: 'panoptes-demo-client',
    PANOPTES_OIDC_CLIENT_SECRET_FILE: secretFile,
    PANOPTES_OIDC_ALLOWED_DOMAINS: 'northwind.example',
  });

  it('stays disabled by default when no OIDC variables are set', () => {
    expect(readOidcConfig({}, 'http://127.0.0.1:58080')).toBeUndefined();
    expect(
      readOidcConfig(
        {
          PANOPTES_OIDC_ISSUER: '',
          PANOPTES_OIDC_CLIENT_ID: '',
          PANOPTES_OIDC_CLIENT_SECRET_FILE: '',
        },
        'http://127.0.0.1:58080'
      )
    ).toBeUndefined();
  });

  it('enforces file-only client secrets with owner-only permissions and no symlinks', () => {
    expect(() =>
      readOidcConfig(
        {
          ...baseEnv(),
          PANOPTES_OIDC_CLIENT_SECRET: 'plaintext-disallowed',
        },
        'https://desk.northwind.example'
      )
    ).toThrow(/PANOPTES_OIDC_CLIENT_SECRET_FILE/);

    expect(() => readOidcSecretFile('relative/path')).toThrow(/absolute path/);
    if (process.platform !== 'win32') {
      expect(() => readOidcSecretFile(wideFile)).toThrow(/0400/);
      expect(() => readOidcSecretFile(linkFile)).toThrow(/could not be read/);
    }
    expect(readOidcSecretFile(secretFile)).toBe('oidc-secret-northwind-0001');

    // Kubernetes Secret volume 0440 + ..data/<key> projected symlink is accepted; 0660 rejected.
    const k8sDir = join(tempDir, 'k8s-oidc');
    const k8sSnap = join(k8sDir, '..2026_12_19_00_00_00.111111');
    mkdirSync(k8sSnap, { recursive: true });
    const k8sLeaf = join(k8sSnap, 'client-secret');
    writeFileSync(k8sLeaf, 'k8s-oidc-secret-value-0001\n', { mode: 0o440 });
    chmodSync(k8sLeaf, 0o440);
    symlinkSync('..2026_12_19_00_00_00.111111', join(k8sDir, '..data'));
    const k8sMount = join(k8sDir, 'client-secret');
    symlinkSync('..data/client-secret', k8sMount);
    expect(readOidcSecretFile(k8sMount)).toBe('k8s-oidc-secret-value-0001');

    const groupWrite = join(tempDir, 'group-write-oidc');
    writeFileSync(groupWrite, 'oidc-group-write\n', { mode: 0o660 });
    chmodSync(groupWrite, 0o660);
    if (process.platform !== 'win32') {
      expect(() => readOidcSecretFile(groupWrite)).toThrow(/0400/);
    }
  });

  it('enforces HTTPS and blocks SSRF private/loopback/metadata addresses by default', () => {
    for (const badIssuer of [
      'http://id.northwind.example',
      'http://127.0.0.1:8080',
      'https://127.0.0.1',
      'https://[::1]',
      'https://localhost',
      'https://idp.localhost',
      'https://169.254.169.254',
      'https://10.0.0.1',
      'https://idp.internal',
      'https://idp.local',
      'https://user:pass@id.northwind.example',
      'https://id.northwind.example?foo=bar',
      'https://id.northwind.example#frag',
    ]) {
      expect(() =>
        readOidcConfig(
          { ...baseEnv(), PANOPTES_OIDC_ISSUER: badIssuer },
          'https://desk.northwind.example'
        )
      ).toThrow();
    }

    for (const privateIp of [
      '127.0.0.1',
      '10.0.0.5',
      '172.16.0.1',
      '192.168.1.10',
      '169.254.169.254',
      '::1',
      'fc00::1',
      'fe80::1',
      '::ffff:127.0.0.1',
    ]) {
      expect(isPrivateOidcIp(privateIp), privateIp).toBe(true);
    }
    expect(isPrivateOidcIp('93.184.216.34')).toBe(false);
    expect(isPrivateOidcIp('2606:2800:220:1:248:1893:25c8:1946')).toBe(false);
  });

  it('blocks outbound discovery when public hostname resolves to a private IP', async () => {
    const provider = readOidcConfig(baseEnv(), 'https://desk.northwind.example', {
      resolveHost: () => Promise.resolve(['169.254.169.254']),
    });
    expect(provider).toBeDefined();
    await expect(provider!.startAuthorization(new Date())).rejects.toThrow(/unavailable/);
  });

  it('fails closed when neither allowed domains nor allowed emails are configured', () => {
    expect(() =>
      readOidcConfig(
        {
          PANOPTES_OIDC_ISSUER: 'https://id.northwind.example',
          PANOPTES_OIDC_CLIENT_ID: 'panoptes-demo-client',
          PANOPTES_OIDC_CLIENT_SECRET_FILE: secretFile,
        },
        'https://desk.northwind.example'
      )
    ).toThrow(/ALLOWED_DOMAINS/);
  });

  it('refuses enabling both Cloudflare Access and OIDC SSO simultaneously', () => {
    expect(() =>
      readConfig({
        PANOPTES_APP_DATABASE_URL: 'postgresql://panoptes_app:secret@127.0.0.1:55432/panoptes',
        PANOPTES_PUBLIC_URL: 'https://desk.northwind.example',
        PANOPTES_ACCESS_ISSUER: 'https://northwind.cloudflareaccess.com',
        PANOPTES_ACCESS_AUDIENCE: 'a'.repeat(64),
        PANOPTES_ACCESS_EMAILS: 'admin@northwind.example',
        ...baseEnv(),
      })
    ).toThrow(/not both/);
  });
});

describe('OIDC SSO end-to-end HTTP + PostgreSQL flows', () => {
  const rsaKey1 = makeKey('rsa-1', 'RS256');
  const rsaKey2 = makeKey('rsa-2', 'RS256');
  const ecKey = makeKey('ec-1', 'ES256');
  const edKey = makeKey('ed-1', 'EdDSA');

  let tempDir: string;
  let secretFile: string;
  let idp: Awaited<ReturnType<typeof startMockOidcIdp>>;

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), 'panoptes-oidc-e2e-'));
    secretFile = join(tempDir, 'oidc-secret');
    writeFileSync(secretFile, 'oidc-secret-northwind-0001\n', { mode: 0o400 });
    chmodSync(secretFile, 0o400);
    idp = await startMockOidcIdp([rsaKey1, ecKey, edKey]);
  });

  afterAll(async () => {
    await idp.close();
    rmSync(tempDir, { recursive: true, force: true });
  });

  async function withOidcServer(
    envOverrides: Record<string, string | undefined>,
    options: OidcConfigOptions,
    run: (ctx: {
      origin: string;
      clock: { now: Date };
      db: Parameters<Parameters<typeof withRuntimeTestDb>[0]>[0];
      startFlow: () => Promise<{
        authorizeUrl: URL;
        state: string;
        nonce: string;
        stateCookie: string;
        setCookies: string[];
      }>;
    }) => Promise<void>
  ) {
    return withRuntimeTestDb(async (db) => {
      const clock = { now: new Date('2026-12-19T12:00:00Z') };
      // Start server on ephemeral port first? We need publicUrl matching bound port, so
      // we bind a dummy or pass a proxy-like provider factory. Even simpler: reserve a port
      // by letting startServer bind with publicUrl after port discovery isn't needed if we
      // bind a temporary HTTP probe port, or pass a provider whose redirectUri uses the actual port.
      const probe = createServer();
      await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', () => resolve()));
      const bound = probe.address();
      if (!bound || typeof bound === 'string') throw new Error('Could not reserve test port');
      const actualPort = bound.port;
      await new Promise<void>((resolve) => probe.close(() => resolve()));

      const publicOrigin = `http://127.0.0.1:${actualPort}`;
      const env: Record<string, string | undefined> = {
        PANOPTES_OIDC_ISSUER: idp.issuer,
        PANOPTES_OIDC_CLIENT_ID: 'panoptes-demo-client',
        PANOPTES_OIDC_CLIENT_SECRET_FILE: secretFile,
        PANOPTES_OIDC_LABEL: 'Northwind SSO',
        PANOPTES_OIDC_ALLOWED_DOMAINS: 'northwind.example',
        PANOPTES_OIDC_ALLOWED_EMAILS: 'contractor@partner.example',
        PANOPTES_OIDC_ADMIN_GROUPS: 'panoptes-admins',
        ...envOverrides,
      };
      const oidc = readOidcConfig(env, publicOrigin, {
        allowInsecureLoopback: true,
        jwksRefreshCooldownMs: 0,
        ...options,
      });

      const server = await startServer({
        db,
        hostname: '127.0.0.1',
        port: actualPort,
        publicUrl: publicOrigin,
        now: () => clock.now,
        log: () => undefined,
        ...(oidc ? { oidc } : {}),
      });

      const startFlow = async () => {
        const res = await fetch(`${publicOrigin}/auth/oidc/start`, { redirect: 'manual' });
        expect(res.status).toBe(302);
        const location = res.headers.get('location');
        expect(location).toBeTruthy();
        const authorizeUrl = new URL(location!);
        idp.recordAuthorize(authorizeUrl);
        const setCookies = res.headers.getSetCookie();
        const stateCookie = extractCookie(setCookies, OIDC_STATE_COOKIE);
        expect(stateCookie).toBeTruthy();
        return {
          authorizeUrl,
          state: authorizeUrl.searchParams.get('state')!,
          nonce: authorizeUrl.searchParams.get('nonce')!,
          stateCookie: stateCookie!,
          setCookies,
        };
      };

      try {
        await run({ origin: publicOrigin, clock, db, startFlow });
      } finally {
        await server.stop(500);
      }
    });
  }

  it('returns disabled status and 404 on start/callback when OIDC is disabled by default', async () => {
    await withRuntimeTestDb(async (db) => {
      const server = await startServer({
        db,
        hostname: '127.0.0.1',
        port: 0,
        log: () => undefined,
      });
      const origin = `http://127.0.0.1:${server.port}`;
      try {
        const statusRes = await fetch(`${origin}/auth/oidc/status`);
        expect(statusRes.status).toBe(200);
        expect(await statusRes.json()).toEqual({ enabled: false, label: 'SSO' });

        const startRes = await fetch(`${origin}/auth/oidc/start`, { redirect: 'manual' });
        expect(startRes.status).toBe(404);

        const cbRes = await fetch(`${origin}/auth/oidc/callback?code=abc&state=xyz`, {
          redirect: 'manual',
        });
        expect(cbRes.status).toBe(404);
      } finally {
        await server.stop(500);
      }
    });
  });

  it('completes full PKCE S256 sign-in for RS256, ES256, EdDSA, key rotation, and admin group elevation', async () => {
    idp.setKeys([rsaKey1, ecKey, edKey]);
    idp.resetCounters();

    await withOidcServer({}, {}, async ({ origin, clock, db, startFlow }) => {
      // 1. Status exposes ONLY { enabled, label } (no issuer, client_id, or secrets).
      const statusRes = await fetch(`${origin}/auth/oidc/status`);
      expect(statusRes.status).toBe(200);
      const statusBody = (await statusRes.json()) as Record<string, unknown>;
      expect(Object.keys(statusBody).sort()).toEqual(['enabled', 'label']);
      expect(statusBody).toEqual({ enabled: true, label: 'Northwind SSO' });

      const nowSec = Math.floor(clock.now.getTime() / 1000);

      // 2. Full RS256 member flow + PKCE S256 check + cookie attributes + session verification.
      const flow1 = await startFlow();
      expect(flow1.authorizeUrl.searchParams.get('code_challenge_method')).toBe('S256');
      expect(flow1.authorizeUrl.searchParams.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(flow1.authorizeUrl.searchParams.get('scope')).toBe('openid email profile');
      expect(flow1.setCookies.join('; ')).toContain('HttpOnly');
      expect(flow1.setCookies.join('; ')).toContain('SameSite=Lax');

      idp.setTokenPlan({
        key: rsaKey1,
        claims: {
          iss: idp.issuer,
          sub: 'oidc-user-1',
          aud: 'panoptes-demo-client',
          iat: nowSec - 10,
          exp: nowSec + 300,
          nonce: flow1.nonce,
          email: 'alice@northwind.example',
          email_verified: true,
          name: 'Alice Rivera',
          groups: ['engineering'],
        },
      });

      const cb1 = await fetch(
        `${origin}/auth/oidc/callback?code=auth-code-1&state=${encodeURIComponent(flow1.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${flow1.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(cb1.status).toBe(302);
      expect(cb1.headers.get('location')).toBe('/');
      const cb1Cookies = cb1.headers.getSetCookie();
      const session1 = extractCookie(cb1Cookies, 'panoptes_session');
      expect(session1).toBeTruthy();
      expect(
        cb1Cookies.some((c) => c.startsWith(`${OIDC_STATE_COOKIE}=`) && c.includes('Max-Age=0'))
      ).toBe(true);

      const sessionRes1 = await fetch(`${origin}/api/v1/session`, {
        headers: { cookie: `panoptes_session=${session1}` },
      });
      expect(sessionRes1.status).toBe(200);
      expect(await sessionRes1.json()).toMatchObject({
        account: {
          email: 'alice@northwind.example',
          display_name: 'Alice Rivera',
          role: 'member',
        },
      });

      // 3. ES256 sign-in with admin group elevation!
      const flow2 = await startFlow();
      idp.setTokenPlan({
        key: ecKey,
        claims: {
          iss: idp.issuer,
          sub: 'oidc-admin-1',
          aud: ['panoptes-demo-client', 'other-client'],
          azp: 'panoptes-demo-client',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: flow2.nonce,
          email: 'sec-lead@northwind.example',
          email_verified: true,
          name: 'Morgan Chen',
          groups: ['security-ops', 'panoptes-admins'],
        },
      });
      const cb2 = await fetch(
        `${origin}/auth/oidc/callback?code=auth-code-2&state=${encodeURIComponent(flow2.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${flow2.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(cb2.status).toBe(302);
      const session2 = extractCookie(cb2.headers.getSetCookie(), 'panoptes_session');
      const sessionRes2 = await fetch(`${origin}/api/v1/session`, {
        headers: { cookie: `panoptes_session=${session2}` },
      });
      expect(sessionRes2.status).toBe(200);
      expect(await sessionRes2.json()).toMatchObject({
        account: {
          email: 'sec-lead@northwind.example',
          display_name: 'Morgan Chen',
          role: 'admin',
        },
      });

      // 4. EdDSA sign-in with explicit allowed email outside allowed domain.
      const flow3 = await startFlow();
      idp.setTokenPlan({
        key: edKey,
        claims: {
          iss: idp.issuer,
          sub: 'oidc-contractor-1',
          aud: 'panoptes-demo-client',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: flow3.nonce,
          email: 'contractor@partner.example',
          email_verified: true,
          preferred_username: 'External Auditor',
        },
      });
      const cb3 = await fetch(
        `${origin}/auth/oidc/callback?code=auth-code-3&state=${encodeURIComponent(flow3.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${flow3.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(cb3.status).toBe(302);

      // 5. Key rotation retry: switch JWKS to rsaKey2 and sign token with unknown kid rsa-2.
      const hitsBeforeRotation = idp.jwksHits;
      idp.setKeys([rsaKey2]);
      const flow4 = await startFlow();
      idp.setTokenPlan({
        key: rsaKey2,
        claims: {
          iss: idp.issuer,
          sub: 'oidc-user-1',
          aud: 'panoptes-demo-client',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: flow4.nonce,
          email: 'alice@northwind.example',
          email_verified: true,
          groups: ['panoptes-admins'],
        },
      });
      const cb4 = await fetch(
        `${origin}/auth/oidc/callback?code=auth-code-4&state=${encodeURIComponent(flow4.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${flow4.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(cb4.status).toBe(302);
      expect(idp.jwksHits).toBeGreaterThan(hitsBeforeRotation);
      // Confirm Alice was elevated to admin on re-login with admin group, and audit_log recorded it.
      const [aliceRow] = await db<{ role: string }[]>`
        select role from accounts where email = 'alice@northwind.example'::citext`;
      expect(aliceRow?.role).toBe('admin');
      const roleAudits = await db<{ outcome: string; args: Record<string, unknown> }[]>`
        select outcome, args from audit_log where capability = 'people.update' order by id asc`;
      expect(roleAudits).toContainEqual({
        outcome: 'ok',
        args: expect.objectContaining({
          source: 'oidc',
          from_role: 'member',
          to_role: 'admin',
        }) as unknown,
      });

      // 6. Preserve last active admin on OIDC role sync: demote Morgan (2 admins -> ok), then
      // attempt to demote Alice (only remaining active admin -> preserved + denied audit row!).
      const flow5 = await startFlow();
      idp.setTokenPlan({
        key: rsaKey2,
        claims: {
          iss: idp.issuer,
          sub: 'oidc-admin-1',
          aud: 'panoptes-demo-client',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: flow5.nonce,
          email: 'sec-lead@northwind.example',
          email_verified: true,
          groups: ['security-ops'],
        },
      });
      const cb5 = await fetch(
        `${origin}/auth/oidc/callback?code=auth-code-5&state=${encodeURIComponent(flow5.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${flow5.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(cb5.status).toBe(302);
      const [morganAfter] = await db<{ role: string }[]>`
        select role from accounts where email = 'sec-lead@northwind.example'::citext`;
      expect(morganAfter?.role).toBe('member');

      const flow6 = await startFlow();
      idp.setTokenPlan({
        key: rsaKey2,
        claims: {
          iss: idp.issuer,
          sub: 'oidc-user-1',
          aud: 'panoptes-demo-client',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: flow6.nonce,
          email: 'alice@northwind.example',
          email_verified: true,
          groups: ['engineering'],
        },
      });
      const cb6 = await fetch(
        `${origin}/auth/oidc/callback?code=auth-code-6&state=${encodeURIComponent(flow6.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${flow6.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(cb6.status).toBe(302);
      const [aliceStillAdmin] = await db<{ role: string }[]>`
        select role from accounts where email = 'alice@northwind.example'::citext`;
      expect(aliceStillAdmin?.role).toBe('admin');
      const deniedDemotion = await db<{ outcome: string; args: Record<string, unknown> }[]>`
        select outcome, args from audit_log
        where capability = 'people.update' and outcome = 'denied'`;
      expect(deniedDemotion).toContainEqual({
        outcome: 'denied',
        args: expect.objectContaining({
          source: 'oidc',
          reason: 'preserved_last_admin',
        }) as unknown,
      });
    });
  });

  it('refuses wrong state, wrong nonce, tampered signature, expired token, unverified email, disallowed domain, and disabled account', async () => {
    idp.setKeys([rsaKey1]);

    await withOidcServer({}, {}, async ({ origin, clock, db, startFlow }) => {
      const nowSec = Math.floor(clock.now.getTime() / 1000);

      // 1. Wrong state (must NOT hit token endpoint)
      idp.resetCounters();
      const fState = await startFlow();
      const resState = await fetch(`${origin}/auth/oidc/callback?code=c1&state=wrong-state-value`, {
        headers: { cookie: `${OIDC_STATE_COOKIE}=${fState.stateCookie}` },
        redirect: 'manual',
      });
      expect(resState.status).toBe(401);
      expect(idp.tokenHits).toBe(0);
      expect(
        resState.headers
          .getSetCookie()
          .some((c) => c.startsWith(`${OIDC_STATE_COOKIE}=`) && c.includes('Max-Age=0'))
      ).toBe(true);

      // 2. Wrong nonce
      const fNonce = await startFlow();
      idp.setTokenPlan({
        key: rsaKey1,
        claims: {
          iss: idp.issuer,
          sub: 'u1',
          aud: 'panoptes-demo-client',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: 'not-the-issued-nonce',
          email: 'bob@northwind.example',
          email_verified: true,
        },
      });
      const resNonce = await fetch(
        `${origin}/auth/oidc/callback?code=c2&state=${encodeURIComponent(fNonce.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${fNonce.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(resNonce.status).toBe(401);

      // 3. Tampered signature
      const fTamper = await startFlow();
      idp.setTokenPlan({
        key: rsaKey1,
        tamperSignature: true,
        claims: {
          iss: idp.issuer,
          sub: 'u1',
          aud: 'panoptes-demo-client',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: fTamper.nonce,
          email: 'bob@northwind.example',
          email_verified: true,
        },
      });
      const resTamper = await fetch(
        `${origin}/auth/oidc/callback?code=c3&state=${encodeURIComponent(fTamper.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${fTamper.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(resTamper.status).toBe(401);

      // 4. Expired ID token
      const fExpired = await startFlow();
      idp.setTokenPlan({
        key: rsaKey1,
        claims: {
          iss: idp.issuer,
          sub: 'u1',
          aud: 'panoptes-demo-client',
          iat: nowSec - 600,
          exp: nowSec - 1,
          nonce: fExpired.nonce,
          email: 'bob@northwind.example',
          email_verified: true,
        },
      });
      const resExpired = await fetch(
        `${origin}/auth/oidc/callback?code=c4&state=${encodeURIComponent(fExpired.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${fExpired.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(resExpired.status).toBe(401);

      // 5. email_verified: false
      const fUnverified = await startFlow();
      idp.setTokenPlan({
        key: rsaKey1,
        claims: {
          iss: idp.issuer,
          sub: 'u1',
          aud: 'panoptes-demo-client',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: fUnverified.nonce,
          email: 'bob@northwind.example',
          email_verified: false,
        },
      });
      const resUnverified = await fetch(
        `${origin}/auth/oidc/callback?code=c5&state=${encodeURIComponent(fUnverified.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${fUnverified.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(resUnverified.status).toBe(401);

      // 6. Disallowed domain
      const fDomain = await startFlow();
      idp.setTokenPlan({
        key: rsaKey1,
        claims: {
          iss: idp.issuer,
          sub: 'u-outsider',
          aud: 'panoptes-demo-client',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: fDomain.nonce,
          email: 'eve@outsider.example',
          email_verified: true,
        },
      });
      const resDomain = await fetch(
        `${origin}/auth/oidc/callback?code=c6&state=${encodeURIComponent(fDomain.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${fDomain.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(resDomain.status).toBe(403);
      const outsiders =
        await db`select id from accounts where email = 'eve@outsider.example'::citext`;
      expect(outsiders).toHaveLength(0);

      // 7. Suspended/disabled existing account is refused with 403
      await db`insert into accounts(email, display_name, role, disabled_at)
        values ('suspended@northwind.example', 'Suspended User', 'member', ${clock.now})`;
      const fDisabled = await startFlow();
      idp.setTokenPlan({
        key: rsaKey1,
        claims: {
          iss: idp.issuer,
          sub: 'u-suspended',
          aud: 'panoptes-demo-client',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: fDisabled.nonce,
          email: 'suspended@northwind.example',
          email_verified: true,
        },
      });
      const resDisabled = await fetch(
        `${origin}/auth/oidc/callback?code=c7&state=${encodeURIComponent(fDisabled.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${fDisabled.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(resDisabled.status).toBe(403);

      // 8. Mismatched azp on single-element aud must be rejected per OIDC Core 3.1.3.7
      const fAzp = await startFlow();
      idp.setTokenPlan({
        key: rsaKey1,
        claims: {
          iss: idp.issuer,
          sub: 'u-azp',
          aud: 'panoptes-demo-client',
          azp: 'another-client-id',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: fAzp.nonce,
          email: 'bob@northwind.example',
          email_verified: true,
        },
      });
      const resAzp = await fetch(
        `${origin}/auth/oidc/callback?code=c8&state=${encodeURIComponent(fAzp.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${fAzp.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(resAzp.status).toBe(401);

      // Verify audit log recorded fixed reason codes with zero token/claim leakage
      const auditRows = await db<{ args: Record<string, unknown> }[]>`
        select args from audit_log where capability = 'auth.failed' order by id asc`;
      const reasons = auditRows.map((r) => r.args.reason);
      expect(reasons).toEqual([
        'state_mismatch',
        'claim_nonce',
        'signature',
        'claim_exp',
        'email_unverified',
        'not_allowed',
        'account_disabled',
        'claim_azp',
      ]);
    });
  });
});
