import {
  createHash,
  generateKeyPairSync,
  type KeyObject,
  randomBytes,
  sign as cryptoSign,
} from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { mintToken } from '@panoptes/capabilities';
import { withRuntimeTestDb } from '@panoptes/db';
import { MODEL_KEY_ENCRYPTION_KEY_ENV } from '@panoptes/models';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { createApp } from './app.js';
import type { CloudflareAccess } from './cloudflare-access.js';
import {
  isPrivateOidcIp,
  OIDC_STATE_COOKIE,
  OIDC_TRUST_MODES,
  readOidcConfig,
  readOidcSecretFile,
  testOidcDiscovery,
  type OidcConfigOptions,
} from './oidc.js';
import { readConfig, startServer } from './server.js';
import { cookieName } from './session.js';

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

async function startMockOidcIdp(initialKeys: TestKey[], advertisedIssuerOverride?: string) {
  let activeKeys = [...initialKeys];
  let tokenPlan: MockTokenPlan = {};
  let expectedClientId = 'panoptes-demo-client';
  let expectedClientSecret: string | null = 'oidc-secret-northwind-0001';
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

  let localOrigin = '';
  let issuer = '';
  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    void (async () => {
      const url = new URL(req.url ?? '/', localOrigin);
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
        const secretOk =
          expectedClientSecret === null
            ? form.get('client_secret') === null
            : form.get('client_secret') === expectedClientSecret;
        if (
          form.get('grant_type') !== 'authorization_code' ||
          form.get('client_id') !== expectedClientId ||
          !secretOk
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
  localOrigin = `http://127.0.0.1:${address.port}`;
  issuer = advertisedIssuerOverride ?? localOrigin;

  return {
    issuer,
    localOrigin,
    setKeys(next: TestKey[]) {
      activeKeys = [...next];
    },
    setTokenPlan(next: MockTokenPlan) {
      tokenPlan = next;
    },
    setExpectedClient(id: string, secret: string | null) {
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

  it('validates PANOPTES_OIDC_TRUST_MODE and PANOPTES_OIDC_ALLOWED_GROUPS fail-closed rules', () => {
    expect(OIDC_TRUST_MODES).toEqual(['allowlist', 'existing_accounts', 'idp_groups', 'issuer']);

    expect(() =>
      readOidcConfig(
        {
          PANOPTES_OIDC_ISSUER: 'https://id.northwind.example',
          PANOPTES_OIDC_CLIENT_ID: 'panoptes-demo-client',
          PANOPTES_OIDC_CLIENT_SECRET_FILE: secretFile,
          PANOPTES_OIDC_TRUST_MODE: 'wildcard',
        },
        'https://desk.northwind.example'
      )
    ).toThrow(/PANOPTES_OIDC_TRUST_MODE/);

    expect(() =>
      readOidcConfig(
        {
          PANOPTES_OIDC_ISSUER: 'https://id.northwind.example',
          PANOPTES_OIDC_CLIENT_ID: 'panoptes-demo-client',
          PANOPTES_OIDC_CLIENT_SECRET_FILE: secretFile,
          PANOPTES_OIDC_TRUST_MODE: 'idp_groups',
        },
        'https://desk.northwind.example'
      )
    ).toThrow(/PANOPTES_OIDC_ALLOWED_GROUPS/);

    expect(() =>
      readOidcConfig(
        {
          PANOPTES_OIDC_ISSUER: 'https://id.northwind.example',
          PANOPTES_OIDC_CLIENT_ID: 'panoptes-demo-client',
          PANOPTES_OIDC_CLIENT_SECRET_FILE: secretFile,
          PANOPTES_OIDC_TRUST_MODE: 'idp_groups',
          PANOPTES_OIDC_ALLOWED_GROUPS: 'a'.repeat(129),
        },
        'https://desk.northwind.example'
      )
    ).toThrow(/invalid group name/);

    const existingMode = readOidcConfig(
      {
        PANOPTES_OIDC_ISSUER: 'https://id.northwind.example',
        PANOPTES_OIDC_CLIENT_ID: 'panoptes-demo-client',
        PANOPTES_OIDC_CLIENT_SECRET_FILE: secretFile,
        PANOPTES_OIDC_TRUST_MODE: 'existing_accounts',
      },
      'https://desk.northwind.example'
    );
    expect(existingMode?.summary?.trustMode).toBe('existing_accounts');
    expect(existingMode?.summary?.allowedDomains).toEqual([]);

    const groupsMode = readOidcConfig(
      {
        PANOPTES_OIDC_ISSUER: 'https://id.northwind.example',
        PANOPTES_OIDC_CLIENT_ID: 'panoptes-demo-client',
        PANOPTES_OIDC_CLIENT_SECRET_FILE: secretFile,
        PANOPTES_OIDC_TRUST_MODE: 'idp_groups',
        PANOPTES_OIDC_ALLOWED_GROUPS: 'panoptes-users',
      },
      'https://desk.northwind.example'
    );
    expect(groupsMode?.summary?.trustMode).toBe('idp_groups');
    expect(groupsMode?.summary?.allowedGroups).toEqual(['panoptes-users']);

    const issuerMode = readOidcConfig(
      {
        PANOPTES_OIDC_ISSUER: 'https://id.northwind.example',
        PANOPTES_OIDC_CLIENT_ID: 'panoptes-demo-client',
        PANOPTES_OIDC_CLIENT_SECRET_FILE: secretFile,
        PANOPTES_OIDC_TRUST_MODE: 'issuer',
      },
      'https://desk.northwind.example'
    );
    expect(issuerMode?.summary?.trustMode).toBe('issuer');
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

type TestDb = Parameters<Parameters<typeof withRuntimeTestDb>[0]>[0];

/** An API token, an unused sign-in link and a paired runner for an existing account. */
async function seedAdminCredentials(db: TestDb, email: string, now: Date) {
  const [account] = await db<{ id: string }[]>`
    select id from accounts where email = ${email}::citext`;
  if (!account) throw new Error('Sign this account in first.');
  const expires = new Date(now.getTime() + 3_600_000);
  const service = mintToken();
  const [grant] = await db<{ id: string }[]>`
    insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
    values (${account.id}, 'Nightly export', ${service.hash}, ${service.prefix},
            array['read','triage','run'], ${expires}) returning id`;
  await db`insert into signin_links (account_id, token_hash, expires_at)
    values (${account.id}, ${createHash('sha256').update(randomBytes(16)).digest('hex')}, ${expires})`;
  await db`insert into investigator_preferences (account_id, enabled, paired_id)
    values (${account.id}, true, ${grant!.id})`;
  return { id: account.id, token: service.token };
}

async function credentialState(db: TestDb, id: string) {
  const [state] = await db`select a.role,
      (select count(*)::int from api_tokens t
        where t.owner_account_id = a.id and t.revoked_at is null) as live_tokens,
      (select count(*)::int from signin_links l
        where l.account_id = a.id and l.used_at is null) as live_links,
      exists (select 1 from investigator_preferences p
        where p.account_id = a.id and p.enabled and p.paired_id is not null) as paired
    from accounts a where a.id = ${id}`;
  return state;
}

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
      // Both hold the credentials an administrator can create, and only Morgan loses hers.
      const morgan = await seedAdminCredentials(db, 'sec-lead@northwind.example', clock.now);
      const alice = await seedAdminCredentials(db, 'alice@northwind.example', clock.now);
      const useToken = (token: string) =>
        fetch(`${origin}/api/v1/capabilities`, { headers: { authorization: `Bearer ${token}` } });
      expect((await useToken(morgan.token)).status).toBe(200);

      // A sign-in without any groups claim still syncs the role, but is not proof that the
      // identity provider removed the group, so it must not end credentials for good.
      const flowNoClaim = await startFlow();
      idp.setTokenPlan({
        key: rsaKey2,
        claims: {
          iss: idp.issuer,
          sub: 'oidc-admin-1',
          aud: 'panoptes-demo-client',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: flowNoClaim.nonce,
          email: 'sec-lead@northwind.example',
          email_verified: true,
        },
      });
      const cbNoClaim = await fetch(
        `${origin}/auth/oidc/callback?code=auth-code-4b&state=${encodeURIComponent(flowNoClaim.state)}`,
        {
          headers: { cookie: `${OIDC_STATE_COOKIE}=${flowNoClaim.stateCookie}` },
          redirect: 'manual',
        }
      );
      expect(cbNoClaim.status).toBe(302);
      expect(await credentialState(db, morgan.id)).toEqual({
        role: 'member',
        live_tokens: 1,
        live_links: 1,
        paired: true,
      });
      await db`update accounts set role='admin' where id=${morgan.id}`;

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
      expect(await credentialState(db, morgan.id)).toEqual({
        role: 'member',
        live_tokens: 0,
        live_links: 0,
        paired: false,
      });
      expect((await useToken(morgan.token)).status).toBe(401);
      const session5 = extractCookie(cb5.headers.getSetCookie(), 'panoptes_session');
      const sessionRes5 = await fetch(`${origin}/api/v1/session`, {
        headers: { cookie: `panoptes_session=${session5}` },
      });
      expect(await sessionRes5.json()).toMatchObject({ account: { role: 'member' } });
      const demotions = await db<{ revoked: number; reason: string | null }[]>`
        select (args->>'tokens_revoked')::int as revoked, args->>'reason' as reason
        from audit_log where capability = 'people.update' and outcome = 'ok'
          and args->>'to_role' = 'member' order by id asc`;
      expect([...demotions]).toEqual([
        { revoked: 0, reason: 'no_groups_claim' },
        { revoked: 1, reason: null },
      ]);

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
      expect(await credentialState(db, alice.id)).toEqual({
        role: 'admin',
        live_tokens: 1,
        live_links: 1,
        paired: true,
      });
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

  it('gives a browser a way back after a refused sign-in, and keeps JSON for other clients', async () => {
    idp.setKeys([rsaKey1]);
    const browser = 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8';
    const page = async (response: Response, status: number, links: string[]) => {
      expect(response.status).toBe(status);
      expect(response.headers.get('content-type')).toMatch(/^text\/html/);
      expect(response.headers.get('cache-control')).toBe('no-store');
      expect(response.headers.get('content-security-policy')).toContain("default-src 'none'");
      const html = await response.text();
      expect([...html.matchAll(/href="([^"]*)"/g)].map((match) => match[1])).toEqual(links);
      expect(html).not.toMatch(
        /<script|state_mismatch|oidc_error|not_allowed|outsider|cloudflare/i
      );
      return html;
    };
    const both = ['/auth/oidc/start', '/signin'];

    await withOidcServer({}, {}, async ({ origin, clock, db, startFlow }) => {
      const callback = (query: string, cookie: string, accept = browser) =>
        fetch(`${origin}/auth/oidc/callback?${query}`, {
          headers: { accept, cookie: `${OIDC_STATE_COOKIE}=${cookie}` },
          redirect: 'manual',
        });

      const expired = await startFlow();
      const refused = await callback('code=c1&state=wrong-state-value', expired.stateCookie);
      expect(
        refused.headers
          .getSetCookie()
          .some((c) => c.startsWith(`${OIDC_STATE_COOKIE}=`) && c.includes('Max-Age=0'))
      ).toBe(true);
      expect(await page(refused, 401, both)).toContain('expired');
      const cancelled = await callback('error=access_denied', expired.stateCookie);
      expect(await page(cancelled, 401, both)).toContain('cancelled');

      const machine = await callback(
        'code=c1&state=wrong',
        expired.stateCookie,
        'application/json'
      );
      expect(machine.status).toBe(401);
      expect(await machine.json()).toEqual({
        error: { code: 'unauthenticated', message: 'Sign in to continue.' },
      });

      const outsider = await startFlow();
      const nowSec = Math.floor(clock.now.getTime() / 1000);
      idp.setTokenPlan({
        key: rsaKey1,
        claims: {
          iss: idp.issuer,
          sub: 'u-outsider',
          aud: 'panoptes-demo-client',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: outsider.nonce,
          email: 'eve@outsider.example',
          email_verified: true,
        },
      });
      const denied = await callback(
        `code=c2&state=${encodeURIComponent(outsider.state)}`,
        outsider.stateCookie
      );
      expect(await page(denied, 403, both)).toContain('Ask an administrator');

      for (let i = 4; i < 10; i++) await callback('code=c3&state=wrong', expired.stateCookie);
      clock.now = new Date(clock.now.getTime() + 20_000);
      for (const path of ['/auth/oidc/callback', '/auth/oidc/start']) {
        const limited = await fetch(origin + path, {
          headers: { accept: browser },
          redirect: 'manual',
        });
        expect(limited.headers.get('retry-after')).toBe('40');
        expect(await page(limited, 429, ['/signin'])).toContain('Wait a minute');
      }
      const reasons = await db<{ reason: string }[]>`
        select args->>'reason' as reason from audit_log where capability = 'auth.failed' order by id`;
      expect(reasons.slice(0, 4).map((row) => row.reason)).toEqual([
        'state_mismatch',
        'oidc_error',
        'state_mismatch',
        'not_allowed',
      ]);
    });

    const outage = { fetcher: () => Promise.reject(new Error('offline')) };
    await withOidcServer({}, outage, async ({ origin }) => {
      const start = await fetch(origin + '/auth/oidc/start', {
        headers: { accept: browser },
        redirect: 'manual',
      });
      expect(await page(start, 503, both)).toContain('check the single sign-on settings');
    });
    const disabled = Object.fromEntries(
      [
        'ISSUER',
        'CLIENT_ID',
        'CLIENT_SECRET_FILE',
        'LABEL',
        'ALLOWED_DOMAINS',
        'ALLOWED_EMAILS',
        'ADMIN_GROUPS',
      ].map((name) => ['PANOPTES_OIDC_' + name, undefined])
    );
    await withOidcServer(disabled, {}, async ({ origin }) => {
      const start = await fetch(origin + '/auth/oidc/start', {
        headers: { accept: browser },
        redirect: 'manual',
      });
      expect(await page(start, 404, ['/signin'])).toContain('not enabled');
    });
  });

  it('enforces existing_accounts trust mode: allows active Panoptes users of any domain, preserves role, and rejects disabled or unknown users without auto-provisioning', async () => {
    idp.setKeys([rsaKey1]);
    await withOidcServer(
      {
        PANOPTES_OIDC_TRUST_MODE: 'existing_accounts',
        PANOPTES_OIDC_ALLOWED_DOMAINS: undefined,
        PANOPTES_OIDC_ALLOWED_EMAILS: undefined,
        PANOPTES_OIDC_ADMIN_GROUPS: undefined,
      },
      {},
      async ({ origin, clock, db, startFlow }) => {
        const nowSec = Math.floor(clock.now.getTime() / 1000);
        await db`insert into accounts(email, display_name, role)
          values ('owner@personal-mail.example', 'Desk Admin', 'admin')`;
        await db`insert into accounts(email, display_name, role)
          values ('analyst@homelab.example', 'Homelab Analyst', 'member')`;
        await db`insert into accounts(email, display_name, role, disabled_at)
          values ('suspended@personal-mail.example', 'Suspended User', 'member', ${clock.now})`;

        // 1. Existing active admin with non-corporate email signs in keeping admin role.
        const fAdmin = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'existing-admin-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fAdmin.nonce,
            email: 'owner@personal-mail.example',
            email_verified: true,
            name: 'Desk Admin',
          },
        });
        const cbAdmin = await fetch(
          `${origin}/auth/oidc/callback?code=ex-1&state=${encodeURIComponent(fAdmin.state)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${fAdmin.stateCookie}` },
            redirect: 'manual',
          }
        );
        expect(cbAdmin.status).toBe(302);
        const adminSession = extractCookie(cbAdmin.headers.getSetCookie(), 'panoptes_session');
        expect(adminSession).toBeTruthy();
        const adminCheck = await fetch(`${origin}/api/v1/session`, {
          headers: { cookie: `panoptes_session=${adminSession}` },
        });
        expect(await adminCheck.json()).toMatchObject({
          account: { email: 'owner@personal-mail.example', role: 'admin' },
        });

        // 2. Existing active member preserves member role.
        const fMember = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'existing-member-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fMember.nonce,
            email: 'analyst@homelab.example',
            email_verified: true,
          },
        });
        const cbMember = await fetch(
          `${origin}/auth/oidc/callback?code=ex-2&state=${encodeURIComponent(fMember.state)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${fMember.stateCookie}` },
            redirect: 'manual',
          }
        );
        expect(cbMember.status).toBe(302);
        const memberSession = extractCookie(cbMember.headers.getSetCookie(), 'panoptes_session');
        const memberCheck = await fetch(`${origin}/api/v1/session`, {
          headers: { cookie: `panoptes_session=${memberSession}` },
        });
        expect(await memberCheck.json()).toMatchObject({
          account: { email: 'analyst@homelab.example', role: 'member' },
        });

        // 3. Disabled existing account is refused with 403.
        const fDisabled = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'existing-disabled-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fDisabled.nonce,
            email: 'suspended@personal-mail.example',
            email_verified: true,
          },
        });
        const cbDisabled = await fetch(
          `${origin}/auth/oidc/callback?code=ex-3&state=${encodeURIComponent(fDisabled.state)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${fDisabled.stateCookie}` },
            redirect: 'manual',
          }
        );
        expect(cbDisabled.status).toBe(403);

        // 4. Unknown verified email is strictly refused (403) WITHOUT creating a row in accounts!
        const fUnknown = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'existing-unknown-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fUnknown.nonce,
            email: 'stranger@personal-mail.example',
            email_verified: true,
            name: 'Unknown Visitor',
          },
        });
        const cbUnknown = await fetch(
          `${origin}/auth/oidc/callback?code=ex-4&state=${encodeURIComponent(fUnknown.state)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${fUnknown.stateCookie}` },
            redirect: 'manual',
          }
        );
        expect(cbUnknown.status).toBe(403);
        expect(
          await db`select id from accounts where email = 'stranger@personal-mail.example'::citext`
        ).toHaveLength(0);

        // 5. email_verified: false is still strictly rejected (401) even for an existing account!
        const fUnverified = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'existing-admin-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fUnverified.nonce,
            email: 'owner@personal-mail.example',
            email_verified: false,
          },
        });
        const cbUnverified = await fetch(
          `${origin}/auth/oidc/callback?code=ex-5&state=${encodeURIComponent(fUnverified.state)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${fUnverified.stateCookie}` },
            redirect: 'manual',
          }
        );
        expect(cbUnverified.status).toBe(401);
      }
    );

    // Optional allowlist layering on top of existing_accounts restricts domains when configured.
    await withOidcServer(
      {
        PANOPTES_OIDC_TRUST_MODE: 'existing_accounts',
        PANOPTES_OIDC_ALLOWED_DOMAINS: 'homelab.example',
        PANOPTES_OIDC_ALLOWED_EMAILS: undefined,
        PANOPTES_OIDC_ADMIN_GROUPS: undefined,
      },
      {},
      async ({ origin, clock, db, startFlow }) => {
        const nowSec = Math.floor(clock.now.getTime() / 1000);
        await db`insert into accounts(email, display_name, role)
          values ('owner@personal-mail.example', 'Blocked Domain', 'admin'),
                 ('analyst@homelab.example', 'Allowed Domain', 'member')`;

        const fBlocked = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'layer-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fBlocked.nonce,
            email: 'owner@personal-mail.example',
            email_verified: true,
          },
        });
        expect(
          (
            await fetch(
              `${origin}/auth/oidc/callback?code=ly-1&state=${encodeURIComponent(fBlocked.state)}`,
              {
                headers: { cookie: `${OIDC_STATE_COOKIE}=${fBlocked.stateCookie}` },
                redirect: 'manual',
              }
            )
          ).status
        ).toBe(403);

        const fOk = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'layer-2',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fOk.nonce,
            email: 'analyst@homelab.example',
            email_verified: true,
          },
        });
        expect(
          (
            await fetch(
              `${origin}/auth/oidc/callback?code=ly-2&state=${encodeURIComponent(fOk.state)}`,
              {
                headers: { cookie: `${OIDC_STATE_COOKIE}=${fOk.stateCookie}` },
                redirect: 'manual',
              }
            )
          ).status
        ).toBe(302);
      }
    );
  });

  it('enforces idp_groups trust mode: auto-provisions allowedGroups as member and adminGroups as admin across any domain, rejecting non-members', async () => {
    idp.setKeys([rsaKey1]);
    await withOidcServer(
      {
        PANOPTES_OIDC_TRUST_MODE: 'idp_groups',
        PANOPTES_OIDC_ALLOWED_DOMAINS: undefined,
        PANOPTES_OIDC_ALLOWED_EMAILS: undefined,
        PANOPTES_OIDC_ALLOWED_GROUPS: 'panoptes-users',
        PANOPTES_OIDC_ADMIN_GROUPS: 'panoptes-admins',
        PANOPTES_OIDC_SCOPES: 'openid email profile groups',
      },
      {},
      async ({ origin, clock, db, startFlow }) => {
        const nowSec = Math.floor(clock.now.getTime() / 1000);

        // 1. User in allowedGroups auto-provisions as member regardless of email domain.
        const fMember = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'grp-member-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fMember.nonce,
            email: 'dev@personal-mail.example',
            email_verified: true,
            name: 'Pat Member',
            groups: ['developers', 'panoptes-users'],
          },
        });
        const cbMember = await fetch(
          `${origin}/auth/oidc/callback?code=gp-1&state=${encodeURIComponent(fMember.state)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${fMember.stateCookie}` },
            redirect: 'manual',
          }
        );
        expect(cbMember.status).toBe(302);
        const memberSess = extractCookie(cbMember.headers.getSetCookie(), 'panoptes_session');
        expect(
          await (
            await fetch(`${origin}/api/v1/session`, {
              headers: { cookie: `panoptes_session=${memberSess}` },
            })
          ).json()
        ).toMatchObject({
          account: { email: 'dev@personal-mail.example', role: 'member' },
        });

        // 2. User in adminGroups auto-provisions as admin regardless of email domain.
        const fAdmin = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'grp-admin-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fAdmin.nonce,
            email: 'lead@personal-mail.example',
            email_verified: true,
            name: 'Casey Admin',
            groups: ['panoptes-admins'],
          },
        });
        const cbAdmin = await fetch(
          `${origin}/auth/oidc/callback?code=gp-2&state=${encodeURIComponent(fAdmin.state)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${fAdmin.stateCookie}` },
            redirect: 'manual',
          }
        );
        expect(cbAdmin.status).toBe(302);
        const adminSess = extractCookie(cbAdmin.headers.getSetCookie(), 'panoptes_session');
        expect(
          await (
            await fetch(`${origin}/api/v1/session`, {
              headers: { cookie: `panoptes_session=${adminSess}` },
            })
          ).json()
        ).toMatchObject({
          account: { email: 'lead@personal-mail.example', role: 'admin' },
        });

        // 3. User with neither group is rejected (403) without auto-provisioning.
        const fDenied = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'grp-outsider-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fDenied.nonce,
            email: 'outsider@personal-mail.example',
            email_verified: true,
            groups: ['marketing'],
          },
        });
        const cbDenied = await fetch(
          `${origin}/auth/oidc/callback?code=gp-3&state=${encodeURIComponent(fDenied.state)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${fDenied.stateCookie}` },
            redirect: 'manual',
          }
        );
        expect(cbDenied.status).toBe(403);
        expect(
          await db`select id from accounts where email = 'outsider@personal-mail.example'::citext`
        ).toHaveLength(0);

        // 4. email_verified: false is rejected (401) even with admin group.
        const fUnverified = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'grp-unverified-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fUnverified.nonce,
            email: 'unverified@personal-mail.example',
            email_verified: false,
            groups: ['panoptes-admins'],
          },
        });
        expect(
          (
            await fetch(
              `${origin}/auth/oidc/callback?code=gp-4&state=${encodeURIComponent(fUnverified.state)}`,
              {
                headers: { cookie: `${OIDC_STATE_COOKIE}=${fUnverified.stateCookie}` },
                redirect: 'manual',
              }
            )
          ).status
        ).toBe(401);

        // 5. An administrator who has left every listed group is refused before the role sync, so
        // the role and credentials stay until someone changes them in Team access. The operator
        // guide says so. A second administrator rules out the last-administrator rule.
        await db`insert into accounts (email, role, display_name)
          values ('second@personal-mail.example', 'admin', 'Second Admin')`;
        const lead = await seedAdminCredentials(db, 'lead@personal-mail.example', clock.now);
        const fRemoved = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'grp-admin-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fRemoved.nonce,
            email: 'lead@personal-mail.example',
            email_verified: true,
            groups: ['engineering'],
          },
        });
        const cbRemoved = await fetch(
          `${origin}/auth/oidc/callback?code=gp-5&state=${encodeURIComponent(fRemoved.state)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${fRemoved.stateCookie}` },
            redirect: 'manual',
          }
        );
        expect(cbRemoved.status).toBe(403);
        expect(await credentialState(db, lead.id)).toEqual({
          role: 'admin',
          live_tokens: 1,
          live_links: 1,
          paired: true,
        });
      }
    );
  });

  it('enforces issuer trust mode: auto-provisions any email_verified user from issuer and still strictly rejects email_verified=false', async () => {
    idp.setKeys([rsaKey1]);
    await withOidcServer(
      {
        PANOPTES_OIDC_TRUST_MODE: 'issuer',
        PANOPTES_OIDC_ALLOWED_DOMAINS: undefined,
        PANOPTES_OIDC_ALLOWED_EMAILS: undefined,
        PANOPTES_OIDC_ALLOWED_GROUPS: undefined,
        PANOPTES_OIDC_ADMIN_GROUPS: 'panoptes-admins',
      },
      {},
      async ({ origin, clock, db, startFlow }) => {
        const nowSec = Math.floor(clock.now.getTime() / 1000);

        // 1. Any verified user from configured issuer auto-provisions as member.
        const fMember = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'iss-user-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fMember.nonce,
            email: 'anyone@personal-mail.example',
            email_verified: true,
            name: 'Riley Operator',
          },
        });
        const cbMember = await fetch(
          `${origin}/auth/oidc/callback?code=is-1&state=${encodeURIComponent(fMember.state)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${fMember.stateCookie}` },
            redirect: 'manual',
          }
        );
        expect(cbMember.status).toBe(302);
        const sess = extractCookie(cbMember.headers.getSetCookie(), 'panoptes_session');
        expect(
          await (
            await fetch(`${origin}/api/v1/session`, {
              headers: { cookie: `panoptes_session=${sess}` },
            })
          ).json()
        ).toMatchObject({
          account: { email: 'anyone@personal-mail.example', role: 'member' },
        });

        // 2. Admin group elevates to admin in issuer mode.
        const fAdmin = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'iss-admin-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fAdmin.nonce,
            email: 'chief@homelab.example',
            email_verified: true,
            groups: ['panoptes-admins'],
          },
        });
        const cbAdmin = await fetch(
          `${origin}/auth/oidc/callback?code=is-2&state=${encodeURIComponent(fAdmin.state)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${fAdmin.stateCookie}` },
            redirect: 'manual',
          }
        );
        expect(cbAdmin.status).toBe(302);
        const [chiefRow] = await db<{ role: string }[]>`
          select role from accounts where email = 'chief@homelab.example'::citext`;
        expect(chiefRow?.role).toBe('admin');

        // 3. email_verified: false is STILL strictly rejected (401) in issuer mode!
        const fUnverified = await startFlow();
        idp.setTokenPlan({
          key: rsaKey1,
          claims: {
            iss: idp.issuer,
            sub: 'iss-unverified-1',
            aud: 'panoptes-demo-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: fUnverified.nonce,
            email: 'unverified@personal-mail.example',
            email_verified: false,
          },
        });
        const cbUnverified = await fetch(
          `${origin}/auth/oidc/callback?code=is-3&state=${encodeURIComponent(fUnverified.state)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${fUnverified.stateCookie}` },
            redirect: 'manual',
          }
        );
        expect(cbUnverified.status).toBe(401);
        expect(
          await db`select id from accounts where email = 'unverified@personal-mail.example'::citext`
        ).toHaveLength(0);
      }
    );
  });
});

describe('Live database-backed OIDC SSO, hot-reload, multi-replica, and discovery test', () => {
  const rsaKey = makeKey('live-rsa-1', 'RS256');
  const publicIssuer = 'https://id.northwind.example';
  let tempDir: string;
  let vaultKeyFile: string;
  let envSecretFile: string;
  let liveIdp: Awaited<ReturnType<typeof startMockOidcIdp>>;

  beforeAll(async () => {
    tempDir = mkdtempSync(join(tmpdir(), 'panoptes-oidc-live-'));
    vaultKeyFile = join(tempDir, 'vault.key');
    writeFileSync(vaultKeyFile, randomBytes(32).toString('hex') + '\n', { mode: 0o400 });
    chmodSync(vaultKeyFile, 0o400);

    envSecretFile = join(tempDir, 'env-oidc-secret');
    writeFileSync(envSecretFile, 'env-oidc-secret-value-0001\n', { mode: 0o400 });
    chmodSync(envSecretFile, 0o400);

    liveIdp = await startMockOidcIdp([rsaKey], publicIssuer);
  });

  afterAll(async () => {
    await liveIdp.close();
    rmSync(tempDir, { recursive: true, force: true });
  });

  function makeLiveOidcOptions(): OidcConfigOptions {
    return {
      resolveHost: () => Promise.resolve(['93.184.216.34']),
      fetcher: (input, init) => {
        const raw =
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
        const parsed = new URL(raw);
        if (parsed.origin !== publicIssuer) {
          throw new Error(`Unexpected mock OIDC fetch origin: ${parsed.origin}`);
        }
        return fetch(`${liveIdp.localOrigin}${parsed.pathname}${parsed.search}`, init);
      },
      jwksRefreshCooldownMs: 0,
    };
  }

  async function seedBrowserSession(
    db: Parameters<Parameters<typeof withRuntimeTestDb>[0]>[0],
    role: 'admin' | 'member',
    email: string,
    clock: Date
  ): Promise<{ accountId: string; sessionCookie: string }> {
    const [acct] = await db<{ id: string }[]>`
      insert into accounts (role, email, display_name)
      values (${role}, ${email}, ${role === 'admin' ? 'Admin Operator' : 'Team Member'})
      returning id`;
    const rawToken = randomBytes(32).toString('base64url');
    const tokenHash = createHash('sha256').update(rawToken, 'utf8').digest('hex');
    const expiresAt = new Date(clock.getTime() + 12 * 3600_000);
    await db`
      insert into sessions (account_id, token_hash, created_at, expires_at, last_seen_at)
      values (${acct!.id}, ${tokenHash}, ${clock}, ${expiresAt}, ${clock})`;
    return { accountId: acct!.id, sessionCookie: `${cookieName}=${rawToken}` };
  }

  it('hot-reloads DB-backed OIDC across status, auth/methods, start, callback, public PKCE, and clear with zero restart', async () => {
    await withRuntimeTestDb(async (db) => {
      const clock = new Date('2026-12-20T12:00:00Z');
      const nowSec = Math.floor(clock.getTime() / 1000);
      const { sessionCookie: adminCookie } = await seedBrowserSession(
        db,
        'admin',
        'admin@northwind.example',
        clock
      );
      const { sessionCookie: memberCookie } = await seedBrowserSession(
        db,
        'member',
        'member@northwind.example',
        clock
      );
      const [adminRow] = await db<{ id: string }[]>`
        select id from accounts where email = 'admin@northwind.example'::citext`;
      const minted = mintToken();
      await db`
        insert into api_tokens (name, owner_account_id, prefix, token_hash, scopes, expires_at)
        values ('Admin Token', ${adminRow!.id}, ${minted.prefix}, ${minted.hash},
                array['admin'], ${new Date(clock.getTime() + 86_400_000)})`;

      const server = await startServer({
        db,
        hostname: '127.0.0.1',
        port: 0,
        now: () => clock,
        log: () => undefined,
        env: { [MODEL_KEY_ENCRYPTION_KEY_ENV]: vaultKeyFile },
        oidcOptions: makeLiveOidcOptions(),
      });
      const origin = `http://127.0.0.1:${server.port}`;

      try {
        // 1. Starts disabled with zero PANOPTES_OIDC_* env vars.
        expect(await (await fetch(`${origin}/auth/oidc/status`)).json()).toEqual({
          enabled: false,
          label: 'SSO',
        });
        expect(await (await fetch(`${origin}/api/v1/auth/methods`)).json()).toMatchObject({
          oidc: { enabled: false, label: 'SSO' },
        });
        expect((await fetch(`${origin}/auth/oidc/start`, { redirect: 'manual' })).status).toBe(404);

        // 2. Member is refused 403 on oidc.config_{get,save,clear} and /api/v1/auth/oidc/test.
        const memberHeaders = {
          cookie: memberCookie,
          origin,
          'content-type': 'application/json',
        };
        for (const cap of ['oidc.config_get', 'oidc.config_save', 'oidc.config_clear']) {
          const res = await fetch(`${origin}/api/v1/capabilities/${cap}`, {
            method: 'POST',
            headers: memberHeaders,
            body: JSON.stringify({}),
          });
          expect(res.status, cap).toBe(403);
        }
        expect(
          (
            await fetch(`${origin}/api/v1/auth/oidc/test`, {
              method: 'POST',
              headers: memberHeaders,
              body: JSON.stringify({ issuer: publicIssuer }),
            })
          ).status
        ).toBe(403);

        // Bearer admin token is refused on accountOnly capabilities and browser-session test endpoint.
        expect(
          (
            await fetch(`${origin}/api/v1/capabilities/oidc.config_get`, {
              method: 'POST',
              headers: {
                authorization: `Bearer ${minted.token}`,
                'content-type': 'application/json',
              },
              body: JSON.stringify({}),
            })
          ).status
        ).toBe(403);
        expect(
          (
            await fetch(`${origin}/api/v1/auth/oidc/test`, {
              method: 'POST',
              headers: {
                authorization: `Bearer ${minted.token}`,
                origin,
                'content-type': 'application/json',
              },
              body: JSON.stringify({ issuer: publicIssuer }),
            })
          ).status
        ).toBe(400);

        // Missing Origin header on POST /api/v1/auth/oidc/test fails assertBrowserWrite with 403.
        const adminHeaders = {
          cookie: adminCookie,
          origin,
          'content-type': 'application/json',
        };
        expect(
          (
            await fetch(`${origin}/api/v1/auth/oidc/test`, {
              method: 'POST',
              headers: { cookie: adminCookie, 'content-type': 'application/json' },
              body: JSON.stringify({ issuer: publicIssuer }),
            })
          ).status
        ).toBe(403);

        // 3. Admin tests live discovery against the HTTPS IdP before enabling.
        const testOk = await fetch(`${origin}/api/v1/auth/oidc/test`, {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({ issuer: publicIssuer }),
        });
        expect(testOk.status).toBe(200);
        expect(await testOk.json()).toEqual({
          ok: true,
          issuer: publicIssuer,
          authorization_endpoint: `${publicIssuer}/authorize`,
          token_endpoint: `${publicIssuer}/token`,
          jwks_uri: `${publicIssuer}/jwks`,
        });

        // 4. Admin saves confidential DB OIDC config (enabled: true) -> live hot-reload with ZERO restart!
        const liveSecret = 'live-oidc-client-secret-778899';
        liveIdp.setExpectedClient('panoptes-live-client', liveSecret);
        const saveRes = await fetch(`${origin}/api/v1/capabilities/oidc.config_save`, {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({
            enabled: true,
            issuer: publicIssuer,
            client_id: 'panoptes-live-client',
            client_secret: liveSecret,
            label: 'Northwind Live SSO',
            allowed_domains: ['northwind.example'],
            admin_groups: ['panoptes-admins'],
          }),
        });
        expect(saveRes.status).toBe(200);
        const saveBody = (await saveRes.json()) as {
          result: {
            source: string;
            enabled: boolean;
            has_client_secret: boolean;
            secret_masked: string;
            callback_url: string;
          };
        };
        expect(saveBody.result).toMatchObject({
          source: 'ui',
          enabled: true,
          has_client_secret: true,
          secret_masked: 'live...8899',
          callback_url: `${origin}/auth/oidc/callback`,
        });
        expect(JSON.stringify(saveBody)).not.toContain(liveSecret);

        // Discovery test without explicit issuer falls back to saved DB issuer.
        const testFallback = await fetch(`${origin}/api/v1/auth/oidc/test`, {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({}),
        });
        expect(testFallback.status).toBe(200);
        expect(await testFallback.json()).toMatchObject({ ok: true, issuer: publicIssuer });

        // /auth/oidc/status AND /api/v1/auth/methods IMMEDIATELY reflect the live DB config!
        expect(await (await fetch(`${origin}/auth/oidc/status`)).json()).toEqual({
          enabled: true,
          label: 'Northwind Live SSO',
        });
        expect(await (await fetch(`${origin}/api/v1/auth/methods`)).json()).toMatchObject({
          oidc: { enabled: true, label: 'Northwind Live SSO' },
        });

        // /auth/oidc/start immediately redirects to the IdP and /auth/oidc/callback signs in!
        const startRes = await fetch(`${origin}/auth/oidc/start`, { redirect: 'manual' });
        expect(startRes.status).toBe(302);
        const authUrl = new URL(startRes.headers.get('location')!);
        expect(`${authUrl.origin}${authUrl.pathname}`).toBe(`${publicIssuer}/authorize`);
        liveIdp.recordAuthorize(authUrl);
        const stateCookie = extractCookie(startRes.headers.getSetCookie(), OIDC_STATE_COOKIE)!;
        liveIdp.setTokenPlan({
          key: rsaKey,
          claims: {
            iss: publicIssuer,
            sub: 'live-user-1',
            aud: 'panoptes-live-client',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: authUrl.searchParams.get('nonce'),
            email: 'dana@northwind.example',
            email_verified: true,
            name: 'Dana Lin',
            groups: ['engineering'],
          },
        });
        const cbRes = await fetch(
          `${origin}/auth/oidc/callback?code=live-code-1&state=${encodeURIComponent(authUrl.searchParams.get('state')!)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${stateCookie}` },
            redirect: 'manual',
          }
        );
        expect(cbRes.status).toBe(302);
        expect(cbRes.headers.get('location')).toBe('/');
        expect(extractCookie(cbRes.headers.getSetCookie(), 'panoptes_session')).toBeTruthy();

        // 5. Switch to public PKCE client (clear_client_secret: true) -> token exchange succeeds without client_secret!
        liveIdp.setExpectedClient('panoptes-pkce-public', null);
        const pkceSave = await fetch(`${origin}/api/v1/capabilities/oidc.config_save`, {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({
            enabled: true,
            issuer: publicIssuer,
            client_id: 'panoptes-pkce-public',
            clear_client_secret: true,
            label: 'Public PKCE SSO',
            allowed_domains: ['northwind.example'],
          }),
        });
        expect(pkceSave.status).toBe(200);
        expect(await (await fetch(`${origin}/auth/oidc/status`)).json()).toEqual({
          enabled: true,
          label: 'Public PKCE SSO',
        });

        const pkceStart = await fetch(`${origin}/auth/oidc/start`, { redirect: 'manual' });
        expect(pkceStart.status).toBe(302);
        const pkceUrl = new URL(pkceStart.headers.get('location')!);
        liveIdp.recordAuthorize(pkceUrl);
        const pkceCookie = extractCookie(pkceStart.headers.getSetCookie(), OIDC_STATE_COOKIE)!;
        liveIdp.setTokenPlan({
          key: rsaKey,
          claims: {
            iss: publicIssuer,
            sub: 'pkce-user-1',
            aud: 'panoptes-pkce-public',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: pkceUrl.searchParams.get('nonce'),
            email: 'jordan@northwind.example',
            email_verified: true,
            name: 'Jordan Patel',
          },
        });
        const pkceCb = await fetch(
          `${origin}/auth/oidc/callback?code=pkce-code-1&state=${encodeURIComponent(pkceUrl.searchParams.get('state')!)}`,
          {
            headers: { cookie: `${OIDC_STATE_COOKIE}=${pkceCookie}` },
            redirect: 'manual',
          }
        );
        expect(pkceCb.status).toBe(302);
        expect(pkceCb.headers.get('location')).toBe('/');

        // 6. Live DB hot-reload across trust modes (existing_accounts -> idp_groups -> issuer) with zero restart!
        const switchToExisting = await fetch(`${origin}/api/v1/capabilities/oidc.config_save`, {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({
            enabled: true,
            issuer: publicIssuer,
            client_id: 'panoptes-pkce-public',
            label: 'Existing Mode SSO',
            trust_mode: 'existing_accounts',
            allowed_domains: [],
            allowed_emails: [],
          }),
        });
        expect(switchToExisting.status).toBe(200);
        const exStart = await fetch(`${origin}/auth/oidc/start`, { redirect: 'manual' });
        const exUrl = new URL(exStart.headers.get('location')!);
        liveIdp.recordAuthorize(exUrl);
        const exCookie = extractCookie(exStart.headers.getSetCookie(), OIDC_STATE_COOKIE)!;
        liveIdp.setTokenPlan({
          key: rsaKey,
          claims: {
            iss: publicIssuer,
            sub: 'live-unknown-1',
            aud: 'panoptes-pkce-public',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: exUrl.searchParams.get('nonce'),
            email: 'newcomer@personal-mail.example',
            email_verified: true,
          },
        });
        expect(
          (
            await fetch(
              `${origin}/auth/oidc/callback?code=live-ex-1&state=${encodeURIComponent(exUrl.searchParams.get('state')!)}`,
              {
                headers: { cookie: `${OIDC_STATE_COOKIE}=${exCookie}` },
                redirect: 'manual',
              }
            )
          ).status
        ).toBe(403);

        // Switch live to idp_groups -> newcomer@personal-mail.example with allowed group now signs in!
        const switchToGroups = await fetch(`${origin}/api/v1/capabilities/oidc.config_save`, {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({
            enabled: true,
            issuer: publicIssuer,
            client_id: 'panoptes-pkce-public',
            label: 'Groups Mode SSO',
            trust_mode: 'idp_groups',
            allowed_groups: ['panoptes-users'],
            scopes: 'openid email profile groups',
          }),
        });
        expect(switchToGroups.status).toBe(200);
        const gpStart = await fetch(`${origin}/auth/oidc/start`, { redirect: 'manual' });
        const gpUrl = new URL(gpStart.headers.get('location')!);
        liveIdp.recordAuthorize(gpUrl);
        const gpCookie = extractCookie(gpStart.headers.getSetCookie(), OIDC_STATE_COOKIE)!;
        liveIdp.setTokenPlan({
          key: rsaKey,
          claims: {
            iss: publicIssuer,
            sub: 'live-unknown-1',
            aud: 'panoptes-pkce-public',
            iat: nowSec - 5,
            exp: nowSec + 300,
            nonce: gpUrl.searchParams.get('nonce'),
            email: 'newcomer@personal-mail.example',
            email_verified: true,
            groups: ['panoptes-users'],
          },
        });
        expect(
          (
            await fetch(
              `${origin}/auth/oidc/callback?code=live-gp-1&state=${encodeURIComponent(gpUrl.searchParams.get('state')!)}`,
              {
                headers: { cookie: `${OIDC_STATE_COOKIE}=${gpCookie}` },
                redirect: 'manual',
              }
            )
          ).status
        ).toBe(302);

        // 7. Clearing OIDC config disables it IMMEDIATELY with zero restart.
        const clearRes = await fetch(`${origin}/api/v1/capabilities/oidc.config_clear`, {
          method: 'POST',
          headers: adminHeaders,
          body: JSON.stringify({}),
        });
        expect(clearRes.status).toBe(200);
        expect(await clearRes.json()).toEqual({ result: { cleared: true } });

        expect(await (await fetch(`${origin}/auth/oidc/status`)).json()).toEqual({
          enabled: false,
          label: 'SSO',
        });
        expect(await (await fetch(`${origin}/api/v1/auth/methods`)).json()).toMatchObject({
          oidc: { enabled: false, label: 'SSO' },
        });
        expect((await fetch(`${origin}/auth/oidc/start`, { redirect: 'manual' })).status).toBe(404);
      } finally {
        await server.stop(500);
      }
    });
  });

  it('completes OIDC start on Replica A and callback on Replica B across independent createApp instances sharing Postgres', async () => {
    await withRuntimeTestDb(async (db) => {
      const clock = new Date('2026-12-20T13:00:00Z');
      const nowSec = Math.floor(clock.getTime() / 1000);
      const { sessionCookie: adminCookie } = await seedBrowserSession(
        db,
        'admin',
        'replica-admin@northwind.example',
        clock
      );

      const publicOrigin = 'https://desk.northwind.example';
      const mcp = {
        publicUrl: new URL(publicOrigin),
        allowedOrigins: [] as readonly string[],
        port: () => 443,
      };
      const sharedEnv = {
        PANOPTES_PUBLIC_URL: publicOrigin,
        [MODEL_KEY_ENCRYPTION_KEY_ENV]: vaultKeyFile,
      };

      const replicaA = createApp({
        db,
        mcp,
        now: () => clock,
        log: () => undefined,
        env: sharedEnv,
        oidcOptions: makeLiveOidcOptions(),
      });
      const replicaB = createApp({
        db,
        mcp,
        now: () => clock,
        log: () => undefined,
        env: sharedEnv,
        oidcOptions: makeLiveOidcOptions(),
      });

      const secret = 'multi-replica-oidc-secret-2026';
      liveIdp.setExpectedClient('panoptes-k8s-client', secret);

      // Save configuration on Replica A.
      const saveRes = await replicaA.fetch(
        new Request(`${publicOrigin}/api/v1/capabilities/oidc.config_save`, {
          method: 'POST',
          headers: {
            host: 'desk.northwind.example',
            origin: publicOrigin,
            cookie: adminCookie,
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            enabled: true,
            issuer: publicIssuer,
            client_id: 'panoptes-k8s-client',
            client_secret: secret,
            label: 'Cluster SSO',
            allowed_domains: ['northwind.example'],
          }),
        })
      );
      expect(saveRes.status).toBe(200);

      // Start OIDC login on Replica A.
      const startRes = await replicaA.fetch(
        new Request(`${publicOrigin}/auth/oidc/start`, {
          headers: { host: 'desk.northwind.example' },
        })
      );
      expect(startRes.status).toBe(302);
      const authUrl = new URL(startRes.headers.get('location')!);
      liveIdp.recordAuthorize(authUrl);
      const stateCookie = extractCookie(startRes.headers.getSetCookie(), OIDC_STATE_COOKIE)!;
      expect(stateCookie).toBeTruthy();

      liveIdp.setTokenPlan({
        key: rsaKey,
        claims: {
          iss: publicIssuer,
          sub: 'k8s-user-1',
          aud: 'panoptes-k8s-client',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: authUrl.searchParams.get('nonce'),
          email: 'replica-user@northwind.example',
          email_verified: true,
          name: 'Samira Ortiz',
        },
      });

      // Deliver callback + state cookie from Replica A to Replica B!
      const cbRes = await replicaB.fetch(
        new Request(
          `${publicOrigin}/auth/oidc/callback?code=k8s-code-1&state=${encodeURIComponent(authUrl.searchParams.get('state')!)}`,
          {
            headers: {
              host: 'desk.northwind.example',
              cookie: `${OIDC_STATE_COOKIE}=${stateCookie}`,
            },
          }
        )
      );
      expect(cbRes.status).toBe(302);
      expect(cbRes.headers.get('location')).toBe('/');
      const sessionVal = extractCookie(cbRes.headers.getSetCookie(), 'panoptes_session');
      expect(sessionVal).toBeTruthy();

      // Verify Replica B issued a valid session readable on Replica A.
      const sessionCheck = await replicaA.fetch(
        new Request(`${publicOrigin}/api/v1/session`, {
          headers: {
            host: 'desk.northwind.example',
            cookie: `panoptes_session=${sessionVal}`,
          },
        })
      );
      expect(sessionCheck.status).toBe(200);
      expect(await sessionCheck.json()).toMatchObject({
        account: { email: 'replica-user@northwind.example', display_name: 'Samira Ortiz' },
      });

      // Also verify multi-replica compatibility for public PKCE clients without a host vault key!
      const replicaNoVaultA = createApp({
        db,
        mcp,
        now: () => clock,
        log: () => undefined,
        env: { PANOPTES_PUBLIC_URL: publicOrigin },
        oidcOptions: makeLiveOidcOptions(),
      });
      const replicaNoVaultB = createApp({
        db,
        mcp,
        now: () => clock,
        log: () => undefined,
        env: { PANOPTES_PUBLIC_URL: publicOrigin },
        oidcOptions: makeLiveOidcOptions(),
      });
      liveIdp.setExpectedClient('panoptes-k8s-public', null);
      const pubSave = await replicaNoVaultA.fetch(
        new Request(`${publicOrigin}/api/v1/capabilities/oidc.config_save`, {
          method: 'POST',
          headers: {
            host: 'desk.northwind.example',
            origin: publicOrigin,
            cookie: adminCookie,
            'content-type': 'application/json',
          },
          body: JSON.stringify({
            enabled: true,
            issuer: publicIssuer,
            client_id: 'panoptes-k8s-public',
            clear_client_secret: true,
            label: 'Cluster PKCE',
            allowed_domains: ['northwind.example'],
          }),
        })
      );
      expect(pubSave.status).toBe(200);

      const pubStart = await replicaNoVaultA.fetch(
        new Request(`${publicOrigin}/auth/oidc/start`, {
          headers: { host: 'desk.northwind.example' },
        })
      );
      expect(pubStart.status).toBe(302);
      const pubAuthUrl = new URL(pubStart.headers.get('location')!);
      liveIdp.recordAuthorize(pubAuthUrl);
      const pubStateCookie = extractCookie(pubStart.headers.getSetCookie(), OIDC_STATE_COOKIE)!;
      liveIdp.setTokenPlan({
        key: rsaKey,
        claims: {
          iss: publicIssuer,
          sub: 'k8s-public-user-2',
          aud: 'panoptes-k8s-public',
          iat: nowSec - 5,
          exp: nowSec + 300,
          nonce: pubAuthUrl.searchParams.get('nonce'),
          email: 'pkce-replica@northwind.example',
          email_verified: true,
          name: 'Taylor Brooks',
        },
      });
      const pubCb = await replicaNoVaultB.fetch(
        new Request(
          `${publicOrigin}/auth/oidc/callback?code=k8s-pub-code&state=${encodeURIComponent(pubAuthUrl.searchParams.get('state')!)}`,
          {
            headers: {
              host: 'desk.northwind.example',
              cookie: `${OIDC_STATE_COOKIE}=${pubStateCookie}`,
            },
          }
        )
      );
      expect(pubCb.status).toBe(302);
      expect(pubCb.headers.get('location')).toBe('/');
    });
  });

  it('blocks SSRF targets on POST /api/v1/auth/oidc/test and enforces env precedence, gateway exclusion, and clientsOnly', async () => {
    await withRuntimeTestDb(async (db) => {
      const clock = new Date('2026-12-20T14:00:00Z');
      const { sessionCookie: adminCookie } = await seedBrowserSession(
        db,
        'admin',
        'sec-admin@northwind.example',
        clock
      );

      // 1. SSRF checks on POST /api/v1/auth/oidc/test (no allowInsecureLoopback; real SSRF guard).
      const origin = 'https://desk.northwind.example';
      const mcp = {
        publicUrl: new URL(origin),
        allowedOrigins: [] as readonly string[],
        port: () => 443,
      };
      const ssrfApp = createApp({
        db,
        mcp,
        now: () => clock,
        log: () => undefined,
        env: { PANOPTES_PUBLIC_URL: origin },
        oidcOptions: {
          resolveHost: () => Promise.resolve(['169.254.169.254']),
        },
      });

      const testIssuer = (issuer: string) =>
        ssrfApp.fetch(
          new Request(`${origin}/api/v1/auth/oidc/test`, {
            method: 'POST',
            headers: {
              host: 'desk.northwind.example',
              origin,
              cookie: adminCookie,
              'content-type': 'application/json',
            },
            body: JSON.stringify({ issuer }),
          })
        );
      const badIssuers = [
        'http://id.northwind.example',
        'http://127.0.0.1:8080',
        'https://127.0.0.1',
        'https://[::1]',
        'https://169.254.169.254',
        'https://10.0.0.1',
        'https://172.16.0.5',
        'https://192.168.1.10',
        'https://localhost',
        'https://idp.internal',
        'https://rebind.northwind.example',
      ];
      for (const badIssuer of badIssuers) {
        const res = await testIssuer(badIssuer);
        expect(res.status, badIssuer).toBe(200);
        const payload = (await res.json()) as { ok: boolean; error?: string };
        expect(payload.ok, badIssuer).toBe(false);
        expect(payload.error, badIssuer).toBeTruthy();
      }

      // One address gets 30 tests a minute, and the refusal says how long is left.
      for (let i = badIssuers.length; i < 30; i++)
        expect((await testIssuer('https://localhost')).status).toBe(200);
      const limited = await testIssuer('https://localhost');
      expect([limited.status, limited.headers.get('retry-after')]).toEqual([429, '60']);

      // Direct unit check on testOidcDiscovery rejecting DNS rebinding to RFC1918.
      const rebindRes = await testOidcDiscovery('https://rebind.northwind.example', {
        resolveHost: () => Promise.resolve(['10.20.30.40']),
      });
      expect(rebindRes.ok).toBe(false);
      expect(rebindRes.error).toContain('safety policy');

      // 2. Env OIDC precedence at HTTP layer: source='env', save/clear return 409.
      const envOidcProvider = readOidcConfig(
        {
          PANOPTES_OIDC_ISSUER: publicIssuer,
          PANOPTES_OIDC_CLIENT_ID: 'env-demo-client',
          PANOPTES_OIDC_CLIENT_SECRET_FILE: envSecretFile,
          PANOPTES_OIDC_ALLOWED_DOMAINS: 'northwind.example',
          PANOPTES_OIDC_LABEL: 'Env Managed SSO',
        },
        origin
      );
      const envApp = createApp({
        db,
        mcp,
        now: () => clock,
        log: () => undefined,
        oidc: envOidcProvider,
        env: { PANOPTES_PUBLIC_URL: origin },
      });
      const envGet = await envApp.fetch(
        new Request(`${origin}/api/v1/capabilities/oidc.config_get`, {
          method: 'POST',
          headers: {
            host: 'desk.northwind.example',
            origin,
            cookie: adminCookie,
            'content-type': 'application/json',
          },
          body: JSON.stringify({}),
        })
      );
      expect(envGet.status).toBe(200);
      expect(await envGet.json()).toMatchObject({
        result: {
          source: 'env',
          locked_by_env: true,
          issuer: publicIssuer,
          client_id: 'env-demo-client',
          label: 'Env Managed SSO',
          has_client_secret: true,
          secret_masked: null,
        },
      });
      expect(
        (
          await envApp.fetch(
            new Request(`${origin}/api/v1/capabilities/oidc.config_save`, {
              method: 'POST',
              headers: {
                host: 'desk.northwind.example',
                origin,
                cookie: adminCookie,
                'content-type': 'application/json',
              },
              body: JSON.stringify({
                enabled: true,
                issuer: publicIssuer,
                client_id: 'override',
                allowed_domains: ['northwind.example'],
              }),
            })
          )
        ).status
      ).toBe(409);
      expect(
        (
          await envApp.fetch(
            new Request(`${origin}/api/v1/capabilities/oidc.config_clear`, {
              method: 'POST',
              headers: {
                host: 'desk.northwind.example',
                origin,
                cookie: adminCookie,
                'content-type': 'application/json',
              },
              body: JSON.stringify({}),
            })
          )
        ).status
      ).toBe(409);

      // 3. Gateway mutual exclusion: even with a DB oidc_settings row present, hasGateway disables /auth/oidc/*,
      // blocks /api/v1/auth/oidc/test (403), and blocks oidc.config_save (409).
      await db`
        insert into oidc_settings (singleton, enabled, issuer, client_id, label, allowed_domains, state_cookie_key)
        values (true, true, ${publicIssuer}, 'db-client', 'DB SSO', array['northwind.example'], ${'c'.repeat(64)})`;

      const mockCloudflare: CloudflareAccess = {
        verify: () =>
          Promise.resolve({
            email: 'sec-admin@northwind.example',
            subject: 'cf-sub-1',
            issuedAt: clock,
            expiresAt: new Date(clock.getTime() + 3600_000),
          }),
        decide: () =>
          Promise.resolve({
            identity: {
              email: 'sec-admin@northwind.example',
              subject: 'cf-sub-1',
              issuedAt: clock,
              expiresAt: new Date(clock.getTime() + 3600_000),
            },
          }),
      };
      const gwApp = createApp({
        db,
        mcp,
        now: () => clock,
        log: () => undefined,
        cloudflare: mockCloudflare,
        env: { PANOPTES_PUBLIC_URL: origin },
      });
      // Establish a gateway-bound session for sec-admin.
      const gwExchange = await gwApp.fetch(
        new Request(`${origin}/api/v1/session/access`, {
          method: 'POST',
          headers: {
            host: 'desk.northwind.example',
            origin,
            'content-type': 'application/json',
            'cf-access-jwt-assertion': 'valid-assertion',
          },
          body: JSON.stringify({}),
        })
      );
      expect(gwExchange.status).toBe(200);
      const gwSessionCookie = `${cookieName}=${extractCookie(gwExchange.headers.getSetCookie(), cookieName)!}`;
      const gwHeaders = {
        host: 'desk.northwind.example',
        origin,
        cookie: gwSessionCookie,
        'cf-access-jwt-assertion': 'valid-assertion',
        'content-type': 'application/json',
      };

      const gwStatus = await gwApp.fetch(
        new Request(`${origin}/auth/oidc/status`, {
          headers: { host: 'desk.northwind.example', 'cf-access-jwt-assertion': 'valid-assertion' },
        })
      );
      expect(await gwStatus.json()).toEqual({ enabled: false, label: 'SSO' });
      expect(
        (
          await gwApp.fetch(
            new Request(`${origin}/auth/oidc/start`, {
              headers: {
                host: 'desk.northwind.example',
                'cf-access-jwt-assertion': 'valid-assertion',
              },
            })
          )
        ).status
      ).toBe(404);
      expect(
        (
          await gwApp.fetch(
            new Request(`${origin}/api/v1/auth/oidc/test`, {
              method: 'POST',
              headers: gwHeaders,
              body: JSON.stringify({ issuer: publicIssuer }),
            })
          )
        ).status
      ).toBe(403);
      expect(
        (
          await gwApp.fetch(
            new Request(`${origin}/api/v1/capabilities/oidc.config_save`, {
              method: 'POST',
              headers: gwHeaders,
              body: JSON.stringify({
                enabled: true,
                issuer: publicIssuer,
                client_id: 'blocked',
                allowed_domains: ['northwind.example'],
              }),
            })
          )
        ).status
      ).toBe(409);

      // 4. clientsOnly listener rejects /api/v1/auth/oidc/test with 403.
      const clientsApp = createApp({
        db,
        mcp: {
          publicUrl: new URL('http://127.0.0.1:58081'),
          allowedOrigins: [],
          port: () => 58081,
        },
        clientsOnly: { browserOrigin: origin },
        now: () => clock,
        log: () => undefined,
      });
      expect(
        (
          await clientsApp.fetch(
            new Request('http://127.0.0.1:58081/api/v1/auth/oidc/test', {
              method: 'POST',
              headers: {
                host: '127.0.0.1:58081',
                authorization: 'Bearer fake',
                'content-type': 'application/json',
              },
              body: JSON.stringify({ issuer: publicIssuer }),
            })
          )
        ).status
      ).toBe(403);
    });
  });
});
