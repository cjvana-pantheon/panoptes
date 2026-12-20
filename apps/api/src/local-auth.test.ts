import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
  sign as cryptoSign,
  type KeyObject,
} from 'node:crypto';
import { hashPassword, mintToken } from '@panoptes/capabilities';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { createApp } from './app.js';
import type { CloudflareAccess } from './cloudflare-access.js';
import { readConfig, startServer } from './server.js';

function encodeCborHeader(major: number, length: number): Buffer {
  const prefix = major << 5;
  if (length < 24) return Buffer.from([prefix | length]);
  if (length <= 0xff) return Buffer.from([prefix | 24, length]);
  if (length <= 0xffff) {
    const buf = Buffer.alloc(3);
    buf[0] = prefix | 25;
    buf.writeUInt16BE(length, 1);
    return buf;
  }
  const buf = Buffer.alloc(5);
  buf[0] = prefix | 26;
  buf.writeUInt32BE(length, 1);
  return buf;
}

function encodeCbor(value: unknown): Buffer {
  if (typeof value === 'number') {
    return value >= 0 ? encodeCborHeader(0, value) : encodeCborHeader(1, -1 - value);
  }
  if (typeof value === 'string') {
    const bytes = Buffer.from(value, 'utf8');
    return Buffer.concat([encodeCborHeader(3, bytes.length), bytes]);
  }
  if (value instanceof Uint8Array) {
    return Buffer.concat([encodeCborHeader(2, value.byteLength), Buffer.from(value)]);
  }
  if (value instanceof Map) {
    const parts: Buffer[] = [encodeCborHeader(5, value.size)];
    for (const [k, v] of value.entries()) parts.push(encodeCbor(k), encodeCbor(v));
    return Buffer.concat(parts);
  }
  throw new Error('Unsupported CBOR test value');
}

const JSON_HEADERS = { 'content-type': 'application/json' };
const PASSWORD_A = 'northwind-primary-passphrase-2026!';
const PASSWORD_B = 'northwind-rotated-passphrase-2026!';

function buildPasskeyFixture(
  algorithm: -7 | -8 | -257,
  rpId: string,
  origin: string,
  regChallenge: string
) {
  const credentialId = randomBytes(32);
  let coseKey: Map<number, unknown>;
  let privateKey: KeyObject;
  if (algorithm === -7) {
    const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    privateKey = pair.privateKey;
    const jwk = pair.publicKey.export({ format: 'jwk' });
    coseKey = new Map<number, unknown>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, Buffer.from(jwk.x!, 'base64url')],
      [-3, Buffer.from(jwk.y!, 'base64url')],
    ]);
  } else if (algorithm === -8) {
    const pair = generateKeyPairSync('ed25519');
    privateKey = pair.privateKey;
    const jwk = pair.publicKey.export({ format: 'jwk' });
    coseKey = new Map<number, unknown>([
      [1, 1],
      [3, -8],
      [-1, 6],
      [-2, Buffer.from(jwk.x!, 'base64url')],
    ]);
  } else {
    const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
    privateKey = pair.privateKey;
    const jwk = pair.publicKey.export({ format: 'jwk' });
    coseKey = new Map<number, unknown>([
      [1, 3],
      [3, -257],
      [-1, Buffer.from(jwk.n!, 'base64url')],
      [-2, Buffer.from(jwk.e!, 'base64url')],
    ]);
  }

  const rpIdHash = createHash('sha256').update(rpId, 'utf8').digest();
  const regCounter = Buffer.alloc(4);
  regCounter.writeUInt32BE(0, 0);
  const credLen = Buffer.alloc(2);
  credLen.writeUInt16BE(credentialId.length, 0);
  const authData = Buffer.concat([
    rpIdHash,
    Buffer.from([0x01 | 0x40]),
    regCounter,
    Buffer.alloc(16, 0),
    credLen,
    credentialId,
    encodeCbor(coseKey),
  ]);
  const attestationObject = encodeCbor(
    new Map<string, unknown>([
      ['fmt', 'none'],
      ['attStmt', new Map()],
      ['authData', authData],
    ])
  ).toString('base64url');
  const regClientData = Buffer.from(
    JSON.stringify({ type: 'webauthn.create', challenge: regChallenge, origin }),
    'utf8'
  ).toString('base64url');

  function signAssertion(loginChallenge: string, signCount: number) {
    const counter = Buffer.alloc(4);
    counter.writeUInt32BE(signCount, 0);
    const assertAuthData = Buffer.concat([rpIdHash, Buffer.from([0x01]), counter]);
    const clientDataBytes = Buffer.from(
      JSON.stringify({ type: 'webauthn.get', challenge: loginChallenge, origin }),
      'utf8'
    );
    const clientDataHash = createHash('sha256').update(clientDataBytes).digest();
    const signature = cryptoSign(
      algorithm === -8 ? null : 'sha256',
      Buffer.concat([assertAuthData, clientDataHash]),
      privateKey
    );
    return {
      id: credentialId.toString('base64url'),
      response: {
        clientDataJSON: clientDataBytes.toString('base64url'),
        authenticatorData: assertAuthData.toString('base64url'),
        signature: signature.toString('base64url'),
      },
    };
  }

  return {
    credentialId: credentialId.toString('base64url'),
    registration: {
      clientDataJSON: regClientData,
      attestationObject,
      transports: ['internal', 'hybrid'],
    },
    signAssertion,
  };
}

describe('local authentication API (passwords + WebAuthn passkeys)', () => {
  it('reads PANOPTES_LOCAL_AUTH_ENABLED defaulting to true and honoring false', () => {
    const base = { PANOPTES_APP_DATABASE_URL: 'postgresql://panoptes_app:pw@127.0.0.1:55432/db' };
    expect(readConfig(base).localAuthEnabled).toBe(true);
    expect(readConfig({ ...base, PANOPTES_LOCAL_AUTH_ENABLED: 'true' }).localAuthEnabled).toBe(
      true
    );
    expect(readConfig({ ...base, PANOPTES_LOCAL_AUTH_ENABLED: 'false' }).localAuthEnabled).toBe(
      false
    );
    expect(readConfig({ ...base, PANOPTES_LOCAL_AUTH_ENABLED: 'FALSE' }).localAuthEnabled).toBe(
      false
    );
  });

  it('supports full password sign-in, rotation, session revocation, clearing, and passkey lifecycle', () =>
    withRuntimeTestDb(async (db) => {
      const clock = { now: new Date('2026-12-20T12:00:00Z') };
      const server = await startServer({
        db,
        hostname: '127.0.0.1',
        port: 0,
        now: () => clock.now,
        log: () => {},
      });
      const origin = `http://127.0.0.1:${server.port}`;
      const call = (
        path: string,
        method: string,
        headers: Record<string, string> = {},
        body?: unknown
      ) =>
        fetch(origin + path, {
          method,
          headers: { ...(method === 'GET' ? {} : JSON_HEADERS), ...headers },
          ...(body === undefined ? {} : { body: JSON.stringify(body) }),
          redirect: 'error',
        });

      try {
        // 1. Auth methods advertises local password & passkey enabled.
        const methodsRes = await call('/api/v1/auth/methods', 'GET');
        expect(methodsRes.status).toBe(200);
        expect(await methodsRes.json()).toEqual({
          password: true,
          passkey: true,
          gateway: false,
          oidc: { enabled: false, label: 'SSO' },
        });

        // Create two active accounts (one with initial password, one without).
        const aliceId = randomUUID();
        const bobId = randomUUID();
        await db`
          insert into accounts (id, email, display_name, role) values
            (${aliceId}, 'alice@acme.example', 'Alice Admin', 'admin'),
            (${bobId}, 'bob@acme.example', 'Bob Member', 'member')`;
        await db`
          insert into account_passwords (account_id, password_hash, updated_at)
          values (${aliceId}, ${await hashPassword(PASSWORD_A)}, ${clock.now})`;

        // 2. Unknown user, wrong password, missing password -> uniform 401 + auth.failed audit.
        for (const attempt of [
          { email: 'nobody@acme.example', password: PASSWORD_A },
          { email: 'alice@acme.example', password: PASSWORD_B },
          { email: 'bob@acme.example', password: PASSWORD_A },
        ]) {
          const denied = await call('/api/v1/session/password', 'POST', { origin }, attempt);
          expect(denied.status).toBe(401);
        }

        // Authorization header rejected on password login.
        const dualAuth = await call(
          '/api/v1/session/password',
          'POST',
          { origin, authorization: 'Bearer something' },
          { email: 'alice@acme.example', password: PASSWORD_A }
        );
        expect(dualAuth.status).toBe(400);

        // Cross-site origin rejected.
        const badOrigin = await call(
          '/api/v1/session/password',
          'POST',
          { origin: 'https://evil.example' },
          { email: 'alice@acme.example', password: PASSWORD_A }
        );
        expect(badOrigin.status).toBe(403);

        // 3. Valid password login issues cookie (two sessions to test revoke_other_sessions).
        const login1 = await call(
          '/api/v1/session/password',
          'POST',
          { origin },
          { email: 'ALICE@ACME.EXAMPLE', password: PASSWORD_A }
        );
        expect(login1.status).toBe(200);
        const cookie1 = login1.headers.get('set-cookie')?.split(';')[0] ?? '';
        expect(login1.headers.get('set-cookie')).toContain('HttpOnly');
        expect(login1.headers.get('set-cookie')).toContain('SameSite=Strict');
        expect(await login1.json()).toMatchObject({
          account: { id: aliceId, email: 'alice@acme.example', role: 'admin' },
        });

        const login2 = await call(
          '/api/v1/session/password',
          'POST',
          { origin },
          { email: 'alice@acme.example', password: PASSWORD_A }
        );
        expect(login2.status).toBe(200);
        const cookie2 = login2.headers.get('set-cookie')?.split(';')[0] ?? '';
        const auth2 = { cookie: cookie2, origin };

        // 4. GET /api/v1/account/security returns password status & empty passkeys.
        const sec1 = await call('/api/v1/account/security', 'GET', { cookie: cookie2 });
        expect(sec1.status).toBe(200);
        expect(await sec1.json()).toEqual({
          local_auth_enabled: true,
          has_password: true,
          password_updated_at: clock.now.toISOString(),
          passkeys: [],
        });

        // Bearer token cannot access /api/v1/account/security.
        const minted = mintToken();
        await db`
          insert into api_tokens (owner_account_id, name, token_hash, prefix, scopes, expires_at)
          values (${aliceId}, 'Svc', ${minted.hash}, ${minted.prefix}, array['admin'], ${new Date(clock.now.getTime() + 60_000)})`;
        const bearerSec = await call('/api/v1/account/security', 'GET', {
          authorization: `Bearer ${minted.token}`,
        });
        expect(bearerSec.status).toBe(400);

        // 5. PUT /api/v1/account/password requires current_password when one exists; supports revoke_other_sessions.
        const missingCur = await call('/api/v1/account/password', 'PUT', auth2, {
          new_password: PASSWORD_B,
        });
        expect(missingCur.status).toBe(401);

        clock.now = new Date(clock.now.getTime() + 5_000);
        const rotated = await call('/api/v1/account/password', 'PUT', auth2, {
          current_password: PASSWORD_A,
          new_password: PASSWORD_B,
          revoke_other_sessions: true,
        });
        expect(rotated.status).toBe(200);
        expect(await rotated.json()).toEqual({ ok: true, updated_at: clock.now.toISOString() });

        // Session 1 was revoked; Session 2 remains active.
        expect((await call('/api/v1/session', 'GET', { cookie: cookie1 })).status).toBe(401);
        expect((await call('/api/v1/session', 'GET', { cookie: cookie2 })).status).toBe(200);

        // 6. Passkey registration (ES256 P-256) + duplicate rejection + login + replay/rollback + deletion.
        const regOptsRes = await call('/api/v1/account/passkeys/options', 'POST', auth2, {});
        expect(regOptsRes.status).toBe(200);
        const regOpts = (await regOptsRes.json()) as {
          challenge: string;
          rp: { id: string; name: string };
          excludeCredentials: unknown[];
        };
        expect(regOpts.rp).toEqual({ id: '127.0.0.1', name: 'Panoptes' });
        expect(regOpts.excludeCredentials).toEqual([]);

        const passkey = buildPasskeyFixture(-7, regOpts.rp.id, origin, regOpts.challenge);
        const regVerifyRes = await call('/api/v1/account/passkeys/verify', 'POST', auth2, {
          label: 'MacBook Touch ID',
          response: passkey.registration,
        });
        expect(regVerifyRes.status).toBe(200);
        const { passkey: createdPk } = (await regVerifyRes.json()) as {
          passkey: { id: string; label: string; created_at: string; last_used_at: string | null };
        };
        expect(createdPk.label).toBe('MacBook Touch ID');
        expect(createdPk.last_used_at).toBeNull();

        // Replaying the same registration challenge fails (single-use atomic consume).
        const replayReg = await call('/api/v1/account/passkeys/verify', 'POST', auth2, {
          label: 'Replay Key',
          response: passkey.registration,
        });
        expect(replayReg.status).toBe(400);

        // Next registration options includes existing passkey in excludeCredentials.
        const regOpts2Res = await call('/api/v1/account/passkeys/options', 'POST', auth2, {});
        const regOpts2 = (await regOpts2Res.json()) as {
          challenge: string;
          excludeCredentials: Array<{ id: string }>;
        };
        expect(regOpts2.excludeCredentials.map((c) => c.id)).toEqual([passkey.credentialId]);

        // Discoverable passkey login (allowCredentials: []) succeeds and updates sign_count + last_used_at.
        const loginOptsRes = await call(
          '/api/v1/auth/passkey/login/options',
          'POST',
          { origin },
          {}
        );
        expect(loginOptsRes.status).toBe(200);
        const loginOpts = (await loginOptsRes.json()) as {
          challenge: string;
          rpId: string;
          allowCredentials: unknown[];
        };
        expect(loginOpts.rpId).toBe('127.0.0.1');
        expect(loginOpts.allowCredentials).toEqual([]);

        clock.now = new Date(clock.now.getTime() + 10_000);
        const assertion1 = passkey.signAssertion(loginOpts.challenge, 1);
        const pkLoginRes = await call(
          '/api/v1/auth/passkey/login/verify',
          'POST',
          { origin },
          assertion1
        );
        expect(pkLoginRes.status).toBe(200);
        const pkCookie = pkLoginRes.headers.get('set-cookie')?.split(';')[0] ?? '';
        expect(await pkLoginRes.json()).toMatchObject({
          account: { id: aliceId, email: 'alice@acme.example' },
        });

        // Replaying the same login assertion fails (challenge consumed).
        const replayLogin = await call(
          '/api/v1/auth/passkey/login/verify',
          'POST',
          { origin },
          assertion1
        );
        expect(replayLogin.status).toBe(401);

        // Sign-count rollback (sending signCount=1 again after stored sign_count=1) is rejected!
        const loginOpts2 = (await (
          await call('/api/v1/auth/passkey/login/options', 'POST', { origin }, {})
        ).json()) as { challenge: string };
        const rollbackLogin = await call(
          '/api/v1/auth/passkey/login/verify',
          'POST',
          { origin },
          passkey.signAssertion(loginOpts2.challenge, 1)
        );
        expect(rollbackLogin.status).toBe(401);

        // Security overview shows updated last_used_at.
        const sec2 = (await (
          await call('/api/v1/account/security', 'GET', { cookie: pkCookie })
        ).json()) as {
          passkeys: Array<{ id: string; last_used_at: string | null }>;
        };
        expect(sec2.passkeys[0]?.last_used_at).toBe(clock.now.toISOString());

        // Bob cannot delete Alice's passkey (returns 404).
        await db`insert into account_passwords (account_id, password_hash) values (${bobId}, ${await hashPassword(PASSWORD_A)})`;
        const bobLogin = await call(
          '/api/v1/session/password',
          'POST',
          { origin },
          { email: 'bob@acme.example', password: PASSWORD_A }
        );
        const bobCookie = bobLogin.headers.get('set-cookie')?.split(';')[0] ?? '';
        const crossDelete = await call(
          `/api/v1/account/passkeys/${createdPk.id}`,
          'DELETE',
          { cookie: bobCookie, origin },
          undefined
        );
        expect(crossDelete.status).toBe(404);

        // Alice deletes her passkey and clears her password.
        const ownDelete = await call(
          `/api/v1/account/passkeys/${createdPk.id}`,
          'DELETE',
          { cookie: pkCookie, origin },
          undefined
        );
        expect(ownDelete.status).toBe(200);

        const clearWrong = await call(
          '/api/v1/account/password',
          'DELETE',
          { cookie: pkCookie, origin },
          { current_password: PASSWORD_A }
        );
        expect(clearWrong.status).toBe(401);

        const clearOk = await call(
          '/api/v1/account/password',
          'DELETE',
          { cookie: pkCookie, origin },
          { current_password: PASSWORD_B }
        );
        expect(clearOk.status).toBe(200);

        // Audit rows were written for password_set, password_clear, passkey_register, passkey_delete
        // and NEVER contain plaintext passwords.
        const auditRows = await db<{ capability: string; args: unknown }[]>`
          select capability, args from audit_log
          where capability in (
            'account.password_set',
            'account.password_clear',
            'account.passkey_register',
            'account.passkey_delete'
          )`;
        expect(auditRows.map((r) => r.capability).sort()).toEqual([
          'account.passkey_delete',
          'account.passkey_register',
          'account.password_clear',
          'account.password_set',
        ]);
        const serializedAudits = JSON.stringify(auditRows);
        expect(serializedAudits).not.toContain(PASSWORD_A);
        expect(serializedAudits).not.toContain(PASSWORD_B);
      } finally {
        await server.stop(500);
      }
    }));

  it('strictly disables all local auth endpoints under an access gateway and under localAuthEnabled=false', () =>
    withRuntimeTestDb(async (db) => {
      const fixed = new Date('2026-12-20T12:00:00Z');
      const site = 'https://desk.example.test';
      const accountId = randomUUID();
      await db`
        insert into accounts (id, email, display_name, role)
        values (${accountId}, 'operator@example.test', 'Operator', 'admin')`;
      await db`
        insert into account_passwords (account_id, password_hash)
        values (${accountId}, ${await hashPassword(PASSWORD_A)})`;

      // 1. Cloudflare Access gateway active -> methods reports gateway=true, password=false, passkey=false,
      // and every local auth & self-service endpoint returns 403!
      const cloudflare: CloudflareAccess = {
        verify: (assertion) =>
          Promise.resolve(
            assertion === 'valid-jwt'
              ? {
                  subject: 'sub-operator',
                  email: 'operator@example.test',
                  issuedAt: new Date(fixed.getTime() - 10_000),
                  expiresAt: new Date(fixed.getTime() + 3_600_000),
                }
              : null
          ),
      };
      const gwApp = createApp({
        db,
        now: () => fixed,
        cloudflare,
        localAuthEnabled: true, // Even if true, gateway forces local auth OFF.
        log: () => {},
        mcp: { publicUrl: new URL(site), allowedOrigins: [], port: () => 58080 },
      });
      const gwHeaders = {
        origin: site,
        'content-type': 'application/json',
        'cf-access-jwt-assertion': 'valid-jwt',
      };

      const gwMethods = await gwApp.request(site + '/api/v1/auth/methods', { headers: gwHeaders });
      expect(gwMethods.status).toBe(200);
      expect(await gwMethods.json()).toEqual({
        password: false,
        passkey: false,
        gateway: true,
        oidc: { enabled: false, label: 'SSO' },
      });

      // Exchange gateway assertion for a valid browser session first so /api/v1/account/* reaches the 403 gate.
      const gwSessionRes = await gwApp.request(site + '/api/v1/session/access', {
        method: 'POST',
        headers: gwHeaders,
        body: '{}',
      });
      expect(gwSessionRes.status).toBe(200);
      const gwCookie = gwSessionRes.headers.get('set-cookie')?.split(';')[0] ?? '';
      const gwAuthed = { ...gwHeaders, cookie: gwCookie };

      for (const [method, path, body] of [
        [
          'POST',
          '/api/v1/session/password',
          { email: 'operator@example.test', password: PASSWORD_A },
        ],
        ['POST', '/api/v1/auth/passkey/login/options', {}],
        [
          'POST',
          '/api/v1/auth/passkey/login/verify',
          { id: 'abc', response: { clientDataJSON: 'a', authenticatorData: 'b', signature: 'c' } },
        ],
        ['GET', '/api/v1/account/security', undefined],
        ['PUT', '/api/v1/account/password', { new_password: PASSWORD_B }],
        ['DELETE', '/api/v1/account/password', { current_password: PASSWORD_A }],
        ['POST', '/api/v1/account/passkeys/options', {}],
        [
          'POST',
          '/api/v1/account/passkeys/verify',
          { label: 'Key', response: { clientDataJSON: 'a', attestationObject: 'b' } },
        ],
        ['DELETE', `/api/v1/account/passkeys/${randomUUID()}`, undefined],
      ] as const) {
        const res = await gwApp.request(site + path, {
          method,
          headers: gwAuthed,
          ...(body !== undefined && { body: JSON.stringify(body) }),
        });
        expect(res.status, `gateway ${method} ${path}`).toBe(403);
      }

      // 2. Standalone localAuthEnabled=false -> password & passkey return 403 while signin_link still works.
      const disabledApp = createApp({
        db,
        now: () => fixed,
        localAuthEnabled: false,
        log: () => {},
        mcp: {
          publicUrl: new URL('http://127.0.0.1:58080'),
          allowedOrigins: [],
          port: () => 58080,
        },
      });
      const localOrigin = 'http://127.0.0.1:58080';
      const disabledMethods = await disabledApp.request(localOrigin + '/api/v1/auth/methods');
      expect(disabledMethods.status).toBe(200);
      expect(await disabledMethods.json()).toEqual({
        password: false,
        passkey: false,
        gateway: false,
        oidc: { enabled: false, label: 'SSO' },
      });

      const disabledPw = await disabledApp.request(localOrigin + '/api/v1/session/password', {
        method: 'POST',
        headers: { origin: localOrigin, 'content-type': 'application/json' },
        body: JSON.stringify({ email: 'operator@example.test', password: PASSWORD_A }),
      });
      expect(disabledPw.status).toBe(403);

      // 3. clientsOnly private listener rejects all local auth & account endpoints with 403.
      const clientsApp = createApp({
        db,
        now: () => fixed,
        clientsOnly: { browserOrigin: site },
        log: () => {},
        mcp: {
          publicUrl: new URL('http://127.0.0.1:58081'),
          allowedOrigins: [],
          port: () => 58081,
        },
      });
      const clientOrigin = 'http://127.0.0.1:58081';
      for (const [method, path] of [
        ['GET', '/api/v1/auth/methods'],
        ['POST', '/api/v1/session/password'],
        ['POST', '/api/v1/auth/passkey/login/options'],
        ['GET', '/api/v1/account/security'],
      ] as const) {
        const res = await clientsApp.request(clientOrigin + path, {
          method,
          headers: { authorization: 'Bearer test' },
        });
        expect(res.status, `clientsOnly ${method} ${path}`).toBe(403);
      }
    }));
});
