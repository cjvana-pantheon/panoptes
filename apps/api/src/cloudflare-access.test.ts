import { readFileSync } from 'node:fs';
import { CompactSign, errors, exportJWK, generateKeyPair, type JWK, SignJWT } from 'jose';
import { afterEach, expect, it, vi } from 'vitest';
import {
  ACCESS_REFUSALS,
  type AccessRefusal,
  readAccessConfig,
  refusalFor,
  shapeRefusal,
} from './cloudflare-access.js';

const origin = 'https://desk.example.test';
const env = {
  PANOPTES_ACCESS_ISSUER: 'https://example-team.cloudflareaccess.com',
  PANOPTES_ACCESS_AUDIENCE: 'a'.repeat(64),
  PANOPTES_ACCESS_EMAILS: 'Reviewer@example.test, owner@example.test',
};
const time = 1_800_000_000;
const now = new Date(time * 1000);
const user = {
  iss: env.PANOPTES_ACCESS_ISSUER,
  aud: [env.PANOPTES_ACCESS_AUDIENCE],
  type: 'app',
  sub: '8ae818aa-8b45-4a65-acb7-9628b201c244',
  email: 'REVIEWER@example.test',
  iat: time - 30,
  nbf: time,
  exp: time + 300,
};

async function fixtureKey(kid: string) {
  const pair = await generateKeyPair('RS256');
  return { key: pair.privateKey, jwk: { ...(await exportJWK(pair.publicKey)), kid } };
}
const current = await fixtureKey('current');
const next = await fixtureKey('next');

function sign(
  claims: Record<string, unknown> = user,
  signer = current,
  header = { alg: 'RS256', kid: signer.jwk.kid, typ: 'JWT' }
) {
  return new SignJWT(claims).setProtectedHeader(header).sign(signer.key);
}

function setup() {
  const fetchKeys = vi
    .fn<typeof fetch>()
    .mockImplementation(() => Promise.resolve(Response.json({ keys: [current.jwk] })));
  vi.stubGlobal('fetch', fetchKeys);
  const verifier = readAccessConfig(env, origin);
  if (!verifier) throw new Error('Expected the test configuration to be enabled.');
  return { verify: verifier.verify, fetchKeys };
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

it('keeps local installations unchanged only when all three settings are absent or empty', () => {
  const local = 'http://127.0.0.1:58080';
  expect(readAccessConfig({}, local)).toBeUndefined();
  const empty = {
    PANOPTES_ACCESS_ISSUER: '',
    PANOPTES_ACCESS_AUDIENCE: '',
    PANOPTES_ACCESS_EMAILS: '',
  };
  expect(readAccessConfig(empty, local)).toBeUndefined();
  for (const key of Object.keys(env)) {
    expect(() => readAccessConfig({ ...env, [key]: '' }, origin)).toThrow(/Cloudflare Access/);
    expect(() => readAccessConfig({ [key]: ' ' }, origin)).toThrow(/Cloudflare Access/);
  }
});

it('requires a canonical public HTTPS origin and a trusted team issuer', () => {
  for (const invalid of [
    'http://desk.example.test',
    'https://localhost',
    'https://localhost.',
    'https://app.localhost',
    'https://127.0.0.1',
    'https://[::1]',
    'https://internal',
    'https://test.local',
    origin + '/admin',
    origin + '?q=external',
    origin + ':443',
    origin + ':8443',
    origin + '.',
    'https://name@desk.example.test',
    'https://desk.example.test#tab',
    'invalid',
  ])
    expect(() => readAccessConfig(env, invalid)).toThrow(/Cloudflare Access/);

  for (const invalid of [
    'http://team.cloudflareaccess.com',
    'https://cloudflareaccess.com',
    'https://team.cloudflareaccess.com.example.test',
    'https://name@team.cloudflareaccess.com',
    'https://a.b.cloudflareaccess.com',
    'https://-a.cloudflareaccess.com',
    env.PANOPTES_ACCESS_ISSUER + '/',
    env.PANOPTES_ACCESS_ISSUER + ':443',
    env.PANOPTES_ACCESS_ISSUER + '?v=1',
  ])
    expect(() => readAccessConfig({ ...env, PANOPTES_ACCESS_ISSUER: invalid }, origin)).toThrow(
      /Cloudflare Access/
    );
});

it('requires one audience and distinct valid individual addresses, without echoing values', () => {
  for (const raw of [
    '*',
    'example.test',
    '*@example.test',
    'a@example.test,',
    'a@example.test, A@example.test',
  ]) {
    expect(() => readAccessConfig({ ...env, PANOPTES_ACCESS_EMAILS: raw }, origin)).toThrow(
      /^Check the Cloudflare Access settings and public HTTPS origin\.$/
    );
  }
  for (const audience of [
    ' ',
    'a'.repeat(63),
    'z'.repeat(64),
    env.PANOPTES_ACCESS_AUDIENCE + ',other',
  ])
    expect(() => readAccessConfig({ ...env, PANOPTES_ACCESS_AUDIENCE: audience }, origin)).toThrow(
      /Cloudflare Access/
    );
});

it('validates signed application identities and fetches only the configured team key set', async () => {
  const { verify, fetchKeys } = setup();
  const first = await sign();
  const second = await sign({ ...user, sub: 'owner', email: 'owner@example.test' });
  const [reviewer, owner] = await Promise.all([verify(first, now), verify(second, now)]);
  expect(reviewer).toEqual({
    email: 'reviewer@example.test',
    subject: user.sub,
    expiresAt: new Date(user.exp * 1000),
    issuedAt: new Date(user.iat * 1000),
  });
  expect(owner).toMatchObject({ email: 'owner@example.test', subject: 'owner' });
  expect(await verify(first, now)).toEqual(reviewer);
  expect(fetchKeys).toHaveBeenCalledTimes(1);
  const [url, options] = fetchKeys.mock.calls[0] ?? [];
  expect(url).toBe(env.PANOPTES_ACCESS_ISSUER + '/cdn-cgi/access/certs');
  expect(options).toMatchObject({ method: 'GET', redirect: 'manual' });
  expect(new Headers(options?.headers).has('authorization')).toBe(false);
  expect(new Headers(options?.headers).has('cookie')).toBe(false);
  expect(options?.body).toBeUndefined();
});

it('accepts assertions when the typ header is omitted or names a JWT', async () => {
  const access = decider();
  const expected = {
    email: 'reviewer@example.test',
    subject: user.sub,
    expiresAt: new Date(user.exp * 1000),
    issuedAt: new Date(user.iat * 1000),
  };
  const headers: { alg: string; kid: string; typ?: string }[] = [
    { alg: 'RS256', kid: current.jwk.kid },
    { alg: 'RS256', kid: current.jwk.kid, typ: 'JWT' },
    { alg: 'RS256', kid: current.jwk.kid, typ: 'jwt' },
    { alg: 'RS256', kid: current.jwk.kid, typ: 'application/jwt' },
    { alg: 'RS256', kid: current.jwk.kid, typ: 'APPLICATION/JWT' },
  ];
  for (const header of headers) {
    const token = await new SignJWT(user).setProtectedHeader(header).sign(current.key);
    expect(await access.verify(token, now), header.typ ?? '<omitted>').toEqual(expected);
    expect(await access.decide(token, now), header.typ ?? '<omitted>').toEqual({
      identity: expected,
    });
  }
});

it('rejects missing, oversized and ambiguous inputs before contacting the key service', async () => {
  const { verify, fetchKeys } = setup();
  const token = await sign();
  for (const invalid of [
    undefined,
    '',
    'unknown',
    'Bearer ' + token,
    token + ', ' + token,
    token + 'a'.repeat(16384),
  ])
    expect(await verify(invalid, now)).toBeNull();
  expect(fetchKeys).not.toHaveBeenCalled();
});

it('rejects bad signatures, mismatched keys and unsupported algorithms or token formats', async () => {
  const { verify } = setup();
  const header = { alg: 'RS256', kid: current.jwk.kid, typ: 'JWT' };
  const other = await generateKeyPair('PS256');
  for (const invalid of [
    await sign(user, next, header),
    await sign(user, current, { ...header, kid: 'unknown' }),
    await sign(user, current, { ...header, kid: '' }),
    await sign(user, current, { ...header, typ: 'other' }),
    await sign(user, current, { ...header, typ: 'at+jwt' }),
    await sign(user, current, { ...header, typ: 'secevent+jwt' }),
    await sign(user, current, { ...header, typ: '' }),
    await new SignJWT(user).setProtectedHeader({ alg: 'RS256', typ: 'JWT' }).sign(current.key),
    await new SignJWT(user).setProtectedHeader({ ...header, alg: 'PS256' }).sign(other.privateKey),
  ])
    expect(await verify(invalid, now)).toBeNull();
});

it('requires a verified user with all identity and time claims', async () => {
  const { verify } = setup();
  for (const key of Object.keys(user)) {
    const payload: Record<string, unknown> = { ...user };
    delete payload[key];
    expect(await verify(await sign(payload), now), key).toBeNull();
  }
  for (const change of [
    { iss: 'https://other.cloudflareaccess.com' },
    { aud: ['b'.repeat(64)] },
    { type: 'org' },
    { sub: '' },
    { sub: ' ' },
    { sub: null },
    { sub: 'a'.repeat(256) },
    { email: 'unknown@example.test' },
    { email: 'reviewer@example.test ' },
    { common_name: 'service.access' },
    { service_token_id: 'service' },
    { service_token_status: true },
    { exp: time },
    { exp: time - 1 },
    { exp: time + 0.5 },
    { exp: Number.MAX_SAFE_INTEGER },
    { nbf: time + 1 },
    { iat: time + 1 },
    { iat: 0 },
  ])
    expect(await verify(await sign({ ...user, ...change }), now)).toBeNull();
  const assertion = await sign();
  expect(await verify(assertion, new Date(user.exp * 1000 - 1))).toBeTruthy();
  expect(await verify(assertion, new Date(user.exp * 1000))).toBeNull();
});

it('refreshes on key rotation after cooldown and refuses stale keys after a failed refresh', async () => {
  vi.useFakeTimers({ toFake: ['Date'] });
  vi.setSystemTime(now);
  const { verify, fetchKeys } = setup();
  const first = await sign();
  const second = await sign(user, next);
  expect(await verify(first, now)).toBeTruthy();
  fetchKeys.mockImplementation(() => Promise.resolve(Response.json({ keys: [next.jwk] })));
  expect(await verify(second, now)).toBeNull();
  expect(fetchKeys).toHaveBeenCalledTimes(1);
  vi.setSystemTime(now.getTime() + 31_000);
  expect(await verify(second, now)).toBeTruthy();
  expect(await verify(first, now)).toBeNull();
  expect(fetchKeys).toHaveBeenCalledTimes(2);
  vi.setSystemTime(now.getTime() + 631_000);
  fetchKeys.mockResolvedValueOnce(new Response(null, { status: 503 }));
  await expect(verify(second, now)).rejects.toThrow('Access keys unavailable');
  expect(await verify(second, now)).toBeTruthy();
  expect(fetchKeys).toHaveBeenCalledTimes(4);
});

it('denies on timeouts, redirects and invalid key responses and recovers after the outage', async () => {
  const { verify, fetchKeys } = setup();
  const token = await sign();
  const timeout = vi.spyOn(AbortSignal, 'timeout');
  fetchKeys
    .mockRejectedValueOnce(new DOMException('timeout', 'TimeoutError'))
    .mockResolvedValueOnce(Response.redirect('https://elsewhere.example.test'))
    .mockResolvedValueOnce(new Response('bad response'))
    .mockResolvedValueOnce(Response.json({ keys: 'invalid' }));
  for (let index = 0; index < 4; index++)
    await expect(verify(token, now)).rejects.toThrow('Access keys unavailable');
  expect(timeout).toHaveBeenCalledWith(3000);
  expect(await verify(token, now)).toBeTruthy();
  expect(fetchKeys).toHaveBeenCalledTimes(5);
});

function decider(keys: JWK[] = [current.jwk]) {
  const fetchKeys = vi
    .fn<typeof fetch>()
    .mockImplementation(() => Promise.resolve(Response.json({ keys })));
  vi.stubGlobal('fetch', fetchKeys);
  const verifier = readAccessConfig(env, origin);
  if (!verifier) throw new Error('Expected the test configuration to be enabled.');
  return { ...verifier, fetchKeys };
}

const rs = { alg: 'RS256', kid: current.jwk.kid, typ: 'JWT' };
const change = (claims: Record<string, unknown>) => () => sign({ ...user, ...claims });
const without = (key: string) => () => {
  const claims: Record<string, unknown> = { ...user };
  delete claims[key];
  return sign(claims);
};
const withHeader =
  (header: Record<string, string>, signer = current) =>
  () =>
    new SignJWT(user).setProtectedHeader({ alg: 'RS256', ...header }).sign(signer.key);

interface Refusal {
  code: AccessRefusal;
  label: string;
  token: () => Promise<string | undefined> | string | undefined;
  keys?: JWK[];
}
const refusals: Refusal[] = [
  { code: 'missing', label: 'no header', token: () => undefined },
  { code: 'missing', label: 'an empty header', token: () => '' },
  { code: 'malformed', label: 'a value with one part', token: () => 'unknown' },
  { code: 'malformed', label: 'a bearer prefix', token: async () => 'Bearer ' + (await sign()) },
  {
    code: 'malformed',
    label: 'two joined header values',
    token: async () => [await sign(), await sign()].join(', '),
  },
  {
    code: 'malformed',
    label: 'an oversized value',
    token: async () => (await sign()) + 'a'.repeat(16384),
  },
  { code: 'jws_invalid', label: 'a header that is not JSON', token: () => 'abc.def.ghi' },
  { code: 'jws_invalid', label: 'a header with no algorithm', token: () => 'e30.e30.e30' },
  {
    code: 'jwt_invalid',
    label: 'a payload that is not an object',
    token: () =>
      new CompactSign(new TextEncoder().encode('[1]')).setProtectedHeader(rs).sign(current.key),
  },
  {
    code: 'alg',
    label: 'another signing algorithm',
    token: async () =>
      new SignJWT(user)
        .setProtectedHeader({ ...rs, alg: 'PS256' })
        .sign((await generateKeyPair('PS256')).privateKey),
  },
  { code: 'no_key', label: 'an unknown key ID', token: withHeader({ ...rs, kid: 'unknown' }) },
  { code: 'no_key', label: 'a blank key ID', token: withHeader({ ...rs, kid: '' }) },
  {
    code: 'many_keys',
    label: 'no key ID while two keys are published',
    token: withHeader({ typ: 'JWT' }),
    keys: [current.jwk, next.jwk],
  },
  { code: 'kid', label: 'no key ID while one key is published', token: withHeader({ typ: 'JWT' }) },
  {
    code: 'kid',
    label: 'no key ID or token type while one key is published',
    token: withHeader({}),
  },
  { code: 'signature', label: 'a signature from another key', token: withHeader(rs, next) },
  {
    code: 'claim_typ_check_failed',
    label: 'another token type',
    token: withHeader({ ...rs, typ: 'other' }),
  },
  {
    code: 'claim_typ_check_failed',
    label: 'an access token type',
    token: withHeader({ ...rs, typ: 'at+jwt' }),
  },
  {
    code: 'claim_typ_check_failed',
    label: 'a security event token type',
    token: withHeader({ ...rs, typ: 'secevent+jwt' }),
  },
  {
    code: 'claim_typ_check_failed',
    label: 'an empty token type',
    token: withHeader({ ...rs, typ: '' }),
  },
  {
    code: 'claim_typ_check_failed',
    label: 'a blank token type',
    token: withHeader({ ...rs, typ: '   ' }),
  },
  {
    code: 'claim_typ_check_failed',
    label: 'a non-string token type',
    token: () =>
      new SignJWT(user)
        .setProtectedHeader({ ...rs, typ: null as unknown as string })
        .sign(current.key),
  },
  { code: 'claim_iss_missing', label: 'no issuer', token: without('iss') },
  {
    code: 'claim_iss_check_failed',
    label: 'another issuer',
    token: change({ iss: 'https://other.cloudflareaccess.com' }),
  },
  { code: 'claim_aud_missing', label: 'no audience', token: without('aud') },
  {
    code: 'claim_aud_check_failed',
    label: 'another audience',
    token: change({ aud: ['b'.repeat(64)] }),
  },
  { code: 'claim_nbf_invalid', label: 'a start that is not a number', token: change({ nbf: 's' }) },
  { code: 'claim_nbf_check_failed', label: 'a later start', token: change({ nbf: time + 1 }) },
  {
    code: 'claim_exp_invalid',
    label: 'an expiry that is not a number',
    token: change({ exp: 'e' }),
  },
  { code: 'claim_exp_check_failed', label: 'an expiry now', token: change({ exp: time }) },
  { code: 'claim_exp_check_failed', label: 'a past expiry', token: change({ exp: time - 1 }) },
  {
    code: 'claim_iat_invalid',
    label: 'an issue time that is not a number',
    token: change({ iat: 'i' }),
  },
  { code: 'shape_type', label: 'no type', token: without('type') },
  { code: 'shape_type', label: 'an organization token', token: change({ type: 'org' }) },
  { code: 'shape_type', label: 'two failing fields', token: change({ type: 'org', sub: '' }) },
  { code: 'shape_email', label: 'no address', token: without('email') },
  {
    code: 'shape_email',
    label: 'an address with a trailing space',
    token: change({ email: 'reviewer@example.test ' }),
  },
  {
    code: 'shape_email',
    label: 'a failing address ahead of a failing subject',
    token: change({ sub: '', email: 'none' }),
  },
  { code: 'shape_sub', label: 'no subject', token: without('sub') },
  { code: 'shape_sub', label: 'an empty subject', token: change({ sub: '' }) },
  { code: 'shape_sub', label: 'a null subject', token: change({ sub: null }) },
  { code: 'shape_sub', label: 'a long subject', token: change({ sub: 'a'.repeat(256) }) },
  {
    code: 'shape_aud',
    label: 'an audience list with a number',
    token: change({ aud: [env.PANOPTES_ACCESS_AUDIENCE, 5] }),
  },
  { code: 'shape_exp', label: 'no expiry', token: without('exp') },
  { code: 'shape_exp', label: 'a fractional expiry', token: change({ exp: time + 0.5 }) },
  { code: 'shape_exp', label: 'an expiry out of range', token: change({ exp: 2 ** 53 - 1 }) },
  { code: 'shape_iat', label: 'no issue time', token: without('iat') },
  { code: 'shape_iat', label: 'a zero issue time', token: change({ iat: 0 }) },
  { code: 'shape_nbf', label: 'no start', token: without('nbf') },
  {
    code: 'shape_common_name',
    label: 'a service token name',
    token: change({ common_name: 'service.access' }),
  },
  {
    code: 'shape_service_token_id',
    label: 'a service token ID',
    token: change({ service_token_id: 'service' }),
  },
  {
    code: 'shape_service_token_status',
    label: 'a service token status',
    token: change({ service_token_status: true }),
  },
  {
    code: 'not_listed',
    label: 'an unlisted address',
    token: change({ email: 'unknown@example.test' }),
  },
  { code: 'issued_ahead', label: 'a later issue time', token: change({ iat: time + 1 }) },
];

it.each(refusals)('refuses $label as $code', async ({ code, token, keys }) => {
  const access = decider(keys);
  const assertion = await token();
  expect(await access.decide(assertion, now)).toEqual({ refused: code });
  expect(await access.verify(assertion, now)).toBeNull();
  if (code === 'missing' || code === 'malformed') expect(access.fetchKeys).not.toHaveBeenCalled();
});

it('returns the same identity from both readers and keeps a key outage separate', async () => {
  const access = decider();
  const token = await sign();
  const identity = await access.verify(token, now);
  expect(identity).toMatchObject({ email: 'reviewer@example.test', subject: user.sub });
  expect(await access.decide(token, now)).toEqual({ identity });
  const outage = decider();
  outage.fetchKeys.mockResolvedValueOnce(new Response(null, { status: 503 }));
  await expect(outage.decide(token, now)).rejects.toThrow('Access keys unavailable');
});

it('keeps token contents and library messages out of every refusal code', async () => {
  const known = new Set<string>(ACCESS_REFUSALS);
  expect(known.size).toBe(ACCESS_REFUSALS.length);
  const seen = new Set<string>();
  for (const { token, keys } of refusals) {
    const decision = await decider(keys).decide(await token(), now);
    expect(Object.keys(decision)).toEqual(['refused']);
    if ('refused' in decision) seen.add(decision.refused);
  }
  const marker = 'reviewer@example.test';
  for (const error of [
    new errors.JWTClaimValidationFailed(marker, { email: marker }, 'jti', 'check_failed'),
    new errors.JWTClaimValidationFailed(marker, { email: marker }, 'iss', marker),
    new errors.JWTClaimValidationFailed(marker, { email: marker }, marker, 'missing'),
    new errors.JWTExpired(marker, { email: marker }, 'exp', 'check_failed'),
    new errors.JOSENotSupported(marker),
    new TypeError(marker),
    new Error(marker),
    marker,
  ])
    seen.add(refusalFor(error));
  seen.add(shapeRefusal([{ path: [marker] }]));
  expect(seen.size).toBeGreaterThan(30);
  const contents = [
    user.email.toLowerCase(),
    'reviewer',
    'example',
    user.sub,
    env.PANOPTES_ACCESS_AUDIENCE,
    env.PANOPTES_ACCESS_ISSUER,
    'cloudflareaccess',
  ];
  for (const code of seen) {
    expect(known.has(code), code).toBe(true);
    expect(code).toMatch(/^[a-z]+(?:_[a-z]+)*$/);
    for (const value of contents) expect(code.includes(value), code).toBe(false);
  }
});

it('maps unexpected library errors and fields to fixed fallback codes', () => {
  const failed = (claim: string, reason: string) =>
    refusalFor(new errors.JWTClaimValidationFailed('message', {}, claim, reason));
  expect(failed('iss', 'check_failed')).toBe('claim_iss_check_failed');
  expect(failed('jti', 'check_failed')).toBe('claim_other');
  expect(failed('sub', 'missing')).toBe('claim_other');
  expect(failed('iss', 'unspecified')).toBe('claim_other');
  expect(refusalFor(new errors.JWTExpired('message', {}, 'exp', 'check_failed'))).toBe(
    'claim_exp_check_failed'
  );
  expect(refusalFor(new errors.JWTExpired('message', {}))).toBe('claim_other');
  expect(refusalFor(new errors.JOSENotSupported('message'))).toBe('other');
  expect(refusalFor(new TypeError('message'))).toBe('other');
  expect(refusalFor(undefined)).toBe('other');
  expect(shapeRefusal([{ path: ['identity_nonce'] }])).toBe('shape_other');
  expect(shapeRefusal([{ path: [] }])).toBe('shape_other');
  expect(shapeRefusal([])).toBe('shape_other');
  expect(shapeRefusal([{ path: ['sub', 0] }, { path: ['email'] }])).toBe('shape_email');
});

it('documents every refusal code for operators', () => {
  const guide = readFileSync(new URL('../../../docs/shared-access.md', import.meta.url), 'utf8');
  const section = guide.split('\n## Find why access was refused\n')[1]?.split('\n## ')[0] ?? '';
  const rows = new Map(
    [...section.matchAll(/^\| `([^`]+)` +\| (.+?) *\|$/gm)].map((row) => [row[1], row[2] ?? ''])
  );
  const row = (code: string) =>
    /^claim_(?!other$)/.test(code)
      ? 'claim_<claim>_<kind>'
      : /^shape_(?!other$)/.test(code)
        ? 'shape_<field>'
        : code;
  expect([...rows.keys()].sort()).toEqual([...new Set(ACCESS_REFUSALS.map(row))].sort());
  for (const code of ACCESS_REFUSALS) {
    const text = rows.get(row(code)) ?? '';
    const claim = /^claim_([a-z]+)_(missing|invalid|check_failed)$/.exec(code);
    const parts = claim ? [claim[1], claim[2]] : row(code) === code ? [] : [code.slice(6)];
    for (const part of parts) expect(text.includes('`' + part + '`'), code).toBe(true);
  }
});
