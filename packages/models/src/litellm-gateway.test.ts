import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DEFAULT_MODEL_PROFILES,
  MODEL_REQUESTED_MAX,
  type ModelOutcome,
  type ModelProvider,
  type ModelRequest,
} from '@panoptes/core';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  type LiteLlmOptions,
  OIDC_FORCED_EXCHANGE_FLOOR_MS,
  SavedKeyElsewhereError,
  anthropicProvider,
  createLiteLlmOidcTokenResolver,
  discoverLiteLlmModels,
  externalKeyMayReach,
  liteLlmBrokerState,
  liteLlmEnvironmentAddressProblem,
  liteLlmProvider,
  llamaCppProvider,
  ollamaProvider,
  openAiProvider,
  openRouterProvider,
  readProviderKeyFile,
  resolveLiteLlmModel,
} from './index.js';

const GATEWAY = 'https://gateway.example.com';
const BROKER = 'https://broker.example.com/v1/token';
const T0 = Date.parse('2026-12-01T10:00:00Z');
const HOUR = 3_600_000;
const profile = DEFAULT_MODEL_PROFILES.investigation;

const jwt = (claims: object) =>
  ['{"alg":"RS256"}', JSON.stringify(claims), 'signature-0123456789']
    .map((part) => Buffer.from(part).toString('base64url'))
    .join('.');

const request: ModelRequest<{ ok: boolean }> = {
  profile: 'investigation',
  purpose: 'case:gateway',
  messages: [{ role: 'user', content: ['Check the case'] }],
  output: { name: 'check', schema: z.strictObject({ ok: z.boolean() }) },
  maxOutputTokens: 100,
};

const answer = (body: object = {}, headers: Record<string, string> = {}) =>
  Response.json(
    {
      id: 'chatcmpl-1',
      model: 'review-standard',
      choices: [{ finish_reason: 'stop', message: { content: '{"ok":true}' } }],
      usage: { prompt_tokens: 150, completion_tokens: 30 },
      ...body,
    },
    { headers: { 'x-litellm-model-group': 'review-standard', ...headers } }
  );

const refusal = (status: number, type: string, message = 'refused') =>
  Response.json({ error: { type, message, code: String(status) } }, { status });

async function call(provider: ModelProvider): Promise<ModelOutcome<{ ok: boolean }>> {
  const prepared = provider.prepare(request, profile);
  if (!prepared.ok) throw new Error('not prepared: ' + JSON.stringify(prepared.refusal));
  return prepared.call.send();
}

const urlOf = (input: Parameters<typeof fetch>[0]) =>
  typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
const bearerOf = (init: RequestInit | undefined) =>
  new Headers(init?.headers).get('authorization')?.replace('Bearer ', '') ?? null;

let dir: string;
let tokenFile: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'panoptes-gateway-'));
  tokenFile = join(dir, 'identity-token');
  await writeFile(tokenFile, jwt({ aud: [BROKER], sub: 'worker' }), { mode: 0o400 });
});
afterEach(() => rm(dir, { recursive: true, force: true }));

const brokerEnv = () => ({
  PANOPTES_LITELLM_BASE_URL: GATEWAY,
  PANOPTES_LITELLM_MODEL: 'review-standard',
  PANOPTES_LITELLM_ALLOWED_HOSTS: 'gateway.example.com',
  PANOPTES_LITELLM_OIDC_ALLOWED_HOSTS: 'broker.example.com',
  PANOPTES_LITELLM_OIDC_BROKER_URL: BROKER,
  PANOPTES_LITELLM_OIDC_SOURCE: 'k8s_sa_token_file',
  PANOPTES_LITELLM_OIDC_TOKEN_FILE: tokenFile,
});

/** A broker that revokes the previous key of the identity on each exchange, and its gateway. */
function revokingBroker(ttl: () => object = () => ({ litellm_expires_at: null })) {
  const state = { exchanges: 0, current: '', refused: 0, brokerStatus: 200, clock: T0 };
  const exchange = () => {
    if (state.brokerStatus >= 300) return new Response('no', { status: state.brokerStatus });
    state.exchanges += 1;
    state.current = `sk-minted-${state.exchanges}-abcdef`;
    return Response.json(
      { litellm_api_key: state.current, ...ttl() },
      { status: state.brokerStatus }
    );
  };
  const fetcher: typeof fetch = (input, init) => {
    if (urlOf(input) === BROKER) return Promise.resolve(exchange());
    if (bearerOf(init) !== state.current) {
      state.refused += 1;
      return Promise.resolve(refusal(401, 'auth_error', 'Authentication Error'));
    }
    return Promise.resolve(answer({}, { 'x-litellm-response-cost': '0.001' }));
  };
  return { state, exchange, fetcher };
}

const resolverFor = (fetcher: typeof fetch, now: () => number = () => T0) => {
  const resolver = createLiteLlmOidcTokenResolver({ env: brokerEnv(), fetch: fetcher, now });
  if (resolver === null) throw new Error('no broker');
  return resolver;
};

describe('broker answers', () => {
  const lifetime = async (fields: object) => {
    let clock = T0;
    let exchanges = 0;
    const resolver = resolverFor(
      () => {
        exchanges += 1;
        return Promise.resolve(
          Response.json({ litellm_api_key: `sk-minted-${exchanges}-abcdef`, ...fields })
        );
      },
      () => clock
    );
    expect(await resolver()).toBe('sk-minted-1-abcdef');
    let minutes = 0;
    while (exchanges === 1 && minutes < 200) {
      minutes += 1;
      clock = T0 + minutes * 60_000;
      await resolver();
    }
    return { minutes, problem: resolver.problem() };
  };

  it('refreshes before the expiry the broker states, in every accepted shape', async () => {
    const inAnHour = new Date(T0 + HOUR);
    for (const fields of [
      { litellm_expires_at: inAnHour.toISOString() },
      { litellm_expires_at: '2026-12-01T11:00:00' },
      { litellm_expires_at: '2026-12-01 11:00:00.123456' },
      { expires_at: '2026-12-01T12:00:00+01:00' },
      { expires_at: inAnHour.getTime() },
      { expires_at: String(inAnHour.getTime() / 1000) },
      { expires: inAnHour.toUTCString() },
      { expires_in: 3600 },
      { expires_in: '3600' },
      { litellm_expires_at: null, expires_at: null, expires_in: 3600 },
      { expires_at: '2026-12-02T10:00:00Z', expires_in: 3600 },
    ]) {
      const { minutes, problem } = await lifetime(fields);
      expect(minutes, JSON.stringify(fields)).toBeGreaterThanOrEqual(45);
      expect(minutes, JSON.stringify(fields)).toBeLessThanOrEqual(46);
      expect(problem).toBeNull();
    }
  });

  it('assumes 30 minutes only when the broker states no expiry', async () => {
    for (const fields of [{}, { litellm_expires_at: null, expires: null }]) {
      expect(await lifetime(fields)).toEqual({ minutes: 23, problem: null });
    }
  });

  it('uses a key without a usable expiry for one call and reports it', async () => {
    for (const fields of [
      { litellm_expires_at: '2026-12-01T09:59:59Z' },
      { expires_at: 'tomorrow' },
      { expires_in: 0 },
      { expires_in: -5 },
      { expires: { at: 'soon' } },
      { expires_at: '2026-12-01T09:00:00Z', expires_in: 3600 },
      { litellm_expires_at: '2026-12-01T10:30:00\nZ' },
    ]) {
      const broker = revokingBroker(() => fields);
      const resolver = resolverFor(broker.fetcher);
      expect(await resolver()).toBe('sk-minted-1-abcdef');
      expect(resolver.problem(), JSON.stringify(fields)).toBe('broker_expiry_unusable');
      // A presence check must not spend an exchange, or it would revoke the key of a running call.
      expect(resolver.holdsKey()).toBe(true);
      expect(broker.state.exchanges).toBe(1);
      expect(await resolver()).toBe('sk-minted-2-abcdef');
    }
  });

  it('accepts any 2xx answer and a 1 KiB key', async () => {
    const longKey = 'eyJ' + 'a'.repeat(1_200);
    const resolver = resolverFor(() =>
      Promise.resolve(Response.json({ litellm_api_key: longKey }, { status: 201 }))
    );
    expect(await resolver()).toBe(longKey);
  });

  it('names each way an exchange fails and waits before the next one', async () => {
    let clock = T0;
    let answerWith = () => new Response('busy', { status: 429, headers: { 'retry-after': '120' } });
    let asked = 0;
    const resolver = resolverFor(
      () => {
        asked += 1;
        return Promise.resolve(answerWith());
      },
      () => clock
    );
    expect(await resolver()).toBeNull();
    expect(resolver.problem()).toBe('broker_refused');
    clock += 119_000;
    expect(await resolver()).toBeNull();
    expect(asked).toBe(1);
    clock += 2_000;
    answerWith = () => Response.json({ hello: 'world' });
    expect(await resolver()).toBeNull();
    expect(resolver.problem()).toBe('broker_bad_answer');
    clock += 61_000;
    answerWith = () => Response.json({ api_key: 'sk-recovered-abcdef', expires_in: 60 });
    expect(await resolver()).toBe('sk-recovered-abcdef');
    expect(resolver.problem()).toBeNull();
  });

  it('sends only an identity token meant for the broker', async () => {
    const mintWith = async (claims: object, env: Record<string, string> = {}, mode = 0o400) => {
      const file = join(dir, 'token-' + Math.random().toString(16).slice(2));
      await writeFile(file, jwt(claims));
      await chmod(file, mode);
      const { fetcher, state } = revokingBroker();
      const resolver = createLiteLlmOidcTokenResolver({
        env: { ...brokerEnv(), ...env, PANOPTES_LITELLM_OIDC_TOKEN_FILE: file },
        fetch: fetcher,
      });
      await resolver?.();
      return state.exchanges;
    };
    expect(await mintWith({ aud: ['https://kubernetes.default.svc'] })).toBe(0);
    expect(await mintWith({ iss: 'kubernetes/serviceaccount', sub: 'x' })).toBe(0);
    expect(await mintWith({ aud: 'panoptes' })).toBe(0);
    expect(
      await mintWith({ aud: 'panoptes' }, { PANOPTES_LITELLM_OIDC_AUDIENCE: 'panoptes' })
    ).toBe(1);
    // The kubelet writes projected tokens as 0644 in a pod without runAsUser or fsGroup.
    expect(await mintWith({ aud: [BROKER] }, {}, 0o644)).toBe(1);
    expect(await mintWith({ aud: [BROKER] }, {}, 0o666)).toBe(0);
  });

  it('reports settings that name a broker but cannot be used', () => {
    const env = brokerEnv();
    expect(liteLlmBrokerState({})).toBe('off');
    expect(liteLlmBrokerState(env)).toBe('ready');
    for (const broken of [
      { PANOPTES_LITELLM_OIDC_SOURCE: '' },
      { PANOPTES_LITELLM_OIDC_SOURCE: 'aws' },
      { PANOPTES_LITELLM_OIDC_BROKER_URL: '' },
      { PANOPTES_LITELLM_OIDC_TOKEN_FILE: '' },
      { PANOPTES_LITELLM_OIDC_ALLOWED_HOSTS: '' },
    ]) {
      expect(liteLlmBrokerState({ ...env, ...broken }), JSON.stringify(broken)).toBe('invalid');
    }
  });
});

describe('a key the gateway refuses', () => {
  const providerFor = (fetcher: typeof fetch, extra: Partial<LiteLlmOptions> = {}) =>
    liteLlmProvider({ env: brokerEnv(), fetch: fetcher, ...extra });

  it('exchanges once and sends the call again when another process took the key over', async () => {
    const broker = revokingBroker();
    const provider = providerFor(broker.fetcher);
    expect((await call(provider)).ok).toBe(true);
    broker.exchange();
    const outcome = await call(provider);
    expect(outcome.ok).toBe(true);
    expect(broker.state).toMatchObject({ exchanges: 3, refused: 1 });
  });

  it('does not exchange again within the floor, so two processes on one identity settle', async () => {
    const broker = revokingBroker();
    const provider = providerFor(broker.fetcher);
    await call(provider);
    broker.exchange();
    await call(provider);
    broker.exchange();
    const outcome = await call(provider);
    expect(outcome).toMatchObject({
      ok: false,
      refusal: { kind: 'provider_error', class: 'unauthorized' },
      charge: { sent: true, charge: 'none' },
    });
    const { exchanges } = broker.state;
    expect(await provider.keyStatus()).toMatchObject({
      ok: false,
      error: 'key_missing',
      detail: 'broker_waiting',
    });
    expect((await call(provider)).ok).toBe(false);
    expect(broker.state.exchanges).toBe(exchanges);
  });

  it('exchanges again after the floor', async () => {
    let clock = T0;
    const broker = revokingBroker(() => ({ expires_in: 86_400 }));
    const resolver = resolverFor(broker.fetcher, () => clock);
    const refuse = async () => resolver.reject((await resolver()) ?? '');
    expect(await refuse()).toBe(true);
    expect(await refuse()).toBe(false);
    expect(await resolver()).toBeNull();
    clock += OIDC_FORCED_EXCHANGE_FLOOR_MS + 1;
    expect(await resolver()).toBe('sk-minted-3-abcdef');
  });

  it('replaces keys that are always refused at most three times in an hour', async () => {
    let clock = T0;
    const broker = revokingBroker(() => ({ expires_in: 86_400 }));
    const resolver = resolverFor(broker.fetcher, () => clock);
    const minutes: number[] = [];
    for (let minute = 0; minute < 240; minute += 1) {
      clock = T0 + minute * 60_000;
      const before = broker.state.exchanges;
      const key = await resolver();
      if (key !== null && resolver.reject(key)) resolver.reject((await resolver()) ?? '');
      for (let i = before; i < broker.state.exchanges; i += 1) minutes.push(minute);
    }
    expect(minutes.slice(0, 5)).toEqual([0, 0, 10, 60, 70]);
    minutes.forEach((minute, i) => {
      const next = minutes[i + 3];
      if (next !== undefined) expect(next - minute).toBeGreaterThanOrEqual(60);
    });
  });

  it('keeps two processes on one identity within six exchanges in any hour', async () => {
    let clock = T0;
    const mintedAt: number[] = [];
    let limited = 0;
    let current = '';
    const broker: typeof fetch = () => {
      if (mintedAt.filter((at) => clock - at < HOUR).length >= 6) {
        limited += 1;
        return Promise.resolve(new Response('slow down', { status: 429 }));
      }
      mintedAt.push(clock);
      current = `sk-minted-${mintedAt.length}-abcdef`;
      return Promise.resolve(
        Response.json({
          litellm_api_key: current,
          litellm_expires_at: new Date(clock + 24 * HOUR).toISOString(),
        })
      );
    };
    const processes = [resolverFor(broker, () => clock), resolverFor(broker, () => clock)];
    let answered = 0;
    for (let minute = 0; minute < 6 * 60; minute += 1) {
      clock = T0 + minute * 60_000;
      for (const resolver of processes) {
        const key = await resolver();
        if (key === null) continue;
        const used = key !== current && resolver.reject(key) ? await resolver() : key;
        if (used === current) answered += 1;
      }
    }
    expect(limited).toBe(0);
    // Only one of the two can hold a working key at a time.
    expect(answered).toBeGreaterThan(6 * 60 * 0.9);
  });

  it('keeps the key when the 401 came from the provider behind one model', async () => {
    const upstream = (type: string | null) =>
      Response.json(
        {
          error: {
            message: 'litellm.AuthenticationError: OpenAIException - Incorrect API key provided',
            type,
            code: '401',
          },
        },
        { status: 401 }
      );
    for (const [name, response] of [
      ['openai shape', () => upstream('invalid_request_error')],
      ['no type', () => upstream(null)],
      ['gateway type', () => upstream('auth_error')],
      ['anthropic shape', () => refusal(401, 'authentication_error', 'invalid x-api-key')],
      ['no body', () => new Response(null, { status: 401 })],
    ] as const) {
      const broker = revokingBroker(() => ({ expires_in: 86_400 }));
      let broken = true;
      const provider = providerFor((input, init) =>
        broken && urlOf(input).endsWith('/v1/chat/completions')
          ? Promise.resolve(response())
          : broker.fetcher(input, init)
      );
      for (let i = 0; i < 3; i += 1) {
        expect(await call(provider), name).toMatchObject({
          ok: false,
          refusal: { class: 'unauthorized' },
        });
      }
      broken = false;
      expect((await call(provider)).ok, name).toBe(true);
      expect(broker.state.exchanges, name).toBe(1);
    }
  });

  it('replaces a key when an unclear 401 comes with a refused model list', async () => {
    const broker = revokingBroker(() => ({ expires_in: 86_400 }));
    const provider = providerFor(async (input, init) => {
      const response = await broker.fetcher(input, init);
      return response.status === 401 ? new Response('denied', { status: 401 }) : response;
    });
    await call(provider);
    broker.exchange();
    expect((await call(provider)).ok).toBe(true);
    expect(broker.state.exchanges).toBe(3);
  });

  it('asks no broker to say where the key comes from unless it may', async () => {
    const broker = revokingBroker(() => ({ expires_in: 86_400 }));
    const provider = providerFor(broker.fetcher);
    expect(await provider.keySource?.({ exchange: false })).toBe('none');
    expect(broker.state.exchanges).toBe(0);
    expect(await provider.keySource?.()).toBe('oidc_broker');
    expect(await provider.keySource?.({ exchange: false })).toBe('oidc_broker');
    expect(broker.state.exchanges).toBe(1);
  });

  it('keeps the fresh key when two calls report the same refused one', async () => {
    const broker = revokingBroker(() => ({ expires_in: 86_400 }));
    const resolver = resolverFor(broker.fetcher);
    const old = (await resolver()) ?? '';
    expect(resolver.reject(old)).toBe(true);
    const fresh = await resolver();
    expect(resolver.reject(old)).toBe(true);
    expect(await resolver()).toBe(fresh);
    expect(broker.state.exchanges).toBe(2);
  });

  it('runs concurrent refused calls through one exchange', async () => {
    const broker = revokingBroker(() => ({ expires_in: 86_400 }));
    const provider = providerFor(broker.fetcher);
    await call(provider);
    broker.exchange();
    const outcomes = await Promise.all([call(provider), call(provider), call(provider)]);
    expect(outcomes.map((outcome) => outcome.ok)).toEqual([true, true, true]);
    expect(broker.state.exchanges).toBe(3);
  });

  it('treats a denied model or a spent budget as that, and keeps the key', async () => {
    for (const [response, kind] of [
      [() => refusal(401, 'key_model_access_denied'), 'no_allowed_model'],
      [
        () => refusal(401, 'auth_error', 'API Key not allowed to access model. Allowed: a, b'),
        'no_allowed_model',
      ],
      [() => refusal(400, 'budget_exceeded'), 'limit_reached'],
      [() => refusal(429, 'budget_exceeded'), 'limit_reached'],
      [() => refusal(400, 'bad_request_error'), 'bad_request'],
    ] as const) {
      const broker = revokingBroker(() => ({ expires_in: 86_400 }));
      const provider = providerFor((input, init) =>
        urlOf(input) === BROKER ? broker.fetcher(input, init) : Promise.resolve(response())
      );
      const outcome = await call(provider);
      expect(outcome).toMatchObject({ ok: false, refusal: { class: kind } });
      expect(JSON.stringify(outcome)).not.toContain('Allowed');
      expect(broker.state.exchanges, kind).toBe(1);
    }
  });

  it('recognises an expired key that the gateway answers with 400', async () => {
    const broker = revokingBroker(() => ({ expires_in: 86_400 }));
    let expired = true;
    const provider = providerFor((input, init) => {
      if (urlOf(input) !== BROKER && expired) {
        expired = false;
        return Promise.resolve(refusal(400, 'expired_key'));
      }
      return broker.fetcher(input, init);
    });
    expect((await call(provider)).ok).toBe(true);
    expect(broker.state.exchanges).toBe(2);
  });

  it('checks a route-restricted key against the model list before calling it refused', async () => {
    const provider = liteLlmProvider({
      env: {},
      endpointUrl: 'http://127.0.0.1:4000',
      resolveKey: () => Promise.resolve('sk-route-restricted-1234'),
      fetch: (input) =>
        Promise.resolve(
          urlOf(input).endsWith('/v1/models')
            ? Response.json({ data: [] })
            : refusal(401, 'auth_error', 'Only proxy admin can use this route')
        ),
    });
    expect(await provider.keyStatus()).toMatchObject({ ok: true, usageMonthMicros: null });
  });

  it('never exchanges in a process that shares its identity', async () => {
    const broker = revokingBroker();
    const provider = providerFor(broker.fetcher, { exchangeIdentity: false });
    expect(await provider.keyPresent()).toBe(false);
    expect(await provider.keyStatus()).toMatchObject({ ok: false, error: 'key_missing' });
    expect(broker.state.exchanges).toBe(0);
  });
});

describe('which key may go where', () => {
  it('reads a key file up to 4 KiB and refuses a longer one', async () => {
    const file = join(dir, 'gateway.key');
    const env = { PANOPTES_LITELLM_KEY_FILE: file };
    const token = 'e'.repeat(4_095);
    await writeFile(file, token + '\n', { mode: 0o400 });
    expect(await readProviderKeyFile('litellm', env)).toBe(token);
    await rm(file);
    await writeFile(file, 'e'.repeat(4_097), { mode: 0o400 });
    expect(await readProviderKeyFile('litellm', env)).toBeNull();
  });

  it('sends a mounted or brokered key only to the configured or an allowlisted address', async () => {
    const file = join(dir, 'gateway.key');
    await writeFile(file, 'sk-mounted-key-1234', { mode: 0o400 });
    const env = {
      PANOPTES_LITELLM_BASE_URL: GATEWAY,
      PANOPTES_LITELLM_ALLOW_REMOTE_HTTPS: 'true',
      PANOPTES_LITELLM_KEY_FILE: file,
      PANOPTES_LITELLM_MODEL: 'review-standard',
    };
    const other = 'https://other.example.net';
    expect(externalKeyMayReach(GATEWAY, env)).toBe(true);
    expect(externalKeyMayReach(other, env)).toBe(false);
    expect(
      externalKeyMayReach(other, { ...env, PANOPTES_LITELLM_ALLOWED_HOSTS: 'other.example.net' })
    ).toBe(true);

    const seen: string[] = [];
    const fetcher: typeof fetch = (input) => {
      seen.push(urlOf(input));
      return Promise.resolve(answer({}, { 'x-litellm-response-cost': '0.001' }));
    };
    const moved = liteLlmProvider({ env, endpointUrl: other, fetch: fetcher });
    expect(await moved.keyPresent()).toBe(false);
    expect(await moved.keyStatus()).toMatchObject({ detail: 'address_not_allowed' });
    expect(await call(moved)).toMatchObject({ ok: false, charge: { sent: false } });
    expect(seen).toEqual([]);
    expect((await call(liteLlmProvider({ env, fetch: fetcher }))).ok).toBe(true);
  });

  it('says a saved key belongs elsewhere and never exchanges in its place', async () => {
    const broker = revokingBroker();
    const provider = liteLlmProvider({
      env: brokerEnv(),
      fetch: broker.fetcher,
      resolveKey: () => Promise.reject(new SavedKeyElsewhereError()),
    });
    expect(await provider.keyStatus()).toMatchObject({
      error: 'key_missing',
      detail: 'saved_key_elsewhere',
    });
    expect(await provider.keyPresent()).toBe(false);
    expect(await call(provider)).toMatchObject({ refusal: { kind: 'key_missing' } });
    expect(broker.state).toMatchObject({ exchanges: 0, refused: 0 });
  });

  it('says why a name can not be used once it is looked up', async () => {
    const lookedUp = (addresses: readonly string[], env: Record<string, string> = {}) =>
      liteLlmProvider({
        env: {
          PANOPTES_LITELLM_BASE_URL: GATEWAY,
          PANOPTES_LITELLM_ALLOWED_HOSTS: 'gateway.example.com',
          ...env,
        },
        resolveKey: () => Promise.resolve('sk-gateway-key-1234'),
        resolveHost: () => Promise.resolve(addresses),
      }).keyStatus();
    expect(await lookedUp(['10.0.0.8'])).toEqual({
      ok: false,
      error: 'invalid_setting',
      detail: 'address_private',
    });
    expect(await lookedUp([])).toMatchObject({ detail: 'address_unresolved' });
    for (const blocked of ['169.254.169.254', '127.0.0.1', 'fd00:ec2::254']) {
      expect(
        await lookedUp(['198.41.0.4', blocked], { PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK: 'true' }),
        blocked
      ).toEqual({ ok: false, error: 'invalid_setting' });
    }
  });

  it('says why the address in the environment is refused', () => {
    const allowed = { PANOPTES_LITELLM_ALLOWED_HOSTS: 'gateway.example.com,litellm.internal' };
    for (const [url, env, problem] of [
      ['', {}, null],
      [GATEWAY, {}, 'host_not_listed'],
      [GATEWAY, allowed, null],
      [GATEWAY, { PANOPTES_LITELLM_ALLOW_REMOTE_HTTPS: 'true' }, null],
      ['http://gateway.example.com', allowed, 'plain_http'],
      ['https://litellm.internal', allowed, 'private_network'],
      ['https://litellm.internal', { PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK: 'true' }, null],
      [
        'http://litellm.internal',
        { PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK: 'true' },
        'plain_http_private',
      ],
      ['https://169.254.169.254', allowed, 'blocked_address'],
      ['http://127.0.0.1:4000', allowed, 'host_not_listed'],
      ['http://127.0.0.1:4000', {}, null],
      ['https://user:secret@gateway.example.com', allowed, 'not_an_address'],
      ['gateway.example.com', allowed, 'not_an_address'],
    ] as const) {
      expect(
        liteLlmEnvironmentAddressProblem({ ...env, PANOPTES_LITELLM_BASE_URL: url }),
        url + JSON.stringify(env)
      ).toBe(problem);
    }
  });

  it('says a broken key file is broken and never exchanges in its place', async () => {
    const broker = revokingBroker();
    const env = { ...brokerEnv(), PANOPTES_LITELLM_KEY_FILE: join(dir, 'missing.key') };
    const provider = liteLlmProvider({ env, fetch: broker.fetcher });
    expect(await provider.keyStatus()).toMatchObject({
      error: 'key_missing',
      detail: 'key_file_unreadable',
    });
    expect(broker.state.exchanges).toBe(0);
  });
});

describe('what a call cost and which model answered', () => {
  const callWith = (response: () => Response, env: Record<string, string> = {}, model?: string) =>
    call(
      liteLlmProvider({
        env,
        endpointUrl: 'http://127.0.0.1:4000',
        defaultModel: model ?? 'review-standard',
        resolveKey: () => Promise.resolve('sk-gateway-key-1234'),
        fetch: () => Promise.resolve(response()),
      })
    );

  it('credits a zero cost only when the operator says the models are free', async () => {
    const free = () => answer({}, { 'x-litellm-response-cost': '0.0' });
    for (const usage of [
      { prompt_tokens: 150, completion_tokens: 30 },
      { prompt_tokens: 0, completion_tokens: 0 },
      null,
    ]) {
      expect(
        await callWith(() => answer({ usage }, { 'x-litellm-response-cost': '0' })),
        JSON.stringify(usage)
      ).toMatchObject({ ok: true, result: { costMicros: null } });
    }
    expect(await callWith(() => answer({ usage: { cost: 0 } }))).toMatchObject({
      ok: true,
      result: { costMicros: null },
    });
    expect(await callWith(free, { PANOPTES_LITELLM_ALLOW_ZERO_COST: 'true' })).toMatchObject({
      ok: true,
      result: { costMicros: 0 },
    });
    expect(await callWith(() => answer({}, { 'x-litellm-response-cost': '0.0001' }))).toMatchObject(
      { ok: true, result: { costMicros: 100 } }
    );
  });

  it('keeps an answer whose token details or usage are null, on every OpenAI-shaped wire', async () => {
    const reply = (model: string, usage: object | null) => () =>
      Promise.resolve(
        Response.json({
          id: 'x-1',
          model,
          choices: [{ finish_reason: 'stop', message: { content: '{"ok":true}' } }],
          usage,
        })
      );
    const nullDetails = {
      prompt_tokens: 100,
      completion_tokens: 10,
      cost: 0.0001,
      prompt_tokens_details: null,
    };
    const key = () => Promise.resolve('sk-' + 'a'.repeat(40));
    for (const usage of [nullDetails, null]) {
      const providers: ModelProvider[] = [
        openAiProvider({ env: {}, resolveKey: key, fetch: reply('gpt-6.1-sol', usage) }),
        openRouterProvider({
          env: {},
          resolveKey: () => Promise.resolve('sk-or-v1-' + 'a'.repeat(64)),
          fetch: reply('anthropic/claude-sonnet-5.5', usage),
        }),
        llamaCppProvider({ env: {}, fetch: reply('default', usage) }),
        ollamaProvider({ env: {}, fetch: reply('llama3.2', usage) }),
      ];
      for (const provider of providers) {
        expect(await call(provider), provider.name).toMatchObject({
          ok: true,
          result: { tokensIn: usage === null ? null : 100 },
        });
      }
    }
    expect(await callWith(() => answer({ usage: nullDetails }))).toMatchObject({
      ok: true,
      result: { tokensIn: 100, costMicros: 100 },
    });
  });

  it('sends a gateway name as it is written and matches the name that comes back', async () => {
    for (const [configured, wire, canonical] of [
      ['claude-opus-5@default', 'claude-opus-5@default', 'litellm/claude-opus-5@default'],
      ['Review-Standard', 'Review-Standard', 'litellm/Review-Standard'],
      ['LiteLLM/Review', 'Review', 'litellm/Review'],
      [
        'vertex_ai/deepseek-ai/deepseek-r1@001',
        'vertex_ai/deepseek-ai/deepseek-r1@001',
        'vertex_ai/deepseek-ai/deepseek-r1@001',
      ],
      [
        'bedrock/anthropic.claude-sonnet-5-v1:0',
        'bedrock/anthropic.claude-sonnet-5-v1:0',
        'bedrock/anthropic.claude-sonnet-5-v1:0',
      ],
    ] as const) {
      expect(resolveLiteLlmModel(profile, configured)).toMatchObject({
        wireModel: wire,
        canonicalModel: canonical,
      });
    }
    const bare = (model: string) => () => {
      const response = answer({ model });
      response.headers.delete('x-litellm-model-group');
      return response;
    };
    for (const [asked, returned] of [
      ['claude-opus-5@default', 'claude-opus-5'],
      ['Review-Standard', 'review-standard'],
      ['vertex_ai/deepseek-ai/deepseek-r1', 'deepseek-ai/deepseek-r1'],
      ['vertex_ai/deepseek-ai/deepseek-r1', 'deepseek-r1'],
    ] as const) {
      expect(await callWith(bare(returned), {}, asked)).toMatchObject({
        ok: true,
        result: { modelUsed: resolveLiteLlmModel(profile, asked)?.canonicalModel },
      });
    }
    expect(await callWith(bare('gpt-6.1-sol'), {}, 'review-standard')).toMatchObject({
      ok: true,
      result: { modelUsed: 'litellm/gpt-6.1-sol' },
    });
    const started = performance.now();
    await callWith(bare('@'.repeat(200_000) + '/'), {}, 'review-standard');
    expect(performance.now() - started).toBeLessThan(1_000);
  });

  it('refuses a default model that is not a model name instead of sending another one', () => {
    for (const bad of [
      'has space',
      'anthropic/*',
      '*',
      'a//b',
      'openrouter/auto',
      'x'.repeat(200),
    ]) {
      expect(resolveLiteLlmModel(profile, bad), bad).toBeNull();
      const provider = liteLlmProvider({
        env: { PANOPTES_LITELLM_MODEL: bad, PANOPTES_LITELLM_BASE_URL: 'http://127.0.0.1:4000' },
      });
      expect(provider.prepare(request, profile)).toMatchObject({
        ok: false,
        refusal: { class: 'no_allowed_model' },
      });
    }
    expect(resolveLiteLlmModel(profile)?.wireModel).toBe(profile.models[0]);
  });

  it('names at most the model ids one ledger row can hold', () => {
    const models = Array.from({ length: 8 }, (_, i) => `anthropic/model-${i}`);
    const full = { ...profile, models };
    const named = resolveLiteLlmModel(full, 'review-standard')?.requestedModels;
    expect(named).toHaveLength(MODEL_REQUESTED_MAX);
    expect(named?.[0]).toBe('litellm/review-standard');
    const direct = anthropicProvider({ env: {}, defaultModel: 'anthropic/claude-sonnet-5.5' });
    const prepared = direct.prepare(request, full);
    expect(prepared.ok && prepared.call.requestedModels).toHaveLength(MODEL_REQUESTED_MAX);
  });
});

describe('model discovery', () => {
  const discover = (names: readonly unknown[], modes: Record<string, string> = {}) =>
    discoverLiteLlmModels({
      env: {},
      endpointUrl: 'http://127.0.0.1:4000',
      resolveKey: () => Promise.resolve('sk-gateway-key-1234'),
      fetch: () =>
        Promise.resolve(
          Response.json({
            data: names.map((name) => ({
              model_name: name,
              model_info: { mode: modes[String(name)] ?? 'chat' },
            })),
          })
        ),
    });

  it('keeps names with a version or several slashes and counts the ones it leaves out', async () => {
    const found = await discover(
      [
        'claude-opus-5@default',
        'vertex_ai/deepseek-ai/r1',
        'Review',
        'review',
        'anthropic/*',
        7,
        'e',
      ],
      { e: 'embedding' }
    );
    expect(found).toMatchObject({ ok: true, truncated: false, skipped: 2 });
    expect(found.ok && found.models.map((model) => model.canonical_id)).toEqual([
      'litellm/claude-opus-5@default',
      'vertex_ai/deepseek-ai/r1',
      'litellm/Review',
      'litellm/review',
    ]);
  });

  const listing = (count: number, padding: number) =>
    Array.from({ length: count }, (_, i) => ({
      model_name: `model-${i}`,
      model_info: { mode: 'chat', max_input_tokens: 1_000, notes: 'x'.repeat(padding) },
    }));
  const served = async (modelInfo: () => Response) => {
    const paths: string[] = [];
    const found = await discoverLiteLlmModels({
      env: {},
      endpointUrl: 'http://127.0.0.1:4000',
      resolveKey: () => Promise.resolve('sk-gateway-key-1234'),
      fetch: (input) => {
        paths.push(new URL(urlOf(input)).pathname);
        return Promise.resolve(
          paths.at(-1) === '/model/info'
            ? modelInfo()
            : Response.json({ data: [{ id: 'plain-model', owned_by: 'openai' }] })
        );
      },
    });
    return { found, paths };
  };

  it('reads a list with several kilobytes for each model', async () => {
    const { found, paths } = await served(() => Response.json({ data: listing(250, 8_000) }));
    expect(found.ok && found.models).toHaveLength(250);
    expect(paths).toEqual(['/model/info']);
  });

  it('takes the plain list when the detailed one is too large or not a list', async () => {
    for (const answerWith of [
      () => Response.json({ data: listing(250, 20_000) }),
      () => Response.json({ detail: 'no models here' }),
      () => new Response('<html>'),
    ]) {
      const { found, paths } = await served(answerWith);
      expect(found).toMatchObject({ ok: true, source: 'v1_models' });
      expect(paths).toEqual(['/model/info', '/v1/models']);
    }
  });

  it('returns only text that the database can store', async () => {
    const providers = ['open\u0000ai', 'x'.repeat(63) + '\u{1F600}', '\u0000', 7];
    const { found } = await served(() =>
      Response.json({
        data: providers.map((custom_llm_provider, i) => ({
          model_name: `model-${i}`,
          litellm_params: { custom_llm_provider },
        })),
      })
    );
    const kept = found.ok ? found.models.map((model) => model.provider) : [];
    expect(kept).toEqual(['openai', 'x'.repeat(63) + '\uFFFD', null, null]);
    expect(kept.every((text) => text === null || text.isWellFormed())).toBe(true);
  });

  it('says when the list was cut', async () => {
    const found = await discover(Array.from({ length: 251 }, (_, i) => `model-${i}`));
    expect(found.ok && [found.models.length, found.truncated]).toEqual([250, true]);
  });
});
