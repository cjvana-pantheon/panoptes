import { once } from 'node:events';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DEFAULT_MODEL_PROFILES, type ModelRequest, briefSchema, untrusted } from '@panoptes/core';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  LLAMACPP_DEFAULT_BASE_URL,
  LLAMACPP_DEFAULT_MODEL,
  LLAMACPP_NO_AUTH_SENTINEL,
  llamaCppProvider,
  resolveAndVerifyLlamaCppHost,
  servedModelMatchesRequested,
  validateLlamaCppEndpointUrl,
  verifyLlamaCppResolvedHost,
} from './index.js';

const FAKE_LLAMACPP_TOKEN = 'llamacpp-local-bearer-token-9876543210';

const remediationBriefSchema = z.strictObject({
  root_cause: z.string().min(1),
  steps: z.array(z.string().min(1)).min(1),
  confidence: z.enum(['low', 'medium', 'high']),
});

interface MockLlamaServerState {
  requiredApiKey: string | null;
  healthStatus: number;
  healthBody: unknown;
  modelsStatus: number;
  modelsBody: unknown;
  chatStatus: number;
  chatDelayMs: number;
  redirectLocation: string | null;
  responseModel: string | undefined;
  chatReply: unknown;
  oversizedResponse: boolean;
  requests: {
    method: string;
    url: string;
    authorization: string | undefined;
    body: unknown;
  }[];
}

async function startMockLlamaServer(initial: Partial<MockLlamaServerState> = {}) {
  const state: MockLlamaServerState = {
    requiredApiKey: null,
    healthStatus: 200,
    healthBody: { status: 'ok' },
    modelsStatus: 200,
    modelsBody: {
      object: 'list',
      data: [{ id: 'qwen2.5-coder-7b-instruct-q4_k_m.gguf', object: 'model' }],
    },
    chatStatus: 200,
    chatDelayMs: 0,
    redirectLocation: null,
    responseModel: '/models/Qwen2.5-Coder-7B-Instruct-Q4_K_M.gguf',
    chatReply: {
      summary: 'Observed repeated failed sign-ins followed by one success.',
      rationale: 'Short burst may indicate password guessing or an expired client credential.',
      verdict: 'needs_more_data',
      next_step: 'ask_owner',
      evidence: [1],
    },
    oversizedResponse: false,
    requests: [],
    ...initial,
  };

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      const rawBody = Buffer.concat(chunks).toString('utf8');
      let parsedBody: unknown = undefined;
      if (rawBody.length > 0) {
        try {
          parsedBody = JSON.parse(rawBody);
        } catch {
          parsedBody = rawBody;
        }
      }
      const method = req.method ?? 'GET';
      const url = req.url ?? '/';
      const authorization = req.headers.authorization;
      state.requests.push({ method, url, authorization, body: parsedBody });

      const finish = () => {
        if (state.redirectLocation !== null) {
          res.writeHead(302, { location: state.redirectLocation });
          res.end();
          return;
        }

        if (method === 'GET' && url === '/health') {
          res.writeHead(state.healthStatus, { 'content-type': 'application/json' });
          res.end(JSON.stringify(state.healthBody));
          return;
        }

        const expectedAuth =
          state.requiredApiKey !== null ? 'Bearer ' + state.requiredApiKey : null;
        if (expectedAuth !== null && authorization !== expectedAuth) {
          res.writeHead(401, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: { code: 401, message: 'Invalid API key' } }));
          return;
        }

        if (method === 'GET' && url === '/v1/models') {
          res.writeHead(state.modelsStatus, { 'content-type': 'application/json' });
          res.end(JSON.stringify(state.modelsBody));
          return;
        }

        if (method === 'POST' && url === '/v1/chat/completions') {
          if (state.oversizedResponse) {
            const huge = 'x'.repeat(4 * 1024 * 1024 + 1024);
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ choices: [{ message: { content: huge } }] }));
            return;
          }
          if (state.chatStatus !== 200) {
            res.writeHead(state.chatStatus, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ error: { message: 'server error' } }));
            return;
          }
          res.writeHead(200, {
            'content-type': 'application/json',
            'x-request-id': 'llamacpp-req-42',
          });
          res.end(
            JSON.stringify({
              id: 'chatcmpl-llamacpp-1',
              ...(state.responseModel !== undefined ? { model: state.responseModel } : {}),
              choices: [
                {
                  index: 0,
                  finish_reason: 'stop',
                  message: {
                    role: 'assistant',
                    content:
                      typeof state.chatReply === 'string'
                        ? state.chatReply
                        : JSON.stringify(state.chatReply),
                  },
                },
              ],
              usage: {
                prompt_tokens: 184,
                completion_tokens: 46,
                prompt_tokens_details: { cached_tokens: 32 },
              },
            })
          );
          return;
        }

        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: { message: 'not found' } }));
      };

      if (state.chatDelayMs > 0 && method === 'POST') {
        const timer = setTimeout(finish, state.chatDelayMs);
        res.on('close', () => clearTimeout(timer));
        return;
      }
      finish();
    });
  });

  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Expected TCP port');
  return {
    port: addr.port,
    origin: `http://127.0.0.1:${addr.port}`,
    state,
    close: async () => {
      server.close();
      await once(server, 'close');
    },
  };
}

let tempDir: string;

beforeEach(async () => {
  tempDir = await mkdtemp(join(tmpdir(), 'panoptes-llamacpp-test-'));
});

afterEach(async () => {
  await rm(tempDir, { recursive: true, force: true });
});

describe('llama.cpp (llama-server) endpoint validation & SSRF guard', () => {
  it('allows loopback defaults, normalizes /v1, and blocks metadata, link-local, plain HTTP remote, query, fragment, and arbitrary paths', async () => {
    expect(LLAMACPP_DEFAULT_BASE_URL).toBe('http://127.0.0.1:8080');
    expect(LLAMACPP_DEFAULT_MODEL).toBe('llamacpp/default');
    expect(validateLlamaCppEndpointUrl(undefined)).toBe('http://127.0.0.1:8080');
    expect(validateLlamaCppEndpointUrl('')).toBe('http://127.0.0.1:8080');
    expect(validateLlamaCppEndpointUrl('http://127.0.0.1:8080/v1')).toBe('http://127.0.0.1:8080');
    expect(validateLlamaCppEndpointUrl('http://127.0.0.1:8080/v1/')).toBe('http://127.0.0.1:8080');
    expect(validateLlamaCppEndpointUrl('http://localhost:8080')).toBe('http://localhost:8080');
    expect(validateLlamaCppEndpointUrl('http://[::1]:8080')).toBe('http://[::1]:8080');

    // Cloud metadata, link-local, unspecified, IPv4-mapped IPv6, and AWS IPv6 IMDS are ALWAYS blocked.
    for (const blocked of [
      'http://169.254.169.254',
      'http://169.254.169.254/latest/meta-data',
      'http://[fe80::1]:8080',
      'http://[::ffff:169.254.169.254]:8080',
      'http://[fd00:ec2::254]:8080',
      'http://[fd00:ec2::1]:8080',
      'http://0.0.0.0:8080',
      'http://100.64.0.1:8080',
    ]) {
      expect(
        validateLlamaCppEndpointUrl(blocked, { allowPrivateHost: true, allowRemoteHttps: true }),
        blocked
      ).toBeNull();
    }

    // Credentials, queries, fragments, non-HTTP schemes, and arbitrary subpaths are rejected.
    for (const bad of [
      'http://user:pass@127.0.0.1:8080',
      'http://127.0.0.1:8080?debug=1',
      'http://127.0.0.1:8080#frag',
      'http://127.0.0.1:8080/v1/chat/completions',
      'http://127.0.0.1:8080/api/tags',
      'file:///etc/passwd',
      'ftp://127.0.0.1:8080',
    ]) {
      expect(
        validateLlamaCppEndpointUrl(bad, { allowPrivateHost: true, allowRemoteHttps: true }),
        bad
      ).toBeNull();
    }

    // Private LAN requires explicit opt-in.
    expect(validateLlamaCppEndpointUrl('http://192.168.1.40:8080')).toBeNull();
    expect(validateLlamaCppEndpointUrl('http://10.0.0.15:8080')).toBeNull();
    expect(validateLlamaCppEndpointUrl('http://gpu-box.lan:8080')).toBeNull();
    expect(
      validateLlamaCppEndpointUrl('http://192.168.1.40:8080', { allowPrivateHost: true })
    ).toBe('http://192.168.1.40:8080');
    expect(
      validateLlamaCppEndpointUrl('http://gpu-box.local:8080/v1', { allowPrivateHost: true })
    ).toBe('http://gpu-box.local:8080');

    // Remote hosts require HTTPS AND explicit allowRemoteHttps opt-in.
    expect(validateLlamaCppEndpointUrl('http://llm.example.com:8080')).toBeNull();
    expect(
      validateLlamaCppEndpointUrl('http://llm.example.com:8080', { allowRemoteHttps: true })
    ).toBeNull();
    expect(validateLlamaCppEndpointUrl('https://llm.example.com')).toBeNull();
    expect(
      validateLlamaCppEndpointUrl('https://llm.example.com/v1', { allowRemoteHttps: true })
    ).toBe('https://llm.example.com');

    // DNS rebinding to metadata, loopback, or public HTTP is blocked.
    expect(
      await verifyLlamaCppResolvedHost('https://llm.example.com', { allowRemoteHttps: true }, () =>
        Promise.resolve(['169.254.169.254'])
      )
    ).toBe(false);
    expect(
      await verifyLlamaCppResolvedHost('https://llm.example.com', { allowRemoteHttps: true }, () =>
        Promise.resolve(['127.0.0.1'])
      )
    ).toBe(false);
    expect(
      await resolveAndVerifyLlamaCppHost(
        'http://llama.local:8080',
        { allowPrivateHost: true },
        () => Promise.resolve(['fd00:ec2::254'])
      )
    ).toBeNull();
    expect(
      await verifyLlamaCppResolvedHost(
        'http://llama.local:8080',
        { allowPrivateHost: true, allowRemoteHttps: false },
        () => Promise.resolve(['93.184.216.34'])
      )
    ).toBe(false);
  });
});

describe('llama.cpp (llama-server) live loopback HTTP integration', () => {
  it('executes keyless /v1/chat/completions with strict json_schema grammar, scrubs secrets, normalizes GGUF model id, and tracks $0.00 cost', async () => {
    const mock = await startMockLlamaServer();
    try {
      const adapter = llamaCppProvider({
        env: { PANOPTES_LLAMACPP_BASE_URL: `${mock.origin}/v1` },
      });
      expect(adapter.name).toBe('llamacpp');
      expect(await adapter.keyPresent()).toBe(true);

      const caseRequest: ModelRequest<z.output<typeof briefSchema>> = {
        profile: 'investigation',
        purpose: 'case:llamacpp-1',
        messages: [
          { role: 'system', content: ['You are a defensive analyst.'] },
          {
            role: 'user',
            content: [
              'Inspect alert containing ',
              untrusted('Bearer topsecret_token_abcdef123456'),
            ],
          },
        ],
        output: { name: 'case_brief', schema: briefSchema },
        maxOutputTokens: 512,
      };

      const prepared = adapter.prepare(caseRequest, DEFAULT_MODEL_PROFILES.investigation);
      expect(prepared.ok).toBe(true);
      if (!prepared.ok) return;
      expect(prepared.call.boundMicros).toBe(0);
      expect(prepared.call.requestedModels).toEqual(['llamacpp/default']);
      expect(prepared.call.redactions).toBeGreaterThan(0);

      const outcome = await prepared.call.send();
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) return;

      expect(outcome.result.costMicros).toBe(0);
      expect(outcome.result.tokensIn).toBe(184);
      expect(outcome.result.tokensOut).toBe(46);
      expect(outcome.result.tokensCached).toBe(32);
      expect(outcome.result.modelUsed).toBe('llamacpp/qwen2.5-coder-7b-instruct-q4_k_m');
      expect(
        servedModelMatchesRequested(prepared.call.requestedModels, outcome.result.modelUsed!)
      ).toBe(true);
      expect(outcome.result.providerRequestId).toBe('chatcmpl-llamacpp-1');
      expect(outcome.result.output).toEqual({
        kind: 'object',
        value: {
          untrusted: true,
          data: mock.state.chatReply,
        },
      });

      const chatReq = mock.state.requests[0];
      expect(chatReq?.method).toBe('POST');
      expect(chatReq?.url).toBe('/v1/chat/completions');
      expect(chatReq?.authorization).toBeUndefined();
      expect(chatReq?.body).toMatchObject({
        model: 'default',
        max_tokens: 512,
        stream: false,
        response_format: {
          type: 'json_schema',
          json_schema: {
            name: 'case_brief',
            strict: true,
          },
        },
      });
      expect(JSON.stringify(chatReq?.body)).not.toContain('topsecret_token_abcdef123456');

      // Also verify remediation_brief json_schema request payload.
      mock.state.chatReply = {
        root_cause: 'Missing role check on admin mutation handler.',
        steps: ['Require admin scope before executing update.', 'Add regression test.'],
        confidence: 'high',
      };
      const remPrepared = adapter.prepare(
        {
          profile: 'audit_review',
          purpose: 'finding:llamacpp-rem-1',
          messages: [{ role: 'user', content: ['Draft defensive remediation steps.'] }],
          output: { name: 'remediation_brief', schema: remediationBriefSchema },
          maxOutputTokens: 300,
        },
        DEFAULT_MODEL_PROFILES.audit_review
      );
      expect(remPrepared.ok).toBe(true);
      if (!remPrepared.ok) return;
      const remOutcome = await remPrepared.call.send();
      expect(remOutcome.ok).toBe(true);
      expect(mock.state.requests[1]?.body).toMatchObject({
        response_format: {
          type: 'json_schema',
          json_schema: { name: 'remediation_brief', strict: true },
        },
      });
    } finally {
      await mock.close();
    }
  });

  it('sends optional Authorization Bearer header from secret file, resolveKey, or env and fails closed on unauthorized server', async () => {
    const mock = await startMockLlamaServer({
      requiredApiKey: FAKE_LLAMACPP_TOKEN,
      responseModel: 'qwen2.5-coder-7b',
    });
    const keyFile = join(tempDir, 'llamacpp.key');
    await writeFile(keyFile, FAKE_LLAMACPP_TOKEN + '\n', { mode: 0o600 });

    try {
      // 1. Keyless request against --api-key protected server fails with unauthorized.
      const keyless = llamaCppProvider({
        env: { PANOPTES_LLAMACPP_BASE_URL: mock.origin },
        resolveKey: () => Promise.resolve(LLAMACPP_NO_AUTH_SENTINEL),
      });
      expect(await keyless.keyStatus()).toEqual({ ok: false, error: 'unauthorized' });

      // 2. Secret file PANOPTES_LLAMACPP_KEY_FILE sends Bearer header on /v1/models and /v1/chat/completions.
      const viaFile = llamaCppProvider({
        env: {
          PANOPTES_LLAMACPP_BASE_URL: mock.origin,
          PANOPTES_LLAMACPP_KEY_FILE: keyFile,
        },
        defaultModel: 'llamacpp/qwen2.5-coder-7b',
      });
      expect(await viaFile.keyStatus()).toEqual({
        ok: true,
        limitMicros: null,
        limitReset: null,
        usageMonthMicros: 0,
        usageDayMicros: 0,
      });
      const prepared = viaFile.prepare(
        {
          profile: 'investigation',
          purpose: 'case:llamacpp-auth',
          messages: [{ role: 'user', content: ['Review auth signal'] }],
          output: { name: 'case_brief', schema: briefSchema },
          maxOutputTokens: 256,
        },
        DEFAULT_MODEL_PROFILES.investigation
      );
      expect(prepared.ok).toBe(true);
      if (!prepared.ok) return;
      const outcome = await prepared.call.send();
      expect(outcome.ok).toBe(true);
      const lastReq = mock.state.requests.at(-1);
      expect(lastReq?.authorization).toBe('Bearer ' + FAKE_LLAMACPP_TOKEN);

      // 3. Process env PANOPTES_LLAMACPP_API_KEY works when PANOPTES_LLAMACPP_KEY_FILE is unset.
      const viaEnv = llamaCppProvider({
        env: {
          PANOPTES_LLAMACPP_BASE_URL: mock.origin,
          PANOPTES_LLAMACPP_API_KEY: FAKE_LLAMACPP_TOKEN,
        },
      });
      expect(await viaEnv.keyStatus()).toMatchObject({ ok: true });

      // 4. Explicit broken PANOPTES_LLAMACPP_KEY_FILE fails closed instead of falling back to env key.
      const brokenFile = llamaCppProvider({
        env: {
          PANOPTES_LLAMACPP_BASE_URL: mock.origin,
          PANOPTES_LLAMACPP_KEY_FILE: join(tempDir, 'missing.key'),
          PANOPTES_LLAMACPP_API_KEY: FAKE_LLAMACPP_TOKEN,
        },
      });
      expect(await brokenFile.keyStatus()).toEqual({ ok: false, error: 'unauthorized' });
    } finally {
      await mock.close();
    }
  });

  it('probes /health and /v1/models, handles 503 loading model, enforces DNS pinning, blocks redirects, and respects timeouts and byte caps', async () => {
    const mock = await startMockLlamaServer();
    try {
      // 1. /health returns 503 while model is loading -> unavailable.
      mock.state.healthStatus = 503;
      mock.state.healthBody = { error: { code: 503, message: 'Loading model' } };
      const loadingAdapter = llamaCppProvider({
        env: { PANOPTES_LLAMACPP_BASE_URL: mock.origin },
      });
      expect(await loadingAdapter.keyStatus()).toEqual({ ok: false, error: 'unavailable' });

      // 2. /health 404 (OpenAI-compatible proxy without /health) falls through cleanly to /v1/models.
      mock.state.healthStatus = 404;
      mock.state.healthBody = { error: { message: 'not found' } };
      expect(await loadingAdapter.keyStatus()).toMatchObject({ ok: true });

      // 3. DNS pinning performs exactly one lookup (no TOCTOU re-resolution).
      mock.state.healthStatus = 200;
      mock.state.healthBody = { status: 'ok' };
      let resolveCalls = 0;
      const pinnedAdapter = llamaCppProvider({
        env: { PANOPTES_LLAMACPP_BASE_URL: `http://localhost:${mock.port}` },
        resolveHost: () => {
          resolveCalls += 1;
          return Promise.resolve(resolveCalls === 1 ? ['127.0.0.1'] : ['169.254.169.254']);
        },
      });
      const prepared = pinnedAdapter.prepare(
        {
          profile: 'triage',
          purpose: 'case:llamacpp-pin',
          messages: [{ role: 'user', content: ['Classify signal'] }],
          output: { name: 'case_brief', schema: briefSchema },
          maxOutputTokens: 128,
        },
        DEFAULT_MODEL_PROFILES.triage
      );
      expect(prepared.ok).toBe(true);
      if (!prepared.ok) return;
      expect((await prepared.call.send()).ok).toBe(true);
      expect(resolveCalls).toBe(1);

      // 4. 3xx redirects are never followed.
      mock.state.redirectLocation = 'http://169.254.169.254/latest/meta-data/';
      const redirPrepared = loadingAdapter.prepare(
        {
          profile: 'triage',
          purpose: 'case:llamacpp-redir',
          messages: [{ role: 'user', content: ['Classify signal'] }],
          maxOutputTokens: 64,
        },
        DEFAULT_MODEL_PROFILES.triage
      );
      expect(redirPrepared.ok).toBe(true);
      if (!redirPrepared.ok) return;
      const redirOutcome = await redirPrepared.call.send();
      expect(redirOutcome.ok).toBe(false);
      mock.state.redirectLocation = null;

      // 5. Oversized response body is aborted with too_large.
      mock.state.oversizedResponse = true;
      const bigPrepared = loadingAdapter.prepare(
        {
          profile: 'triage',
          purpose: 'case:llamacpp-big',
          messages: [{ role: 'user', content: ['Classify signal'] }],
          maxOutputTokens: 64,
        },
        DEFAULT_MODEL_PROFILES.triage
      );
      expect(bigPrepared.ok).toBe(true);
      if (!bigPrepared.ok) return;
      const bigOutcome = await bigPrepared.call.send();
      expect(bigOutcome).toMatchObject({
        ok: false,
        refusal: { kind: 'provider_error', class: 'too_large' },
      });
      mock.state.oversizedResponse = false;

      // 6. Request timeout aborts cleanly with timeout refusal.
      mock.state.chatDelayMs = 250;
      const slowPrepared = loadingAdapter.prepare(
        {
          profile: 'triage',
          purpose: 'case:llamacpp-timeout',
          messages: [{ role: 'user', content: ['Classify signal'] }],
          maxOutputTokens: 64,
          timeoutMs: 40,
        },
        DEFAULT_MODEL_PROFILES.triage
      );
      expect(slowPrepared.ok).toBe(true);
      if (!slowPrepared.ok) return;
      const slowOutcome = await slowPrepared.call.send();
      expect(slowOutcome).toMatchObject({
        ok: false,
        refusal: { kind: 'provider_error', class: 'timeout' },
      });
    } finally {
      await mock.close();
    }
  });
});
