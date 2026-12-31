import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DEFAULT_MODEL_PROFILES, type ModelRequest, untrusted } from '@panoptes/core';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  ANTHROPIC_VERSION,
  LLAMACPP_NO_AUTH_SENTINEL,
  OLLAMA_NO_AUTH_SENTINEL,
  alertSinkSecretAad,
  anthropicBaseUrl,
  anthropicProvider,
  createModelProvider,
  dispatchModelCall,
  geminiBaseUrl,
  geminiProvider,
  isValidProviderKey,
  maskOpaqueSecret,
  maskProviderKey,
  ollamaProvider,
  openAiBaseUrl,
  openAiProvider,
  openModelProviderSecret,
  openOpaqueSecret,
  readProviderKeyFile,
  resolveAndVerifyOllamaHost,
  sealModelProviderSecret,
  sealOpaqueSecret,
  servedModelMatchesRequested,
  unwrapJsonFence,
  validateOllamaEndpointUrl,
  verifyOllamaResolvedHost,
} from './index.js';

// Synthetic test credentials constructed from parts (never live keys).
const FAKE_OPENROUTER_KEY = ['sk', 'or', 'v1', 'A1B2C3D4E5F6G7H8I9J0K1L2M3N4O5P6'].join('-');
const FAKE_ANTHROPIC_KEY = ['sk', 'ant', 'api03', 'A1B2C3D4E5F6G7H8I9J0K1L2M3N4'].join('-');
const FAKE_OPENAI_KEY = ['sk', 'proj', 'Z9Y8X7W6V5U4T3S2R1Q0P9O8N7M6'].join('-');
const FAKE_GEMINI_KEY = 'AIza' + 'SyD1234567890abcdefghijklmnopqrstuvwx';
const FAKE_OLLAMA_KEY = 'ollama-local-token-12345678';
const FAKE_LLAMACPP_KEY = 'llamacpp-local-token-87654321';
const FAKE_LITELLM_KEY = ['sk', 'litellm', 'virtual', '9988776655443322'].join('-');
const bodyText = (init?: RequestInit): string => (typeof init?.body === 'string' ? init.body : '');

const structuredSchema = z.strictObject({
  verdict: z.enum(['benign', 'suspicious']),
  summary: z.string().min(1),
});

function sampleRequest(
  profile: ModelRequest['profile'] = 'investigation'
): ModelRequest<z.output<typeof structuredSchema>> {
  return {
    profile,
    purpose: 'case:fixture-1',
    messages: [
      { role: 'system', content: ['You are a defensive analyst.'] },
      { role: 'user', content: ['Review token ', untrusted('Bearer secret_tok_1234567890abcdef')] },
    ],
    output: { name: 'case_brief', schema: structuredSchema },
    maxOutputTokens: 256,
  };
}

let tempDir: string;

beforeEach(async () => {
  tempDir = await mkdtemp(join(tmpdir(), 'panoptes-models-multi-'));
});

afterEach(async () => {
  await rm(tempDir, { recursive: true, force: true });
});

describe('multi-provider secret box and opaque secret box', () => {
  it('validates, masks, seals, and opens keys for all 7 LLM providers with distinct AADs', () => {
    const master = randomBytes(32);
    const cases = [
      ['openrouter', FAKE_OPENROUTER_KEY, 'sk-or-v1-...O5P6'],
      ['anthropic', FAKE_ANTHROPIC_KEY, 'sk-ant-...M3N4'],
      ['openai', FAKE_OPENAI_KEY, 'sk-proj-...N7M6'],
      ['gemini', FAKE_GEMINI_KEY, 'AIza...uvwx'],
      ['ollama', OLLAMA_NO_AUTH_SENTINEL, 'local-no-auth'],
      ['ollama', FAKE_OLLAMA_KEY, 'ollama-...5678'],
      ['llamacpp', LLAMACPP_NO_AUTH_SENTINEL, 'local-no-auth'],
      ['llamacpp', FAKE_LLAMACPP_KEY, 'llamacpp-...4321'],
      ['litellm', FAKE_LITELLM_KEY, 'sk-...3322'],
      ['litellm', 'gateway-token-abcdef1234', 'litellm-...1234'],
    ] as const;

    for (const [provider, key, expectedMask] of cases) {
      expect(isValidProviderKey(provider, key)).toBe(true);
      expect(maskProviderKey(provider, key)).toBe(expectedMask);
      const sealed = sealModelProviderSecret(provider, key, master);
      expect(sealed.keyMasked).toBe(expectedMask);
      expect(openModelProviderSecret(provider, sealed, master)).toBe(key);

      // Cross-provider AAD swap must fail authentication.
      const wrongProvider = provider === 'anthropic' ? 'openai' : 'anthropic';
      expect(() => openModelProviderSecret(wrongProvider, sealed, master)).toThrow(
        'Could not decrypt stored model provider secret'
      );
    }
  });

  it('seals and authenticates opaque alert sink secrets bound to sink ID AAD', () => {
    const master = randomBytes(32);
    const sinkId = '11111111-1111-4111-8111-111111111111';
    const otherId = '22222222-2222-4222-8222-222222222222';
    const webhookUrl = 'https://hooks.slack.com/services/T0000/B0000/secretToken9876';

    const sealed = sealOpaqueSecret(alertSinkSecretAad(sinkId), webhookUrl, master);
    expect(sealed.secretMasked).toBe('https://hooks.slack.com/...9876');
    expect(sealed.secretFingerprint).toMatch(/^[0-9a-f]{64}$/);
    expect(openOpaqueSecret(alertSinkSecretAad(sinkId), sealed, master)).toBe(webhookUrl);

    expect(() => openOpaqueSecret(alertSinkSecretAad(otherId), sealed, master)).toThrow(
      'Could not decrypt stored secret'
    );
    expect(maskOpaqueSecret('short')).toBe('****');
    expect(maskOpaqueSecret('abcdef123456')).toBe('abcd...3456');
  });

  it('reads per-provider secret files safely', async () => {
    const anthropicPath = join(tempDir, 'anthropic.key');
    await writeFile(anthropicPath, FAKE_ANTHROPIC_KEY + '\n', { mode: 0o600 });
    expect(
      await readProviderKeyFile('anthropic', { PANOPTES_ANTHROPIC_KEY_FILE: anthropicPath })
    ).toBe(FAKE_ANTHROPIC_KEY);

    const geminiPath = join(tempDir, 'gemini.key');
    await writeFile(geminiPath, FAKE_GEMINI_KEY + '\n', { mode: 0o600 });
    expect(await readProviderKeyFile('gemini', { PANOPTES_GEMINI_KEY_FILE: geminiPath })).toBe(
      FAKE_GEMINI_KEY
    );

    expect(
      await readProviderKeyFile('openai', { PANOPTES_OPENAI_KEY_FILE: 'relative/path.key' })
    ).toBeNull();
  });
});

describe('Anthropic direct adapter', () => {
  it('sends Messages API headers, forced tool schema, redacts inputs, and computes usage cost', async () => {
    let seenUrl = '';
    let seenHeaders: Headers | undefined;
    let seenBody: Record<string, unknown> | undefined;

    const fetcher: typeof fetch = (input, init) => {
      seenUrl =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      seenHeaders = new Headers(init?.headers);
      seenBody = JSON.parse(bodyText(init)) as Record<string, unknown>;
      return Promise.resolve(
        Response.json({
          id: 'msg_01fixture',
          model: 'claude-sonnet-5.5',
          stop_reason: 'tool_use',
          content: [
            {
              type: 'tool_use',
              name: 'case_brief',
              input: { verdict: 'suspicious', summary: 'Observed unusual admin elevation.' },
            },
          ],
          usage: {
            input_tokens: 1000,
            output_tokens: 200,
            cache_creation_input_tokens: 0,
            cache_read_input_tokens: 100,
          },
        })
      );
    };

    const adapter = anthropicProvider({
      env: { PANOPTES_ANTHROPIC_BASE_URL: 'http://127.0.0.1:4101' },
      fetch: fetcher,
      resolveKey: () => Promise.resolve(FAKE_ANTHROPIC_KEY),
    });

    const prepared = adapter.prepare(sampleRequest(), DEFAULT_MODEL_PROFILES.investigation);
    expect(prepared.ok).toBe(true);
    if (!prepared.ok) return;
    expect(prepared.call.redactions).toBeGreaterThan(0);

    const outcome = await prepared.call.send();
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;

    expect(seenUrl).toBe('http://127.0.0.1:4101/v1/messages');
    expect(seenHeaders?.get('x-api-key')).toBe(FAKE_ANTHROPIC_KEY);
    expect(seenHeaders?.get('anthropic-version')).toBe(ANTHROPIC_VERSION);
    expect(seenBody?.model).toBe('claude-sonnet-5.5');
    expect(seenBody?.system).toContain('defensive analyst');
    expect(JSON.stringify(seenBody)).not.toContain('secret_tok_1234567890abcdef');

    expect(outcome.result.modelUsed).toBe('anthropic/claude-sonnet-5.5');
    expect(outcome.result.tokensIn).toBe(1000);
    expect(outcome.result.tokensOut).toBe(200);
    expect(outcome.result.tokensCached).toBe(100);
    // 1000 * 3 + 200 * 15 + 100 * 0.3 = 3000 + 3000 + 30 = 6030 micros
    expect(outcome.result.costMicros).toBe(6030);
    expect(outcome.result.output).toEqual({
      kind: 'object',
      value: {
        untrusted: true,
        data: { verdict: 'suspicious', summary: 'Observed unusual admin elevation.' },
      },
    });
  });

  it('rejects non-loopback custom Anthropic base URLs and verifies keyStatus', async () => {
    expect(anthropicBaseUrl({ PANOPTES_ANTHROPIC_BASE_URL: 'https://evil.example' })).toBeNull();
    expect(anthropicBaseUrl({ PANOPTES_ANTHROPIC_BASE_URL: 'http://127.0.0.1:9999' })).toBe(
      'http://127.0.0.1:9999/v1'
    );

    const adapter = anthropicProvider({
      env: {},
      fetch: () => Promise.resolve(Response.json({ data: [{ id: 'claude-sonnet-5.5' }] })),
      resolveKey: () => Promise.resolve(FAKE_ANTHROPIC_KEY),
    });
    expect(await adapter.keyStatus()).toEqual({
      ok: true,
      limitMicros: null,
      limitReset: null,
      usageMonthMicros: 0,
      usageDayMicros: 0,
    });
  });
});

describe('OpenAI direct adapter', () => {
  it('enforces store=false ZDR, json_schema strict mode, unwraps JSON fences, and accounts usage', async () => {
    let seenBody: Record<string, unknown> | undefined;
    const adapter = openAiProvider({
      env: { PANOPTES_OPENAI_BASE_URL: 'http://127.0.0.1:4102' },
      resolveKey: () => Promise.resolve(FAKE_OPENAI_KEY),
      fetch: (_input, init) => {
        seenBody = JSON.parse(bodyText(init)) as Record<string, unknown>;
        return Promise.resolve(
          Response.json({
            id: 'chatcmpl-fixture1',
            model: 'gpt-6.1-sol',
            choices: [
              {
                finish_reason: 'stop',
                message: {
                  content: '```json\n{"verdict":"benign","summary":"Expected deploy burst."}\n```',
                },
              },
            ],
            usage: {
              prompt_tokens: 500,
              completion_tokens: 100,
              prompt_tokens_details: { cached_tokens: 100 },
            },
          })
        );
      },
    });

    const prepared = adapter.prepare(sampleRequest(), DEFAULT_MODEL_PROFILES.investigation);
    expect(prepared.ok).toBe(true);
    if (!prepared.ok) return;
    const outcome = await prepared.call.send();
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;

    expect(seenBody?.store).toBe(false);
    expect(seenBody?.model).toBe('gpt-6.1-sol');
    expect(seenBody?.response_format).toMatchObject({
      type: 'json_schema',
      json_schema: { name: 'case_brief', strict: true },
    });
    expect(outcome.result.modelUsed).toBe('openai/gpt-6.1-sol');
    expect(outcome.result.costMicros).toBeGreaterThan(0);
    expect(outcome.result.output.kind).toBe('object');
    expect(openAiBaseUrl({ PANOPTES_OPENAI_BASE_URL: 'http://10.0.0.1:8080' })).toBeNull();
  });
});

describe('Google Gemini direct adapter', () => {
  it('sends x-goog-api-key header (never query param), JSON responseMimeType, and parses usageMetadata', async () => {
    let seenUrl = '';
    let seenHeaders: Headers | undefined;
    let seenBody: Record<string, unknown> | undefined;

    const adapter = geminiProvider({
      env: { PANOPTES_GEMINI_BASE_URL: 'http://127.0.0.1:4103' },
      resolveKey: () => Promise.resolve(FAKE_GEMINI_KEY),
      defaultModel: 'google/gemini-4-hydrogen',
      fetch: (input, init) => {
        seenUrl =
          typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
        seenHeaders = new Headers(init?.headers);
        seenBody = JSON.parse(bodyText(init)) as Record<string, unknown>;
        return Promise.resolve(
          Response.json({
            responseId: 'gem-resp-1',
            modelVersion: 'gemini-4-hydrogen',
            candidates: [
              {
                finishReason: 'STOP',
                content: {
                  parts: [{ text: '{"verdict":"benign","summary":"No policy violations."}' }],
                },
              },
            ],
            usageMetadata: {
              promptTokenCount: 400,
              candidatesTokenCount: 80,
              cachedContentTokenCount: 0,
            },
          })
        );
      },
    });

    const prepared = adapter.prepare(sampleRequest('triage'), DEFAULT_MODEL_PROFILES.triage);
    expect(prepared.ok).toBe(true);
    if (!prepared.ok) return;
    const outcome = await prepared.call.send();
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;

    expect(seenUrl).toBe('http://127.0.0.1:4103/v1beta/models/gemini-4-hydrogen:generateContent');
    expect(seenUrl).not.toContain(FAKE_GEMINI_KEY);
    expect(seenHeaders?.get('x-goog-api-key')).toBe(FAKE_GEMINI_KEY);
    expect(seenBody?.generationConfig).toMatchObject({
      responseMimeType: 'application/json',
      maxOutputTokens: 256,
    });
    expect(outcome.result.modelUsed).toBe('google/gemini-4-hydrogen');
    expect(outcome.result.tokensIn).toBe(400);
    expect(outcome.result.tokensOut).toBe(80);
    expect(geminiBaseUrl({ PANOPTES_GEMINI_BASE_URL: 'https://gemini.evil.example' })).toBeNull();
  });
});

describe('Ollama local/self-hosted adapter & SSRF guard', () => {
  it('blocks cloud metadata, link-local, non-allowlisted LAN, and plain HTTP public endpoints', async () => {
    expect(validateOllamaEndpointUrl('http://127.0.0.1:11434')).toBe('http://127.0.0.1:11434');
    expect(validateOllamaEndpointUrl('http://[::1]:11434')).toBe('http://[::1]:11434');
    expect(validateOllamaEndpointUrl('http://169.254.169.254/latest/meta-data')).toBeNull();
    expect(
      validateOllamaEndpointUrl('http://169.254.169.254', { allowPrivateHost: true })
    ).toBeNull();
    expect(
      validateOllamaEndpointUrl('http://[fe80::1]:11434', { allowPrivateHost: true })
    ).toBeNull();
    expect(
      validateOllamaEndpointUrl('http://[::ffff:169.254.169.254]:11434', { allowPrivateHost: true })
    ).toBeNull();
    expect(validateOllamaEndpointUrl('http://192.168.1.50:11434')).toBeNull();
    expect(validateOllamaEndpointUrl('http://192.168.1.50:11434', { allowPrivateHost: true })).toBe(
      'http://192.168.1.50:11434'
    );
    expect(validateOllamaEndpointUrl('http://ollama.public.example:11434')).toBeNull();
    expect(
      validateOllamaEndpointUrl('https://ollama.public.example', { allowRemoteHttps: true })
    ).toBe('https://ollama.public.example');
    expect(validateOllamaEndpointUrl('http://user:pass@127.0.0.1:11434')).toBeNull();

    // DNS rebinding to metadata, loopback, or public HTTP exfiltration is rejected.
    expect(
      await verifyOllamaResolvedHost(
        'https://ollama.public.example',
        { allowRemoteHttps: true },
        () => Promise.resolve(['169.254.169.254'])
      )
    ).toBe(false);
    expect(
      await verifyOllamaResolvedHost(
        'https://ollama.public.example',
        { allowRemoteHttps: true },
        () => Promise.resolve(['127.0.0.1'])
      )
    ).toBe(false);
    expect(
      await verifyOllamaResolvedHost(
        'https://ollama.public.example',
        { allowRemoteHttps: true },
        () => Promise.resolve(['127.0.0.2'])
      )
    ).toBe(false);
    expect(
      await verifyOllamaResolvedHost(
        'https://ollama.public.example',
        { allowRemoteHttps: true },
        () => Promise.resolve(['::1'])
      )
    ).toBe(false);
    expect(
      await verifyOllamaResolvedHost(
        'http://ollama.local:11434',
        { allowPrivateHost: true, allowRemoteHttps: false },
        () => Promise.resolve(['93.184.216.34'])
      )
    ).toBe(false);
    expect(
      validateOllamaEndpointUrl('https://127.0.0.2:11434', { allowRemoteHttps: true })
    ).toBeNull();

    // AWS IPv6 IMDS (fd00:ec2::254 and fd00:ec2::/32) is ALWAYS blocked even with allowPrivateHost!
    expect(
      validateOllamaEndpointUrl('http://[fd00:ec2::254]:11434', { allowPrivateHost: true })
    ).toBeNull();
    expect(
      validateOllamaEndpointUrl('http://[fd00:ec2::1]:11434', { allowPrivateHost: true })
    ).toBeNull();
    expect(
      await verifyOllamaResolvedHost('http://ollama.local:11434', { allowPrivateHost: true }, () =>
        Promise.resolve(['fd00:ec2::254'])
      )
    ).toBe(false);
    expect(
      await resolveAndVerifyOllamaHost(
        'http://ollama.local:11434',
        { allowPrivateHost: true },
        () => Promise.resolve(['fd00:ec2::1'])
      )
    ).toBeNull();
  });

  it('pins live Ollama HTTP transport to verified DNS addresses (no TOCTOU re-resolution) and strips arbitrary tags', async () => {
    let requestHits = 0;
    let redirectMode = false;
    const server = createServer((req, res) => {
      requestHits += 1;
      if (redirectMode) {
        res.writeHead(302, { location: 'http://169.254.169.254/latest/meta-data/' });
        res.end();
        return;
      }
      if (req.url === '/api/tags') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ models: [{ name: 'llama3.2:3b' }] }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(
        JSON.stringify({
          id: 'ollama-live-1',
          model: 'llama3.2:3b',
          choices: [
            {
              finish_reason: 'stop',
              message: {
                content: '{"verdict":"benign","summary":"Live pinned loopback answer."}',
              },
            },
          ],
          usage: { prompt_tokens: 42, completion_tokens: 12 },
        })
      );
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const addr = server.address();
    if (!addr || typeof addr === 'string') throw new Error('Expected TCP port');

    try {
      let resolveCalls = 0;
      const adapter = ollamaProvider({
        env: { PANOPTES_OLLAMA_BASE_URL: `http://localhost:${addr.port}` },
        resolveKey: () => Promise.resolve(OLLAMA_NO_AUTH_SENTINEL),
        defaultModel: 'ollama/llama3.2',
        // First resolution returns loopback 127.0.0.1; any second resolution would return IMDS
        // and fail verification if there were a TOCTOU re-lookup.
        resolveHost: () => {
          resolveCalls += 1;
          return Promise.resolve(resolveCalls === 1 ? ['127.0.0.1'] : ['169.254.169.254']);
        },
      });

      const prepared = adapter.prepare(sampleRequest(), DEFAULT_MODEL_PROFILES.investigation);
      expect(prepared.ok).toBe(true);
      if (!prepared.ok) return;
      const outcome = await prepared.call.send();
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) return;
      expect(resolveCalls).toBe(1);
      expect(requestHits).toBe(1);
      expect(outcome.result.modelUsed).toBe('ollama/llama3.2');
      expect(outcome.result.costMicros).toBe(0);

      // 3xx redirects on live Ollama transport are refused without following.
      redirectMode = true;
      const redirectAdapter = ollamaProvider({
        env: { PANOPTES_OLLAMA_BASE_URL: `http://127.0.0.1:${addr.port}` },
        resolveKey: () => Promise.resolve(OLLAMA_NO_AUTH_SENTINEL),
        defaultModel: 'ollama/llama3.2',
      });
      const redirPrepared = redirectAdapter.prepare(
        sampleRequest(),
        DEFAULT_MODEL_PROFILES.investigation
      );
      expect(redirPrepared.ok).toBe(true);
      if (!redirPrepared.ok) return;
      const redirOutcome = await redirPrepared.call.send();
      expect(redirOutcome.ok).toBe(false);
    } finally {
      server.close();
      await once(server, 'close');
    }
  });

  it('honors validated defaultModel before profile.models and accepts vendor snapshot prefixes', () => {
    // Validated vendor defaultModel takes precedence over profile.models.
    const anthropicCustom = anthropicProvider({
      env: {},
      defaultModel: 'anthropic/claude-opus-4-1',
      resolveKey: () => Promise.resolve(FAKE_ANTHROPIC_KEY),
    });
    const prepCustom = anthropicCustom.prepare(
      sampleRequest(),
      DEFAULT_MODEL_PROFILES.investigation
    );
    expect(prepCustom.ok).toBe(true);
    if (prepCustom.ok) {
      expect(prepCustom.call.requestedModels[0]).toBe('anthropic/claude-opus-4-1');
    }

    // Cross-vendor defaultModel is ignored so profile's vendor model is used instead.
    const anthropicCross = anthropicProvider({
      env: {},
      defaultModel: 'openai/gpt-4o',
      resolveKey: () => Promise.resolve(FAKE_ANTHROPIC_KEY),
    });
    const prepCross = anthropicCross.prepare(sampleRequest(), DEFAULT_MODEL_PROFILES.investigation);
    expect(prepCross.ok).toBe(true);
    if (prepCross.ok) {
      expect(prepCross.call.requestedModels[0]).toMatch(/^anthropic\//);
    }

    // servedModelMatchesRequested matches exact IDs, dated snapshots, and Ollama tags.
    expect(
      servedModelMatchesRequested(
        ['anthropic/claude-sonnet-4-5'],
        'anthropic/claude-sonnet-4-5-20250929'
      )
    ).toBe(true);
    expect(servedModelMatchesRequested(['openai/gpt-4o'], 'openai/gpt-4o-2024-08-06')).toBe(true);
    expect(
      servedModelMatchesRequested(['google/gemini-2.5-flash'], 'google/gemini-2.5-flash-001')
    ).toBe(true);
    expect(servedModelMatchesRequested(['ollama/llama3.2'], 'ollama/llama3.2:3b')).toBe(true);
    expect(servedModelMatchesRequested(['llamacpp/default'], 'llamacpp/qwen2.5-coder-7b')).toBe(
      true
    );
    expect(servedModelMatchesRequested(['llamacpp/default'], 'openai/gpt-4o')).toBe(false);
    expect(servedModelMatchesRequested(['llamacpp/qwen2.5-coder-7b'], 'llamacpp/other-model')).toBe(
      false
    );
    expect(servedModelMatchesRequested(['openai/gpt-4o'], 'openai/gpt-3.5-turbo')).toBe(false);
    expect(servedModelMatchesRequested(['anthropic/claude-sonnet-4-5'], 'vendor/other')).toBe(
      false
    );
  });

  it('accounts $0.00 cost while recording exact token counts and validating output schema', async () => {
    const adapter = ollamaProvider({
      env: { PANOPTES_OLLAMA_BASE_URL: 'http://127.0.0.1:11434' },
      resolveKey: () => Promise.resolve(OLLAMA_NO_AUTH_SENTINEL),
      defaultModel: 'ollama/llama3.2',
      fetch: () =>
        Promise.resolve(
          Response.json({
            id: 'ollama-1',
            model: 'llama3.2:latest',
            choices: [
              {
                finish_reason: 'stop',
                message: {
                  content: '{"verdict":"suspicious","summary":"Local zero-egress draft."}',
                },
              },
            ],
            usage: { prompt_tokens: 321, completion_tokens: 45 },
          })
        ),
    });

    expect(await adapter.keyPresent()).toBe(true);
    const prepared = adapter.prepare(sampleRequest(), DEFAULT_MODEL_PROFILES.investigation);
    expect(prepared.ok).toBe(true);
    if (!prepared.ok) return;
    expect(prepared.call.boundMicros).toBe(0);

    const outcome = await prepared.call.send();
    expect(outcome.ok).toBe(true);
    if (!outcome.ok) return;
    expect(outcome.result.costMicros).toBe(0);
    expect(outcome.result.tokensIn).toBe(321);
    expect(outcome.result.tokensOut).toBe(45);
    expect(outcome.result.modelUsed).toBe('ollama/llama3.2');
  });
});

describe('unified dispatchModelCall router', () => {
  it('enforces ZDR on sensitive profiles, budget gates, and routes cleanly to all 5 providers', async () => {
    // Refuses disabling ZDR on investigation profile without touching network.
    let networkCalled = false;
    const zdrRefused = await dispatchModelCall({
      provider: 'openai',
      request: sampleRequest('investigation'),
      profile: DEFAULT_MODEL_PROFILES.investigation,
      zdrEnforced: false,
      providerOptions: {
        env: {},
        fetch: () => {
          networkCalled = true;
          return Promise.reject(new Error('should not call'));
        },
        resolveKey: () => Promise.resolve(FAKE_OPENAI_KEY),
      },
    });
    expect(zdrRefused.ok).toBe(false);
    expect(networkCalled).toBe(false);

    // Enforces pre-send budget check.
    const budgetRefused = await dispatchModelCall({
      provider: 'anthropic',
      request: sampleRequest('investigation'),
      profile: DEFAULT_MODEL_PROFILES.investigation,
      checkBudget: () => Promise.resolve('day'),
      providerOptions: {
        env: {},
        fetch: () => {
          networkCalled = true;
          return Promise.reject(new Error('should not call'));
        },
        resolveKey: () => Promise.resolve(FAKE_ANTHROPIC_KEY),
      },
    });
    expect(budgetRefused).toEqual({
      ok: false,
      refusal: { kind: 'budget_exceeded', window: 'day' },
      charge: { sent: false },
    });
    expect(networkCalled).toBe(false);

    // Factory constructs all 7 providers cleanly.
    for (const name of [
      'openrouter',
      'anthropic',
      'openai',
      'gemini',
      'ollama',
      'llamacpp',
      'litellm',
    ] as const) {
      expect(createModelProvider(name, { env: {} }).name).toBe(name);
    }

    expect(unwrapJsonFence('```json\n{"a":1}\n```')).toBe('{"a":1}');
  });
});
