import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DEFAULT_MODEL_PROFILES, type ModelRequest, untrusted } from '@panoptes/core';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  LITELLM_DEFAULT_MODEL,
  createLiteLlmOidcTokenResolver,
  discoverLiteLlmModels,
  liteLlmProvider,
  parseLiteLlmAllowedHosts,
  parseLiteLlmTags,
  resolveAndVerifyLiteLlmHost,
  resolveLiteLlmModel,
  servedModelMatchesRequested,
  unwrapJsonFence,
  validateLiteLlmEndpointUrl,
  validateLiteLlmOidcBrokerUrl,
  verifyLiteLlmResolvedHost,
} from './index.js';

const FAKE_GATEWAY_KEY = ['sk', 'gw', 'virtual', '1122334455667788'].join('-');

const verdictSchema = z.strictObject({
  verdict: z.enum(['benign', 'suspicious']),
  summary: z.string().min(1),
});

function sampleRequest(
  profile: ModelRequest['profile'] = 'investigation'
): ModelRequest<z.output<typeof verdictSchema>> {
  return {
    profile,
    purpose: 'case:gw-1',
    messages: [
      { role: 'system', content: ['You are a defensive security analyst.'] },
      {
        role: 'user',
        content: [
          'Inspect header ',
          untrusted('Authorization: Bearer secret_token_9876543210abcd'),
        ],
      },
    ],
    output: { name: 'case_brief', schema: verdictSchema },
    maxOutputTokens: 256,
  };
}

interface CapturedRequest {
  method: string;
  url: string;
  headers: IncomingMessage['headers'];
  body: string;
}

async function startMockGateway(
  handler: (req: CapturedRequest, res: ServerResponse) => void
): Promise<{ origin: string; captured: CapturedRequest[]; close: () => Promise<void> }> {
  const captured: CapturedRequest[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c: Buffer) => chunks.push(c));
    req.on('end', () => {
      const record: CapturedRequest = {
        method: req.method ?? 'GET',
        url: req.url ?? '/',
        headers: req.headers,
        body: Buffer.concat(chunks).toString('utf8'),
      };
      captured.push(record);
      handler(record, res);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    origin: `http://127.0.0.1:${port}`,
    captured,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

let tempDir: string;

beforeEach(async () => {
  tempDir = await mkdtemp(join(tmpdir(), 'panoptes-litellm-test-'));
});

afterEach(async () => {
  await rm(tempDir, { recursive: true, force: true });
});

describe('LiteLLM endpoint URL validation, SSRF, and model resolution', () => {
  it('validates clean subpath URLs, enforces host allowlists, and unconditionally blocks metadata/SSRF targets', async () => {
    expect(LITELLM_DEFAULT_MODEL).toBe('litellm/default');
    // Fails closed when unconfigured.
    expect(validateLiteLlmEndpointUrl(undefined)).toBeNull();
    expect(validateLiteLlmEndpointUrl('')).toBeNull();

    // Loopback + subpath normalization.
    expect(validateLiteLlmEndpointUrl('http://127.0.0.1:4000')).toBe('http://127.0.0.1:4000');
    expect(validateLiteLlmEndpointUrl('http://127.0.0.1:4000/v1/')).toBe('http://127.0.0.1:4000');
    expect(validateLiteLlmEndpointUrl('http://127.0.0.1:4000/litellm/v1')).toBe(
      'http://127.0.0.1:4000/litellm'
    );

    // Public HTTPS requires explicit allowRemoteHttps OR exact host allowlist match.
    expect(validateLiteLlmEndpointUrl('https://ai-gateway.example.com')).toBeNull();
    expect(
      validateLiteLlmEndpointUrl('https://ai-gateway.example.com/proxy/v1', {
        allowRemoteHttps: true,
      })
    ).toBe('https://ai-gateway.example.com/proxy');
    expect(
      validateLiteLlmEndpointUrl('https://ai-gateway.example.com/v1', {
        allowedHosts: ['ai-gateway.example.com'],
      })
    ).toBe('https://ai-gateway.example.com');
    expect(
      validateLiteLlmEndpointUrl('https://other.example.com', {
        allowedHosts: ['ai-gateway.example.com'],
        allowRemoteHttps: true,
      })
    ).toBeNull();
    expect(
      validateLiteLlmEndpointUrl('http://ai-gateway.example.com', {
        allowedHosts: ['ai-gateway.example.com'],
        allowRemoteHttps: true,
      })
    ).toBeNull();

    // Private LAN / K8s internal service requires opt-in and HTTPS unless allowInsecurePrivateHttp.
    expect(validateLiteLlmEndpointUrl('https://litellm.ai.svc.cluster.local')).toBeNull();
    expect(
      validateLiteLlmEndpointUrl('https://litellm.ai.svc.cluster.local', {
        allowPrivateHost: true,
      })
    ).toBe('https://litellm.ai.svc.cluster.local');
    expect(
      validateLiteLlmEndpointUrl('http://10.0.1.50:4000', { allowPrivateHost: true })
    ).toBeNull();
    expect(
      validateLiteLlmEndpointUrl('http://10.0.1.50:4000', {
        allowPrivateHost: true,
        allowInsecurePrivateHttp: true,
      })
    ).toBe('http://10.0.1.50:4000');

    // Unconditional SSRF blocks: metadata, link-local, traversal, userinfo, query/fragment.
    for (const bad of [
      'http://169.254.169.254/latest/meta-data',
      'https://169.254.169.254',
      'http://metadata.google.internal/computeMetadata/v1',
      'https://metadata.google.internal',
      'http://[fd00:ec2::254]',
      'http://[::ffff:169.254.169.254]',
      'http://0.0.0.0:4000',
      'http://user:pass@127.0.0.1:4000',
      'http://127.0.0.1:4000/v1?x=1',
      'http://127.0.0.1:4000/v1#frag',
      'https://ai-gateway.example.com/a/../b',
      'https://ai-gateway.example.com/a//b',
      'https://ai-gateway.example.com/a%2fb',
    ]) {
      expect(
        validateLiteLlmEndpointUrl(bad, {
          allowPrivateHost: true,
          allowInsecurePrivateHttp: true,
          allowRemoteHttps: true,
        }),
        bad
      ).toBeNull();
    }

    // DNS rebinding guard: hostname resolving to metadata or loopback is rejected.
    expect(
      await verifyLiteLlmResolvedHost(
        'https://ai-gateway.example.com',
        { allowRemoteHttps: true },
        () => Promise.resolve(['169.254.169.254'])
      )
    ).toBe(false);
    expect(
      await verifyLiteLlmResolvedHost(
        'https://ai-gateway.example.com',
        { allowRemoteHttps: true },
        () => Promise.resolve(['127.0.0.1'])
      )
    ).toBe(false);
    expect(
      await resolveAndVerifyLiteLlmHost(
        'https://ai-gateway.example.com',
        { allowedHosts: ['ai-gateway.example.com'] },
        () => Promise.resolve(['93.184.216.34'])
      )
    ).toEqual([{ address: '93.184.216.34', family: 4 }]);
  });

  it('resolves flat litellm aliases and underscore-prefixed upstream model ids cleanly', () => {
    const profile = DEFAULT_MODEL_PROFILES.investigation;
    const flatAlias = resolveLiteLlmModel(profile, 'litellm/review-standard');
    expect(flatAlias).toEqual({
      canonicalModel: 'litellm/review-standard',
      wireModel: 'review-standard',
      requestedModels: ['litellm/review-standard', ...profile.models],
    });

    const bareAlias = resolveLiteLlmModel(profile, 'claude-sonnet-5-5');
    expect(bareAlias?.canonicalModel).toBe('litellm/claude-sonnet-5-5');
    expect(bareAlias?.wireModel).toBe('claude-sonnet-5-5');

    const vertexModel = resolveLiteLlmModel(profile, 'vertex_ai/gemini-4-neon');
    expect(vertexModel?.canonicalModel).toBe('vertex_ai/gemini-4-neon');
    expect(vertexModel?.wireModel).toBe('vertex_ai/gemini-4-neon');

    expect(parseLiteLlmAllowedHosts('Gateway.Example.com., bad/host, gateway.example.com')).toEqual(
      ['gateway.example.com']
    );
    expect(parseLiteLlmTags('workload:app, actor:panoptes, INVALID TAG, workload:app')).toEqual([
      'workload:app',
      'actor:panoptes',
    ]);
    expect(unwrapJsonFence('<think>reasoning step</think>\n```json\n{"ok":true}\n```')).toBe(
      '{"ok":true}'
    );
  });
});

describe('LiteLLM OpenAI and Anthropic wire execution', () => {
  it('executes OpenAI wire over subpath with reasoning_effort=none, alias matching, cost header, and attribution headers', async () => {
    const gateway = await startMockGateway((req, res) => {
      if (req.url === '/gw/v1/chat/completions') {
        res.writeHead(200, {
          'content-type': 'application/json',
          'x-litellm-model-group': 'review-standard',
          'x-litellm-response-cost': '0.0025',
          'x-litellm-call-id': 'call-gw-001',
        });
        res.end(
          JSON.stringify({
            id: 'chatcmpl-upstream-1',
            model: 'vertex_ai/claude-sonnet-5-5-20261101',
            usage: {
              prompt_tokens: 120,
              completion_tokens: 45,
              prompt_tokens_details: { cached_tokens: 20 },
            },
            choices: [
              {
                finish_reason: 'stop',
                message: {
                  content:
                    '<think>checking evidence</think>\n```json\n{"verdict":"suspicious","summary":"Token exposed"}\n```',
                },
              },
            ],
          })
        );
        return;
      }
      res.writeHead(404).end();
    });

    try {
      const adapter = liteLlmProvider({
        env: {},
        endpointUrl: `${gateway.origin}/gw/v1`,
        defaultModel: 'litellm/review-standard',
        metadata: {
          wire_protocol: 'openai',
          reasoning_effort: 'none',
          tags: ['workload:app', 'team:seceng'],
          send_session_id: true,
        },
        resolveKey: () => Promise.resolve(FAKE_GATEWAY_KEY),
      });

      expect(adapter.name).toBe('litellm');
      expect(await adapter.keyPresent()).toBe(true);

      const prepared = adapter.prepare(sampleRequest(), DEFAULT_MODEL_PROFILES.investigation);
      expect(prepared.ok).toBe(true);
      if (!prepared.ok) return;
      expect(prepared.call.boundMicros).toBeGreaterThan(0);
      expect(prepared.call.redactions).toBeGreaterThan(0);

      const outcome = await prepared.call.send();
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) return;

      expect(outcome.result.modelUsed).toBe('litellm/review-standard');
      expect(
        servedModelMatchesRequested(prepared.call.requestedModels, outcome.result.modelUsed!)
      ).toBe(true);
      expect(outcome.result.costMicros).toBe(2_500);
      expect(outcome.result.tokensIn).toBe(120);
      expect(outcome.result.tokensOut).toBe(45);
      expect(outcome.result.tokensCached).toBe(20);
      expect(outcome.result.providerRequestId).toBe('call-gw-001');
      expect(outcome.result.output).toEqual({
        kind: 'object',
        value: { untrusted: true, data: { verdict: 'suspicious', summary: 'Token exposed' } },
      });

      const req = gateway.captured[0]!;
      expect(req.url).toBe('/gw/v1/chat/completions');
      expect(req.headers.authorization).toBe(`Bearer ${FAKE_GATEWAY_KEY}`);
      expect(req.headers['x-litellm-session-id']).toBe('panoptes/investigation/case:gw-1');
      expect(req.headers['x-litellm-tags']).toBe('workload:app,team:seceng');
      expect(req.headers['user-agent']).toBe('panoptes-models/1');
      expect(req.body).not.toContain('secret_token_9876543210abcd');
      const sentBody = JSON.parse(req.body) as Record<string, unknown>;
      expect(sentBody.model).toBe('review-standard');
      expect(sentBody.reasoning_effort).toBe('none');
      expect(sentBody.metadata).toEqual({
        app: 'panoptes',
        profile: 'investigation',
        tags: ['workload:app', 'team:seceng'],
      });
    } finally {
      await gateway.close();
    }
  });

  it('executes Anthropic wire (/v1/messages) with forced tool_choice and exact cost accounting', async () => {
    const gateway = await startMockGateway((req, res) => {
      if (req.url === '/v1/messages') {
        res.writeHead(200, {
          'content-type': 'application/json',
          'x-litellm-response-cost': '0.0042',
          'x-litellm-call-id': 'call-ant-002',
        });
        res.end(
          JSON.stringify({
            id: 'msg_01',
            model: 'claude-sonnet-5-5',
            stop_reason: 'tool_use',
            usage: {
              input_tokens: 200,
              output_tokens: 60,
              cache_read_input_tokens: 50,
            },
            content: [
              {
                type: 'tool_use',
                name: 'case_brief',
                input: { verdict: 'benign', summary: 'Expected health probe' },
              },
            ],
          })
        );
        return;
      }
      res.writeHead(404).end();
    });

    try {
      const adapter = liteLlmProvider({
        env: {},
        endpointUrl: gateway.origin,
        defaultModel: 'litellm/claude-sonnet-5-5',
        metadata: { wire_protocol: 'anthropic' },
        resolveKey: () => Promise.resolve(FAKE_GATEWAY_KEY),
      });

      const prepared = adapter.prepare(sampleRequest(), DEFAULT_MODEL_PROFILES.investigation);
      expect(prepared.ok).toBe(true);
      if (!prepared.ok) return;

      const outcome = await prepared.call.send();
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) return;

      expect(outcome.result.modelUsed).toBe('litellm/claude-sonnet-5-5');
      expect(outcome.result.costMicros).toBe(4_200);
      expect(outcome.result.tokensCached).toBe(50);
      expect(outcome.result.providerRequestId).toBe('call-ant-002');
      expect(outcome.result.output).toEqual({
        kind: 'object',
        value: { untrusted: true, data: { verdict: 'benign', summary: 'Expected health probe' } },
      });

      const req = gateway.captured[0]!;
      expect(req.url).toBe('/v1/messages');
      expect(req.headers['x-api-key']).toBe(FAKE_GATEWAY_KEY);
      expect(req.headers['anthropic-version']).toBe('2023-06-01');
      const sentBody = JSON.parse(req.body) as Record<string, unknown>;
      expect(sentBody.system).toBe('You are a defensive security analyst.');
      expect(sentBody.tool_choice).toEqual({ type: 'tool', name: 'case_brief' });
    } finally {
      await gateway.close();
    }
  });

  it('rejects 3xx redirects without following them', async () => {
    const gateway = await startMockGateway((_req, res) => {
      res.writeHead(302, { location: 'https://evil.example.com/steal' }).end();
    });
    try {
      const adapter = liteLlmProvider({
        env: {},
        endpointUrl: gateway.origin,
        defaultModel: 'litellm/review-fast',
        resolveKey: () => Promise.resolve(FAKE_GATEWAY_KEY),
      });
      const prepared = adapter.prepare(sampleRequest(), DEFAULT_MODEL_PROFILES.triage);
      expect(prepared.ok).toBe(true);
      if (!prepared.ok) return;
      const outcome = await prepared.call.send();
      expect(outcome.ok).toBe(false);
      if (outcome.ok) return;
      expect(outcome.refusal).toMatchObject({
        kind: 'provider_error',
        class: 'malformed',
        status: 302,
      });
    } finally {
      await gateway.close();
    }
  });
});

describe('LiteLLM keyStatus, model discovery, and OIDC token broker', () => {
  it('parses /key/info monthly and team fallback budgets and falls back to /v1/models on 403', async () => {
    let mode: 'key_monthly' | 'key_lifetime_with_team' | 'waf_403' = 'key_monthly';
    const gateway = await startMockGateway((req, res) => {
      if (req.url === '/key/info') {
        if (mode === 'waf_403') {
          res.writeHead(403).end();
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        if (mode === 'key_monthly') {
          res.end(
            JSON.stringify({
              info: { spend: 12.5, max_budget: 50, budget_duration: '30d', team_id: 'seceng' },
            })
          );
          return;
        }
        res.end(
          JSON.stringify({
            info: { spend: 140, max_budget: null, budget_duration: null, team_id: 'seceng' },
          })
        );
        return;
      }
      if (req.url === '/team/info?team_id=seceng') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            team_info: { spend: 210, max_budget: 500, budget_duration: '30d' },
          })
        );
        return;
      }
      if (req.url === '/v1/models') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ data: [{ id: 'claude-sonnet-5-5', owned_by: 'vertex_ai' }] }));
        return;
      }
      res.writeHead(404).end();
    });

    try {
      const adapter = liteLlmProvider({
        env: {},
        endpointUrl: gateway.origin,
        resolveKey: () => Promise.resolve(FAKE_GATEWAY_KEY),
      });

      const monthly = await adapter.keyStatus();
      expect(monthly).toEqual({
        ok: true,
        limitMicros: 50_000_000,
        limitReset: 'monthly',
        usageMonthMicros: 12_500_000,
        usageDayMicros: null,
        overLimit: false,
      });

      mode = 'key_lifetime_with_team';
      const teamFallback = await adapter.keyStatus();
      // Shared team budget with headroom ($210/$500) must not trip Panoptes's $100 per-instance cap.
      expect(teamFallback).toEqual({
        ok: true,
        limitMicros: 500_000_000,
        limitReset: 'monthly',
        usageMonthMicros: null,
        usageDayMicros: null,
        overLimit: false,
      });

      mode = 'waf_403';
      const fallbackModels = await adapter.keyStatus();
      expect(fallbackModels).toEqual({
        ok: true,
        limitMicros: null,
        limitReset: null,
        usageMonthMicros: null,
        usageDayMicros: null,
        overLimit: false,
      });
    } finally {
      await gateway.close();
    }
  });

  it('reports a spent key budget as over its limit and never as month or day usage', async () => {
    let spend = 20;
    const gateway = await startMockGateway((req, res) => {
      if (req.url === '/key/info') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ info: { spend, max_budget: 25, budget_duration: null } }));
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const adapter = liteLlmProvider({
        env: {},
        endpointUrl: gateway.origin,
        resolveKey: () => Promise.resolve(FAKE_GATEWAY_KEY),
      });
      const under = await adapter.keyStatus();
      expect(under).toEqual({
        ok: true,
        limitMicros: 25_000_000,
        limitReset: null,
        usageMonthMicros: null,
        usageDayMicros: null,
        overLimit: false,
      });
      spend = 25;
      const over = await adapter.keyStatus();
      expect(over).toEqual({
        ok: true,
        limitMicros: 25_000_000,
        limitReset: null,
        usageMonthMicros: null,
        usageDayMicros: null,
        overLimit: true,
      });
    } finally {
      await gateway.close();
    }
  });

  it('discovers models from /model/info and falls back to /v1/models when /model/info is restricted', async () => {
    let restrictInfo = false;
    const gateway = await startMockGateway((req, res) => {
      if (req.url === '/model/info') {
        if (restrictInfo) {
          res.writeHead(403).end();
          return;
        }
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            data: [
              {
                model_name: 'review-standard',
                litellm_params: { custom_llm_provider: 'vertex_ai' },
                model_info: {
                  mode: 'chat',
                  max_input_tokens: 200000,
                  max_output_tokens: 8192,
                  input_cost_per_token: 0.000003,
                  output_cost_per_token: 0.000015,
                  supports_reasoning: true,
                },
              },
              {
                model_name: 'vertex_ai/gemini-4-neon',
                litellm_params: { custom_llm_provider: 'vertex_ai' },
                model_info: { mode: 'chat', max_input_tokens: 1000000 },
              },
            ],
          })
        );
        return;
      }
      if (req.url === '/v1/models') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ data: [{ id: 'claude-haiku-5-5', owned_by: 'anthropic' }] }));
        return;
      }
      res.writeHead(404).end();
    });

    try {
      const fromInfo = await discoverLiteLlmModels({
        env: {},
        endpointUrl: gateway.origin,
        resolveKey: () => Promise.resolve(FAKE_GATEWAY_KEY),
      });
      expect(fromInfo.ok).toBe(true);
      if (!fromInfo.ok) return;
      expect(fromInfo.source).toBe('model_info');
      expect(fromInfo.models).toEqual([
        {
          id: 'review-standard',
          canonical_id: 'litellm/review-standard',
          mode: 'chat',
          provider: 'vertex_ai',
          max_input_tokens: 200000,
          max_output_tokens: 8192,
          input_cost_micros_per_million: 3_000_000,
          output_cost_micros_per_million: 15_000_000,
          supports_reasoning: true,
        },
        {
          id: 'vertex_ai/gemini-4-neon',
          canonical_id: 'vertex_ai/gemini-4-neon',
          mode: 'chat',
          provider: 'vertex_ai',
          max_input_tokens: 1000000,
          max_output_tokens: null,
          input_cost_micros_per_million: null,
          output_cost_micros_per_million: null,
          supports_reasoning: null,
        },
      ]);

      restrictInfo = true;
      const fromList = await discoverLiteLlmModels({
        env: {},
        endpointUrl: gateway.origin,
        resolveKey: () => Promise.resolve(FAKE_GATEWAY_KEY),
      });
      expect(fromList.ok).toBe(true);
      if (!fromList.ok) return;
      expect(fromList.source).toBe('v1_models');
      expect(fromList.models[0]).toMatchObject({
        id: 'claude-haiku-5-5',
        canonical_id: 'litellm/claude-haiku-5-5',
        provider: 'anthropic',
      });
    } finally {
      await gateway.close();
    }
  });

  it('exchanges a Kubernetes SA token via OIDC broker with single-flight caching and proactive refresh', async () => {
    const tokenFile = join(tempDir, 'sa-token');
    await writeFile(tokenFile, 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJwYW5vcHRlcyJ9.sig1234567890');
    await chmod(tokenFile, 0o400);

    let mints = 0;
    let clock = 1_700_000_000_000;
    const broker = await startMockGateway((req, res) => {
      if (req.method === 'POST' && req.url === '/broker/v1/token/gcp') {
        mints += 1;
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            litellm_api_key: `sk-ephemeral-mint-${mints}-abcdef1234`,
            expires_in: 3600,
          })
        );
        return;
      }
      res.writeHead(404).end();
    });

    try {
      const resolver = createLiteLlmOidcTokenResolver({
        env: {
          PANOPTES_LITELLM_OIDC_BROKER_URL: `${broker.origin}/broker/v1/token/gcp`,
          PANOPTES_LITELLM_OIDC_SOURCE: 'k8s_sa_token_file',
          PANOPTES_LITELLM_OIDC_TOKEN_FILE: tokenFile,
        },
        now: () => clock,
      });
      expect(resolver).not.toBeNull();
      // Concurrent calls coalesce into one broker mint.
      const [first, second] = await Promise.all([resolver!(), resolver!()]);
      expect(first).toBe('sk-ephemeral-mint-1-abcdef1234');
      expect(second).toBe(first);
      expect(mints).toBe(1);

      // Inside refresh skew window (<15m remaining), triggers a fresh mint.
      clock += 3_000_000;
      const refreshed = await resolver!();
      expect(refreshed).toBe('sk-ephemeral-mint-2-abcdef1234');
      expect(mints).toBe(2);
    } finally {
      await broker.close();
    }
  });

  it('trips provider_over_cap on monthly keys at cap and handles readKey errors cleanly', async () => {
    const gateway = await startMockGateway((req, res) => {
      if (req.url === '/key/info') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ info: { spend: 20, max_budget: 20, budget_duration: '30d' } }));
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const adapter = liteLlmProvider({
        env: {},
        endpointUrl: gateway.origin,
        resolveKey: () => Promise.resolve(FAKE_GATEWAY_KEY),
      });
      const atCap = await adapter.keyStatus();
      expect(atCap).toEqual({
        ok: true,
        limitMicros: 20_000_000,
        limitReset: 'monthly',
        usageMonthMicros: 20_000_000,
        usageDayMicros: null,
        overLimit: true,
      });

      const throwing = liteLlmProvider({
        env: {},
        endpointUrl: gateway.origin,
        resolveKey: () => Promise.reject(new Error('transient db outage')),
      });
      expect(await throwing.keyStatus()).toEqual({ ok: false, error: 'unavailable' });
    } finally {
      await gateway.close();
    }
  });

  it('deduplicates discovered models by canonical_id across alias forms', async () => {
    const gateway = await startMockGateway((req, res) => {
      if (req.url === '/model/info') {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(
          JSON.stringify({
            data: [
              { model_name: 'review-standard', model_info: { mode: 'chat' } },
              { model_name: 'litellm/review-standard', model_info: { mode: 'chat' } },
            ],
          })
        );
        return;
      }
      res.writeHead(404).end();
    });
    try {
      const found = await discoverLiteLlmModels({
        env: {},
        endpointUrl: gateway.origin,
        resolveKey: () => Promise.resolve(FAKE_GATEWAY_KEY),
      });
      expect(found.ok).toBe(true);
      if (!found.ok) return;
      expect(found.models).toHaveLength(1);
      expect(found.models[0]?.canonical_id).toBe('litellm/review-standard');
    } finally {
      await gateway.close();
    }
  });

  it('blocks SSRF/exfiltration on github_oidc URLs and preserves /v1 on broker URLs with short-TTL fallback', async () => {
    expect(
      validateLiteLlmOidcBrokerUrl('https://broker.example.com/v1', {
        PANOPTES_LITELLM_OIDC_ALLOWED_HOSTS: 'broker.example.com',
        PANOPTES_LITELLM_ALLOWED_HOSTS: 'gateway.example.com',
      })
    ).toBe('https://broker.example.com/v1');
    expect(
      validateLiteLlmOidcBrokerUrl('https://evil.example.com/v1', {
        PANOPTES_LITELLM_OIDC_ALLOWED_HOSTS: 'broker.example.com',
      })
    ).toBeNull();

    // Non-GitHub ACTIONS_ID_TOKEN_REQUEST_URL must never receive the Bearer token.
    let sentEvil = 0;
    const ghResolver = createLiteLlmOidcTokenResolver({
      env: {
        PANOPTES_LITELLM_OIDC_BROKER_URL: 'https://broker.example.com/v1/token',
        PANOPTES_LITELLM_OIDC_ALLOWED_HOSTS: 'broker.example.com',
        PANOPTES_LITELLM_OIDC_SOURCE: 'github_oidc',
        ACTIONS_ID_TOKEN_REQUEST_URL: 'https://attacker.example.com/steal',
        ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'secret-gh-actions-token',
      },
      fetch: () => {
        sentEvil += 1;
        return Promise.resolve(Response.json({ value: 'should-not-run' }));
      },
    });
    expect(ghResolver).not.toBeNull();
    expect(await ghResolver!()).toBeNull();
    expect(sentEvil).toBe(0);

    // Short TTL (10 minutes) caches instead of minting every call and survives transient refresh failures.
    const tokenFile = join(tempDir, 'sa-token-short');
    await writeFile(tokenFile, 'eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJwYW5vcHRlcyJ9.sig9876543210');
    await chmod(tokenFile, 0o400);
    let clock = 1_700_000_000_000;
    let calls = 0;
    let failNext = false;
    const shortResolver = createLiteLlmOidcTokenResolver({
      env: {
        PANOPTES_LITELLM_OIDC_BROKER_URL: 'https://broker.example.com/v1/token',
        PANOPTES_LITELLM_OIDC_ALLOWED_HOSTS: 'broker.example.com',
        PANOPTES_LITELLM_OIDC_SOURCE: 'k8s_sa_token_file',
        PANOPTES_LITELLM_OIDC_TOKEN_FILE: tokenFile,
      },
      now: () => clock,
      fetch: () => {
        calls += 1;
        if (failNext) return Promise.resolve(new Response('error', { status: 503 }));
        return Promise.resolve(
          Response.json({
            litellm_api_key: `sk-short-ttl-${calls}-abcdef1234`,
            expires_in: 600,
          })
        );
      },
    });
    expect(shortResolver).not.toBeNull();
    expect(await shortResolver!()).toBe('sk-short-ttl-1-abcdef1234');
    // 5 minutes into a 10-minute TTL (skew = 150s): still cached, no re-mint.
    clock += 300_000;
    expect(await shortResolver!()).toBe('sk-short-ttl-1-abcdef1234');
    expect(calls).toBe(1);
    // 8 minutes in (within 150s skew): broker 503 preserves unexpired cached token.
    clock += 180_000;
    failNext = true;
    expect(await shortResolver!()).toBe('sk-short-ttl-1-abcdef1234');
    expect(calls).toBe(2);
  });
});
