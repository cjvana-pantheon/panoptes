import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { MODEL_PROVIDERS } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import {
  MODEL_KEY_ENCRYPTION_KEY_ENV,
  anthropicProvider,
  llamaCppProvider,
  ollamaProvider,
} from '@panoptes/models';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { type Actor, exposedOverMcp } from './define.js';
import { invokeWith } from './invoke.js';
import {
  loadActiveModelProvider,
  modelsMultiCapabilities,
  modelsProviderKeyClear,
  modelsProviderKeySet,
  modelsProviderSelect,
  modelsProviderTest,
  modelsProvidersList,
  resolveModelProviderSecret,
  runMultiModelCallTracked,
} from './models-multi.js';
import {
  NOW,
  SYSTEM,
  auditRows,
  ctxFor,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

const FAKE_ANTHROPIC_KEY = ['sk', 'ant', 'api03', 'A1B2C3D4E5F6G7H8I9J0K1L2M3N4'].join('-');
const FAKE_OPENAI_KEY = ['sk', 'proj', 'Z9Y8X7W6V5U4T3S2R1Q0P9O8N7M6'].join('-');
const FAKE_GEMINI_KEY = 'AIza' + 'SyD1234567890abcdefghijklmnopqrstuvwx';

let tempDir: string;
let masterKeyFile: string;

beforeEach(async () => {
  tempDir = await mkdtemp(join(tmpdir(), 'panoptes-cap-models-multi-'));
  masterKeyFile = join(tempDir, 'master.key');
  await writeFile(masterKeyFile, randomBytes(32).toString('hex') + '\n', { mode: 0o600 });
});

afterEach(async () => {
  await rm(tempDir, { recursive: true, force: true });
});

describe('models-multi capability boundaries', () => {
  it('enforces lowercase names, MCP exclusions on admin writes, and clean reference descriptions', () => {
    expect(exposedOverMcp(modelsProvidersList)).toBe(true);
    expect(exposedOverMcp(modelsProviderSelect)).toBe(false);
    expect(exposedOverMcp(modelsProviderKeySet)).toBe(false);
    expect(exposedOverMcp(modelsProviderKeyClear)).toBe(false);
    expect(exposedOverMcp(modelsProviderTest)).toBe(false);
    for (const cap of modelsMultiCapabilities) {
      expect(cap.name).toMatch(/^models\.[a-z_]+$/);
      expect(cap.description).not.toMatch(/127\.0\.0\.1|localhost|@/);
    }
  });
});

describe('multi-LLM key vault, provider selection, readiness test, and ledger execution', () => {
  it('manages encrypted keys for all 5 providers, validates Ollama SSRF, and switches active provider', () =>
    withRuntimeTestDb(async (db) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin', 'read'] };
      const readToken = tokenActor(randomUUID(), ['read']);
      const adminToken = tokenActor(randomUUID(), ['admin']);
      const env = { [MODEL_KEY_ENCRYPTION_KEY_ENV]: masterKeyFile };

      // API token cannot call admin accountOnly mutations.
      await expectCode(
        invokeWith(
          modelsMultiCapabilities,
          { ...ctxFor(db, adminToken), env },
          'models.provider_key_set',
          {
            provider: 'anthropic',
            api_key: FAKE_ANTHROPIC_KEY,
          }
        ),
        'forbidden'
      );

      // Save encrypted Anthropic, OpenAI, Gemini, and Ollama configs.
      const savedAnthropic = (await invokeWith(
        modelsMultiCapabilities,
        { ...ctxFor(db, admin), env },
        'models.provider_key_set',
        {
          provider: 'anthropic',
          api_key: FAKE_ANTHROPIC_KEY,
          zdr_enforced: true,
          default_model: 'anthropic/claude-sonnet-5.5',
        }
      )) as { key_masked: string; key_present: boolean };
      expect(savedAnthropic.key_masked).toBe('sk-ant-...M3N4');
      expect(savedAnthropic.key_present).toBe(true);

      await invokeWith(
        modelsMultiCapabilities,
        { ...ctxFor(db, admin), env },
        'models.provider_key_set',
        {
          provider: 'openai',
          api_key: FAKE_OPENAI_KEY,
        }
      );
      await invokeWith(
        modelsMultiCapabilities,
        { ...ctxFor(db, admin), env },
        'models.provider_key_set',
        {
          provider: 'gemini',
          api_key: FAKE_GEMINI_KEY,
        }
      );

      // Ollama rejects cloud metadata SSRF endpoint URLs cleanly.
      await expectCode(
        invokeWith(
          modelsMultiCapabilities,
          { ...ctxFor(db, admin), env },
          'models.provider_key_set',
          {
            provider: 'ollama',
            endpoint_url: 'http://169.254.169.254/latest/meta-data',
          }
        ),
        'invalid_input'
      );

      // Cloud provider rejects custom endpoint_url.
      await expectCode(
        invokeWith(
          modelsMultiCapabilities,
          { ...ctxFor(db, admin), env },
          'models.provider_key_set',
          {
            provider: 'openai',
            api_key: FAKE_OPENAI_KEY,
            endpoint_url: 'https://proxy.example.com',
          }
        ),
        'invalid_input'
      );

      // Ollama accepts loopback endpoint with zero API key (uses local-no-auth sentinel).
      const savedOllama = (await invokeWith(
        modelsMultiCapabilities,
        { ...ctxFor(db, admin), env },
        'models.provider_key_set',
        {
          provider: 'ollama',
          endpoint_url: 'http://127.0.0.1:11434',
          default_model: 'ollama/llama3.2',
        }
      )) as { key_masked: string; endpoint_url: { untrusted: true; text: string } };
      expect(savedOllama.key_masked).toBe('local-no-auth');
      expect(savedOllama.endpoint_url).toEqual({ untrusted: true, text: 'http://127.0.0.1:11434' });

      // llama.cpp rejects cloud metadata SSRF URLs and accepts loopback endpoint with zero API key.
      await expectCode(
        invokeWith(
          modelsMultiCapabilities,
          { ...ctxFor(db, admin), env },
          'models.provider_key_set',
          {
            provider: 'llamacpp',
            endpoint_url: 'http://169.254.169.254/latest/meta-data',
          }
        ),
        'invalid_input'
      );
      const savedLlamaCpp = (await invokeWith(
        modelsMultiCapabilities,
        { ...ctxFor(db, admin), env },
        'models.provider_key_set',
        {
          provider: 'llamacpp',
          endpoint_url: 'http://127.0.0.1:8080/v1',
          default_model: 'llamacpp/default',
        }
      )) as { key_masked: string; endpoint_url: { untrusted: true; text: string } };
      expect(savedLlamaCpp.key_masked).toBe('local-no-auth');
      expect(savedLlamaCpp.endpoint_url).toEqual({
        untrusted: true,
        text: 'http://127.0.0.1:8080',
      });
      const testedLlamaCpp = (await invokeWith(
        modelsMultiCapabilities,
        { ...ctxFor(db, admin), env },
        'models.provider_test',
        { provider: 'llamacpp' }
      )) as { ready: boolean; check: string; key_source: string };
      expect(testedLlamaCpp).toMatchObject({
        ready: true,
        check: 'ok',
        key_source: 'ui_encrypted',
      });

      // Decrypt verification via helper.
      expect(await resolveModelProviderSecret(db, 'anthropic', { env })).toBe(FAKE_ANTHROPIC_KEY);
      expect(await resolveModelProviderSecret(db, 'openai', { env })).toBe(FAKE_OPENAI_KEY);
      expect(await resolveModelProviderSecret(db, 'gemini', { env })).toBe(FAKE_GEMINI_KEY);

      // Switch active provider with optimistic revision check.
      const beforeList = (await invokeWith(
        modelsMultiCapabilities,
        { ...ctxFor(db, readToken), env },
        'models.providers_list',
        {}
      )) as { revision: number; active_provider: string; providers: { provider: string }[] };
      expect(beforeList.active_provider).toBe('openrouter');
      expect(beforeList.providers.map((p) => p.provider)).toEqual([...MODEL_PROVIDERS]);

      // Seed stale OpenRouter usage/limit telemetry before switching to verify provider_select resets it.
      await db`
        update model_settings
        set key_limit_micros = 10_000_000, key_limit_reset = 'monthly',
            key_usage_month_micros = 9_999_999, key_usage_day_micros = 5_000_000`;
      const selected = (await invokeWith(
        modelsMultiCapabilities,
        { ...ctxFor(db, admin), env },
        'models.provider_select',
        { revision: beforeList.revision, provider: 'anthropic' }
      )) as { active_provider: string; revision: number; key_present: boolean };
      expect(selected.active_provider).toBe('anthropic');
      expect(selected.key_present).toBe(true);

      const [afterSwitch] = await db<
        {
          key_limit_micros: number | null;
          key_usage_month_micros: number | null;
          key_usage_day_micros: number | null;
        }[]
      >`select key_limit_micros, key_usage_month_micros, key_usage_day_micros from model_settings`;
      expect(afterSwitch).toEqual({
        key_limit_micros: null,
        key_usage_month_micros: null,
        key_usage_day_micros: null,
      });

      // Stale revision conflicts.
      await expectCode(
        invokeWith(
          modelsMultiCapabilities,
          { ...ctxFor(db, admin), env },
          'models.provider_select',
          {
            revision: beforeList.revision,
            provider: 'openai',
          }
        ),
        'conflict'
      );

      // Test provider readiness & verify provider_status recorded.
      const tested = (await invokeWith(
        modelsMultiCapabilities,
        { ...ctxFor(db, admin), env },
        'models.provider_test',
        { provider: 'anthropic' }
      )) as { ready: boolean; check: string; key_source: string };
      expect(tested).toMatchObject({ ready: true, check: 'ok', key_source: 'ui_encrypted' });

      // Verify loadActiveModelProvider resolves Anthropic adapter.
      const active = await loadActiveModelProvider(db, env);
      expect(active.name).toBe('anthropic');
      expect(await active.provider.keyPresent()).toBe(true);

      // Clear key removes encrypted row cleanly.
      const cleared = (await invokeWith(
        modelsMultiCapabilities,
        { ...ctxFor(db, admin), env },
        'models.provider_key_clear',
        { provider: 'gemini' }
      )) as { cleared: boolean; key_present: boolean };
      expect(cleared).toEqual({
        provider: 'gemini',
        cleared: true,
        key_source: 'none',
        key_present: false,
      });

      // Zero plaintext keys in audit_log!
      const audits = await auditRows(db);
      const serialized = JSON.stringify(audits);
      expect(serialized).not.toContain(FAKE_ANTHROPIC_KEY);
      expect(serialized).not.toContain(FAKE_OPENAI_KEY);
      expect(serialized).not.toContain(FAKE_GEMINI_KEY);
    }));

  it('records exact provider column in model_calls for Anthropic and $0.00 Ollama calls', () =>
    withRuntimeTestDb(async (db) => {
      await db`update model_settings set enabled = true, monthly_cap_micros = 10000000, daily_cap_micros = 5000000`;

      const outputSchema = z.strictObject({ ok: z.boolean() });

      // 1. Anthropic call recorded with provider = 'anthropic' and exact micro-dollar cost.
      const anthropic = anthropicProvider({
        env: {},
        resolveKey: () => Promise.resolve(FAKE_ANTHROPIC_KEY),
        fetch: () =>
          Promise.resolve(
            Response.json({
              id: 'msg_ledger_1',
              model: 'claude-sonnet-5.5',
              stop_reason: 'tool_use',
              content: [{ type: 'tool_use', name: 'check', input: { ok: true } }],
              usage: { input_tokens: 500, output_tokens: 100 },
            })
          ),
      });
      const r1 = await runMultiModelCallTracked({
        db,
        provider: anthropic,
        request: {
          profile: 'investigation',
          purpose: 'case:multi-1',
          messages: [{ role: 'user', content: ['Check case'] }],
          output: { name: 'check', schema: outputSchema },
          maxOutputTokens: 200,
        },
        actor: SYSTEM,
        now: () => NOW,
      });
      expect(r1.outcome.ok).toBe(true);

      // 2. Ollama call recorded with provider = 'ollama' and cost_micros = 0.
      const ollama = ollamaProvider({
        env: {},
        defaultModel: 'ollama/llama3.2',
        fetch: () =>
          Promise.resolve(
            Response.json({
              id: 'ollama-ledger-1',
              model: 'llama3.2',
              choices: [{ finish_reason: 'stop', message: { content: '{"ok":true}' } }],
              usage: { prompt_tokens: 120, completion_tokens: 25 },
            })
          ),
      });
      const r2 = await runMultiModelCallTracked({
        db,
        provider: ollama,
        request: {
          profile: 'investigation',
          purpose: 'case:multi-2',
          messages: [{ role: 'user', content: ['Check case locally'] }],
          output: { name: 'check', schema: outputSchema },
          maxOutputTokens: 200,
        },
        actor: SYSTEM,
        now: () => NOW,
      });
      expect(r2.outcome.ok).toBe(true);

      // 2b. llama.cpp call recorded with provider = 'llamacpp' and cost_micros = 0.
      const llamacpp = llamaCppProvider({
        env: {},
        defaultModel: 'llamacpp/default',
        fetch: () =>
          Promise.resolve(
            Response.json({
              id: 'llamacpp-ledger-1',
              model: '/models/qwen2.5-coder-7b.gguf',
              choices: [{ finish_reason: 'stop', message: { content: '{"ok":true}' } }],
              usage: { prompt_tokens: 95, completion_tokens: 18 },
            })
          ),
      });
      const r2b = await runMultiModelCallTracked({
        db,
        provider: llamacpp,
        request: {
          profile: 'investigation',
          purpose: 'case:multi-2b',
          messages: [{ role: 'user', content: ['Check case via llama-server'] }],
          output: { name: 'check', schema: outputSchema },
          maxOutputTokens: 200,
        },
        actor: SYSTEM,
        now: () => NOW,
      });
      expect(r2b.outcome.ok).toBe(true);

      const rows = await db<
        {
          provider: string;
          state: string;
          cost_micros: number;
          tokens_in: number;
          tokens_out: number;
        }[]
      >`select provider, state, cost_micros, tokens_in, tokens_out from model_calls order by provider`;
      expect(rows).toEqual([
        {
          provider: 'anthropic',
          state: 'settled',
          cost_micros: 3000,
          tokens_in: 500,
          tokens_out: 100,
        },
        {
          provider: 'llamacpp',
          state: 'settled',
          cost_micros: 0,
          tokens_in: 95,
          tokens_out: 18,
        },
        { provider: 'ollama', state: 'settled', cost_micros: 0, tokens_in: 120, tokens_out: 25 },
      ]);

      // 3. zdr_enforced = false blocks runMultiModelCallTracked without sending any request.
      const iv = Buffer.alloc(12, 1);
      const ct = Buffer.alloc(32, 2);
      const tag = Buffer.alloc(16, 3);
      await db`
        insert into model_provider_secrets
          (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, zdr_enforced)
        values ('anthropic', 1, ${iv}, ${ct}, ${tag}, 'sk-ant-...1234', ${'b'.repeat(64)}, false)`;
      let sent = 0;
      const blockedAnthropic = anthropicProvider({
        env: {},
        resolveKey: () => Promise.resolve(FAKE_ANTHROPIC_KEY),
        fetch: () => {
          sent += 1;
          return Promise.reject(new Error('should not send when zdr_enforced is false'));
        },
      });
      const r3 = await runMultiModelCallTracked({
        db,
        provider: blockedAnthropic,
        request: {
          profile: 'investigation',
          purpose: 'case:multi-zdr',
          messages: [{ role: 'user', content: ['Check ZDR gate'] }],
          output: { name: 'check', schema: outputSchema },
          maxOutputTokens: 200,
        },
        actor: SYSTEM,
        now: () => NOW,
      });
      expect(r3.outcome).toEqual({
        ok: false,
        refusal: { kind: 'disabled', reason: 'switched_off' },
        charge: { sent: false },
      });
      expect(sent).toBe(0);
    }));
});
