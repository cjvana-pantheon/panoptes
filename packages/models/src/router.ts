// Unified multi-LLM provider factory and dispatch router across all 6 Panoptes providers:
// OpenRouter, Anthropic, OpenAI, Google Gemini, local/self-hosted Ollama, and local/self-hosted llama.cpp.
// Preserves ZDR enforcement, redaction, bound checks, unwrapJsonFence, and schema validation.
import {
  type ModelOutcome,
  type ModelProfileSettings,
  type ModelProvider,
  type ModelProviderName,
  type ModelRequest,
} from '@panoptes/core';
import { anthropicProvider } from './anthropic.js';
import { geminiProvider } from './gemini.js';
import { type Environment } from './key-file.js';
import {
  LLAMACPP_DEFAULT_BASE_URL,
  LLAMACPP_DEFAULT_MODEL,
  type LlamaCppEndpointPolicy,
  llamaCppProvider,
} from './llamacpp.js';
import { type OllamaEndpointPolicy, OLLAMA_DEFAULT_BASE_URL, ollamaProvider } from './ollama.js';
import { openAiProvider } from './openai.js';
import { openRouterProvider } from './openrouter.js';

export interface ModelProviderMetadata {
  readonly provider: ModelProviderName;
  readonly displayName: string;
  readonly supportsZdrPinning: boolean;
  readonly requiresApiKey: boolean;
  readonly defaultModel: string;
  readonly defaultEndpointUrl: string | null;
}

export const MODEL_PROVIDER_METADATA: Readonly<Record<ModelProviderName, ModelProviderMetadata>> =
  Object.freeze({
    openrouter: {
      provider: 'openrouter',
      displayName: 'OpenRouter (ZDR Multi-Vendor)',
      supportsZdrPinning: true,
      requiresApiKey: true,
      defaultModel: 'anthropic/claude-sonnet-5.5',
      defaultEndpointUrl: null,
    },
    anthropic: {
      provider: 'anthropic',
      displayName: 'Anthropic (Direct Claude API)',
      supportsZdrPinning: true,
      requiresApiKey: true,
      defaultModel: 'anthropic/claude-sonnet-5.5',
      defaultEndpointUrl: null,
    },
    openai: {
      provider: 'openai',
      displayName: 'OpenAI (Direct API, store=false)',
      supportsZdrPinning: true,
      requiresApiKey: true,
      defaultModel: 'openai/gpt-6.1-sol',
      defaultEndpointUrl: null,
    },
    gemini: {
      provider: 'gemini',
      displayName: 'Google Gemini (Direct API)',
      supportsZdrPinning: true,
      requiresApiKey: true,
      defaultModel: 'google/gemini-4-hydrogen',
      defaultEndpointUrl: null,
    },
    ollama: {
      provider: 'ollama',
      displayName: 'Ollama (Local / Zero-Egress)',
      supportsZdrPinning: true,
      requiresApiKey: false,
      defaultModel: 'ollama/llama3.2',
      defaultEndpointUrl: OLLAMA_DEFAULT_BASE_URL,
    },
    llamacpp: {
      provider: 'llamacpp',
      displayName: 'llama.cpp (Local / llama-server)',
      supportsZdrPinning: true,
      requiresApiKey: false,
      defaultModel: LLAMACPP_DEFAULT_MODEL,
      defaultEndpointUrl: LLAMACPP_DEFAULT_BASE_URL,
    },
  });

export interface CreateModelProviderOptions {
  readonly env: Environment;
  readonly fetch?: typeof fetch;
  readonly resolveKey?: () => Promise<string | null>;
  readonly endpointUrl?: string | null;
  readonly defaultModel?: string;
  readonly ollamaPolicy?: OllamaEndpointPolicy;
  readonly llamaCppPolicy?: LlamaCppEndpointPolicy;
  readonly resolveHost?: (hostname: string) => Promise<readonly string[]>;
}

/** Instantiates a typed ModelProvider adapter for any of the 6 supported LLM providers. */
export function createModelProvider(
  provider: ModelProviderName,
  options: CreateModelProviderOptions
): ModelProvider {
  const base = {
    env: options.env,
    ...(options.fetch ? { fetch: options.fetch } : {}),
    ...(options.resolveKey ? { resolveKey: options.resolveKey } : {}),
  };
  switch (provider) {
    case 'openrouter':
      return openRouterProvider(base);
    case 'anthropic':
      return anthropicProvider({
        ...base,
        ...(options.defaultModel ? { defaultModel: options.defaultModel } : {}),
      });
    case 'openai':
      return openAiProvider({
        ...base,
        ...(options.defaultModel ? { defaultModel: options.defaultModel } : {}),
      });
    case 'gemini':
      return geminiProvider({
        ...base,
        ...(options.defaultModel ? { defaultModel: options.defaultModel } : {}),
      });
    case 'ollama':
      return ollamaProvider({
        ...base,
        ...(options.endpointUrl !== undefined ? { endpointUrl: options.endpointUrl } : {}),
        ...(options.defaultModel ? { defaultModel: options.defaultModel } : {}),
        ...(options.ollamaPolicy ? { policy: options.ollamaPolicy } : {}),
        ...(options.resolveHost ? { resolveHost: options.resolveHost } : {}),
      });
    case 'llamacpp':
      return llamaCppProvider({
        ...base,
        ...(options.endpointUrl !== undefined ? { endpointUrl: options.endpointUrl } : {}),
        ...(options.defaultModel ? { defaultModel: options.defaultModel } : {}),
        ...(options.llamaCppPolicy ? { policy: options.llamaCppPolicy } : {}),
        ...(options.resolveHost ? { resolveHost: options.resolveHost } : {}),
      });
  }
}

export interface DispatchModelCallOptions<T> {
  readonly provider: ModelProviderName;
  readonly request: ModelRequest<T>;
  readonly profile: ModelProfileSettings;
  readonly providerOptions: CreateModelProviderOptions;
  /**
   * When true (default), refuses calling providers whose configuration disabled ZDR enforcement
   * on code/case profiles (`unit_rank`, `investigation`, `audit_review`).
   */
  readonly zdrEnforced?: boolean;
  /** Optional pre-send spend guard (e.g. cap check) invoked with the exact computed bound. */
  readonly checkBudget?: (boundMicros: number) => Promise<'ok' | 'day' | 'month'>;
  readonly signal?: AbortSignal;
}

const SENSITIVE_PROFILES = new Set(['unit_rank', 'investigation', 'audit_review']);

/**
 * Unified model call dispatcher that routes across all 6 LLM providers while enforcing:
 * 1. ZDR guardrails on sensitive code/case profiles
 * 2. Input redaction & per-call bound checks via `provider.prepare()`
 * 3. Optional daily/monthly spend-cap gate before any network bytes leave the host
 * 4. Structured output validation (`unwrapJsonFence` + Zod) and untrusted tainting
 */
export async function dispatchModelCall<T>(
  options: DispatchModelCallOptions<T>
): Promise<ModelOutcome<T>> {
  if (options.zdrEnforced === false && SENSITIVE_PROFILES.has(options.request.profile)) {
    return {
      ok: false,
      refusal: {
        kind: 'provider_error',
        class: 'invalid_setting',
        status: null,
        retryAfterMs: null,
      },
      charge: { sent: false },
    };
  }
  const adapter = createModelProvider(options.provider, options.providerOptions);
  const prepared = adapter.prepare(options.request, options.profile);
  if (!prepared.ok) {
    return { ok: false, refusal: prepared.refusal, charge: { sent: false } };
  }
  if (options.checkBudget !== undefined) {
    const budget = await options.checkBudget(prepared.call.boundMicros);
    if (budget !== 'ok') {
      return {
        ok: false,
        refusal: { kind: 'budget_exceeded', window: budget },
        charge: { sent: false },
      };
    }
  }
  return prepared.call.send(options.signal);
}
