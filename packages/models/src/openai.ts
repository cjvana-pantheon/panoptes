// Direct OpenAI Chat Completions adapter (https://api.openai.com/v1/chat/completions).
// Enforces ZDR (`store: false`), strict JSON Schema structured outputs, bounded response reads,
// redacted inputs, and micro-dollar cost accounting from reported token usage.
import {
  MODEL_CALL_TIMEOUT_DEFAULT_MS,
  type ModelCharge,
  type ModelKeyStatus,
  type ModelOutcome,
  type ModelPreparation,
  type ModelProfileSettings,
  type ModelProvider,
  type ModelProviderError,
  type ModelRefusal,
  type ModelRequest,
  type ModelResult,
  type ModelUsage,
  modelCallBoundMicros,
} from '@panoptes/core';
import { z } from 'zod';
import {
  BodyError,
  KEY_CHECK_TIMEOUT_MS,
  MAX_ERROR_BYTES,
  MAX_REQUEST_BYTES,
  MAX_RESPONSE_BYTES,
  type ModelTokenPricing,
  calculateTokenCostMicros,
  canonicalizeReturnedModel,
  neverConnected,
  parseModelContent,
  parseRequestId,
  parseUsageCount,
  providerError,
  readJson,
  resolveVendorModel,
  retryAfter,
  schemaToJsonSchema,
  statusToProviderError,
  validateLoopbackBaseUrl,
  validateModelRequest,
} from './http-common.js';
import { type Environment, readProviderKeyFile } from './key-file.js';
import { messageTextSize, redactModelMessages } from './redact.js';

export const OPENAI_API = 'https://api.openai.com/v1';

const OPENAI_PRICING: ReadonlyArray<readonly [RegExp, ModelTokenPricing]> = [
  [
    /gpt-5\.4|gpt-6\.1|gpt-4\.1(?!-mini|-nano)|o3(?!-mini)/i,
    {
      inputMicrosPerMillion: 2_500_000,
      outputMicrosPerMillion: 10_000_000,
      cacheReadMicrosPerMillion: 625_000,
    },
  ],
  [
    /mini|nano|luna/i,
    {
      inputMicrosPerMillion: 400_000,
      outputMicrosPerMillion: 1_600_000,
      cacheReadMicrosPerMillion: 100_000,
    },
  ],
];

export function openAiPricingFor(
  wireModel: string,
  profile: Pick<ModelProfileSettings, 'input_price_micros' | 'output_price_micros'>
): ModelTokenPricing {
  for (const [pattern, pricing] of OPENAI_PRICING) {
    if (pattern.test(wireModel)) return pricing;
  }
  return {
    inputMicrosPerMillion: profile.input_price_micros,
    outputMicrosPerMillion: profile.output_price_micros,
  };
}

/**
 * The OpenAI API root. PANOPTES_OPENAI_BASE_URL can override it ONLY with plain HTTP on
 * 127.0.0.1 or [::1] for local tests. Any other value returns null and refuses all calls.
 */
export function openAiBaseUrl(env: Environment): string | null {
  return validateLoopbackBaseUrl(
    env.PANOPTES_OPENAI_BASE_URL,
    OPENAI_API,
    ['/', '/v1', '/v1/'],
    '/v1'
  );
}

const openAiChatSchema = z.object({
  id: z.unknown().optional(),
  model: z.unknown().optional(),
  error: z.unknown().optional(),
  usage: z
    .object({
      prompt_tokens: z.unknown().optional(),
      completion_tokens: z.unknown().optional(),
      prompt_tokens_details: z.object({ cached_tokens: z.unknown().optional() }).optional(),
    })
    .optional(),
  choices: z
    .array(
      z.object({
        finish_reason: z.unknown().optional(),
        message: z
          .object({
            content: z.unknown().optional(),
            refusal: z.unknown().optional(),
          })
          .optional(),
      })
    )
    .optional(),
});

const FINISH_VALUES = ['stop', 'length', 'content_filter', 'tool_calls', 'error'] as const;
function finishOf(value: unknown): ModelResult['finishReason'] {
  return FINISH_VALUES.find((reason) => reason === value) ?? 'unknown';
}

export interface OpenAiOptions {
  readonly env: Environment;
  readonly fetch?: typeof fetch;
  readonly resolveKey?: () => Promise<string | null>;
  readonly defaultModel?: string;
}

export function openAiProvider(options: OpenAiOptions): ModelProvider {
  const { env } = options;
  const fetcher = options.fetch ?? fetch;
  const readKey = options.resolveKey ?? (() => readProviderKeyFile('openai', env));

  async function sendChat<T>(
    request: ModelRequest<T>,
    profile: ModelProfileSettings,
    canonicalModel: string,
    wireModel: string,
    body: string,
    signal: AbortSignal | undefined
  ): Promise<ModelOutcome<T>> {
    const unsent = (refusal: ModelRefusal): ModelOutcome<T> => ({
      ok: false,
      refusal,
      charge: { sent: false },
    });
    const unknown = (kind: ModelProviderError, status: number | null): ModelOutcome<T> => ({
      ok: false,
      refusal: providerError(kind, status),
      charge: { sent: true, charge: 'unknown' },
    });

    const base = openAiBaseUrl(env);
    if (base === null) return unsent(providerError('invalid_setting'));
    let key: string | null;
    try {
      key = await readKey();
    } catch {
      return unsent(providerError('unavailable'));
    }
    if (key === null) return unsent({ kind: 'key_missing' });

    const deadline = AbortSignal.timeout(request.timeoutMs ?? MODEL_CALL_TIMEOUT_DEFAULT_MS);
    const stopped = (status: number | null): ModelOutcome<T> | null =>
      deadline.aborted
        ? unknown('timeout', null)
        : signal?.aborted
          ? unknown('aborted', null)
          : status === null
            ? null
            : unknown('disconnected', status);

    let response: Response;
    try {
      response = await fetcher(base + '/chat/completions', {
        method: 'POST',
        headers: {
          Authorization: 'Bearer ' + key,
          'Content-Type': 'application/json',
        },
        body,
        redirect: 'manual',
        signal: signal ? AbortSignal.any([deadline, signal]) : deadline,
      });
    } catch (error) {
      return (
        stopped(null) ??
        (neverConnected(error)
          ? unsent(providerError('unreachable'))
          : unknown('disconnected', null))
      );
    }

    if (response.status !== 200) {
      const started = response.status === 408 || response.status >= 500;
      await response.body?.cancel().catch(() => undefined);
      const kind = statusToProviderError(response.status);
      const waits = kind === 'rate_limited' || response.status === 503;
      return {
        ok: false,
        refusal: providerError(
          kind,
          response.status,
          waits ? retryAfter(response, Date.now()) : null
        ),
        charge: { sent: true, charge: started ? 'unknown' : 'none' },
      };
    }

    let raw: unknown;
    try {
      raw = await readJson(response, MAX_RESPONSE_BYTES);
    } catch (error) {
      if (error instanceof BodyError) return unknown(error.kind, 200);
      return stopped(200) ?? unknown('disconnected', 200);
    }

    const parsed = openAiChatSchema.safeParse(raw);
    const choice = parsed.success ? parsed.data.choices?.[0] : undefined;
    if (!parsed.success || choice === undefined) {
      return unknown('malformed', 200);
    }
    const data = parsed.data;
    const tokensIn = parseUsageCount(data.usage?.prompt_tokens);
    const tokensOut = parseUsageCount(data.usage?.completion_tokens);
    const tokensCached = parseUsageCount(data.usage?.prompt_tokens_details?.cached_tokens);
    const nonCachedIn =
      tokensIn !== null && tokensCached !== null ? Math.max(0, tokensIn - tokensCached) : tokensIn;
    const pricing = openAiPricingFor(wireModel, profile);
    const costMicros = calculateTokenCostMicros(
      {
        tokensIn: nonCachedIn,
        tokensOut,
        tokensCacheRead: tokensCached,
      },
      pricing
    );
    const usage: ModelUsage = {
      modelUsed: canonicalizeReturnedModel(data.model, 'openai', canonicalModel),
      tokensIn,
      tokensOut,
      tokensCached,
      costMicros,
      providerRequestId: parseRequestId([data.id, response.headers.get('x-request-id')]),
    };
    const charge: ModelCharge =
      data.usage === undefined
        ? { sent: true, charge: 'unknown' }
        : { sent: true, charge: 'reported', usage };

    const finishReason = finishOf(choice.finish_reason);
    if (choice.message?.refusal !== undefined && choice.message.refusal !== null) {
      return { ok: false, refusal: { kind: 'invalid_output', reason: 'filtered' }, charge };
    }
    const content = typeof choice.message?.content === 'string' ? choice.message.content : null;
    return parseModelContent(content, finishReason, request, usage, charge);
  }

  return {
    name: 'openai',
    keyPresent: async () => (await readKey()) !== null,

    prepare<T>(request: ModelRequest<T>, profile: ModelProfileSettings): ModelPreparation<T> {
      validateModelRequest(request);
      if (messageTextSize(request.messages) > MAX_REQUEST_BYTES) {
        return { ok: false, refusal: providerError('too_large') };
      }
      const resolved = resolveVendorModel('openai', ['openai'], profile, options.defaultModel);
      if (resolved === null) {
        return { ok: false, refusal: providerError('no_allowed_model') };
      }
      const { messages, redactions } = redactModelMessages(request.messages);
      const payload: Record<string, unknown> = {
        model: resolved.wireModel,
        messages,
        store: false,
        max_completion_tokens: request.maxOutputTokens,
        stream: false,
        ...(request.output
          ? {
              response_format: {
                type: 'json_schema',
                json_schema: {
                  name: request.output.name,
                  strict: true,
                  schema: schemaToJsonSchema(request.output),
                },
              },
            }
          : {}),
      };
      const body = JSON.stringify(payload);
      const bytes = Buffer.byteLength(body);
      if (bytes > MAX_REQUEST_BYTES) return { ok: false, refusal: providerError('too_large') };
      const boundMicros = modelCallBoundMicros(profile, bytes, request.maxOutputTokens);
      if (boundMicros > profile.call_cap_micros) {
        return {
          ok: false,
          refusal: { kind: 'per_call_cap', boundMicros, capMicros: profile.call_cap_micros },
        };
      }
      return {
        ok: true,
        call: {
          profile: request.profile,
          purpose: request.purpose,
          router: 'pinned',
          requestedModels: resolved.requestedModels,
          boundMicros,
          redactions,
          send: (signal) =>
            sendChat(request, profile, resolved.canonicalModel, resolved.wireModel, body, signal),
        },
      };
    },

    async keyStatus(signal?: AbortSignal): Promise<ModelKeyStatus> {
      const base = openAiBaseUrl(env);
      if (base === null) return { ok: false, error: 'invalid_setting' };
      let key: string | null;
      try {
        key = await readKey();
      } catch {
        return { ok: false, error: 'unavailable' };
      }
      if (key === null) return { ok: false, error: 'key_missing' };
      const deadline = AbortSignal.timeout(KEY_CHECK_TIMEOUT_MS);
      const stopped = () => deadline.aborted || signal?.aborted === true;
      try {
        const response = await fetcher(base + '/models', {
          method: 'GET',
          headers: { Authorization: 'Bearer ' + key },
          redirect: 'manual',
          signal: signal ? AbortSignal.any([deadline, signal]) : deadline,
        });
        if (response.status !== 200) {
          await response.body?.cancel().catch(() => undefined);
          const kind = statusToProviderError(response.status);
          const known = (
            ['unauthorized', 'forbidden', 'rate_limited', 'unavailable'] as const
          ).find((name) => name === kind);
          return { ok: false, error: known ?? 'malformed' };
        }
        await readJson(response, MAX_ERROR_BYTES * 8);
      } catch (error) {
        if (error instanceof BodyError) return { ok: false, error: 'malformed' };
        return { ok: false, error: stopped() ? 'timeout' : 'unreachable' };
      }
      return {
        ok: true,
        limitMicros: null,
        limitReset: null,
        usageMonthMicros: 0,
        usageDayMicros: 0,
      };
    },
  };
}
