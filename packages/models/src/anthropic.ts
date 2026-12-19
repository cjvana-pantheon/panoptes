// Direct Anthropic Messages API adapter (https://api.anthropic.com/v1/messages).
// Uses fixed HTTPS origin (or loopback-only test override), x-api-key header, redacts all
// messages before serialization, enforces structured JSON schemas, and computes exact
// micro-dollar costs from reported token usage.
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
  untrusted,
  untrustedModelObject,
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

export const ANTHROPIC_API = 'https://api.anthropic.com/v1';
export const ANTHROPIC_VERSION = '2023-06-01';

// Exact per-million micro-dollar list pricing by model family; falls back to profile caps.
const ANTHROPIC_PRICING: ReadonlyArray<readonly [RegExp, ModelTokenPricing]> = [
  [
    /claude-opus/i,
    {
      inputMicrosPerMillion: 5_000_000,
      outputMicrosPerMillion: 25_000_000,
      cacheWriteMicrosPerMillion: 6_250_000,
      cacheReadMicrosPerMillion: 500_000,
    },
  ],
  [
    /claude-sonnet/i,
    {
      inputMicrosPerMillion: 3_000_000,
      outputMicrosPerMillion: 15_000_000,
      cacheWriteMicrosPerMillion: 3_750_000,
      cacheReadMicrosPerMillion: 300_000,
    },
  ],
  [
    /claude-haiku/i,
    {
      inputMicrosPerMillion: 1_000_000,
      outputMicrosPerMillion: 5_000_000,
      cacheWriteMicrosPerMillion: 1_250_000,
      cacheReadMicrosPerMillion: 100_000,
    },
  ],
];

export function anthropicPricingFor(
  wireModel: string,
  profile: Pick<ModelProfileSettings, 'input_price_micros' | 'output_price_micros'>
): ModelTokenPricing {
  for (const [pattern, pricing] of ANTHROPIC_PRICING) {
    if (pattern.test(wireModel)) return pricing;
  }
  return {
    inputMicrosPerMillion: profile.input_price_micros,
    outputMicrosPerMillion: profile.output_price_micros,
  };
}

/**
 * The Anthropic API root. PANOPTES_ANTHROPIC_BASE_URL can override it ONLY with plain HTTP on
 * 127.0.0.1 or [::1] for local tests. Any other value returns null and refuses all calls.
 */
export function anthropicBaseUrl(env: Environment): string | null {
  return validateLoopbackBaseUrl(
    env.PANOPTES_ANTHROPIC_BASE_URL,
    ANTHROPIC_API,
    ['/', '/v1', '/v1/'],
    '/v1'
  );
}

const anthropicResponseSchema = z.object({
  id: z.unknown().optional(),
  model: z.unknown().optional(),
  stop_reason: z.unknown().optional(),
  content: z
    .array(
      z.object({
        type: z.string(),
        text: z.unknown().optional(),
        name: z.unknown().optional(),
        input: z.unknown().optional(),
      })
    )
    .optional(),
  usage: z
    .object({
      input_tokens: z.unknown().optional(),
      output_tokens: z.unknown().optional(),
      cache_creation_input_tokens: z.unknown().optional(),
      cache_read_input_tokens: z.unknown().optional(),
    })
    .optional(),
});

function mapAnthropicFinish(
  stopReason: unknown,
  structuredToolUsed: boolean
): ModelResult['finishReason'] {
  if (stopReason === 'end_turn' || stopReason === 'stop_sequence') return 'stop';
  if (stopReason === 'tool_use') return structuredToolUsed ? 'stop' : 'tool_calls';
  if (stopReason === 'max_tokens') return 'length';
  if (stopReason === 'refusal') return 'content_filter';
  return 'unknown';
}

export interface AnthropicOptions {
  readonly env: Environment;
  readonly fetch?: typeof fetch;
  readonly resolveKey?: () => Promise<string | null>;
  readonly defaultModel?: string;
}

export function anthropicProvider(options: AnthropicOptions): ModelProvider {
  const { env } = options;
  const fetcher = options.fetch ?? fetch;
  const readKey = options.resolveKey ?? (() => readProviderKeyFile('anthropic', env));

  async function sendMessages<T>(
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

    const base = anthropicBaseUrl(env);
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
      response = await fetcher(base + '/messages', {
        method: 'POST',
        headers: {
          'x-api-key': key,
          'anthropic-version': ANTHROPIC_VERSION,
          'content-type': 'application/json',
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

    const parsed = anthropicResponseSchema.safeParse(raw);
    const blocks = parsed.success ? parsed.data.content : undefined;
    if (!parsed.success || blocks === undefined) {
      return unknown('malformed', 200);
    }
    const data = parsed.data;
    const tokensIn = parseUsageCount(data.usage?.input_tokens);
    const tokensOut = parseUsageCount(data.usage?.output_tokens);
    const cacheWrite = parseUsageCount(data.usage?.cache_creation_input_tokens);
    const cacheRead = parseUsageCount(data.usage?.cache_read_input_tokens);
    const pricing = anthropicPricingFor(wireModel, profile);
    const costMicros = calculateTokenCostMicros(
      {
        tokensIn,
        tokensOut,
        tokensCacheWrite: cacheWrite,
        tokensCacheRead: cacheRead,
      },
      pricing
    );
    const usage: ModelUsage = {
      modelUsed: canonicalizeReturnedModel(data.model, 'anthropic', canonicalModel),
      tokensIn,
      tokensOut,
      tokensCached: cacheRead ?? 0,
      costMicros,
      providerRequestId: parseRequestId([data.id, response.headers.get('request-id')]),
    };
    const charge: ModelCharge =
      data.usage === undefined
        ? { sent: true, charge: 'unknown' }
        : { sent: true, charge: 'reported', usage };

    if (request.output !== undefined) {
      const toolBlock = blocks.find(
        (block) => block.type === 'tool_use' && block.name === request.output?.name
      );
      if (toolBlock !== undefined) {
        const finishReason = mapAnthropicFinish(data.stop_reason, true);
        const checked = request.output.schema.safeParse(toolBlock.input);
        if (!checked.success) {
          return { ok: false, refusal: { kind: 'invalid_output', reason: 'schema' }, charge };
        }
        return {
          ok: true,
          result: {
            ...usage,
            finishReason,
            output: { kind: 'object', value: untrustedModelObject(checked.data) },
          },
        };
      }
    }

    const textParts = blocks
      .filter(
        (block): block is { type: string; text: string } =>
          block.type === 'text' && typeof block.text === 'string'
      )
      .map((block) => block.text);
    const combinedText = textParts.join('\n').trim();
    const finishReason = mapAnthropicFinish(data.stop_reason, false);
    if (request.output === undefined && combinedText !== '') {
      return {
        ok: true,
        result: { ...usage, finishReason, output: { kind: 'text', text: untrusted(combinedText) } },
      };
    }
    return parseModelContent(combinedText || null, finishReason, request, usage, charge);
  }

  return {
    name: 'anthropic',
    keyPresent: async () => (await readKey()) !== null,

    prepare<T>(request: ModelRequest<T>, profile: ModelProfileSettings): ModelPreparation<T> {
      validateModelRequest(request);
      if (messageTextSize(request.messages) > MAX_REQUEST_BYTES) {
        return { ok: false, refusal: providerError('too_large') };
      }
      const resolved = resolveVendorModel(
        'anthropic',
        ['anthropic'],
        profile,
        options.defaultModel
      );
      if (resolved === null) {
        return { ok: false, refusal: providerError('no_allowed_model') };
      }
      const { messages, redactions } = redactModelMessages(request.messages);
      const systemParts: string[] = [];
      const turns: { role: 'user' | 'assistant'; content: string }[] = [];
      for (const message of messages) {
        if (message.role === 'system') {
          systemParts.push(message.content);
        } else {
          turns.push({ role: message.role, content: message.content });
        }
      }
      if (turns.length === 0) {
        turns.push({ role: 'user', content: 'Respond using the provided system instructions.' });
      }
      const payload: Record<string, unknown> = {
        model: resolved.wireModel,
        max_tokens: request.maxOutputTokens,
        messages: turns,
        ...(systemParts.length > 0 ? { system: systemParts.join('\n\n') } : {}),
        ...(request.output
          ? {
              tools: [
                {
                  name: request.output.name,
                  description: 'Emit the validated structured output JSON object.',
                  input_schema: schemaToJsonSchema(request.output),
                },
              ],
              tool_choice: { type: 'tool', name: request.output.name },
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
            sendMessages(
              request,
              profile,
              resolved.canonicalModel,
              resolved.wireModel,
              body,
              signal
            ),
        },
      };
    },

    async keyStatus(signal?: AbortSignal): Promise<ModelKeyStatus> {
      const base = anthropicBaseUrl(env);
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
        const response = await fetcher(base + '/models?limit=1', {
          method: 'GET',
          headers: {
            'x-api-key': key,
            'anthropic-version': ANTHROPIC_VERSION,
          },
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
        await readJson(response, MAX_ERROR_BYTES * 4);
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
