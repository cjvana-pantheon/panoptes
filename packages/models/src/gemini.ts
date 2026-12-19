// Direct Google Gemini generateContent adapter
// (https://generativelanguage.googleapis.com/v1beta/models/<model>:generateContent).
// Passes API key exclusively via x-goog-api-key header (never in URL query parameters),
// enforces JSON responseMimeType + schema, redacts inputs, and accounts reported token usage.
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

export const GEMINI_API = 'https://generativelanguage.googleapis.com/v1beta';

const GEMINI_PRICING: ReadonlyArray<readonly [RegExp, ModelTokenPricing]> = [
  [
    /pro|ultra/i,
    {
      inputMicrosPerMillion: 1_250_000,
      outputMicrosPerMillion: 10_000_000,
      cacheReadMicrosPerMillion: 312_500,
    },
  ],
  [
    /flash|hydrogen/i,
    {
      inputMicrosPerMillion: 300_000,
      outputMicrosPerMillion: 2_500_000,
      cacheReadMicrosPerMillion: 75_000,
    },
  ],
];

export function geminiPricingFor(
  wireModel: string,
  profile: Pick<ModelProfileSettings, 'input_price_micros' | 'output_price_micros'>
): ModelTokenPricing {
  for (const [pattern, pricing] of GEMINI_PRICING) {
    if (pattern.test(wireModel)) return pricing;
  }
  return {
    inputMicrosPerMillion: profile.input_price_micros,
    outputMicrosPerMillion: profile.output_price_micros,
  };
}

/**
 * The Gemini API root. PANOPTES_GEMINI_BASE_URL can override it ONLY with plain HTTP on
 * 127.0.0.1 or [::1] for local tests. Any other value returns null and refuses all calls.
 */
export function geminiBaseUrl(env: Environment): string | null {
  return validateLoopbackBaseUrl(
    env.PANOPTES_GEMINI_BASE_URL,
    GEMINI_API,
    ['/', '/v1beta', '/v1beta/'],
    '/v1beta'
  );
}

const geminiResponseSchema = z.object({
  responseId: z.unknown().optional(),
  modelVersion: z.unknown().optional(),
  candidates: z
    .array(
      z.object({
        finishReason: z.unknown().optional(),
        content: z
          .object({
            parts: z.array(z.object({ text: z.unknown().optional() })).optional(),
          })
          .optional(),
      })
    )
    .optional(),
  usageMetadata: z
    .object({
      promptTokenCount: z.unknown().optional(),
      candidatesTokenCount: z.unknown().optional(),
      cachedContentTokenCount: z.unknown().optional(),
    })
    .optional(),
});

function mapGeminiFinish(reason: unknown): ModelResult['finishReason'] {
  if (reason === 'STOP') return 'stop';
  if (reason === 'MAX_TOKENS') return 'length';
  if (
    reason === 'SAFETY' ||
    reason === 'RECITATION' ||
    reason === 'BLOCKLIST' ||
    reason === 'PROHIBITED_CONTENT' ||
    reason === 'SPII'
  ) {
    return 'content_filter';
  }
  return 'unknown';
}

export interface GeminiOptions {
  readonly env: Environment;
  readonly fetch?: typeof fetch;
  readonly resolveKey?: () => Promise<string | null>;
  readonly defaultModel?: string;
}

export function geminiProvider(options: GeminiOptions): ModelProvider {
  const { env } = options;
  const fetcher = options.fetch ?? fetch;
  const readKey = options.resolveKey ?? (() => readProviderKeyFile('gemini', env));

  async function sendGenerate<T>(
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

    const base = geminiBaseUrl(env);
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
      response = await fetcher(`${base}/models/${encodeURIComponent(wireModel)}:generateContent`, {
        method: 'POST',
        headers: {
          'x-goog-api-key': key,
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

    const parsed = geminiResponseSchema.safeParse(raw);
    const candidate = parsed.success ? parsed.data.candidates?.[0] : undefined;
    if (!parsed.success || candidate === undefined) {
      return unknown('malformed', 200);
    }
    const data = parsed.data;
    const tokensIn = parseUsageCount(data.usageMetadata?.promptTokenCount);
    const tokensOut = parseUsageCount(data.usageMetadata?.candidatesTokenCount);
    const tokensCached = parseUsageCount(data.usageMetadata?.cachedContentTokenCount);
    const nonCachedIn =
      tokensIn !== null && tokensCached !== null ? Math.max(0, tokensIn - tokensCached) : tokensIn;
    const pricing = geminiPricingFor(wireModel, profile);
    const costMicros = calculateTokenCostMicros(
      {
        tokensIn: nonCachedIn,
        tokensOut,
        tokensCacheRead: tokensCached,
      },
      pricing
    );
    const reportedModel =
      data.modelVersion !== undefined
        ? canonicalizeReturnedModel(data.modelVersion, 'google', canonicalModel)
        : canonicalModel;
    const usage: ModelUsage = {
      modelUsed: reportedModel,
      tokensIn,
      tokensOut,
      tokensCached,
      costMicros,
      providerRequestId: parseRequestId([data.responseId, response.headers.get('x-request-id')]),
    };
    const charge: ModelCharge =
      data.usageMetadata === undefined
        ? { sent: true, charge: 'unknown' }
        : { sent: true, charge: 'reported', usage };

    const finishReason = mapGeminiFinish(candidate.finishReason);
    const textParts = (candidate.content?.parts ?? [])
      .map((part) => (typeof part.text === 'string' ? part.text : ''))
      .filter((part) => part.length > 0);
    const content = textParts.length > 0 ? textParts.join('\n') : null;
    return parseModelContent(content, finishReason, request, usage, charge);
  }

  return {
    name: 'gemini',
    keyPresent: async () => (await readKey()) !== null,

    prepare<T>(request: ModelRequest<T>, profile: ModelProfileSettings): ModelPreparation<T> {
      validateModelRequest(request);
      if (messageTextSize(request.messages) > MAX_REQUEST_BYTES) {
        return { ok: false, refusal: providerError('too_large') };
      }
      const resolved = resolveVendorModel(
        'google',
        ['google', 'gemini'],
        profile,
        options.defaultModel
      );
      if (resolved === null) {
        return { ok: false, refusal: providerError('no_allowed_model') };
      }
      const { messages, redactions } = redactModelMessages(request.messages);
      const systemParts: string[] = [];
      const contents: { role: 'user' | 'model'; parts: { text: string }[] }[] = [];
      for (const message of messages) {
        if (message.role === 'system') {
          systemParts.push(message.content);
        } else {
          contents.push({
            role: message.role === 'assistant' ? 'model' : 'user',
            parts: [{ text: message.content }],
          });
        }
      }
      if (contents.length === 0) {
        contents.push({
          role: 'user',
          parts: [{ text: 'Respond using the provided system instructions.' }],
        });
      }
      const generationConfig: Record<string, unknown> = {
        maxOutputTokens: request.maxOutputTokens,
        ...(request.output
          ? {
              responseMimeType: 'application/json',
              responseJsonSchema: schemaToJsonSchema(request.output),
            }
          : {}),
      };
      const payload: Record<string, unknown> = {
        ...(systemParts.length > 0
          ? { systemInstruction: { parts: [{ text: systemParts.join('\n\n') }] } }
          : {}),
        contents,
        generationConfig,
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
            sendGenerate(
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
      const base = geminiBaseUrl(env);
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
        const response = await fetcher(base + '/models?pageSize=1', {
          method: 'GET',
          headers: { 'x-goog-api-key': key },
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
