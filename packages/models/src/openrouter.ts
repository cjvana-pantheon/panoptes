// The OpenRouter client. It talks to two endpoints of one fixed origin over fetch, follows no
// redirect and returns typed outcomes that never hold provider text or the credential.
//
// Request and response fields follow the official documentation read on 2026-12-17:
//   https://openrouter.ai/docs/api_reference/overview                 body, headers, usage
//   https://openrouter.ai/docs/guides/routing/routers/auto-router     openrouter/auto, plugin fields
//   https://openrouter.ai/docs/guides/routing/routers/auto-code       openrouter/auto-code
//   https://openrouter.ai/docs/guides/routing/model-fallbacks         model with models fallbacks
//   https://openrouter.ai/docs/guides/routing/provider-selection      data_collection, zdr,
//                                                                     require_parameters, max_price
//   https://openrouter.ai/docs/guides/features/structured-outputs     response_format json_schema
//   https://openrouter.ai/docs/api_reference/errors-and-debugging     error shape, errors in a 200
//   https://openrouter.ai/docs/api_reference/limits                   GET /key, limit_source
// docs/models.md lists what those pages leave open and how this client fails safe.
import {
  IDENTIFIER_PATTERN,
  MODEL_CALL_TIMEOUT_DEFAULT_MS,
  MODEL_CALL_TIMEOUT_MAX_MS,
  MODEL_KEY_RESETS,
  MODEL_OUTPUT_TOKENS_MAX,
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
  dollarsToMicros,
  microsToDollarText,
  modelCallBoundMicros,
  modelIdSchema,
  untrusted,
  untrustedModelObject,
} from '@panoptes/core';
import { z } from 'zod';
import { type Environment, readOpenRouterKey } from './key-file.js';
import { messageTextSize, redactModelMessages } from './redact.js';

export const OPENROUTER_API = 'https://openrouter.ai/api/v1';
const LOOPBACK = new Set(['127.0.0.1', '[::1]']);
const MAX_REQUEST_BYTES = 2 * 1024 * 1024;
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
const MAX_ERROR_BYTES = 64 * 1024;
const KEY_CHECK_TIMEOUT_MS = 10_000;
const MAX_RETRY_MS = 86_400_000;

/**
 * The API root. PANOPTES_OPENROUTER_BASE_URL can replace it only with plain HTTP on 127.0.0.1 or
 * [::1], for a local stand-in. Any other value is null, and the provider then refuses every call.
 */
export function openRouterBaseUrl(env: Environment): string | null {
  const raw = env.PANOPTES_OPENROUTER_BASE_URL;
  if (raw === undefined || raw === '') return OPENROUTER_API;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  const plain = url.username === '' && url.password === '' && url.search === '' && url.hash === '';
  if (raw !== raw.trim() || url.protocol !== 'http:' || !LOOPBACK.has(url.hostname) || !plain)
    return null;
  if (!['/', '/api/v1', '/api/v1/'].includes(url.pathname) || raw.includes('#')) return null;
  return url.origin + '/api/v1';
}

class BodyError extends Error {
  constructor(readonly kind: 'too_large' | 'malformed') {
    super(kind);
  }
}

async function readJson(response: Response, limit: number): Promise<unknown> {
  if (Number(response.headers.get('content-length')) > limit) {
    await response.body?.cancel().catch(() => undefined);
    throw new BodyError('too_large');
  }
  if (!response.body) throw new BodyError('malformed');
  const stream: ReadableStreamDefaultReader<Uint8Array> = response.body.getReader();
  const parts: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const chunk = await stream.read();
      if (chunk.done) break;
      size += chunk.value.byteLength;
      if (size > limit) throw new BodyError('too_large');
      parts.push(chunk.value);
    }
  } finally {
    await stream.cancel().catch(() => undefined);
  }
  try {
    const text = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(parts));
    return JSON.parse(text) as unknown;
  } catch {
    throw new BodyError('malformed');
  }
}

function providerError(
  kind: ModelProviderError,
  status: number | null = null,
  retryAfterMs: number | null = null
): ModelRefusal {
  return { kind: 'provider_error', class: kind, status, retryAfterMs };
}

function retryAfter(response: Response, now: number): number | null {
  const value = response.headers.get('retry-after');
  if (value === null) return null;
  const wait = /^\d{1,9}$/.test(value) ? Number(value) * 1000 : Date.parse(value) - now;
  return Number.isFinite(wait) && wait > 0 ? Math.min(wait, MAX_RETRY_MS) : null;
}

const errorBody = z.object({
  error: z.object({ metadata: z.object({ limit_source: z.string().optional() }).optional() }),
});
const SPENT_LIMITS = [
  'openrouter_key_limit',
  'openrouter_guardrail_budget',
  'openrouter_workspace_budget',
];

function statusClass(status: number, source: string | undefined): ModelProviderError {
  // A spent limit is documented under both 402 and 403. The source decides, not the status.
  if (source === 'openrouter_in_flight_budget') return 'in_flight_budget';
  if (source !== undefined && SPENT_LIMITS.includes(source)) return 'limit_reached';
  if (status === 401) return 'unauthorized';
  if (status === 402) return 'payment_required';
  if (status === 403) return 'forbidden';
  if (status === 404) return 'no_allowed_model';
  if (status === 429) return 'rate_limited';
  if (status === 408 || status >= 500) return 'unavailable';
  if (status >= 300 && status < 400) return 'malformed';
  return 'bad_request';
}

/** The typed refusal for a response other than 200. */
async function statusRefusal(response: Response): Promise<ModelRefusal> {
  let source: string | undefined;
  try {
    const parsed = errorBody.safeParse(await readJson(response, MAX_ERROR_BYTES));
    if (parsed.success) source = parsed.data.error.metadata?.limit_source;
  } catch {
    // The status alone classifies a refusal whose body cannot be read.
  }
  const kind = statusClass(response.status, source);
  const waits = kind === 'rate_limited' || kind === 'in_flight_budget' || response.status === 503;
  return providerError(kind, response.status, waits ? retryAfter(response, Date.now()) : null);
}

// Whether a failed fetch stopped before a connection existed, so nothing was sent.
const NOT_CONNECTED = new Set([
  'ECONNREFUSED',
  'ENOTFOUND',
  'EAI_AGAIN',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'UND_ERR_CONNECT_TIMEOUT',
]);
function neverConnected(error: unknown): boolean {
  const cause: unknown = error instanceof Error ? error.cause : undefined;
  const code: unknown =
    typeof cause === 'object' && cause !== null && 'code' in cause ? cause.code : undefined;
  return typeof code === 'string' && NOT_CONNECTED.has(code);
}

const count = z.int().min(0).max(2_147_483_647);
const usageSchema = z.object({
  prompt_tokens: z.unknown().optional(),
  completion_tokens: z.unknown().optional(),
  prompt_tokens_details: z.object({ cached_tokens: z.unknown().optional() }).optional(),
  cost: z.unknown().optional(),
});
const chatSchema = z.object({
  id: z.unknown().optional(),
  model: z.unknown().optional(),
  error: z.unknown().optional(),
  usage: usageSchema.optional(),
  choices: z
    .array(
      z.object({
        finish_reason: z.unknown().optional(),
        error: z.unknown().optional(),
        message: z.object({ content: z.unknown().optional() }).optional(),
      })
    )
    .optional(),
});
type Chat = z.output<typeof chatSchema>;

const REQUEST_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const whole = (value: unknown): number | null => {
  const parsed = count.safeParse(value);
  return parsed.success ? parsed.data : null;
};

function usageOf(chat: Chat, response: Response): ModelUsage {
  const model = modelIdSchema.safeParse(chat.model);
  const id = [chat.id, response.headers.get('x-generation-id')].find(
    (value): value is string => typeof value === 'string' && REQUEST_ID.test(value)
  );
  return {
    modelUsed: model.success ? model.data : null,
    tokensIn: whole(chat.usage?.prompt_tokens),
    tokensOut: whole(chat.usage?.completion_tokens),
    tokensCached: whole(chat.usage?.prompt_tokens_details?.cached_tokens),
    costMicros: dollarsToMicros(chat.usage?.cost),
    providerRequestId: id ?? null,
  };
}

const FINISH = ['stop', 'length', 'content_filter', 'tool_calls', 'error'] as const;
function finishOf(value: unknown): ModelResult['finishReason'] {
  return FINISH.find((reason) => reason === value) ?? 'unknown';
}

function unwrapJsonFence(content: string): string {
  const trimmed = content.trim();
  if (!trimmed.startsWith('```') || !trimmed.endsWith('```')) return content;
  const firstNewline = trimmed.indexOf('\n');
  if (firstNewline === -1) return content;
  const header = trimmed.slice(3, firstNewline).replace(/\r$/, '').trim();
  if (header !== '' && header.toLowerCase() !== 'json') return content;
  const closingStart = trimmed.length - 3;
  if (closingStart <= firstNewline + 1) return content;
  return trimmed.slice(firstNewline + 1, closingStart).trim();
}

function interpret<T>(raw: unknown, response: Response, request: ModelRequest<T>): ModelOutcome<T> {
  const parsed = chatSchema.safeParse(raw);
  const choice = parsed.success ? parsed.data.choices?.[0] : undefined;
  const failed = parsed.success && parsed.data.error !== undefined && choice === undefined;
  if (!parsed.success || (choice === undefined && !failed))
    return {
      ok: false,
      refusal: providerError('malformed', 200),
      charge: { sent: true, charge: 'unknown' },
    };
  const usage = usageOf(parsed.data, response);
  // Without a usage object nothing says what a failed generation cost.
  const charge: ModelCharge =
    parsed.data.usage === undefined
      ? { sent: true, charge: 'unknown' }
      : { sent: true, charge: 'reported', usage };
  const finishReason = finishOf(choice?.finish_reason);
  if (choice === undefined || choice.error !== undefined || finishReason === 'error')
    return { ok: false, refusal: providerError('generation_error', 200), charge };
  const content = choice.message?.content;
  if (typeof content !== 'string' || content === '') {
    const reason =
      finishReason === 'length'
        ? 'truncated'
        : finishReason === 'content_filter'
          ? 'filtered'
          : 'empty';
    return { ok: false, refusal: { kind: 'invalid_output', reason }, charge };
  }
  if (request.output === undefined)
    return {
      ok: true,
      result: { ...usage, finishReason, output: { kind: 'text', text: untrusted(content) } },
    };
  let value: unknown;
  try {
    value = JSON.parse(unwrapJsonFence(content));
  } catch {
    return { ok: false, refusal: { kind: 'invalid_output', reason: 'not_json' }, charge };
  }
  const object = request.output.schema.safeParse(value);
  if (!object.success)
    return { ok: false, refusal: { kind: 'invalid_output', reason: 'schema' }, charge };
  return {
    ok: true,
    result: {
      ...usage,
      finishReason,
      output: { kind: 'object', value: untrustedModelObject(object.data) },
    },
  };
}

function checked(request: ModelRequest): void {
  const timeout = request.timeoutMs ?? MODEL_CALL_TIMEOUT_DEFAULT_MS;
  const valid =
    Number.isSafeInteger(request.maxOutputTokens) &&
    request.maxOutputTokens >= 1 &&
    request.maxOutputTokens <= MODEL_OUTPUT_TOKENS_MAX &&
    Number.isSafeInteger(timeout) &&
    timeout >= 1 &&
    timeout <= MODEL_CALL_TIMEOUT_MAX_MS &&
    IDENTIFIER_PATTERN.test(request.purpose) &&
    request.messages.length > 0 &&
    (request.output === undefined || /^[A-Za-z0-9_-]{1,64}$/.test(request.output.name));
  if (!valid) throw new RangeError('The model request is outside the supported limits');
}

/**
 * The price ceiling as the request carries it. The OpenAPI specification declares these fields as
 * strings of US dollars per million tokens while the routing guide shows numbers; see
 * docs/models.md. This is the one place that encodes them.
 */
export function maxPriceField(
  profile: Pick<ModelProfileSettings, 'input_price_micros' | 'output_price_micros'>
): { prompt: string; completion: string } {
  return {
    prompt: microsToDollarText(profile.input_price_micros),
    completion: microsToDollarText(profile.output_price_micros),
  };
}

function schemaField(output: NonNullable<ModelRequest['output']>): Record<string, unknown> {
  try {
    const schema: Record<string, unknown> = { ...z.toJSONSchema(output.schema, { io: 'input' }) };
    delete schema.$schema;
    return { type: 'json_schema', json_schema: { name: output.name, strict: true, schema } };
  } catch {
    throw new RangeError('The output schema has no JSON Schema form');
  }
}

function requestBody(
  request: ModelRequest,
  profile: ModelProfileSettings,
  messages: readonly { role: string; content: string }[]
): Record<string, unknown> {
  const [first, ...fallbacks] = profile.models;
  const routing =
    profile.router === 'auto'
      ? {
          model: request.profile === 'audit_review' ? 'openrouter/auto-code' : 'openrouter/auto',
          plugins: [
            {
              id: 'auto-router',
              allowed_models: [...profile.models],
              cost_tier: profile.cost_tier,
            },
          ],
        }
      : { model: first, ...(fallbacks.length > 0 ? { models: fallbacks } : {}) };
  return {
    ...routing,
    messages,
    // Every request refuses providers that keep or train on data and any endpoint above the
    // profile's prices. It also requires an endpoint that supports every parameter sent, so the
    // output limit the bound rests on is honoured, and a schema is enforced, or the endpoint is
    // not chosen. If no endpoint qualifies the request fails with 404 at no cost.
    provider: {
      data_collection: 'deny',
      zdr: true,
      require_parameters: true,
      max_price: maxPriceField(profile),
    },
    ...(request.output ? { response_format: schemaField(request.output) } : {}),
    max_tokens: request.maxOutputTokens,
    stream: false,
  };
}

export interface OpenRouterOptions {
  /** Read for PANOPTES_OPENROUTER_KEY_FILE and PANOPTES_OPENROUTER_BASE_URL at each call. */
  readonly env: Environment;
  readonly fetch?: typeof fetch;
  /** Optional custom credential resolver (e.g. secret file with encrypted DB fallback). */
  readonly resolveKey?: () => Promise<string | null>;
}

export function openRouterProvider(options: OpenRouterOptions): ModelProvider {
  const { env } = options;
  const fetcher = options.fetch ?? fetch;
  const readKey = options.resolveKey ?? (() => readOpenRouterKey(env));

  async function sendChat<T>(
    request: ModelRequest<T>,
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
    const base = openRouterBaseUrl(env);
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
        // No attribution headers: the installation does not identify itself to rankings.
        headers: { Authorization: 'Bearer ' + key, 'Content-Type': 'application/json' },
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
      // A 4xx is refused before any model runs. A timeout or a server error can follow work
      // that a provider started and may bill, so its cost stays unknown.
      const started = response.status === 408 || response.status >= 500;
      return {
        ok: false,
        refusal: await statusRefusal(response),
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
    return interpret(raw, response, request);
  }

  return {
    name: 'openrouter',
    keyPresent: async () => (await readKey()) !== null,

    prepare<T>(request: ModelRequest<T>, profile: ModelProfileSettings): ModelPreparation<T> {
      checked(request);
      // Size is checked on the raw text first, so no pattern ever reads more than the limit.
      // A character is at least one byte on the wire.
      if (messageTextSize(request.messages) > MAX_REQUEST_BYTES)
        return { ok: false, refusal: providerError('too_large') };
      const { messages, redactions } = redactModelMessages(request.messages);
      const body = JSON.stringify(requestBody(request, profile, messages));
      const bytes = Buffer.byteLength(body);
      if (bytes > MAX_REQUEST_BYTES) return { ok: false, refusal: providerError('too_large') };
      const boundMicros = modelCallBoundMicros(profile, bytes, request.maxOutputTokens);
      if (boundMicros > profile.call_cap_micros)
        return {
          ok: false,
          refusal: { kind: 'per_call_cap', boundMicros, capMicros: profile.call_cap_micros },
        };
      return {
        ok: true,
        call: {
          profile: request.profile,
          purpose: request.purpose,
          router: profile.router,
          requestedModels: [...profile.models],
          boundMicros,
          redactions,
          send: (signal) => sendChat(request, body, signal),
        },
      };
    },

    async keyStatus(signal?: AbortSignal): Promise<ModelKeyStatus> {
      const base = openRouterBaseUrl(env);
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
      let raw: unknown;
      try {
        const response = await fetcher(base + '/key', {
          method: 'GET',
          headers: { Authorization: 'Bearer ' + key },
          redirect: 'manual',
          signal: signal ? AbortSignal.any([deadline, signal]) : deadline,
        });
        if (response.status !== 200) {
          await response.body?.cancel().catch(() => undefined);
          const kind = statusClass(response.status, undefined);
          const known = (
            ['unauthorized', 'forbidden', 'rate_limited', 'unavailable'] as const
          ).find((name) => name === kind);
          return { ok: false, error: known ?? 'malformed' };
        }
        raw = await readJson(response, MAX_ERROR_BYTES * 4);
      } catch (error) {
        if (error instanceof BodyError) return { ok: false, error: 'malformed' };
        return { ok: false, error: stopped() ? 'timeout' : 'unreachable' };
      }
      // The label is a shortened copy of the key. It is never read.
      const parsed = z
        .object({
          data: z.object({
            limit: z.number().nullable().optional(),
            limit_reset: z.unknown().optional(),
            usage_monthly: z.unknown(),
            usage_daily: z.unknown(),
          }),
        })
        .safeParse(raw);
      if (!parsed.success) return { ok: false, error: 'malformed' };
      const { data } = parsed.data;
      const usageMonthMicros = dollarsToMicros(data.usage_monthly);
      const usageDayMicros = dollarsToMicros(data.usage_daily);
      const unlimited = data.limit === null || data.limit === undefined;
      const limitMicros = unlimited ? null : dollarsToMicros(data.limit);
      if (
        usageMonthMicros === null ||
        usageDayMicros === null ||
        (!unlimited && limitMicros === null)
      )
        return { ok: false, error: 'malformed' };
      return {
        ok: true,
        limitMicros,
        limitReset: MODEL_KEY_RESETS.find((reset) => reset === data.limit_reset) ?? null,
        usageMonthMicros,
        usageDayMicros,
      };
    },
  };
}
