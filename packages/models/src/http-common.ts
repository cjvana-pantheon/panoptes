// Shared HTTP transport, structured output parsing, token pricing, and validation helpers
// for all Panoptes LLM provider adapters. Never exposes provider error text or credentials.
import {
  IDENTIFIER_PATTERN,
  MODEL_CALL_TIMEOUT_DEFAULT_MS,
  MODEL_CALL_TIMEOUT_MAX_MS,
  MODEL_MICROS_MAX,
  MODEL_OUTPUT_TOKENS_MAX,
  MODEL_REQUESTED_MAX,
  type ModelCharge,
  type ModelOutcome,
  type ModelProfileSettings,
  type ModelProviderError,
  type ModelRefusal,
  type ModelRequest,
  type ModelResult,
  type ModelUsage,
  modelIdSchema,
  untrusted,
  untrustedModelObject,
} from '@panoptes/core';
import { z } from 'zod';

export const LOOPBACK_HOSTS = new Set(['127.0.0.1', '[::1]']);
export const MAX_REQUEST_BYTES = 2 * 1024 * 1024;
export const MAX_RESPONSE_BYTES = 4 * 1024 * 1024;
export const MAX_ERROR_BYTES = 64 * 1024;
export const KEY_CHECK_TIMEOUT_MS = 10_000;
export const MAX_RETRY_MS = 86_400_000;

export class BodyError extends Error {
  constructor(readonly kind: 'too_large' | 'malformed') {
    super(kind);
  }
}

export async function readJson(response: Response, limit: number): Promise<unknown> {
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

export function providerError(
  kind: ModelProviderError,
  status: number | null = null,
  retryAfterMs: number | null = null
): ModelRefusal {
  return { kind: 'provider_error', class: kind, status, retryAfterMs };
}

export function retryAfter(response: Response, now: number): number | null {
  const value = response.headers.get('retry-after');
  if (value === null) return null;
  const wait = /^\d{1,9}$/.test(value) ? Number(value) * 1000 : Date.parse(value) - now;
  return Number.isFinite(wait) && wait > 0 ? Math.min(wait, MAX_RETRY_MS) : null;
}

export function statusToProviderError(status: number): ModelProviderError {
  if (status === 401) return 'unauthorized';
  if (status === 402) return 'payment_required';
  if (status === 403) return 'forbidden';
  if (status === 404) return 'no_allowed_model';
  if (status === 429) return 'rate_limited';
  if (status === 408 || status >= 500) return 'unavailable';
  if (status >= 300 && status < 400) return 'malformed';
  return 'bad_request';
}

const NOT_CONNECTED = new Set([
  'ECONNREFUSED',
  'ENOTFOUND',
  'EAI_AGAIN',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'UND_ERR_CONNECT_TIMEOUT',
]);

export function neverConnected(error: unknown): boolean {
  const directCode: unknown =
    typeof error === 'object' && error !== null && 'code' in error
      ? (error as { code?: unknown }).code
      : undefined;
  if (typeof directCode === 'string' && NOT_CONNECTED.has(directCode)) return true;
  const cause: unknown = error instanceof Error ? error.cause : undefined;
  const code: unknown =
    typeof cause === 'object' && cause !== null && 'code' in cause ? cause.code : undefined;
  return typeof code === 'string' && NOT_CONNECTED.has(code);
}

/**
 * Strips leading `<think>...</think>` reasoning blocks and an outer Markdown code fence
 * (` ``` ` or ` ```json `) around a JSON payload while leaving non-fenced text untouched.
 */
export function unwrapJsonFence(content: string): string {
  const withoutThink = content.replace(/^\s*<think>[\s\S]*?<\/think>\s*/i, '');
  const trimmed = withoutThink.trim();
  if (!trimmed.startsWith('```') || !trimmed.endsWith('```')) return withoutThink;
  const firstNewline = trimmed.indexOf('\n');
  if (firstNewline === -1) return withoutThink;
  const header = trimmed.slice(3, firstNewline).replace(/\r$/, '').trim();
  if (header !== '' && header.toLowerCase() !== 'json') return withoutThink;
  const closingStart = trimmed.length - 3;
  if (closingStart <= firstNewline + 1) return withoutThink;
  return trimmed.slice(firstNewline + 1, closingStart).trim();
}

export function validateModelRequest(request: ModelRequest): void {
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

export function schemaToJsonSchema(
  output: NonNullable<ModelRequest['output']>
): Record<string, unknown> {
  try {
    const schema: Record<string, unknown> = { ...z.toJSONSchema(output.schema, { io: 'input' }) };
    delete schema.$schema;
    return schema;
  } catch {
    throw new RangeError('The output schema has no JSON Schema form');
  }
}

/**
 * Validates an optional local loopback test override URL for a fixed-origin cloud LLM API.
 * Only plain HTTP on `127.0.0.1` or `[::1]` is allowed; any other value returns null.
 */
export function validateLoopbackBaseUrl(
  raw: string | undefined,
  defaultOrigin: string,
  allowedPaths: readonly string[],
  normalizedSuffix: string
): string | null {
  if (raw === undefined || raw === '') return defaultOrigin;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  const plain = url.username === '' && url.password === '' && url.search === '' && url.hash === '';
  if (
    raw !== raw.trim() ||
    url.protocol !== 'http:' ||
    !LOOPBACK_HOSTS.has(url.hostname) ||
    !plain ||
    raw.includes('#')
  ) {
    return null;
  }
  if (!allowedPaths.includes(url.pathname)) return null;
  return url.origin + normalizedSuffix;
}

const COUNT_SCHEMA = z.int().min(0).max(2_147_483_647);
const REQUEST_ID_PATTERN = /^[A-Za-z0-9._:-]{1,128}$/;

export function parseUsageCount(value: unknown): number | null {
  const parsed = COUNT_SCHEMA.safeParse(value);
  return parsed.success ? parsed.data : null;
}

export function parseRequestId(candidates: readonly unknown[]): string | null {
  for (const candidate of candidates) {
    if (typeof candidate === 'string' && REQUEST_ID_PATTERN.test(candidate)) {
      return candidate;
    }
  }
  return null;
}

export interface ModelTokenPricing {
  readonly inputMicrosPerMillion: number;
  readonly outputMicrosPerMillion: number;
  readonly cacheWriteMicrosPerMillion?: number;
  readonly cacheReadMicrosPerMillion?: number;
}

export interface TokenCostCounts {
  readonly tokensIn: number | null;
  readonly tokensOut: number | null;
  readonly tokensCacheWrite?: number | null;
  readonly tokensCacheRead?: number | null;
}

/**
 * Computes exact upper-bound micro-dollar cost from reported token counts and per-million
 * micro-dollar pricing, rounded up with BigInt arithmetic and clamped to MODEL_MICROS_MAX.
 */
export function calculateTokenCostMicros(
  counts: TokenCostCounts,
  pricing: ModelTokenPricing
): number | null {
  if (counts.tokensIn === null || counts.tokensOut === null) return null;
  const cacheWrite = Math.max(0, counts.tokensCacheWrite ?? 0);
  const cacheRead = Math.max(0, counts.tokensCacheRead ?? 0);
  const cacheWriteRate =
    pricing.cacheWriteMicrosPerMillion ?? Math.ceil((pricing.inputMicrosPerMillion * 5) / 4);
  const cacheReadRate =
    pricing.cacheReadMicrosPerMillion ?? Math.ceil(pricing.inputMicrosPerMillion / 10);
  const numerator =
    BigInt(counts.tokensIn) * BigInt(pricing.inputMicrosPerMillion) +
    BigInt(counts.tokensOut) * BigInt(pricing.outputMicrosPerMillion) +
    BigInt(cacheWrite) * BigInt(cacheWriteRate) +
    BigInt(cacheRead) * BigInt(cacheReadRate);
  const scale = 1_000_000n;
  const micros = (numerator + scale - 1n) / scale;
  if (micros >= BigInt(MODEL_MICROS_MAX)) return MODEL_MICROS_MAX;
  return Number(micros);
}

export interface ResolvedVendorModel {
  readonly canonicalModel: string;
  readonly wireModel: string;
  readonly requestedModels: readonly string[];
}

/**
 * Picks the exact vendor model from a profile's allowlist (or an explicit provider default model)
 * and strips the `vendor/` prefix for direct provider APIs while retaining canonical `vendor/id`
 * identifiers for ledger allowlist enforcement.
 */
export function resolveVendorModel(
  canonicalPrefix: string,
  acceptedPrefixes: readonly string[],
  profile: Pick<ModelProfileSettings, 'models'>,
  defaultModel?: string
): ResolvedVendorModel | null {
  const matched = profile.models.filter((id) =>
    acceptedPrefixes.some((prefix) => id.startsWith(prefix + '/'))
  );
  if (defaultModel !== undefined && defaultModel.trim() !== '') {
    const trimmed = defaultModel.trim();
    const candidate = trimmed.includes('/') ? trimmed : `${canonicalPrefix}/${trimmed}`;
    const parsed = modelIdSchema.safeParse(candidate);
    if (parsed.success && acceptedPrefixes.some((prefix) => parsed.data.startsWith(prefix + '/'))) {
      const slash = parsed.data.indexOf('/');
      const requestedModels = [parsed.data, ...matched.filter((id) => id !== parsed.data)].slice(
        0,
        MODEL_REQUESTED_MAX
      );
      return {
        canonicalModel: parsed.data,
        wireModel: parsed.data.slice(slash + 1),
        requestedModels,
      };
    }
  }
  if (matched.length > 0 && matched[0] !== undefined) {
    const first = matched[0];
    const slash = first.indexOf('/');
    return {
      canonicalModel: first,
      wireModel: first.slice(slash + 1),
      requestedModels: matched,
    };
  }
  return null;
}

/**
 * Verifies that a provider-reported `modelUsed` matches an allowlisted requested model,
 * accepting exact matches, dated/versioned snapshot suffixes (`req + '-'`), Ollama
 * model tags (`req + ':tag'`), and single-model llama.cpp servers serving under the
 * default alias (`llamacpp/default`).
 */
export function servedModelMatchesRequested(
  requestedModels: readonly string[],
  served: string
): boolean {
  const normalizedServed = served.trim().toLowerCase();
  if (normalizedServed === '') return false;
  const baseServed = normalizedServed.replace(/:[a-z0-9._-]+$/, '');
  return requestedModels.some((entry) => {
    const req = entry.trim().toLowerCase();
    if (req === '') return false;
    if (req === 'llamacpp/default' && normalizedServed.startsWith('llamacpp/')) {
      return true;
    }
    const baseReq = req.replace(/:[a-z0-9._-]+$/, '');
    return (
      normalizedServed === req ||
      normalizedServed.startsWith(req + '-') ||
      (baseServed !== '' && (baseServed === baseReq || baseServed.startsWith(baseReq + '-')))
    );
  });
}

/**
 * Canonicalizes a model identifier returned by a direct provider API into `vendor/model` form
 * so the spend ledger's exact allowlist check stays strict.
 */
export function canonicalizeReturnedModel(
  rawModel: unknown,
  canonicalPrefix: string,
  expectedCanonical: string
): string | null {
  if (typeof rawModel !== 'string' || rawModel.trim() === '') return null;
  const trimmed = rawModel.trim().toLowerCase();
  if (trimmed.includes('/')) {
    const parsed = modelIdSchema.safeParse(trimmed);
    return parsed.success ? parsed.data : null;
  }
  const expectedPrefix = expectedCanonical.slice(0, expectedCanonical.indexOf('/'));
  const candidate = `${expectedPrefix || canonicalPrefix}/${trimmed}`;
  const parsed = modelIdSchema.safeParse(candidate);
  return parsed.success ? parsed.data : null;
}

export function parseModelContent<T>(
  content: string | null,
  finishReason: ModelResult['finishReason'],
  request: ModelRequest<T>,
  usage: ModelUsage,
  charge: ModelCharge
): ModelOutcome<T> {
  if (content === null || content === '') {
    const reason =
      finishReason === 'length'
        ? 'truncated'
        : finishReason === 'content_filter'
          ? 'filtered'
          : 'empty';
    return { ok: false, refusal: { kind: 'invalid_output', reason }, charge };
  }
  if (request.output === undefined) {
    return {
      ok: true,
      result: { ...usage, finishReason, output: { kind: 'text', text: untrusted(content) } },
    };
  }
  let value: unknown;
  try {
    value = JSON.parse(unwrapJsonFence(content));
  } catch {
    return { ok: false, refusal: { kind: 'invalid_output', reason: 'not_json' }, charge };
  }
  const parsed = request.output.schema.safeParse(value);
  if (!parsed.success) {
    return { ok: false, refusal: { kind: 'invalid_output', reason: 'schema' }, charge };
  }
  return {
    ok: true,
    result: {
      ...usage,
      finishReason,
      output: { kind: 'object', value: untrustedModelObject(parsed.data) },
    },
  };
}
