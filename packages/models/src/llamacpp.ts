// Local / self-hosted llama.cpp (`llama-server`) OpenAI-compatible adapter.
// Enforces zero cloud egress by default (loopback only, optional explicit LAN private RFC1918
// allowlist or remote HTTPS opt-in, unconditional link-local/metadata SSRF blocking with DNS
// socket pinning), grammar-constrained `response_format: { type: 'json_schema' }` structured
// outputs, optional `--api-key` Bearer authentication, and $0.00 local spend accounting.
import type { LookupAddress } from 'node:dns';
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
} from '@panoptes/core';
import { z } from 'zod';
import {
  BodyError,
  KEY_CHECK_TIMEOUT_MS,
  MAX_ERROR_BYTES,
  MAX_REQUEST_BYTES,
  MAX_RESPONSE_BYTES,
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
  validateModelRequest,
} from './http-common.js';
import { type Environment, readProviderKeyFile } from './key-file.js';
import {
  type LocalEndpointPolicy,
  pinnedLocalRequest,
  resolveAndVerifyLocalHost,
  validateLocalEndpointUrl,
} from './local-endpoint.js';
import { messageTextSize, redactModelMessages } from './redact.js';
import { isValidProviderKey, LLAMACPP_NO_AUTH_SENTINEL } from './secret-box.js';

export const LLAMACPP_DEFAULT_BASE_URL = 'http://127.0.0.1:8080';
export const LLAMACPP_DEFAULT_MODEL = 'llamacpp/default';

export type LlamaCppEndpointPolicy = LocalEndpointPolicy;

/**
 * Validates a llama.cpp (`llama-server`) endpoint URL strictly against SSRF rules.
 * - Default policy allows loopback (`127.0.0.1`, `[::1]`, `localhost`) over HTTP/HTTPS.
 * - Link-local, cloud metadata (`169.254.169.254`), `0.0.0.0/8`, CGNAT, IPv4-mapped IPv6,
 *   AWS IPv6 IMDS (`fd00:ec2::/32`), and multicast addresses are ALWAYS refused.
 * - Private LAN RFC1918/ULA hosts require explicit `allowPrivateHost: true`.
 * - Non-private remote hosts require HTTPS AND explicit `allowRemoteHttps: true`.
 * - Accepts `/`, `/v1`, or `/v1/` and normalizes cleanly to `url.origin`.
 */
export function validateLlamaCppEndpointUrl(
  raw: string | undefined,
  policy: LlamaCppEndpointPolicy = {}
): string | null {
  return validateLocalEndpointUrl(raw, LLAMACPP_DEFAULT_BASE_URL, policy);
}

/**
 * Resolves DNS for a llama.cpp endpoint, verifies every resolved IP against SSRF policy, and
 * returns the exact validated addresses for DNS-pinned socket connection (preventing TOCTOU
 * DNS rebinding). Returns null if resolution fails or any address violates policy.
 */
export async function resolveAndVerifyLlamaCppHost(
  endpointOrigin: string,
  policy: LlamaCppEndpointPolicy = {},
  resolveHost?: (hostname: string) => Promise<readonly string[]>
): Promise<readonly LookupAddress[] | null> {
  return resolveAndVerifyLocalHost(endpointOrigin, policy, resolveHost);
}

/** Resolves DNS for a non-IP llama.cpp hostname and ensures no resolved address violates SSRF policy. */
export async function verifyLlamaCppResolvedHost(
  endpointOrigin: string,
  policy: LlamaCppEndpointPolicy = {},
  resolveHost?: (hostname: string) => Promise<readonly string[]>
): Promise<boolean> {
  return (await resolveAndVerifyLlamaCppHost(endpointOrigin, policy, resolveHost)) !== null;
}

const llamaCppChatSchema = z.object({
  id: z.unknown().optional(),
  model: z.unknown().optional(),
  usage: z
    .object({
      prompt_tokens: z.unknown().optional(),
      completion_tokens: z.unknown().optional(),
      prompt_tokens_details: z
        .object({
          cached_tokens: z.unknown().optional(),
        })
        .optional(),
    })
    .optional(),
  timings: z
    .object({
      cache_n: z.unknown().optional(),
    })
    .optional(),
  choices: z
    .array(
      z.object({
        finish_reason: z.unknown().optional(),
        message: z.object({ content: z.unknown().optional() }).optional(),
      })
    )
    .optional(),
});

const llamaCppHealthSchema = z.object({
  status: z.unknown().optional(),
});

const FINISH_VALUES = ['stop', 'length', 'content_filter', 'tool_calls', 'error'] as const;
function finishOf(value: unknown): ModelResult['finishReason'] {
  return FINISH_VALUES.find((reason) => reason === value) ?? 'unknown';
}

function normalizeLlamaCppReturnedModel(raw: unknown): unknown {
  if (typeof raw !== 'string') return raw;
  let candidate = raw.trim();
  if (candidate === '') return candidate;
  // llama-server without --alias often returns an absolute/relative GGUF file path.
  if (candidate.startsWith('/') || candidate.includes('\\') || /\.gguf$/i.test(candidate)) {
    const segments = candidate.split(/[/\\]/).filter((part) => part.length > 0);
    candidate = segments.at(-1) ?? candidate;
  }
  candidate = candidate.replace(/\.gguf$/i, '').replace(/:[A-Za-z0-9._-]+$/, '');
  return candidate;
}

export interface LlamaCppOptions {
  readonly env: Environment;
  readonly fetch?: typeof fetch;
  readonly resolveKey?: () => Promise<string | null>;
  readonly endpointUrl?: string | null;
  readonly defaultModel?: string;
  readonly policy?: LlamaCppEndpointPolicy;
  readonly resolveHost?: (hostname: string) => Promise<readonly string[]>;
}

export function llamaCppProvider(options: LlamaCppOptions): ModelProvider {
  const { env } = options;
  const customFetch = options.fetch;
  const readKey =
    options.resolveKey ??
    (async (): Promise<string | null> => {
      const fromFile = await readProviderKeyFile('llamacpp', env);
      if (fromFile !== null) return fromFile;
      // Fail closed if PANOPTES_LLAMACPP_KEY_FILE was explicitly configured but unreadable/invalid.
      if (
        env.PANOPTES_LLAMACPP_KEY_FILE !== undefined &&
        env.PANOPTES_LLAMACPP_KEY_FILE.trim() !== ''
      ) {
        return null;
      }
      const rawEnvKey = env.PANOPTES_LLAMACPP_API_KEY?.trim();
      if (rawEnvKey && isValidProviderKey('llamacpp', rawEnvKey)) {
        return rawEnvKey;
      }
      return null;
    });
  const policy: LlamaCppEndpointPolicy = {
    allowPrivateHost:
      options.policy?.allowPrivateHost ??
      (env.PANOPTES_LLAMACPP_ALLOW_PRIVATE_NETWORK === 'true' ||
        env.PANOPTES_LLAMACPP_ALLOW_LAN === 'true'),
    allowRemoteHttps:
      options.policy?.allowRemoteHttps ?? env.PANOPTES_LLAMACPP_ALLOW_REMOTE_HTTPS === 'true',
    ...(options.policy?.allowedHosts ? { allowedHosts: options.policy.allowedHosts } : {}),
  };

  function resolveBase(): string | null {
    const configured =
      options.endpointUrl !== undefined && options.endpointUrl !== null
        ? options.endpointUrl
        : env.PANOPTES_LLAMACPP_BASE_URL;
    return validateLlamaCppEndpointUrl(configured, policy);
  }

  async function doGet(
    url: string,
    pinnedAddresses: readonly LookupAddress[],
    headers: Readonly<Record<string, string>>,
    signal: AbortSignal
  ): Promise<Response> {
    return customFetch !== undefined
      ? customFetch(url, {
          method: 'GET',
          headers,
          redirect: 'manual',
          signal,
        })
      : pinnedLocalRequest(url, pinnedAddresses, 'llama.cpp', {
          method: 'GET',
          headers,
          signal,
          maxBytes: MAX_ERROR_BYTES * 8,
        });
  }

  async function sendChat<T>(
    request: ModelRequest<T>,
    canonicalModel: string,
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

    const base = resolveBase();
    if (base === null) return unsent(providerError('invalid_setting'));
    const pinnedAddresses = await resolveAndVerifyLlamaCppHost(base, policy, options.resolveHost);
    if (pinnedAddresses === null) return unsent(providerError('invalid_setting'));

    let key: string | null;
    try {
      key = await readKey();
    } catch {
      return unsent(providerError('unavailable'));
    }

    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (key !== null && key !== '' && key !== LLAMACPP_NO_AUTH_SENTINEL) {
      headers.Authorization = 'Bearer ' + key;
    }

    const deadline = AbortSignal.timeout(request.timeoutMs ?? MODEL_CALL_TIMEOUT_DEFAULT_MS);
    const combinedSignal = signal ? AbortSignal.any([deadline, signal]) : deadline;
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
      response =
        customFetch !== undefined
          ? await customFetch(base + '/v1/chat/completions', {
              method: 'POST',
              headers,
              body,
              redirect: 'manual',
              signal: combinedSignal,
            })
          : await pinnedLocalRequest(base + '/v1/chat/completions', pinnedAddresses, 'llama.cpp', {
              method: 'POST',
              headers,
              body,
              signal: combinedSignal,
              maxBytes: MAX_RESPONSE_BYTES,
            });
    } catch (error) {
      if (error instanceof BodyError) return unknown(error.kind, 200);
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

    const parsed = llamaCppChatSchema.safeParse(raw);
    const choice = parsed.success ? parsed.data.choices?.[0] : undefined;
    if (!parsed.success || choice === undefined) {
      return unknown('malformed', 200);
    }
    const data = parsed.data;
    const rawReturnedModel = normalizeLlamaCppReturnedModel(data.model);
    const canonicalReturned =
      data.model === undefined
        ? canonicalModel
        : canonicalizeReturnedModel(rawReturnedModel, 'llamacpp', canonicalModel);
    const modelUsed =
      canonicalReturned !== null
        ? canonicalReturned
        : canonicalModel === LLAMACPP_DEFAULT_MODEL
          ? LLAMACPP_DEFAULT_MODEL
          : null;
    const tokensCached =
      parseUsageCount(data.usage?.prompt_tokens_details?.cached_tokens) ??
      parseUsageCount(data.timings?.cache_n) ??
      0;
    const usage: ModelUsage = {
      modelUsed,
      tokensIn: parseUsageCount(data.usage?.prompt_tokens),
      tokensOut: parseUsageCount(data.usage?.completion_tokens),
      tokensCached,
      costMicros: 0,
      providerRequestId: parseRequestId([data.id, response.headers.get('x-request-id')]),
    };
    const charge: ModelCharge = { sent: true, charge: 'reported', usage };
    const finishReason = finishOf(choice.finish_reason);
    const content = typeof choice.message?.content === 'string' ? choice.message.content : null;
    return parseModelContent(content, finishReason, request, usage, charge);
  }

  return {
    name: 'llamacpp',
    keyPresent: () => Promise.resolve(resolveBase() !== null),

    prepare<T>(request: ModelRequest<T>, profile: ModelProfileSettings): ModelPreparation<T> {
      validateModelRequest(request);
      if (resolveBase() === null) {
        return { ok: false, refusal: providerError('invalid_setting') };
      }
      if (messageTextSize(request.messages) > MAX_REQUEST_BYTES) {
        return { ok: false, refusal: providerError('too_large') };
      }
      const explicitDefault = options.defaultModel ?? env.PANOPTES_LLAMACPP_MODEL;
      const resolved =
        resolveVendorModel('llamacpp', ['llamacpp'], profile, explicitDefault) ??
        resolveVendorModel('llamacpp', ['llamacpp'], profile, LLAMACPP_DEFAULT_MODEL);
      if (resolved === null) {
        return { ok: false, refusal: providerError('no_allowed_model') };
      }
      const { messages, redactions } = redactModelMessages(request.messages);
      const payload: Record<string, unknown> = {
        model: resolved.wireModel,
        messages,
        max_tokens: request.maxOutputTokens,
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
      return {
        ok: true,
        call: {
          profile: request.profile,
          purpose: request.purpose,
          router: 'pinned',
          requestedModels: resolved.requestedModels,
          boundMicros: 0,
          redactions,
          send: (signal) => sendChat(request, resolved.canonicalModel, body, signal),
        },
      };
    },

    async keyStatus(signal?: AbortSignal): Promise<ModelKeyStatus> {
      const base = resolveBase();
      if (base === null) return { ok: false, error: 'invalid_setting' };
      const pinnedAddresses = await resolveAndVerifyLlamaCppHost(base, policy, options.resolveHost);
      if (pinnedAddresses === null) return { ok: false, error: 'invalid_setting' };
      let key: string | null;
      try {
        key = await readKey();
      } catch {
        return { ok: false, error: 'unavailable' };
      }
      const headers: Record<string, string> = {};
      if (key !== null && key !== '' && key !== LLAMACPP_NO_AUTH_SENTINEL) {
        headers.Authorization = 'Bearer ' + key;
      }
      const deadline = AbortSignal.timeout(KEY_CHECK_TIMEOUT_MS);
      const combinedSignal = signal ? AbortSignal.any([deadline, signal]) : deadline;
      const stopped = () => deadline.aborted || signal?.aborted === true;

      const mapStatusError = (status: number): Exclude<ModelKeyStatus, { ok: true }>['error'] => {
        const kind = statusToProviderError(status);
        const known = (['unauthorized', 'forbidden', 'rate_limited', 'unavailable'] as const).find(
          (name) => name === kind
        );
        return known ?? 'malformed';
      };

      try {
        // Probe llama-server's /health first to detect model-loading (503) cleanly.
        // If /health returns 404 (for example behind an OpenAI-compatible proxy), continue
        // to /v1/models which also validates optional --api-key authentication.
        const healthRes = await doGet(base + '/health', pinnedAddresses, headers, combinedSignal);
        if (healthRes.status === 200) {
          const healthJson = await readJson(healthRes, MAX_ERROR_BYTES * 8);
          const health = llamaCppHealthSchema.safeParse(healthJson);
          if (
            health.success &&
            typeof health.data.status === 'string' &&
            health.data.status !== 'ok'
          ) {
            return { ok: false, error: 'unavailable' };
          }
        } else if (healthRes.status === 404) {
          await healthRes.body?.cancel().catch(() => undefined);
        } else {
          await healthRes.body?.cancel().catch(() => undefined);
          return { ok: false, error: mapStatusError(healthRes.status) };
        }

        // Probe OpenAI-compatible /v1/models to verify model availability and optional --api-key.
        const modelsRes = await doGet(
          base + '/v1/models',
          pinnedAddresses,
          headers,
          combinedSignal
        );
        if (modelsRes.status !== 200) {
          await modelsRes.body?.cancel().catch(() => undefined);
          return { ok: false, error: mapStatusError(modelsRes.status) };
        }
        await readJson(modelsRes, MAX_ERROR_BYTES * 8);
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
