// Local / self-hosted Ollama OpenAI-compatible adapter.
// Enforces zero cloud egress by default (loopback only, optional explicit LAN private RFC1918
// allowlist, unconditional link-local/metadata SSRF blocking), zero-cost ($0.00) local spend
// accounting with exact token recording, and strict schema validation.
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
import { OLLAMA_NO_AUTH_SENTINEL } from './secret-box.js';

export const OLLAMA_DEFAULT_BASE_URL = 'http://127.0.0.1:11434';
export const OLLAMA_DEFAULT_MODEL = 'ollama/llama3.2';

export type OllamaEndpointPolicy = LocalEndpointPolicy;

/**
 * Validates an Ollama / OpenAI-compatible endpoint URL strictly against SSRF rules.
 * - Default policy allows loopback (`127.0.0.1`, `[::1]`, `localhost`) over HTTP/HTTPS.
 * - Link-local, cloud metadata (`169.254.169.254`), `0.0.0.0/8`, CGNAT, IPv4-mapped IPv6,
 *   and multicast addresses are ALWAYS refused.
 * - Private LAN RFC1918/ULA hosts require explicit `allowPrivateHost: true`.
 * - Non-private remote hosts require HTTPS AND explicit `allowRemoteHttps: true`.
 */
export function validateOllamaEndpointUrl(
  raw: string | undefined,
  policy: OllamaEndpointPolicy = {}
): string | null {
  return validateLocalEndpointUrl(raw, OLLAMA_DEFAULT_BASE_URL, policy);
}

/**
 * Resolves DNS for an Ollama endpoint, verifies every resolved IP against SSRF policy, and
 * returns the exact validated addresses for DNS-pinned socket connection (preventing TOCTOU
 * DNS rebinding). Returns null if resolution fails or any address violates policy.
 */
export async function resolveAndVerifyOllamaHost(
  endpointOrigin: string,
  policy: OllamaEndpointPolicy = {},
  resolveHost?: (hostname: string) => Promise<readonly string[]>
): Promise<readonly LookupAddress[] | null> {
  return resolveAndVerifyLocalHost(endpointOrigin, policy, resolveHost);
}

/** Resolves DNS for a non-IP Ollama hostname and ensures no resolved address is cloud-metadata or disallowed. */
export async function verifyOllamaResolvedHost(
  endpointOrigin: string,
  policy: OllamaEndpointPolicy = {},
  resolveHost?: (hostname: string) => Promise<readonly string[]>
): Promise<boolean> {
  return (await resolveAndVerifyOllamaHost(endpointOrigin, policy, resolveHost)) !== null;
}

const ollamaChatSchema = z.object({
  id: z.unknown().optional(),
  model: z.unknown().optional(),
  usage: z
    .object({
      prompt_tokens: z.unknown().optional(),
      completion_tokens: z.unknown().optional(),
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

const FINISH_VALUES = ['stop', 'length', 'content_filter', 'tool_calls', 'error'] as const;
function finishOf(value: unknown): ModelResult['finishReason'] {
  return FINISH_VALUES.find((reason) => reason === value) ?? 'unknown';
}

export interface OllamaOptions {
  readonly env: Environment;
  readonly fetch?: typeof fetch;
  readonly resolveKey?: () => Promise<string | null>;
  readonly endpointUrl?: string | null;
  readonly defaultModel?: string;
  readonly policy?: OllamaEndpointPolicy;
  readonly resolveHost?: (hostname: string) => Promise<readonly string[]>;
}

export function ollamaProvider(options: OllamaOptions): ModelProvider {
  const { env } = options;
  const customFetch = options.fetch;
  const readKey = options.resolveKey ?? (() => readProviderKeyFile('ollama', env));
  const policy: OllamaEndpointPolicy = {
    allowPrivateHost: options.policy?.allowPrivateHost ?? env.PANOPTES_OLLAMA_ALLOW_LAN === 'true',
    allowRemoteHttps:
      options.policy?.allowRemoteHttps ?? env.PANOPTES_OLLAMA_ALLOW_REMOTE_HTTPS === 'true',
    ...(options.policy?.allowedHosts ? { allowedHosts: options.policy.allowedHosts } : {}),
  };

  function resolveBase(): string | null {
    const configured =
      options.endpointUrl !== undefined && options.endpointUrl !== null
        ? options.endpointUrl
        : env.PANOPTES_OLLAMA_BASE_URL;
    return validateOllamaEndpointUrl(configured, policy);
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
    const pinnedAddresses = await resolveAndVerifyOllamaHost(base, policy, options.resolveHost);
    if (pinnedAddresses === null) return unsent(providerError('invalid_setting'));

    let key: string | null;
    try {
      key = await readKey();
    } catch {
      return unsent(providerError('unavailable'));
    }

    const headers: Record<string, string> = { 'Content-Type': 'application/json' };
    if (key !== null && key !== '' && key !== OLLAMA_NO_AUTH_SENTINEL) {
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
          : await pinnedLocalRequest(base + '/v1/chat/completions', pinnedAddresses, 'Ollama', {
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

    const parsed = ollamaChatSchema.safeParse(raw);
    const choice = parsed.success ? parsed.data.choices?.[0] : undefined;
    if (!parsed.success || choice === undefined) {
      return unknown('malformed', 200);
    }
    const data = parsed.data;
    const rawReturnedModel =
      typeof data.model === 'string'
        ? data.model.trim().replace(/:[A-Za-z0-9._-]+$/, '')
        : data.model;
    const modelUsed =
      data.model === undefined
        ? canonicalModel
        : canonicalizeReturnedModel(rawReturnedModel, 'ollama', canonicalModel);
    const usage: ModelUsage = {
      modelUsed,
      tokensIn: parseUsageCount(data.usage?.prompt_tokens),
      tokensOut: parseUsageCount(data.usage?.completion_tokens),
      tokensCached: 0,
      costMicros: 0,
      providerRequestId: parseRequestId([data.id, response.headers.get('x-request-id')]),
    };
    const charge: ModelCharge = { sent: true, charge: 'reported', usage };
    const finishReason = finishOf(choice.finish_reason);
    const content = typeof choice.message?.content === 'string' ? choice.message.content : null;
    return parseModelContent(content, finishReason, request, usage, charge);
  }

  return {
    name: 'ollama',
    keyPresent: () => Promise.resolve(resolveBase() !== null),

    prepare<T>(request: ModelRequest<T>, profile: ModelProfileSettings): ModelPreparation<T> {
      validateModelRequest(request);
      if (resolveBase() === null) {
        return { ok: false, refusal: providerError('invalid_setting') };
      }
      if (messageTextSize(request.messages) > MAX_REQUEST_BYTES) {
        return { ok: false, refusal: providerError('too_large') };
      }
      const explicitDefault = options.defaultModel ?? env.PANOPTES_OLLAMA_MODEL;
      const resolved =
        resolveVendorModel('ollama', ['ollama'], profile, explicitDefault) ??
        resolveVendorModel('ollama', ['ollama'], profile, OLLAMA_DEFAULT_MODEL);
      if (resolved === null) {
        return { ok: false, refusal: providerError('no_allowed_model') };
      }
      const { messages, redactions } = redactModelMessages(request.messages);
      const payload: Record<string, unknown> = {
        model: resolved.wireModel,
        messages,
        max_tokens: request.maxOutputTokens,
        stream: false,
        ...(request.output ? { response_format: { type: 'json_object' } } : {}),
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
      const pinnedAddresses = await resolveAndVerifyOllamaHost(base, policy, options.resolveHost);
      if (pinnedAddresses === null) return { ok: false, error: 'invalid_setting' };
      let key: string | null;
      try {
        key = await readKey();
      } catch {
        return { ok: false, error: 'unavailable' };
      }
      const headers: Record<string, string> = {};
      if (key !== null && key !== '' && key !== OLLAMA_NO_AUTH_SENTINEL) {
        headers.Authorization = 'Bearer ' + key;
      }
      const deadline = AbortSignal.timeout(KEY_CHECK_TIMEOUT_MS);
      const combinedSignal = signal ? AbortSignal.any([deadline, signal]) : deadline;
      const stopped = () => deadline.aborted || signal?.aborted === true;
      try {
        const response =
          customFetch !== undefined
            ? await customFetch(base + '/v1/models', {
                method: 'GET',
                headers,
                redirect: 'manual',
                signal: combinedSignal,
              })
            : await pinnedLocalRequest(base + '/v1/models', pinnedAddresses, 'Ollama', {
                method: 'GET',
                headers,
                signal: combinedSignal,
                maxBytes: MAX_ERROR_BYTES * 8,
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
