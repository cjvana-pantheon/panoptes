// Local / self-hosted Ollama OpenAI-compatible adapter.
// Enforces zero cloud egress by default (loopback only, optional explicit LAN private RFC1918
// allowlist, unconditional link-local/metadata SSRF blocking), zero-cost ($0.00) local spend
// accounting with exact token recording, and strict schema validation.
import type { LookupAddress } from 'node:dns';
import { lookup } from 'node:dns/promises';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { BlockList, isIP, type LookupFunction } from 'node:net';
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
import { messageTextSize, redactModelMessages } from './redact.js';
import { OLLAMA_NO_AUTH_SENTINEL } from './secret-box.js';

export const OLLAMA_DEFAULT_BASE_URL = 'http://127.0.0.1:11434';
export const OLLAMA_DEFAULT_MODEL = 'ollama/llama3.2';

// Unconditionally blocked ranges: metadata, link-local, unspecified, CGNAT, multicast, broadcast,
// documentation, benchmarking, and transition prefixes.
const ALWAYS_BLOCKED_V4 = new BlockList();
for (const [network, prefix] of [
  ['0.0.0.0', 8],
  ['100.64.0.0', 10],
  ['169.254.0.0', 16],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 4],
  ['240.0.0.0', 4],
] as const) {
  ALWAYS_BLOCKED_V4.addSubnet(network, prefix, 'ipv4');
}

const LOOPBACK_V4 = new BlockList();
LOOPBACK_V4.addSubnet('127.0.0.0', 8, 'ipv4');

const PRIVATE_LAN_V4 = new BlockList();
for (const [network, prefix] of [
  ['10.0.0.0', 8],
  ['172.16.0.0', 12],
  ['192.168.0.0', 16],
] as const) {
  PRIVATE_LAN_V4.addSubnet(network, prefix, 'ipv4');
}

const LOOPBACK_V6 = new BlockList();
LOOPBACK_V6.addAddress('::1', 'ipv6');

const ALWAYS_BLOCKED_V6 = new BlockList();
for (const [network, prefix] of [
  ['::', 96],
  ['::ffff:0:0', 96],
  ['::ffff:0:0:0', 96],
  ['64:ff9b::', 96],
  ['64:ff9b:1::', 48],
  ['100::', 64],
  ['2001::', 23],
  ['2001:db8::', 32],
  ['2002::', 16],
  ['3fff::', 20],
  ['5f00::', 16],
  // AWS IPv6 IMDS (fd00:ec2::254) and EC2 internal ULA block must be blocked before PRIVATE_LAN_V6.
  ['fd00:ec2::254', 128],
  ['fd00:ec2::', 32],
  ['fe80::', 10],
  ['fec0::', 10],
  ['ff00::', 8],
] as const) {
  ALWAYS_BLOCKED_V6.addSubnet(network, prefix, 'ipv6');
}

const PRIVATE_LAN_V6 = new BlockList();
PRIVATE_LAN_V6.addSubnet('fc00::', 7, 'ipv6');

function bareHost(url: URL): string {
  const lower = url.hostname.toLowerCase().replace(/\.$/, '');
  return lower.startsWith('[') && lower.endsWith(']') ? lower.slice(1, -1) : lower;
}

function isLoopbackHost(host: string): boolean {
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

function isLoopbackIp(ip: string): boolean {
  const clean = ip.trim().replace(/^\[|\]$/g, '');
  if (clean === '' || clean.includes('%')) return false;
  const family = isIP(clean);
  if (family === 4) return LOOPBACK_V4.check(clean, 'ipv4');
  if (family === 6) return LOOPBACK_V6.check(clean, 'ipv6');
  return false;
}

function isAlwaysBlockedIp(ip: string): boolean {
  const clean = ip.trim().replace(/^\[|\]$/g, '');
  if (clean === '' || clean.includes('%')) return true;
  const family = isIP(clean);
  if (family === 4) return ALWAYS_BLOCKED_V4.check(clean, 'ipv4');
  if (family === 6) {
    if (LOOPBACK_V6.check(clean, 'ipv6')) return false;
    return ALWAYS_BLOCKED_V6.check(clean, 'ipv6');
  }
  return true;
}

function isPrivateLanIp(ip: string): boolean {
  const clean = ip.trim().replace(/^\[|\]$/g, '');
  const family = isIP(clean);
  if (family === 4) return PRIVATE_LAN_V4.check(clean, 'ipv4');
  if (family === 6) return PRIVATE_LAN_V6.check(clean, 'ipv6');
  return false;
}

export interface OllamaEndpointPolicy {
  /** Permit explicit RFC1918 / ULA private LAN hosts (admin opt-in). Default false (loopback only). */
  readonly allowPrivateHost?: boolean;
  /** Permit explicit public HTTPS endpoints (admin opt-in). Default false. */
  readonly allowRemoteHttps?: boolean;
  /** Optional explicit host allowlist (exact lowercase hostnames). */
  readonly allowedHosts?: readonly string[];
}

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
  const value = raw === undefined || raw.trim() === '' ? OLLAMA_DEFAULT_BASE_URL : raw.trim();
  if (value.length > 500 || value.includes('\0') || value.includes('#')) return null;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') {
    return null;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
  if (!['/', '/v1', '/v1/'].includes(url.pathname)) return null;

  const host = bareHost(url);
  if (host === '') return null;
  if (policy.allowedHosts !== undefined && policy.allowedHosts.length > 0) {
    const normalizedAllowed = new Set(policy.allowedHosts.map((h) => h.trim().toLowerCase()));
    if (!normalizedAllowed.has(host)) return null;
  }

  if (isLoopbackHost(host)) {
    return url.origin;
  }

  const family = isIP(host);
  if (family !== 0) {
    if (isAlwaysBlockedIp(host) || isLoopbackIp(host)) return null;
    if (isPrivateLanIp(host)) {
      return policy.allowPrivateHost === true ? url.origin : null;
    }
    return url.protocol === 'https:' && policy.allowRemoteHttps === true ? url.origin : null;
  }

  const isLocalName =
    !host.includes('.') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host.endsWith('.lan');
  if (isLocalName) {
    return policy.allowPrivateHost === true ? url.origin : null;
  }
  return url.protocol === 'https:' && policy.allowRemoteHttps === true ? url.origin : null;
}

/**
 * Resolves DNS for an Ollama endpoint, verifies every resolved IP against SSRF policy, and
 * returns the exact validated addresses for DNS-pinned socket connection (preventing TOCTOU
 * DNS rebinding). Returns null if resolution fails or any address violates policy.
 */
export async function resolveAndVerifyOllamaHost(
  endpointOrigin: string,
  policy: OllamaEndpointPolicy = {},
  resolveHost: (hostname: string) => Promise<readonly string[]> = async (hostname) =>
    (await lookup(hostname, { all: true, verbatim: true })).map((entry) => entry.address)
): Promise<readonly LookupAddress[] | null> {
  const parsed = new URL(endpointOrigin);
  const host = bareHost(parsed);
  const literalFamily = isIP(host);
  if (literalFamily === 4 || literalFamily === 6) {
    if (isLoopbackHost(host)) {
      return [{ address: host, family: literalFamily }];
    }
    if (isAlwaysBlockedIp(host) || isLoopbackIp(host)) return null;
    if (isPrivateLanIp(host)) {
      return policy.allowPrivateHost === true ? [{ address: host, family: literalFamily }] : null;
    }
    return parsed.protocol === 'https:' && policy.allowRemoteHttps === true
      ? [{ address: host, family: literalFamily }]
      : null;
  }
  if (host === 'localhost') {
    try {
      const resolved = await resolveHost(host);
      const loopbackAddrs: LookupAddress[] = [];
      for (const addr of resolved) {
        const fam = isIP(addr);
        if ((fam === 4 || fam === 6) && isLoopbackIp(addr)) {
          loopbackAddrs.push({ address: addr, family: fam });
        }
      }
      return loopbackAddrs.length > 0 ? loopbackAddrs : [{ address: '127.0.0.1', family: 4 }];
    } catch {
      return [{ address: '127.0.0.1', family: 4 }];
    }
  }
  let addresses: readonly string[];
  try {
    addresses = await resolveHost(host);
  } catch {
    return null;
  }
  if (addresses.length === 0) return null;
  const validated: LookupAddress[] = [];
  for (const addr of addresses) {
    const family = isIP(addr);
    if ((family !== 4 && family !== 6) || isAlwaysBlockedIp(addr) || isLoopbackIp(addr)) {
      return null;
    }
    if (isPrivateLanIp(addr)) {
      if (policy.allowPrivateHost !== true) return null;
      validated.push({ address: addr, family });
      continue;
    }
    // Non-private public IP resolution requires HTTPS and explicit remote opt-in.
    if (parsed.protocol !== 'https:' || policy.allowRemoteHttps !== true) return null;
    validated.push({ address: addr, family });
  }
  return validated;
}

/** Resolves DNS for a non-IP Ollama hostname and ensures no resolved address is cloud-metadata or disallowed. */
export async function verifyOllamaResolvedHost(
  endpointOrigin: string,
  policy: OllamaEndpointPolicy = {},
  resolveHost?: (hostname: string) => Promise<readonly string[]>
): Promise<boolean> {
  return (await resolveAndVerifyOllamaHost(endpointOrigin, policy, resolveHost)) !== null;
}

function pinnedLookup(addresses: readonly LookupAddress[]): LookupFunction {
  return function lookupPinned(_hostname, options, callback): void {
    const wantAll = options.all === true;
    const requestedFamily = typeof options.family === 'number' ? options.family : 0;
    const chosen =
      requestedFamily === 4 || requestedFamily === 6
        ? addresses.filter((entry) => entry.family === requestedFamily)
        : addresses;
    if (chosen.length === 0) {
      const err = Object.assign(new Error('no validated Ollama address available'), {
        code: 'ENOTFOUND',
      });
      if (wantAll) {
        (callback as (e: NodeJS.ErrnoException | null, a: LookupAddress[]) => void)(err, []);
      } else {
        (callback as (e: NodeJS.ErrnoException | null, a: string, f: number) => void)(err, '', 4);
      }
      return;
    }
    if (wantAll) {
      (callback as (e: NodeJS.ErrnoException | null, a: LookupAddress[]) => void)(null, [
        ...chosen,
      ]);
      return;
    }
    const first = chosen[0]!;
    (callback as (e: NodeJS.ErrnoException | null, a: string, f: number) => void)(
      null,
      first.address,
      first.family
    );
  };
}

function pinnedOllamaRequest(
  rawUrl: string,
  addresses: readonly LookupAddress[],
  init: {
    readonly method: 'GET' | 'POST';
    readonly headers: Readonly<Record<string, string>>;
    readonly body?: string;
    readonly signal: AbortSignal;
    readonly maxBytes: number;
  }
): Promise<Response> {
  const url = new URL(rawUrl);
  const host = bareHost(url);
  const isHttps = url.protocol === 'https:';
  const defaultPort = isHttps ? 443 : 80;
  const port = url.port !== '' ? Number(url.port) : defaultPort;
  const bodyBuf = init.body !== undefined ? Buffer.from(init.body, 'utf8') : undefined;
  const reqHeaders: Record<string, string> = {
    host: url.host,
    ...init.headers,
    ...(bodyBuf !== undefined ? { 'content-length': String(bodyBuf.byteLength) } : {}),
  };

  return new Promise<Response>((resolvePromise, rejectPromise) => {
    const onResponse = (res: import('node:http').IncomingMessage) => {
      const status = res.statusCode ?? 0;
      const respHeaders = new Headers();
      for (const [k, v] of Object.entries(res.headers)) {
        if (typeof v === 'string') respHeaders.append(k, v);
        else if (Array.isArray(v)) {
          for (const item of v) respHeaders.append(k, item);
        }
      }
      if (status >= 300 && status < 400) {
        res.destroy();
        resolvePromise(new Response(null, { status, headers: respHeaders }));
        return;
      }
      const clHeader = respHeaders.get('content-length');
      if (clHeader !== null && Number(clHeader) > init.maxBytes) {
        res.destroy();
        rejectPromise(new BodyError('too_large'));
        return;
      }
      const chunks: Buffer[] = [];
      let total = 0;
      let settled = false;
      const fail = (err: unknown) => {
        if (settled) return;
        settled = true;
        rejectPromise(err instanceof Error ? err : new Error('Ollama response failed'));
      };
      res.on('data', (chunk: Buffer) => {
        if (settled) return;
        total += chunk.length;
        if (total > init.maxBytes) {
          res.destroy();
          fail(new BodyError('too_large'));
          return;
        }
        chunks.push(chunk);
      });
      res.on('end', () => {
        if (settled) return;
        settled = true;
        const payload = Buffer.concat(chunks);
        const allowBody = status >= 200 && status !== 204 && status !== 304;
        resolvePromise(
          new Response(allowBody ? payload : null, {
            status: status >= 200 && status <= 599 ? status : 502,
            headers: respHeaders,
          })
        );
      });
      res.on('error', fail);
    };

    const baseOpts = {
      hostname: host,
      port,
      path: `${url.pathname}${url.search}`,
      method: init.method,
      headers: reqHeaders,
      agent: false,
      lookup: pinnedLookup(addresses),
      signal: init.signal,
    };

    const req = isHttps
      ? httpsRequest(
          {
            ...baseOpts,
            protocol: 'https:',
            servername: host,
            rejectUnauthorized: true,
          },
          onResponse
        )
      : httpRequest(
          {
            ...baseOpts,
            protocol: 'http:',
          },
          onResponse
        );

    req.on('error', (error) => rejectPromise(error));
    if (bodyBuf !== undefined) {
      req.write(bodyBuf);
    }
    req.end();
  });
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
          : await pinnedOllamaRequest(base + '/v1/chat/completions', pinnedAddresses, {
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
            : await pinnedOllamaRequest(base + '/v1/models', pinnedAddresses, {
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
