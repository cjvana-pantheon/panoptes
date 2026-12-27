// LiteLLM / OpenAI-compatible AI Gateway adapter.
// Supports dual wire protocols (OpenAI /v1/chat/completions and Anthropic /v1/messages),
// configurable reasoning_effort guard against extended-thinking JSON truncation,
// clean subpath base URLs with DNS-pinned SSRF protection and explicit host allowlists,
// alias-aware model verification via x-litellm-model-group, exact cost parsing via
// x-litellm-response-cost and /key/info, live model discovery via /model/info and /v1/models,
// privacy-safe FinOps attribution headers, and optional OIDC token broker exchange.
import type { LookupAddress } from 'node:dns';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import {
  LITELLM_REASONING_EFFORTS,
  LITELLM_TAG_PATTERN,
  LITELLM_WIRE_PROTOCOLS,
  MODEL_CALL_TIMEOUT_DEFAULT_MS,
  MODEL_REQUESTED_MAX,
  type GatewayAddressPolicy,
  type GatewayAddressProblem,
  type GatewayHostKind,
  type LiteLlmProviderMetadata,
  type LiteLlmReasoningEffort,
  type LiteLlmWireProtocol,
  type ModelCharge,
  type ModelKeyDetail,
  type ModelKeySource,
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
  gatewayAddressProblem,
  isGatewayHostListed,
  isInternalHostName,
  modelCallBoundMicros,
  normalizeGatewayModelId,
  untrustedModelObject,
} from '@panoptes/core';
import { z } from 'zod';
import { ANTHROPIC_VERSION } from './anthropic.js';
import {
  BodyError,
  KEY_CHECK_TIMEOUT_MS,
  MAX_ERROR_BYTES,
  MAX_REQUEST_BYTES,
  MAX_RESPONSE_BYTES,
  type ResolvedVendorModel,
  neverConnected,
  parseModelContent,
  parseRequestId,
  parseUsageCount,
  providerError,
  readJson,
  retryAfter,
  schemaToJsonSchema,
  statusToProviderError,
  validateModelRequest,
} from './http-common.js';
import {
  type Environment,
  readProviderKeyFile,
  readRestrictedSecretFileBytes,
} from './key-file.js';
import {
  bareHost,
  isAlwaysBlockedIp,
  isLoopbackHost,
  isLoopbackIp,
  isPrivateLanIp,
  pinnedLocalRequest,
} from './local-endpoint.js';
import { messageTextSize, redactModelMessages } from './redact.js';
import { isValidGatewayBearer } from './secret-box.js';

export const LITELLM_DEFAULT_MODEL = 'litellm/default';
const LITELLM_USER_AGENT = 'panoptes-models/1';
const LITELLM_MAX_DISCOVERED_MODELS = 250;
// One entry of /model/info can take several kilobytes.
const DISCOVERY_MAX_BYTES = 4 * 1024 * 1024;
const OIDC_TOKEN_MAX_BYTES = 4096;
const OIDC_REFRESH_SKEW_MS = 900_000;
// Used only when the broker names no expiry at all. A 401 replaces a key that ended sooner.
const OIDC_DEFAULT_TTL_MS = 1_800_000;
/**
 * The limits on replacing a refused key. A broker that revokes the previous key on each exchange
 * lets two processes on one identity refuse each other's keys for ever. With these limits both of
 * them together ask at most six times in any hour.
 */
export const OIDC_FORCED_EXCHANGE_FLOOR_MS = 600_000;
const OIDC_EXCHANGE_WINDOW_MS = 3_600_000;
const OIDC_EXCHANGES_PER_WINDOW = 3;
const OIDC_FAILURE_COOLDOWN_MS = 60_000;
const OIDC_RATE_LIMIT_COOLDOWN_MS = 600_000;
const OIDC_COOLDOWN_MAX_MS = 3_600_000;
const GCP_METADATA_HOST = 'metadata.google.internal';
const GCP_METADATA_URL_BASE =
  'http://169.254.169.254/computeMetadata/v1/instance/service-accounts/default/identity';

/**
 * Every gateway setting that is not a secret. The API, worker and scanner need the same values:
 * the API checks and attests the address that the other two call.
 */
export const LITELLM_SETTINGS = [
  'PANOPTES_LITELLM_BASE_URL',
  'PANOPTES_LITELLM_MODEL',
  'PANOPTES_LITELLM_WIRE_PROTOCOL',
  'PANOPTES_LITELLM_REASONING_EFFORT',
  'PANOPTES_LITELLM_TAGS',
  'PANOPTES_LITELLM_SEND_SESSION_ID',
  'PANOPTES_LITELLM_ALLOWED_HOSTS',
  'PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK',
  'PANOPTES_LITELLM_ALLOW_INSECURE_PRIVATE_HTTP',
  'PANOPTES_LITELLM_ALLOW_REMOTE_HTTPS',
  'PANOPTES_LITELLM_ALLOW_ZERO_COST',
  'PANOPTES_LITELLM_OIDC_BROKER_URL',
  'PANOPTES_LITELLM_OIDC_SOURCE',
  'PANOPTES_LITELLM_OIDC_AUDIENCE',
  'PANOPTES_LITELLM_OIDC_TOKEN_FILE',
  'PANOPTES_LITELLM_OIDC_ALLOWED_HOSTS',
] as const;

export type LiteLlmEndpointPolicy = GatewayAddressPolicy;

export interface LiteLlmDiscoveredModel {
  readonly id: string;
  readonly canonical_id: string;
  readonly mode: string | null;
  readonly provider: string | null;
  readonly max_input_tokens: number | null;
  readonly max_output_tokens: number | null;
  readonly input_cost_micros_per_million: number | null;
  readonly output_cost_micros_per_million: number | null;
  readonly supports_reasoning: boolean | null;
}

export type LiteLlmDiscovery =
  | {
      readonly ok: true;
      readonly source: 'model_info' | 'v1_models';
      readonly models: readonly LiteLlmDiscoveredModel[];
      /** Whether the gateway listed more models than are returned. */
      readonly truncated: boolean;
      /** Listed names that can't be requested, such as wildcard routes. */
      readonly skipped: number;
    }
  | {
      readonly ok: false;
      readonly error: Extract<ModelKeyStatus, { ok: false }>['error'];
      readonly detail?: ModelKeyDetail;
    };

export function parseLiteLlmAllowedHosts(raw: string | undefined): readonly string[] {
  if (!raw || raw.trim() === '') return [];
  const hosts: string[] = [];
  const seen = new Set<string>();
  for (const part of raw.split(',')) {
    const clean = part
      .trim()
      .toLowerCase()
      .replace(/\.$/, '')
      .replace(/^\[|\]$/g, '');
    if (clean === '' || clean.length > 253 || /[\s/\\:?#@]/.test(clean) || seen.has(clean)) {
      continue;
    }
    seen.add(clean);
    hosts.push(clean);
  }
  return hosts;
}

export function parseLiteLlmTags(raw: string | readonly string[] | undefined): readonly string[] {
  const parts: readonly string[] = typeof raw === 'string' ? raw.split(',') : (raw ?? []);
  const tags: string[] = [];
  const seen = new Set<string>();
  for (const item of parts) {
    const clean = item.trim().toLowerCase();
    if (!LITELLM_TAG_PATTERN.test(clean) || seen.has(clean)) continue;
    seen.add(clean);
    tags.push(clean);
    if (tags.length >= 8) break;
  }
  return tags;
}

export function liteLlmEndpointPolicyFromEnv(
  env: Environment,
  override?: LiteLlmEndpointPolicy
): LiteLlmEndpointPolicy {
  const envHosts = parseLiteLlmAllowedHosts(env.PANOPTES_LITELLM_ALLOWED_HOSTS);
  const allowedHosts = override?.allowedHosts ?? (envHosts.length > 0 ? envHosts : undefined);
  return {
    allowPrivateHost:
      override?.allowPrivateHost ?? env.PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK === 'true',
    allowInsecurePrivateHttp:
      override?.allowInsecurePrivateHttp ??
      env.PANOPTES_LITELLM_ALLOW_INSECURE_PRIVATE_HTTP === 'true',
    allowRemoteHttps:
      override?.allowRemoteHttps ?? env.PANOPTES_LITELLM_ALLOW_REMOTE_HTTPS === 'true',
    ...(allowedHosts && allowedHosts.length > 0 ? { allowedHosts } : {}),
  };
}

/** What kind of host an address names. A name is judged by its spelling, before any lookup. */
function hostKind(host: string): GatewayHostKind {
  if (host === '' || host === GCP_METADATA_HOST) return 'blocked';
  if (isLoopbackHost(host)) return 'loopback';
  if (isIP(host) === 0) return isInternalHostName(host) ? 'private' : 'public';
  return resolvedAddressKind(host);
}

/** What kind of address a name resolved to. A name other than localhost must not reach loopback. */
function resolvedAddressKind(address: string): GatewayHostKind {
  if (isIP(address) === 0 || isAlwaysBlockedIp(address) || isLoopbackIp(address)) return 'blocked';
  return isPrivateLanIp(address) ? 'private' : 'public';
}

function normalizeGatewayBasePath(pathname: string, stripV1 = true): string | null {
  if (pathname === '' || pathname === '/') return '';
  if (
    pathname.includes('..') ||
    pathname.includes('//') ||
    pathname.includes('\\') ||
    /%2f|%5c|%00/i.test(pathname)
  ) {
    return null;
  }
  if (!/^\/[A-Za-z0-9._/-]{0,160}$/.test(pathname)) return null;
  let cleaned = pathname.replace(/\/+$/, '');
  if (stripV1) {
    if (cleaned === '/v1') return '';
    if (cleaned.endsWith('/v1')) cleaned = cleaned.slice(0, -3);
  }
  return cleaned;
}

type CheckedAddress =
  | { readonly ok: true; readonly url: string }
  | { readonly ok: false; readonly problem: GatewayAddressProblem };

function checkLiteLlmUrl(
  raw: string,
  policy: LiteLlmEndpointPolicy,
  stripV1: boolean
): CheckedAddress {
  const notAnAddress: CheckedAddress = { ok: false, problem: 'not_an_address' };
  const value = raw.trim();
  if (
    value === '' ||
    value.length > 500 ||
    value.includes('\0') ||
    value.includes('#') ||
    value.includes('\\') ||
    /(?:^|\/)\.\.(?:\/|$)/.test(value) ||
    /%2f|%5c|%00/i.test(value)
  ) {
    return notAnAddress;
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return notAnAddress;
  }
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') {
    return notAnAddress;
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return notAnAddress;
  const basePath = normalizeGatewayBasePath(url.pathname, stripV1);
  if (basePath === null) return notAnAddress;

  const host = bareHost(url);
  const https = url.protocol === 'https:';
  const problem = gatewayAddressProblem({ host, kind: hostKind(host), https }, policy);
  return problem === null ? { ok: true, url: `${url.origin}${basePath}` } : { ok: false, problem };
}

function validateLiteLlmUrlWithOptions(
  raw: string | undefined | null,
  policy: LiteLlmEndpointPolicy,
  stripV1: boolean
): string | null {
  if (raw === undefined || raw === null) return null;
  const checked = checkLiteLlmUrl(raw, policy, stripV1);
  return checked.ok ? checked.url : null;
}

/** Why the gateway address in the environment can't be used, or null when it is unset or usable. */
export function liteLlmEnvironmentAddressProblem(env: Environment): GatewayAddressProblem | null {
  const raw = env.PANOPTES_LITELLM_BASE_URL?.trim() ?? '';
  if (raw === '') return null;
  const checked = checkLiteLlmUrl(raw, liteLlmEndpointPolicyFromEnv(env), true);
  return checked.ok ? null : checked.problem;
}

/**
 * Validates a LiteLLM gateway base URL strictly against SSRF rules.
 * - Fails closed (returns null) when unconfigured.
 * - Supports clean subpaths (e.g. `https://gateway.example.com/litellm/v1` -> `https://gateway.example.com/litellm`).
 * - Unconditionally blocks metadata (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`),
 *   link-local, CGNAT, unspecified, multicast, and IPv4-mapped IPv6 addresses.
 * - Loopback hosts allow HTTP/HTTPS; private LAN/cluster hosts require `allowPrivateHost` (and
 *   HTTPS unless `allowInsecurePrivateHttp` is set); public hosts require HTTPS and either
 *   `allowRemoteHttps` or an exact match in `allowedHosts`.
 */
export function validateLiteLlmEndpointUrl(
  raw: string | undefined | null,
  policy: LiteLlmEndpointPolicy = {}
): string | null {
  return validateLiteLlmUrlWithOptions(raw, policy, true);
}

/** The gateway address in force: the one an administrator saved, else the environment's. */
export function resolveLiteLlmEndpoint(
  stored: string | null | undefined,
  env: Environment,
  override?: LiteLlmEndpointPolicy
): string | null {
  return validateLiteLlmEndpointUrl(
    stored ?? env.PANOPTES_LITELLM_BASE_URL,
    liteLlmEndpointPolicyFromEnv(env, override)
  );
}

/**
 * Whether a key from a mounted file or a broker may be sent to `base`. An administrator can save
 * any address the policy permits, so one that differs from the environment's has to be named in
 * PANOPTES_LITELLM_ALLOWED_HOSTS before a credential the administrator can't see follows it.
 */
export function externalKeyMayReach(
  base: string,
  env: Environment,
  override?: LiteLlmEndpointPolicy
): boolean {
  const host = bareHost(new URL(base));
  return (
    isLoopbackHost(host) ||
    base === resolveLiteLlmEndpoint(null, env, override) ||
    isGatewayHostListed(host, liteLlmEndpointPolicyFromEnv(env, override))
  );
}

/**
 * Builds the SSRF policy for the optional OIDC token broker URL.
 * Honors `PANOPTES_LITELLM_OIDC_ALLOWED_HOSTS` independently of the gateway host allowlist when set.
 */
function liteLlmOidcBrokerPolicyFromEnv(
  env: Environment,
  override?: LiteLlmEndpointPolicy
): LiteLlmEndpointPolicy {
  const base = liteLlmEndpointPolicyFromEnv(env, override);
  if (override?.allowedHosts !== undefined) return base;
  const oidcHosts = parseLiteLlmAllowedHosts(env.PANOPTES_LITELLM_OIDC_ALLOWED_HOSTS);
  if (oidcHosts.length > 0) {
    return {
      ...base,
      allowedHosts: oidcHosts,
    };
  }
  return base;
}

/**
 * Validates an OIDC token broker URL against SSRF rules without stripping trailing `/v1` path segments.
 */
export function validateLiteLlmOidcBrokerUrl(
  raw: string | undefined | null,
  env: Environment = {},
  override?: LiteLlmEndpointPolicy
): string | null {
  return validateLiteLlmUrlWithOptions(raw, liteLlmOidcBrokerPolicyFromEnv(env, override), false);
}

type ResolvedGateway =
  | { readonly ok: true; readonly addresses: readonly LookupAddress[] }
  | { readonly ok: false; readonly detail?: ModelKeyDetail };

async function resolveGatewayHost(
  endpointBaseUrl: string,
  policy: LiteLlmEndpointPolicy,
  resolveHost: (hostname: string) => Promise<readonly string[]> = async (hostname) =>
    (await lookup(hostname, { all: true, verbatim: true })).map((entry) => entry.address)
): Promise<ResolvedGateway> {
  const parsed = new URL(endpointBaseUrl);
  const host = bareHost(parsed);
  const https = parsed.protocol === 'https:';
  if (host === 'localhost') {
    if (gatewayAddressProblem({ host, kind: 'loopback', https }, policy) !== null) {
      return { ok: false };
    }
    const resolved = await resolveHost(host).catch((): readonly string[] => []);
    const loopback = resolved
      .filter((address) => isLoopbackIp(address))
      .map((address) => ({ address, family: isIP(address) }));
    return {
      ok: true,
      addresses: loopback.length > 0 ? loopback : [{ address: '127.0.0.1', family: 4 }],
    };
  }
  const literalFamily = isIP(host);
  if (literalFamily !== 0 || hostKind(host) === 'blocked') {
    return gatewayAddressProblem({ host, kind: hostKind(host), https }, policy) === null
      ? { ok: true, addresses: [{ address: host, family: literalFamily }] }
      : { ok: false };
  }

  const addresses = await resolveHost(host).catch((): readonly string[] => []);
  if (addresses.length === 0) return { ok: false, detail: 'address_unresolved' };
  for (const address of addresses) {
    const problem = gatewayAddressProblem(
      { host, kind: resolvedAddressKind(address), https },
      policy
    );
    if (problem === 'private_network') return { ok: false, detail: 'address_private' };
    if (problem !== null) return { ok: false };
  }
  return {
    ok: true,
    addresses: addresses.map((address) => ({ address, family: isIP(address) })),
  };
}

/**
 * Resolves DNS for a LiteLLM gateway URL, verifies every resolved IP against SSRF policy, and
 * returns the exact validated addresses for DNS-pinned socket connection.
 */
export async function resolveAndVerifyLiteLlmHost(
  endpointBaseUrl: string,
  policy: LiteLlmEndpointPolicy = {},
  resolveHost?: (hostname: string) => Promise<readonly string[]>
): Promise<readonly LookupAddress[] | null> {
  const resolved = await resolveGatewayHost(endpointBaseUrl, policy, resolveHost);
  return resolved.ok ? resolved.addresses : null;
}

export async function verifyLiteLlmResolvedHost(
  endpointBaseUrl: string,
  policy: LiteLlmEndpointPolicy = {},
  resolveHost?: (hostname: string) => Promise<readonly string[]>
): Promise<boolean> {
  return (await resolveAndVerifyLiteLlmHost(endpointBaseUrl, policy, resolveHost)) !== null;
}

/**
 * Resolves a model ID for LiteLLM:
 * - `litellm/<alias>` sends `<alias>` on the wire (flat gateway deployment or alias).
 * - Any name with a slash (e.g. `vertex_ai/gemini-4-neon`) is sent verbatim.
 * An explicit default that is not a model name resolves to null: sending another model instead
 * would hide the mistake.
 */
export function resolveLiteLlmModel(
  profile: Pick<ModelProfileSettings, 'models'>,
  defaultModel?: string
): ResolvedVendorModel | null {
  const explicit = defaultModel?.trim();
  const wanted = explicit ? explicit : profile.models[0];
  const canonical = wanted === undefined ? null : normalizeGatewayModelId(wanted);
  if (canonical === null) return null;
  const others = profile.models.filter((id) => id.toLowerCase() !== canonical.toLowerCase());
  return {
    canonicalModel: canonical,
    wireModel: canonical.startsWith('litellm/') ? canonical.slice('litellm/'.length) : canonical,
    requestedModels: [canonical, ...others].slice(0, MODEL_REQUESTED_MAX),
  };
}

const openAiChatSchema = z.object({
  id: z.unknown().optional(),
  model: z.unknown().optional(),
  usage: z
    .object({
      prompt_tokens: z.unknown().optional(),
      completion_tokens: z.unknown().optional(),
      cost: z.unknown().optional(),
      prompt_tokens_details: z
        .object({
          cached_tokens: z.unknown().optional(),
        })
        .nullish(),
    })
    .nullish(),
  choices: z
    .array(
      z.object({
        finish_reason: z.unknown().optional(),
        message: z.object({ content: z.unknown().optional() }).optional(),
      })
    )
    .optional(),
});

const anthropicMessagesSchema = z.object({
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
      cost: z.unknown().optional(),
    })
    .nullish(),
});

const keyInfoSchema = z.object({
  info: z
    .object({
      spend: z.unknown().optional(),
      max_budget: z.unknown().optional(),
      budget_duration: z.unknown().optional(),
      team_id: z.unknown().optional(),
    })
    .optional(),
});

const teamInfoSchema = z.object({
  team_info: z
    .object({
      spend: z.unknown().optional(),
      max_budget: z.unknown().optional(),
      budget_duration: z.unknown().optional(),
    })
    .optional(),
});

const modelInfoResponseSchema = z.object({
  data: z
    .array(
      z.object({
        model_name: z.unknown().optional(),
        litellm_params: z
          .object({
            custom_llm_provider: z.unknown().optional(),
            model: z.unknown().optional(),
          })
          .optional(),
        model_info: z
          .object({
            mode: z.unknown().optional(),
            max_input_tokens: z.unknown().optional(),
            max_output_tokens: z.unknown().optional(),
            input_cost_per_token: z.unknown().optional(),
            output_cost_per_token: z.unknown().optional(),
            supports_reasoning: z.unknown().optional(),
          })
          .optional(),
      })
    )
    .optional(),
});

const openAiModelsListSchema = z.object({
  data: z
    .array(
      z.object({
        id: z.unknown().optional(),
        owned_by: z.unknown().optional(),
      })
    )
    .optional(),
});

const brokerKey = z.string().min(8).max(4096).nullish();
const oidcBrokerResponseSchema = z.object({
  litellm_api_key: brokerKey,
  api_key: brokerKey,
  key: brokerKey,
  litellm_expires_at: z.unknown().optional(),
  expires_at: z.unknown().optional(),
  expires: z.unknown().optional(),
  expires_in: z.unknown().optional(),
});

const gatewayErrorSchema = z.object({
  error: z.object({ type: z.unknown().optional(), message: z.unknown().optional() }),
});

const FINISH_VALUES = ['stop', 'length', 'content_filter', 'tool_calls', 'error'] as const;
function finishOf(value: unknown): ModelResult['finishReason'] {
  return FINISH_VALUES.find((reason) => reason === value) ?? 'unknown';
}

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

function mapBudgetDuration(raw: unknown): 'daily' | 'weekly' | 'monthly' | null {
  if (typeof raw !== 'string') return null;
  const norm = raw.trim().toLowerCase();
  if (norm === '1d' || norm === '24h' || norm === 'daily') return 'daily';
  if (norm === '7d' || norm === '1w' || norm === 'weekly') return 'weekly';
  if (norm === '30d' || norm === '1mo' || norm === 'monthly') return 'monthly';
  return null;
}

function parseHeaderCostMicros(response: Response): number | null {
  const raw = response.headers.get('x-litellm-response-cost');
  if (raw === null || raw.trim() === '') return null;
  const parsed = Number(raw.trim());
  return dollarsToMicros(parsed);
}

/**
 * A gateway reports 0 both for a free model and for one it has no price for, whatever token counts
 * come with it. The second would keep every cap from tripping, so a zero counts only when the
 * operator says the gateway's models are free. Otherwise the call settles at its reserved bound.
 */
function creditableCost(reported: number | null, allowZeroCost: boolean): number | null {
  return reported === 0 && !allowZeroCost ? null : reported;
}

interface GatewayRefusal {
  readonly kind: ModelProviderError;
  /**
   * Whether the gateway does not accept this key any more, so that a new one may help. `unsure`
   * is a 401 that may as well come from the provider behind the gateway.
   */
  readonly keyRejected: boolean | 'unsure';
}

const KEY_ERROR_TYPES = new Set(['auth_error', 'expired_key', 'token_not_found_in_db']);

/**
 * Classifies a refusal by its status and the gateway's own error type. Some versions answer 401
 * for a model the key may not use and 400 for an expired key. The error text is matched here and
 * never kept.
 */
async function classifyGatewayRefusal(response: Response): Promise<GatewayRefusal> {
  const { status } = response;
  const byStatus: GatewayRefusal = {
    kind: statusToProviderError(status),
    keyRejected: status === 401 ? 'unsure' : false,
  };
  if (status < 400 || status === 408 || status >= 500) {
    await response.body?.cancel().catch(() => undefined);
    return byStatus;
  }
  const parsed = gatewayErrorSchema.safeParse(
    await readJson(response, MAX_ERROR_BYTES).catch(() => null)
  );
  if (!parsed.success) return byStatus;
  const type = typeof parsed.data.error.type === 'string' ? parsed.data.error.type : '';
  const message = typeof parsed.data.error.message === 'string' ? parsed.data.error.message : '';
  if (type === 'budget_exceeded') return { kind: 'limit_reached', keyRejected: false };
  if (
    type.endsWith('model_access_denied') ||
    (status === 401 && /\bmodels?\b/i.test(message) && /\b(?:access|allowed)\b/i.test(message))
  ) {
    return { kind: 'no_allowed_model', keyRejected: false };
  }
  // A message with this prefix repeats what the provider behind the gateway said.
  if (KEY_ERROR_TYPES.has(type) && !message.startsWith('litellm.')) {
    return { kind: 'unauthorized', keyRejected: true };
  }
  return byStatus;
}

function perTokenToMicrosPerMillion(value: unknown): number | null {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return null;
  return dollarsToMicros(value * 1_000_000);
}

function canonicalizeGatewayReturnedModel(
  response: Response,
  rawModel: unknown,
  canonicalModel: string,
  wireModel: string
): string | null {
  // When a LiteLLM gateway routes a purpose alias (e.g. `review-standard` -> `claude-sonnet-5-5`),
  // x-litellm-model-group echoes the requested model group/alias so allowlist checks remain strict
  // without false `unexpected_model` holds.
  const wire = wireModel.toLowerCase();
  const canonical = canonicalModel.toLowerCase();
  const modelGroup = response.headers.get('x-litellm-model-group')?.trim().toLowerCase();
  if (modelGroup === wire || modelGroup === canonical) return canonicalModel;
  if (typeof rawModel !== 'string' || rawModel.trim() === '') return null;
  // Vertex names carry an `@version`, and an upstream may answer without it or without its route.
  const unversioned = (id: string) => {
    const at = id.indexOf('@', id.lastIndexOf('/') + 1);
    return at === -1 ? id : id.slice(0, at);
  };
  const returned = unversioned(rawModel.trim().toLowerCase());
  const asked = unversioned(canonical);
  if (returned === unversioned(wire) || asked.endsWith('/' + returned)) return canonicalModel;
  return normalizeGatewayModelId(
    returned.includes('/')
      ? returned
      : `${canonical.slice(0, canonical.lastIndexOf('/'))}/${returned}`
  );
}

function parseWireProtocol(
  configured: LiteLlmWireProtocol | undefined,
  envValue: string | undefined
): LiteLlmWireProtocol {
  const raw = configured ?? envValue?.trim().toLowerCase();
  return LITELLM_WIRE_PROTOCOLS.find((p) => p === raw) ?? 'openai';
}

function parseReasoningEffort(
  configured: LiteLlmReasoningEffort | undefined,
  envValue: string | undefined
): LiteLlmReasoningEffort {
  const raw = configured ?? envValue?.trim().toLowerCase();
  return LITELLM_REASONING_EFFORTS.find((e) => e === raw) ?? 'none';
}

const ZONED_DATE = /(?:GMT|UTC|Z|[+-]\d{2}:?\d{2})$/i;
const ISO_DATE_TIME = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?)$/i;

/** One expiry value as epoch milliseconds, or null when it is not a time. No zone means UTC. */
function parseExpiryInstant(value: unknown): number | null {
  const text = typeof value === 'string' ? value.trim() : value;
  const number =
    typeof text === 'number' ? text : /^\d+(?:\.\d+)?$/.test(String(text)) ? Number(text) : null;
  if (number !== null) {
    if (!Number.isFinite(number)) return null;
    return number > 1e12 ? number : number * 1000;
  }
  if (typeof text !== 'string' || text.length > 64) return null;
  const naive = ISO_DATE_TIME.exec(text);
  const parsed = naive
    ? Date.parse(`${naive[1]}T${naive[2]}Z`)
    : ZONED_DATE.test(text) || /^\d{4}-\d{2}-\d{2}$/.test(text)
      ? Date.parse(text)
      : NaN;
  return Number.isFinite(parsed) ? parsed : null;
}

/**
 * When a broker's key ends. The earliest time wins when it names several. `unusable` means it
 * named an expiry that is in the past or is not a time, so nothing says how long the key lasts.
 */
function parseBrokerExpiry(
  data: z.output<typeof oidcBrokerResponseSchema>,
  nowMs: number
): { readonly atMs: number } | 'unstated' | 'unusable' {
  const stated = (value: unknown) => value !== undefined && value !== null && value !== '';
  const absolute = [data.litellm_expires_at, data.expires_at, data.expires].filter(stated);
  const relative = [data.expires_in].filter(stated);
  if (absolute.length + relative.length === 0) return 'unstated';
  const seconds = (value: unknown) =>
    typeof value === 'number' || (typeof value === 'string' && value.trim() !== '')
      ? Number(value)
      : NaN;
  const instants = [
    ...absolute.map(parseExpiryInstant),
    ...relative.map((value) => nowMs + seconds(value) * 1000),
  ].filter((at): at is number => at !== null && Number.isFinite(at));
  const atMs = Math.min(...instants);
  return instants.length > 0 && atMs > nowMs ? { atMs } : 'unusable';
}

export interface LiteLlmOidcBrokerOptions {
  readonly env: Environment;
  readonly policy?: LiteLlmEndpointPolicy;
  readonly fetch?: typeof fetch;
  readonly resolveHost?: (hostname: string) => Promise<readonly string[]>;
  readonly now?: () => number;
}

/** Asks the broker for the key of this process and remembers it until it ends. */
export interface LiteLlmOidcTokenResolver {
  (): Promise<string | null>;
  /** Whether a key is held right now. Never exchanges. */
  holdsKey(): boolean;
  /**
   * Drops `key` after the gateway refused it. Returns whether asking again can give another key
   * now: always when it was already replaced, otherwise only within the limits above.
   */
  reject(key: string): boolean;
  /** Why the last exchange gave no lasting key, or null. */
  problem(): ModelKeyDetail | null;
}

const GITHUB_OIDC_HOST_SUFFIX = '.actions.githubusercontent.com';
const GITHUB_OIDC_HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const OIDC_RESOLVER_CACHE_MAX = 32;
const cachedOidcResolvers = new Map<string, LiteLlmOidcTokenResolver>();
const OIDC_SOURCES = ['k8s_sa_token_file', 'gcp_metadata', 'github_oidc'] as const;

interface BrokerSettings {
  readonly url: string;
  readonly source: (typeof OIDC_SOURCES)[number];
  readonly audience: string;
  readonly tokenFile: string | undefined;
  readonly policy: LiteLlmEndpointPolicy;
}

function readBrokerSettings(
  env: Environment,
  override?: LiteLlmEndpointPolicy
): BrokerSettings | 'off' | 'invalid' {
  const rawUrl = env.PANOPTES_LITELLM_OIDC_BROKER_URL?.trim();
  const rawSource = env.PANOPTES_LITELLM_OIDC_SOURCE?.trim().toLowerCase();
  if (!rawUrl && !rawSource) return 'off';
  const policy = liteLlmOidcBrokerPolicyFromEnv(env, override);
  const url = validateLiteLlmUrlWithOptions(rawUrl, policy, false);
  const source = OIDC_SOURCES.find((name) => name === rawSource);
  const tokenFile = env.PANOPTES_LITELLM_OIDC_TOKEN_FILE?.trim() || undefined;
  if (url === null || source === undefined) return 'invalid';
  // There is no default file: the usual one holds a token for the cluster's own API.
  if (source === 'k8s_sa_token_file' && tokenFile === undefined) return 'invalid';
  const audience = env.PANOPTES_LITELLM_OIDC_AUDIENCE?.trim() || url;
  return { url, source, audience, tokenFile, policy };
}

/** Whether the environment names a broker, and whether its settings can be used. */
export function liteLlmBrokerState(
  env: Environment,
  override?: LiteLlmEndpointPolicy
): 'off' | 'ready' | 'invalid' {
  const settings = readBrokerSettings(env, override);
  return typeof settings === 'string' ? settings : 'ready';
}

/**
 * Whether an identity token is meant for the broker. A token without an audience passes, except a
 * legacy service account token, which the cluster's API accepts.
 */
function tokenIsForAudience(jwt: string, audience: string): boolean {
  let claims: unknown;
  try {
    claims = JSON.parse(Buffer.from(jwt.split('.')[1] ?? '', 'base64url').toString('utf8'));
  } catch {
    return true;
  }
  if (typeof claims !== 'object' || claims === null) return true;
  const { aud, iss } = claims as { aud?: unknown; iss?: unknown };
  if (aud === undefined) return iss !== 'kubernetes/serviceaccount';
  return Array.isArray(aud) ? aud.includes(audience) : aud === audience;
}

function validateGithubOidcRequestUrl(raw: string, audience: string): URL | null {
  const trimmed = raw.trim();
  if (
    trimmed === '' ||
    trimmed.length > 2048 ||
    trimmed.includes('\0') ||
    trimmed.includes('\\') ||
    trimmed.includes('#') ||
    /(?:^|\/)\.\.(?:\/|$)/.test(trimmed) ||
    /%2f|%5c|%00/i.test(trimmed)
  ) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (
    parsed.protocol !== 'https:' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.hash !== ''
  ) {
    return null;
  }
  if (parsed.port !== '' && parsed.port !== '443') return null;
  const host = bareHost(parsed);
  if (
    isIP(host) !== 0 ||
    !GITHUB_OIDC_HOSTNAME_RE.test(host) ||
    !host.endsWith(GITHUB_OIDC_HOST_SUFFIX) ||
    host.length <= GITHUB_OIDC_HOST_SUFFIX.length
  ) {
    return null;
  }
  parsed.searchParams.set('audience', audience);
  return parsed;
}

async function readBoundedText(response: Response, maxBytes: number): Promise<string | null> {
  if (!response.body) {
    const text = await response.text();
    return Buffer.byteLength(text, 'utf8') <= maxBytes ? text : null;
  }
  const reader = response.body.getReader() as ReadableStreamDefaultReader<Uint8Array>;
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const step = await reader.read();
      if (step.done) break;
      const value = step.value;
      if (value instanceof Uint8Array) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => undefined);
          return null;
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(combined);
  } catch {
    return null;
  }
}

/**
 * Optional env-configured OIDC token broker resolver for ephemeral LiteLLM virtual keys.
 * Supports `k8s_sa_token_file`, `github_oidc`, and `gcp_metadata`. Tokens are held strictly in
 * memory with single-flight refresh and never written to disk, Postgres, or logs.
 *
 * One identity belongs to one process: a broker may revoke the previous key on each exchange.
 */
export function createLiteLlmOidcTokenResolver(
  options: LiteLlmOidcBrokerOptions
): LiteLlmOidcTokenResolver | null {
  const { env } = options;
  const settings = readBrokerSettings(env, options.policy);
  if (typeof settings === 'string') return null;
  const { url: brokerUrl, source, audience, tokenFile, policy: brokerPolicy } = settings;

  const nowFn = options.now ?? (() => Date.now());
  const customFetch = options.fetch;

  // `expiresAtMs` is null for a key without a usable expiry: only the calls waiting on that
  // exchange use it.
  let held: { key: string; expiresAtMs: number | null; ttlMs: number } | null = null;
  let inFlight: Promise<string | null> | null = null;
  /** The latest exchanges, oldest first, as many as one window may hold. */
  let exchangedAtMs: number[] = [];
  let replacing = false;
  let lastReplacedAtMs = -Infinity;
  let notBeforeMs = -Infinity;
  let lastProblem: ModelKeyDetail | null = null;

  async function readIdentityJwt(signal: AbortSignal): Promise<string | null> {
    if (source === 'k8s_sa_token_file') {
      const raw = await readRestrictedSecretFileBytes(tokenFile, OIDC_TOKEN_MAX_BYTES, {
        allowWorldReadable: true,
      });
      if (raw === null) return null;
      try {
        const jwt = new TextDecoder('utf-8', { fatal: true }).decode(raw).trim();
        return jwt.length >= 20 && tokenIsForAudience(jwt, audience) ? jwt : null;
      } catch {
        return null;
      } finally {
        raw.fill(0);
      }
    }
    if (source === 'gcp_metadata') {
      const url = `${GCP_METADATA_URL_BASE}?audience=${encodeURIComponent(audience)}&format=full`;
      const fetcher = customFetch ?? fetch;
      try {
        const res = await fetcher(url, {
          method: 'GET',
          headers: { 'metadata-flavor': 'Google', 'user-agent': LITELLM_USER_AGENT },
          redirect: 'manual',
          signal,
        });
        if (res.status !== 200) {
          await res.body?.cancel().catch(() => undefined);
          return null;
        }
        const rawText = await readBoundedText(res, OIDC_TOKEN_MAX_BYTES);
        if (rawText === null) return null;
        const text = rawText.trim();
        return text.length >= 20 && text.length <= OIDC_TOKEN_MAX_BYTES ? text : null;
      } catch {
        return null;
      }
    }
    // github_oidc
    const reqUrl = env.ACTIONS_ID_TOKEN_REQUEST_URL?.trim();
    const reqToken = env.ACTIONS_ID_TOKEN_REQUEST_TOKEN?.trim();
    if (!reqUrl || !reqToken) return null;
    const parsed = validateGithubOidcRequestUrl(reqUrl, audience);
    if (parsed === null) return null;
    try {
      const headers = {
        authorization: `Bearer ${reqToken}`,
        'user-agent': LITELLM_USER_AGENT,
      };
      const res =
        customFetch !== undefined
          ? await customFetch(parsed.toString(), {
              method: 'GET',
              headers,
              redirect: 'manual',
              signal,
            })
          : await (async () => {
              const pinnedGithub = await resolveAndVerifyLiteLlmHost(
                parsed.origin,
                { allowRemoteHttps: true, allowPrivateHost: false },
                options.resolveHost
              );
              if (pinnedGithub === null) return null;
              return pinnedLocalRequest(parsed.toString(), pinnedGithub, 'github-oidc', {
                method: 'GET',
                headers,
                signal,
                maxBytes: MAX_ERROR_BYTES,
              });
            })();
      if (res === null) return null;
      if (res.status !== 200) {
        await res.body?.cancel().catch(() => undefined);
        return null;
      }
      const data = await readJson(res, MAX_ERROR_BYTES);
      const val =
        typeof data === 'object' && data !== null && 'value' in data
          ? (data as { value?: unknown }).value
          : undefined;
      return typeof val === 'string' && val.length >= 20 && val.length <= OIDC_TOKEN_MAX_BYTES
        ? val
        : null;
    } catch {
      return null;
    }
  }

  function failExchange(problem: ModelKeyDetail, waitMs = OIDC_FAILURE_COOLDOWN_MS): null {
    lastProblem = problem;
    notBeforeMs = nowFn() + Math.min(waitMs, OIDC_COOLDOWN_MAX_MS);
    if (held?.expiresAtMs === null) held = null;
    return null;
  }

  async function exchange(): Promise<string | null> {
    const pinned =
      customFetch !== undefined
        ? []
        : await resolveAndVerifyLiteLlmHost(brokerUrl, brokerPolicy, options.resolveHost);
    if (pinned === null) return failExchange('broker_unreachable');

    const signal = AbortSignal.timeout(KEY_CHECK_TIMEOUT_MS);
    const jwt = await readIdentityJwt(signal);
    if (jwt === null) return failExchange('broker_identity_unavailable');

    const headers = {
      authorization: `Bearer ${jwt}`,
      'content-type': 'application/json',
      'user-agent': LITELLM_USER_AGENT,
    };
    let response: Response;
    try {
      response =
        customFetch !== undefined
          ? await customFetch(brokerUrl, {
              method: 'POST',
              headers,
              body: '{}',
              redirect: 'manual',
              signal,
            })
          : await pinnedLocalRequest(brokerUrl, pinned, 'litellm-oidc-broker', {
              method: 'POST',
              headers,
              body: '{}',
              signal,
              maxBytes: MAX_ERROR_BYTES,
            });
    } catch {
      return failExchange('broker_unreachable');
    }
    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      return failExchange(
        'broker_refused',
        retryAfter(response, nowFn()) ??
          (response.status === 429 ? OIDC_RATE_LIMIT_COOLDOWN_MS : undefined)
      );
    }
    const parsed = oidcBrokerResponseSchema.safeParse(
      await readJson(response, MAX_ERROR_BYTES).catch(() => null)
    );
    const key = parsed.success
      ? (parsed.data.litellm_api_key ?? parsed.data.api_key ?? parsed.data.key ?? null)
      : null;
    if (!parsed.success || key === null || !isValidGatewayBearer(key)) {
      return failExchange('broker_bad_answer');
    }
    const issuedAt = nowFn();
    exchangedAtMs = [...exchangedAtMs, issuedAt].slice(-OIDC_EXCHANGES_PER_WINDOW);
    if (replacing) lastReplacedAtMs = issuedAt;
    replacing = false;
    const expiry = parseBrokerExpiry(parsed.data, issuedAt);
    const ttlMs =
      expiry === 'unusable' || expiry === 'unstated' ? OIDC_DEFAULT_TTL_MS : expiry.atMs - issuedAt;
    held = { key, expiresAtMs: expiry === 'unusable' ? null : issuedAt + ttlMs, ttlMs };
    lastProblem = expiry === 'unusable' ? 'broker_expiry_unusable' : null;
    notBeforeMs = -Infinity;
    return key;
  }

  const nextReplacementAtMs = (): number => {
    const [oldest] = exchangedAtMs;
    return Math.max(
      lastReplacedAtMs + OIDC_FORCED_EXCHANGE_FLOOR_MS,
      oldest !== undefined && exchangedAtMs.length === OIDC_EXCHANGES_PER_WINDOW
        ? oldest + OIDC_EXCHANGE_WINDOW_MS
        : -Infinity
    );
  };

  const unexpiredKey = (): string | null =>
    held !== null && held.expiresAtMs !== null && nowFn() < held.expiresAtMs ? held.key : null;

  const resolve = async (): Promise<string | null> => {
    const now = nowFn();
    if (held !== null && held.expiresAtMs !== null) {
      const skewMs = Math.min(OIDC_REFRESH_SKEW_MS, Math.floor(held.ttlMs / 4));
      if (held.expiresAtMs - now > skewMs) return held.key;
    }
    if (inFlight !== null) return inFlight;
    // A failed refresh keeps a key that has not ended yet.
    if (now < notBeforeMs) return unexpiredKey();
    inFlight = exchange()
      .then((fresh) => fresh ?? unexpiredKey())
      .finally(() => {
        inFlight = null;
      });
    return inFlight;
  };

  return Object.assign(resolve, {
    holdsKey: () => held !== null && (held.expiresAtMs === null || nowFn() < held.expiresAtMs),
    reject(key: string): boolean {
      if (held === null || held.key !== key) return true;
      held = null;
      // Whichever call exchanges next replaces the refused key, also when it had to wait first.
      replacing = true;
      const next = nextReplacementAtMs();
      if (nowFn() >= next) return true;
      notBeforeMs = Math.max(notBeforeMs, next);
      lastProblem = 'broker_waiting';
      return false;
    },
    problem: () => lastProblem,
  });
}

/**
 * Returns a process-scoped cached OIDC token resolver so single-flight refresh and in-memory TTL
 * caching persist across worker ticks and API requests. Falls back to an uncached instance when
 * test overrides (`fetch`, `resolveHost`, `now`) are supplied.
 */
export function getCachedLiteLlmOidcTokenResolver(
  options: LiteLlmOidcBrokerOptions
): LiteLlmOidcTokenResolver | null {
  if (
    options.fetch !== undefined ||
    options.resolveHost !== undefined ||
    options.now !== undefined
  ) {
    return createLiteLlmOidcTokenResolver(options);
  }
  const settings = readBrokerSettings(options.env, options.policy);
  if (typeof settings === 'string') return null;
  const cacheKey = JSON.stringify(settings);
  const existing = cachedOidcResolvers.get(cacheKey);
  if (existing) return existing;
  const created = createLiteLlmOidcTokenResolver(options);
  if (created === null) return null;
  if (cachedOidcResolvers.size >= OIDC_RESOLVER_CACHE_MAX) {
    const oldest = cachedOidcResolvers.keys().next().value;
    if (oldest !== undefined) cachedOidcResolvers.delete(oldest);
  }
  cachedOidcResolvers.set(cacheKey, created);
  return created;
}

/** What `resolveKey` throws when the saved key belongs to a gateway address other than this one. */
export class SavedKeyElsewhereError extends Error {
  constructor() {
    super('the saved key belongs to another gateway address');
    this.name = 'SavedKeyElsewhereError';
  }
}

export interface LiteLlmOptions {
  readonly env: Environment;
  readonly fetch?: typeof fetch;
  /**
   * A key from outside the adapter, such as the vault. A mounted key file is read before it. It
   * throws SavedKeyElsewhereError rather than give the key of another address.
   */
  readonly resolveKey?: () => Promise<string | null>;
  readonly endpointUrl?: string | null;
  readonly defaultModel?: string;
  readonly metadata?: LiteLlmProviderMetadata;
  readonly policy?: LiteLlmEndpointPolicy;
  readonly resolveHost?: (hostname: string) => Promise<readonly string[]>;
  /**
   * False in a process that shares its identity with another one. An exchange there would revoke
   * the key the other process is using. Default true.
   */
  readonly exchangeIdentity?: boolean;
}

type GatewayCredential =
  | {
      readonly ok: true;
      readonly key: string;
      readonly source: Exclude<ModelKeySource, 'none'>;
    }
  | {
      readonly ok: false;
      readonly error: 'key_missing' | 'invalid_setting' | 'unavailable';
      readonly detail?: ModelKeyDetail;
    };

interface GatewayAccess {
  /** The resolved gateway address, or null when none is configured or the policy refuses it. */
  readonly base: string | null;
  read(): Promise<GatewayCredential>;
  /** Where the key in use comes from. A broker that gave no key yet is asked if `exchange` is set. */
  source(exchange: boolean): Promise<ModelKeySource>;
  brokerProblem(): ModelKeyDetail | null;
  /** Another key after the gateway refused `refused`, or null when no other one can be had now. */
  replace(refused: GatewayCredential): Promise<GatewayCredential | null>;
}

/** Decides which key goes to which address: the mounted file, then the vault, then the broker. */
function gatewayAccess(options: LiteLlmOptions): GatewayAccess {
  const { env, policy } = options;
  const base = resolveLiteLlmEndpoint(options.endpointUrl, env, policy);
  const brokerState = liteLlmBrokerState(env, policy);
  const broker =
    options.exchangeIdentity === false || brokerState !== 'ready'
      ? null
      : getCachedLiteLlmOidcTokenResolver({
          env,
          ...(policy ? { policy } : {}),
          ...(options.fetch ? { fetch: options.fetch } : {}),
          ...(options.resolveHost ? { resolveHost: options.resolveHost } : {}),
        });
  const keyFileSet = (env.PANOPTES_LITELLM_KEY_FILE?.trim() ?? '') !== '';
  const mayUseExternalKey = base === null || externalKeyMayReach(base, env, policy);
  const refusedAddress: GatewayCredential = {
    ok: false,
    error: 'invalid_setting',
    detail: 'address_not_allowed',
  };

  async function readFixed(): Promise<GatewayCredential | null> {
    const fromFile = keyFileSet ? await readProviderKeyFile('litellm', env) : null;
    if (fromFile !== null) {
      return mayUseExternalKey
        ? { ok: true, key: fromFile, source: 'secret_file' }
        : refusedAddress;
    }
    try {
      const resolved = (await options.resolveKey?.()) ?? null;
      if (resolved !== null) return { ok: true, key: resolved, source: 'ui_encrypted' };
    } catch (error) {
      return error instanceof SavedKeyElsewhereError
        ? { ok: false, error: 'key_missing', detail: 'saved_key_elsewhere' }
        : { ok: false, error: 'unavailable' };
    }
    // A broken key file must not quietly turn into another identity's key.
    return keyFileSet ? { ok: false, error: 'key_missing', detail: 'key_file_unreadable' } : null;
  }

  async function read(): Promise<GatewayCredential> {
    const fixed = await readFixed();
    if (fixed !== null) return fixed;
    if (broker === null) {
      return {
        ok: false,
        error: 'key_missing',
        ...(brokerState === 'invalid' ? { detail: 'broker_settings_invalid' as const } : {}),
      };
    }
    if (!mayUseExternalKey) return refusedAddress;
    const key = await broker();
    if (key !== null) return { ok: true, key, source: 'oidc_broker' };
    const detail = broker.problem();
    return { ok: false, error: 'key_missing', ...(detail ? { detail } : {}) };
  }

  return {
    base,
    read,
    async source(exchange) {
      if (base === null) return 'none';
      const fixed = await readFixed();
      if (fixed !== null) return fixed.ok ? fixed.source : 'none';
      if (broker === null || !mayUseExternalKey) return 'none';
      const brokered = broker.holdsKey() || (exchange && (await broker()) !== null);
      return brokered ? 'oidc_broker' : 'none';
    },
    brokerProblem: () => broker?.problem() ?? null,
    async replace(refused) {
      if (!refused.ok || refused.source !== 'oidc_broker' || broker === null) return null;
      if (!broker.reject(refused.key)) return null;
      const next = await read();
      return next.ok && next.key !== refused.key ? next : null;
    },
  };
}

const CHAT_MODES = new Set(['chat', 'completion', 'responses']);

/** Text from the gateway that PostgreSQL can store: no control characters, no half of a pair. */
function shortText(value: unknown, maxLength: number): string | null {
  if (typeof value !== 'string') return null;
  const text = value
    .replace(/\p{Cc}/gu, '')
    .slice(0, maxLength)
    .toWellFormed();
  return text === '' ? null : text;
}

function keepGatewayModels(
  listed: readonly (Omit<LiteLlmDiscoveredModel, 'canonical_id' | 'id'> & { name: unknown })[],
  source: 'model_info' | 'v1_models'
): LiteLlmDiscovery {
  const models: LiteLlmDiscoveredModel[] = [];
  const seen = new Set<string>();
  let truncated = false;
  let skipped = 0;
  for (const { name, ...facts } of listed) {
    if (facts.mode !== null && !CHAT_MODES.has(facts.mode)) continue;
    const id = typeof name === 'string' ? name.trim() : '';
    const canonical = normalizeGatewayModelId(id);
    if (canonical === null) {
      skipped += 1;
      continue;
    }
    if (seen.has(canonical)) continue;
    if (models.length >= LITELLM_MAX_DISCOVERED_MODELS) {
      truncated = true;
      break;
    }
    seen.add(canonical);
    models.push({ id, canonical_id: canonical, ...facts });
  }
  return { ok: true, source, models, truncated, skipped };
}

/** The addresses to connect to. A replaced transport connects by itself. */
const gatewayAddresses = (
  { fetch: replaced, resolveHost }: Pick<LiteLlmOptions, 'fetch' | 'resolveHost'>,
  base: string,
  policy: LiteLlmEndpointPolicy
): Promise<ResolvedGateway> =>
  replaced !== undefined
    ? Promise.resolve({ ok: true, addresses: [] })
    : resolveGatewayHost(base, policy, resolveHost);

/**
 * Discovers published models from a LiteLLM gateway using `GET /model/info` (rich metadata
 * including context limits and per-token pricing) with automatic fallback to `GET /v1/models`,
 * also when the first list is too large to read.
 */
export async function discoverLiteLlmModels(
  options: LiteLlmOptions & { readonly signal?: AbortSignal }
): Promise<LiteLlmDiscovery> {
  const { env } = options;
  const customFetch = options.fetch;
  const policy = liteLlmEndpointPolicyFromEnv(env, options.policy);
  const access = gatewayAccess(options);
  const { base } = access;
  if (base === null) return { ok: false, error: 'invalid_setting' };

  const credential = await access.read();
  if (!credential.ok) {
    const { error, detail } = credential;
    return { ok: false, error, ...(detail ? { detail } : {}) };
  }

  const resolved = await gatewayAddresses(options, base, policy);
  if (!resolved.ok) return { ...resolved, error: 'invalid_setting' };

  const deadline = AbortSignal.timeout(KEY_CHECK_TIMEOUT_MS);
  const sig = options.signal ? AbortSignal.any([deadline, options.signal]) : deadline;
  const doGet = (path: string, key: string): Promise<Response> => {
    const headers = { authorization: `Bearer ${key}`, 'user-agent': LITELLM_USER_AGENT };
    return customFetch !== undefined
      ? customFetch(base + path, { method: 'GET', headers, redirect: 'manual', signal: sig })
      : pinnedLocalRequest(base + path, resolved.addresses, 'litellm', {
          method: 'GET',
          headers,
          signal: sig,
          maxBytes: DISCOVERY_MAX_BYTES,
        });
  };

  /** The list with limits and prices, or null when the plain list has to do instead. */
  const readModelInfo = async (key: string): Promise<LiteLlmDiscovery | null> => {
    const response = await doGet('/model/info', key);
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => undefined);
      return CONTROL_ROUTE_DENIED.has(response.status)
        ? null
        : { ok: false, error: keyCheckError(response.status) };
    }
    const parsed = modelInfoResponseSchema.safeParse(await readJson(response, DISCOVERY_MAX_BYTES));
    if (!parsed.success || !parsed.data.data) return null;
    return keepGatewayModels(
      parsed.data.data.map(({ model_name, litellm_params, model_info: mi }) => ({
        name: model_name,
        mode: shortText(mi?.mode, 32),
        provider: shortText(litellm_params?.custom_llm_provider, 64),
        max_input_tokens: parseUsageCount(mi?.max_input_tokens),
        max_output_tokens: parseUsageCount(mi?.max_output_tokens),
        input_cost_micros_per_million: perTokenToMicrosPerMillion(mi?.input_cost_per_token),
        output_cost_micros_per_million: perTokenToMicrosPerMillion(mi?.output_cost_per_token),
        supports_reasoning:
          typeof mi?.supports_reasoning === 'boolean' ? mi.supports_reasoning : null,
      })),
      'model_info'
    );
  };

  let keyRejected = false;
  const attempt = async (key: string): Promise<LiteLlmDiscovery> => {
    const rich = await readModelInfo(key).catch((error: unknown) => {
      if (error instanceof BodyError) return null;
      throw error;
    });
    if (rich !== null) return rich;

    const listResp = await doGet('/v1/models', key);
    if (listResp.status !== 200) {
      keyRejected = (await classifyGatewayRefusal(listResp)).keyRejected !== false;
      return {
        ok: false,
        error: keyRejected ? 'unauthorized' : keyCheckError(listResp.status),
      };
    }
    const parsedList = openAiModelsListSchema.safeParse(
      await readJson(listResp, DISCOVERY_MAX_BYTES)
    );
    if (!parsedList.success || !parsedList.data.data) return { ok: false, error: 'malformed' };
    return keepGatewayModels(
      parsedList.data.data.map((entry) => ({
        name: entry.id,
        mode: null,
        provider: shortText(entry.owned_by, 64),
        max_input_tokens: null,
        max_output_tokens: null,
        input_cost_micros_per_million: null,
        output_cost_micros_per_million: null,
        supports_reasoning: null,
      })),
      'v1_models'
    );
  };

  try {
    const first = await attempt(credential.key);
    const next = keyRejected ? await access.replace(credential) : null;
    return next?.ok ? await attempt(next.key) : first;
  } catch (error) {
    if (deadline.aborted) return { ok: false, error: 'timeout' };
    if (error instanceof BodyError) return { ok: false, error: 'malformed' };
    return { ok: false, error: neverConnected(error) ? 'unreachable' : 'unavailable' };
  }
}

/**
 * Statuses a management route can give a key that works for models. An expired key answers 400 on
 * every route, so the model list decides whether the key itself is refused.
 */
const CONTROL_ROUTE_DENIED = new Set([400, 401, 403, 404]);

function keyCheckError(status: number): Extract<ModelKeyStatus, { ok: false }>['error'] {
  if (status === 401) return 'unauthorized';
  if (status === 403) return 'forbidden';
  if (status === 429) return 'rate_limited';
  if (status >= 300 && status < 400) return 'malformed';
  return 'unavailable';
}

export function liteLlmProvider(options: LiteLlmOptions): ModelProvider {
  const { env } = options;
  const customFetch = options.fetch;
  const policy = liteLlmEndpointPolicyFromEnv(env, options.policy);
  const wireProtocol = parseWireProtocol(
    options.metadata?.wire_protocol,
    env.PANOPTES_LITELLM_WIRE_PROTOCOL
  );
  const reasoningEffort = parseReasoningEffort(
    options.metadata?.reasoning_effort,
    env.PANOPTES_LITELLM_REASONING_EFFORT
  );
  const tags = parseLiteLlmTags(options.metadata?.tags ?? env.PANOPTES_LITELLM_TAGS);
  const sendSessionId =
    options.metadata?.send_session_id ?? env.PANOPTES_LITELLM_SEND_SESSION_ID === 'true';

  const allowZeroCost = env.PANOPTES_LITELLM_ALLOW_ZERO_COST === 'true';
  const access = gatewayAccess(options);
  const { base } = access;

  function buildAttributionHeaders(request: ModelRequest): Record<string, string> {
    const out: Record<string, string> = { 'user-agent': LITELLM_USER_AGENT };
    if (sendSessionId) {
      out['x-litellm-session-id'] = `panoptes/${request.profile}/${request.purpose}`;
    }
    if (tags.length > 0) {
      out['x-litellm-tags'] = tags.join(',');
    }
    return out;
  }

  async function doRequest(
    url: string,
    pinned: readonly LookupAddress[],
    method: 'GET' | 'POST',
    headers: Readonly<Record<string, string>>,
    signal: AbortSignal,
    maxBytes: number,
    body?: string
  ): Promise<Response> {
    if (customFetch !== undefined) {
      return customFetch(url, {
        method,
        headers,
        ...(body !== undefined ? { body } : {}),
        redirect: 'manual',
        signal,
      });
    }
    return pinnedLocalRequest(url, pinned, 'litellm', {
      method,
      headers,
      ...(body !== undefined ? { body } : {}),
      signal,
      maxBytes,
    });
  }

  interface CallTarget {
    readonly base: string;
    readonly pinned: readonly LookupAddress[];
    readonly canonicalModel: string;
    readonly wireModel: string;
    readonly body: string;
    readonly deadline: AbortSignal;
    readonly signal: AbortSignal | undefined;
  }

  async function sendCall<T>(
    request: ModelRequest<T>,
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
    if (base === null) return unsent(providerError('invalid_setting'));
    const credential = await access.read();
    if (!credential.ok) {
      return unsent(
        credential.error === 'key_missing'
          ? { kind: 'key_missing' }
          : providerError(credential.error)
      );
    }

    const resolved = await gatewayAddresses(options, base, policy);
    if (!resolved.ok) return unsent(providerError('invalid_setting'));

    const deadline = AbortSignal.timeout(request.timeoutMs ?? MODEL_CALL_TIMEOUT_DEFAULT_MS);
    const pinned = resolved.addresses;
    const target = { base, pinned, canonicalModel, wireModel, body, deadline, signal };
    const first = await sendOnce(request, target, credential.key);
    const rejected =
      first.keyRejected === true ||
      (first.keyRejected === 'unsure' &&
        credential.source === 'oidc_broker' &&
        (await refusesKey(target, credential.key)));
    // The gateway refuses a key before any model runs, so a second attempt can't be billed twice.
    const next = rejected ? await access.replace(credential) : null;
    if (!next?.ok || deadline.aborted || signal?.aborted) return first.outcome;
    return (await sendOnce(request, target, next.key)).outcome;
  }

  /**
   * Asks for the model list, which involves no provider behind the gateway, to tell a refused key
   * from a model whose own provider credential is bad. A key is kept while the answer is unclear.
   */
  async function refusesKey(target: CallTarget, key: string): Promise<boolean> {
    try {
      const response = await doRequest(
        target.base + '/v1/models',
        target.pinned,
        'GET',
        { authorization: `Bearer ${key}`, 'user-agent': LITELLM_USER_AGENT },
        AbortSignal.any([
          target.deadline,
          AbortSignal.timeout(KEY_CHECK_TIMEOUT_MS),
          ...(target.signal ? [target.signal] : []),
        ]),
        DISCOVERY_MAX_BYTES
      );
      if (response.status === 200) {
        await response.body?.cancel().catch(() => undefined);
        return false;
      }
      return (await classifyGatewayRefusal(response)).keyRejected !== false;
    } catch {
      return false;
    }
  }

  async function sendOnce<T>(
    request: ModelRequest<T>,
    target: CallTarget,
    key: string
  ): Promise<{
    readonly outcome: ModelOutcome<T>;
    readonly keyRejected?: GatewayRefusal['keyRejected'];
  }> {
    const { pinned, deadline, signal } = target;
    const unknown = (kind: ModelProviderError, status: number | null): ModelOutcome<T> => ({
      ok: false,
      refusal: providerError(kind, status),
      charge: { sent: true, charge: 'unknown' },
    });
    const stopped = (status: number | null): ModelOutcome<T> | null =>
      deadline.aborted
        ? unknown('timeout', null)
        : signal?.aborted
          ? unknown('aborted', null)
          : status === null
            ? null
            : unknown('disconnected', status);

    const pathSuffix = wireProtocol === 'anthropic' ? '/v1/messages' : '/v1/chat/completions';
    const headers: Record<string, string> =
      wireProtocol === 'anthropic'
        ? {
            'x-api-key': key,
            'anthropic-version': ANTHROPIC_VERSION,
            'content-type': 'application/json',
            ...buildAttributionHeaders(request),
          }
        : {
            authorization: `Bearer ${key}`,
            'content-type': 'application/json',
            ...buildAttributionHeaders(request),
          };

    let response: Response;
    try {
      response = await doRequest(
        target.base + pathSuffix,
        pinned,
        'POST',
        headers,
        signal ? AbortSignal.any([deadline, signal]) : deadline,
        MAX_RESPONSE_BYTES,
        target.body
      );
    } catch (error) {
      if (error instanceof BodyError) return { outcome: unknown(error.kind, null) };
      return {
        outcome:
          stopped(null) ??
          (neverConnected(error)
            ? { ok: false, refusal: providerError('unreachable'), charge: { sent: false } }
            : unknown('disconnected', null)),
      };
    }

    if (response.status !== 200) {
      const started = response.status === 408 || response.status >= 500;
      const { kind, keyRejected } = await classifyGatewayRefusal(response);
      const waits = kind === 'rate_limited' || response.status === 503;
      return {
        keyRejected,
        outcome: {
          ok: false,
          refusal: providerError(
            kind,
            response.status,
            waits ? retryAfter(response, Date.now()) : null
          ),
          charge: { sent: true, charge: started ? 'unknown' : 'none' },
        },
      };
    }
    return { outcome: await readAnswer(request, target, response, stopped, unknown) };
  }

  async function readAnswer<T>(
    request: ModelRequest<T>,
    { canonicalModel, wireModel }: CallTarget,
    response: Response,
    stopped: (status: number | null) => ModelOutcome<T> | null,
    unknown: (kind: ModelProviderError, status: number | null) => ModelOutcome<T>
  ): Promise<ModelOutcome<T>> {
    let raw: unknown;
    try {
      raw = await readJson(response, MAX_RESPONSE_BYTES);
    } catch (error) {
      return (
        stopped(response.status) ??
        unknown(error instanceof BodyError ? error.kind : 'malformed', response.status)
      );
    }

    const headerCost = parseHeaderCostMicros(response);

    if (wireProtocol === 'anthropic') {
      const parsed = anthropicMessagesSchema.safeParse(raw);
      if (!parsed.success) return unknown('malformed', response.status);
      const data = parsed.data;
      const tokensIn = parseUsageCount(data.usage?.input_tokens);
      const tokensOut = parseUsageCount(data.usage?.output_tokens);
      const cacheRead = parseUsageCount(data.usage?.cache_read_input_tokens);
      const cacheCreate = parseUsageCount(data.usage?.cache_creation_input_tokens);
      const tokensCached =
        cacheRead !== null || cacheCreate !== null ? (cacheRead ?? 0) + (cacheCreate ?? 0) : null;
      const bodyCost = dollarsToMicros(data.usage?.cost);
      const usage: ModelUsage = {
        modelUsed: canonicalizeGatewayReturnedModel(
          response,
          data.model,
          canonicalModel,
          wireModel
        ),
        tokensIn,
        tokensOut,
        tokensCached,
        costMicros: creditableCost(headerCost ?? bodyCost, allowZeroCost),
        providerRequestId: parseRequestId([
          response.headers.get('x-litellm-call-id'),
          data.id,
          response.headers.get('request-id'),
          response.headers.get('x-request-id'),
        ]),
      };
      const charge: ModelCharge = { sent: true, charge: 'reported', usage };

      const blocks = data.content ?? [];
      let contentText: string | null = null;
      if (request.output !== undefined) {
        const toolBlock = blocks.find(
          (b) => b.type === 'tool_use' && b.name === request.output?.name
        );
        if (toolBlock && toolBlock.input !== undefined) {
          const finishReason = mapAnthropicFinish(data.stop_reason, true);
          const validated = request.output.schema.safeParse(toolBlock.input);
          if (!validated.success) {
            return { ok: false, refusal: { kind: 'invalid_output', reason: 'schema' }, charge };
          }
          return {
            ok: true,
            result: {
              ...usage,
              finishReason,
              output: { kind: 'object', value: untrustedModelObject(validated.data) },
            },
          };
        }
      }
      const textParts = blocks
        .filter(
          (b): b is { type: string; text: string } =>
            b.type === 'text' && typeof b.text === 'string'
        )
        .map((b) => b.text);
      if (textParts.length > 0) contentText = textParts.join('');
      const finishReason = mapAnthropicFinish(data.stop_reason, false);
      return parseModelContent(contentText, finishReason, request, usage, charge);
    }

    const parsed = openAiChatSchema.safeParse(raw);
    if (!parsed.success) return unknown('malformed', response.status);
    const data = parsed.data;
    const choice = data.choices?.[0];
    const tokensIn = parseUsageCount(data.usage?.prompt_tokens);
    const tokensOut = parseUsageCount(data.usage?.completion_tokens);
    const bodyCost = dollarsToMicros(data.usage?.cost);
    const usage: ModelUsage = {
      modelUsed: canonicalizeGatewayReturnedModel(response, data.model, canonicalModel, wireModel),
      tokensIn,
      tokensOut,
      tokensCached: parseUsageCount(data.usage?.prompt_tokens_details?.cached_tokens),
      costMicros: creditableCost(headerCost ?? bodyCost, allowZeroCost),
      providerRequestId: parseRequestId([
        response.headers.get('x-litellm-call-id'),
        data.id,
        response.headers.get('x-request-id'),
      ]),
    };
    const charge: ModelCharge = { sent: true, charge: 'reported', usage };
    const content = typeof choice?.message?.content === 'string' ? choice.message.content : null;
    return parseModelContent(content, finishOf(choice?.finish_reason), request, usage, charge);
  }

  return {
    name: 'litellm',
    endpointUrl: base,

    async keyPresent(): Promise<boolean> {
      return (await access.source(true)) !== 'none';
    },

    keySource: ({ exchange = true } = {}) => access.source(exchange),

    prepare<T>(request: ModelRequest<T>, profile: ModelProfileSettings): ModelPreparation<T> {
      validateModelRequest(request);
      if (base === null) return { ok: false, refusal: providerError('invalid_setting') };
      if (messageTextSize(request.messages) > MAX_REQUEST_BYTES) {
        return { ok: false, refusal: providerError('too_large') };
      }

      const resolved = resolveLiteLlmModel(
        profile,
        options.defaultModel ?? env.PANOPTES_LITELLM_MODEL
      );
      if (resolved === null) {
        return { ok: false, refusal: providerError('no_allowed_model') };
      }

      const redacted = redactModelMessages(request.messages);

      let payload: Record<string, unknown>;
      if (wireProtocol === 'anthropic') {
        const systemParts = redacted.messages
          .filter((m) => m.role === 'system')
          .map((m) => m.content);
        const conversation = redacted.messages
          .filter((m) => m.role !== 'system')
          .map((m) => ({ role: m.role, content: m.content }));
        if (conversation.length === 0) {
          return { ok: false, refusal: providerError('bad_request') };
        }
        payload = {
          model: resolved.wireModel,
          max_tokens: request.maxOutputTokens,
          ...(systemParts.length > 0 ? { system: systemParts.join('\n\n') } : {}),
          messages: conversation,
          ...(request.output !== undefined
            ? {
                tools: [
                  {
                    name: request.output.name,
                    description: 'Emit the structured JSON response matching the schema.',
                    input_schema: schemaToJsonSchema(request.output),
                  },
                ],
                tool_choice: { type: 'tool', name: request.output.name },
              }
            : {}),
        };
      } else {
        const applyReasoningEffort =
          reasoningEffort !== 'default' &&
          (request.output !== undefined || reasoningEffort !== 'none');
        payload = {
          model: resolved.wireModel,
          messages: redacted.messages,
          max_tokens: request.maxOutputTokens,
          stream: false,
          ...(applyReasoningEffort ? { reasoning_effort: reasoningEffort } : {}),
          ...(request.output !== undefined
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
          metadata: {
            app: 'panoptes',
            profile: request.profile,
            ...(tags.length > 0 ? { tags } : {}),
          },
        };
      }

      const body = JSON.stringify(payload);
      const requestBytes = Buffer.byteLength(body, 'utf8');
      if (requestBytes > MAX_REQUEST_BYTES) {
        return { ok: false, refusal: providerError('too_large') };
      }

      const boundMicros = modelCallBoundMicros(profile, requestBytes, request.maxOutputTokens);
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
          redactions: redacted.redactions,
          send: (signal) =>
            sendCall(request, resolved.canonicalModel, resolved.wireModel, body, signal),
        },
      };
    },

    async keyStatus(signal?: AbortSignal): Promise<ModelKeyStatus> {
      if (base === null) return { ok: false, error: 'invalid_setting' };
      const credential = await access.read();
      if (!credential.ok) {
        const { error, detail } = credential;
        return { ok: false, error, ...(detail ? { detail } : {}) };
      }
      const resolved = await gatewayAddresses(options, base, policy);
      if (!resolved.ok) return { ...resolved, error: 'invalid_setting' };

      const deadline = AbortSignal.timeout(KEY_CHECK_TIMEOUT_MS);
      const sig = signal ? AbortSignal.any([deadline, signal]) : deadline;
      const checkKey = (key: string) =>
        checkGatewayKey((path, maxBytes) => {
          const headers = { authorization: `Bearer ${key}`, 'user-agent': LITELLM_USER_AGENT };
          return doRequest(base + path, resolved.addresses, 'GET', headers, sig, maxBytes);
        });
      const report = (status: ModelKeyStatus): ModelKeyStatus => {
        const detail = credential.source === 'oidc_broker' ? access.brokerProblem() : null;
        return { ...status, ...(detail ? { detail } : {}) };
      };
      try {
        const first = await checkKey(credential.key);
        const next = first.keyRejected ? await access.replace(credential) : null;
        return report(next?.ok ? (await checkKey(next.key)).status : first.status);
      } catch (error) {
        if (deadline.aborted) return report({ ok: false, error: 'timeout' });
        if (error instanceof BodyError) return report({ ok: false, error: 'malformed' });
        return report({ ok: false, error: neverConnected(error) ? 'unreachable' : 'unavailable' });
      }
    },
  };
}

function spentPastBudget(spend: unknown, budget: unknown): boolean {
  return (
    typeof spend === 'number' &&
    typeof budget === 'number' &&
    Number.isFinite(spend) &&
    Number.isFinite(budget) &&
    spend >= budget
  );
}

/** One key check: the key's own budget, else its team's, else only whether the key still works. */
async function checkGatewayKey(
  get: (path: string, maxBytes: number) => Promise<Response>
): Promise<{ readonly status: ModelKeyStatus; readonly keyRejected?: boolean }> {
  const infoRes = await get('/key/info', MAX_ERROR_BYTES);
  if (infoRes.status === 200) {
    const parsed = keyInfoSchema.safeParse(await readJson(infoRes, MAX_ERROR_BYTES));
    if (!parsed.success || !parsed.data.info) return { status: { ok: false, error: 'malformed' } };
    const { info } = parsed.data;
    const limitMicros = dollarsToMicros(info.max_budget);
    if (
      limitMicros === null &&
      typeof info.team_id === 'string' &&
      /^[A-Za-z0-9._-]{1,64}$/.test(info.team_id)
    ) {
      const team = await readTeamBudget(get, info.team_id);
      if (team !== null) return { status: team };
    }
    const limitReset = mapBudgetDuration(info.budget_duration);
    const spendMicros = dollarsToMicros(info.spend);
    return {
      status: {
        ok: true,
        limitMicros,
        limitReset,
        usageMonthMicros: limitReset === 'monthly' ? spendMicros : null,
        usageDayMicros: limitReset === 'daily' ? spendMicros : null,
        overLimit: spentPastBudget(info.spend, info.max_budget),
      },
    };
  }
  await infoRes.body?.cancel().catch(() => undefined);
  if (!CONTROL_ROUTE_DENIED.has(infoRes.status)) {
    return { status: { ok: false, error: keyCheckError(infoRes.status) } };
  }

  const modelsRes = await get('/v1/models', DISCOVERY_MAX_BYTES);
  if (modelsRes.status !== 200) {
    const keyRejected = (await classifyGatewayRefusal(modelsRes)).keyRejected !== false;
    return {
      status: { ok: false, error: keyRejected ? 'unauthorized' : keyCheckError(modelsRes.status) },
      keyRejected,
    };
  }
  await modelsRes.body?.cancel().catch(() => undefined);
  return {
    status: {
      ok: true,
      limitMicros: null,
      limitReset: null,
      usageMonthMicros: null,
      usageDayMicros: null,
      overLimit: false,
    },
  };
}

/** The team's budget. Its spend covers other keys too, so it is never shown as this key's usage. */
async function readTeamBudget(
  get: (path: string, maxBytes: number) => Promise<Response>,
  teamId: string
): Promise<ModelKeyStatus | null> {
  try {
    const response = await get(`/team/info?team_id=${encodeURIComponent(teamId)}`, MAX_ERROR_BYTES);
    if (response.status !== 200) {
      await response.body?.cancel().catch(() => undefined);
      return null;
    }
    const parsed = teamInfoSchema.safeParse(await readJson(response, MAX_ERROR_BYTES));
    const team = parsed.success ? parsed.data.team_info : undefined;
    if (!team) return null;
    return {
      ok: true,
      limitMicros: dollarsToMicros(team.max_budget),
      limitReset: mapBudgetDuration(team.budget_duration),
      usageMonthMicros: null,
      usageDayMicros: null,
      overLimit: spentPastBudget(team.spend, team.max_budget),
    };
  } catch {
    return null;
  }
}
