// Contracts for model calls made by the platform itself through a provider with a server-held key.
// The local Codex client is a separate path with a personal sign-in and is not described here.
//
// Money is always a whole number of micro-dollars (1 dollar = 1,000,000). A price is a number of
// micro-dollars per million tokens, so a list price of 2 dollars per million tokens is 2,000,000.
import { z } from 'zod';
import { ACTOR_KINDS } from './enums.js';
import { type UntrustedText, untrustedJson } from './untrusted.js';

export const MODEL_PROFILES = [
  'triage',
  'search',
  'unit_rank',
  'investigation',
  'audit_review',
] as const;
export type ModelProfile = (typeof MODEL_PROFILES)[number];

export const MODEL_ROUTERS = ['auto', 'pinned'] as const;
export type ModelRouter = (typeof MODEL_ROUTERS)[number];

export const MODEL_COST_TIERS = ['low', 'medium', 'high'] as const;

export const MODEL_CALL_STATES = ['reserved', 'settled', 'failed', 'refused', 'released'] as const;
export type ModelCallState = (typeof MODEL_CALL_STATES)[number];

export const MODEL_COST_SOURCES = ['reported', 'bound'] as const;

/** Why the provider gave no usable answer. The class never carries provider text. */
export const MODEL_PROVIDER_ERRORS = [
  'unauthorized',
  'payment_required',
  'limit_reached',
  'in_flight_budget',
  'forbidden',
  'rate_limited',
  'no_allowed_model',
  'bad_request',
  'unavailable',
  'timeout',
  'aborted',
  'unreachable',
  'disconnected',
  'malformed',
  'too_large',
  'invalid_setting',
  'generation_error',
] as const;
export type ModelProviderError = (typeof MODEL_PROVIDER_ERRORS)[number];

/** What a ledger row records beside its state: a refusal, a provider error or an anomaly. */
export const MODEL_CALL_ERRORS = [
  ...MODEL_PROVIDER_ERRORS,
  'budget_exceeded',
  'per_call_cap',
  'key_missing',
  'invalid_output',
  'cost_over_bound',
  'unexpected_model',
  'abandoned',
] as const;
export type ModelCallError = (typeof MODEL_CALL_ERRORS)[number];

/** A settled row with one of these holds its profile until an administrator releases that hold. */
export const MODEL_HOLD_ERRORS = ['cost_over_bound', 'unexpected_model'] as const;

export const MODEL_KEY_CHECKS = [
  'ok',
  'key_missing',
  'unauthorized',
  'forbidden',
  'rate_limited',
  'unavailable',
  'unreachable',
  'timeout',
  'malformed',
  'invalid_setting',
] as const;
export type ModelKeyCheck = (typeof MODEL_KEY_CHECKS)[number];

export const MODEL_KEY_RESETS = ['daily', 'weekly', 'monthly'] as const;

/** Why a gateway credential is missing or limited, beside the key check itself. */
export const MODEL_KEY_DETAILS = [
  'key_file_unreadable',
  'address_not_allowed',
  'address_private',
  'address_unresolved',
  'saved_key_elsewhere',
  'broker_settings_invalid',
  'broker_identity_unavailable',
  'broker_refused',
  'broker_unreachable',
  'broker_bad_answer',
  'broker_expiry_unusable',
  'broker_waiting',
] as const;
export type ModelKeyDetail = (typeof MODEL_KEY_DETAILS)[number];

export const MODEL_PROVIDERS = [
  'openrouter',
  'anthropic',
  'openai',
  'gemini',
  'ollama',
  'llamacpp',
  'litellm',
] as const;
export type ModelProviderName = (typeof MODEL_PROVIDERS)[number];
export type LlmProviderKind = ModelProviderName;

export const LITELLM_WIRE_PROTOCOLS = ['openai', 'anthropic'] as const;
export type LiteLlmWireProtocol = (typeof LITELLM_WIRE_PROTOCOLS)[number];

export const LITELLM_REASONING_EFFORTS = ['none', 'default', 'low', 'medium', 'high'] as const;
export type LiteLlmReasoningEffort = (typeof LITELLM_REASONING_EFFORTS)[number];

export const LITELLM_TAG_PATTERN = /^[a-z0-9][a-z0-9:._-]{0,63}$/;

export const liteLlmProviderMetadataSchema = z.strictObject({
  wire_protocol: z.enum(LITELLM_WIRE_PROTOCOLS).optional(),
  reasoning_effort: z.enum(LITELLM_REASONING_EFFORTS).optional(),
  tags: z.array(z.string().regex(LITELLM_TAG_PATTERN)).max(8).optional(),
  send_session_id: z.boolean().optional(),
});
export type LiteLlmProviderMetadata = z.output<typeof liteLlmProviderMetadataSchema>;

/** A change to stored gateway settings. Null removes the stored value, so the environment applies. */
export const liteLlmProviderMetadataPatchSchema = z.strictObject({
  wire_protocol: z.enum(LITELLM_WIRE_PROTOCOLS).nullable().optional(),
  reasoning_effort: z.enum(LITELLM_REASONING_EFFORTS).nullable().optional(),
  tags: z.array(z.string().regex(LITELLM_TAG_PATTERN)).max(8).nullable().optional(),
  send_session_id: z.boolean().nullable().optional(),
});

/**
 * Default ZDR posture for a provider when no explicit admin attestation row is stored.
 * LiteLLM gateways cannot enforce ZDR over the wire, so they default to false until an
 * administrator attests gateway prompt-storage and upstream retention settings.
 */
export function defaultProviderZdrEnforced(provider: ModelProviderName): boolean {
  return provider !== 'litellm';
}

export const MODEL_KEY_SOURCES = ['secret_file', 'ui_encrypted', 'oidc_broker', 'none'] as const;
export type ModelKeySource = (typeof MODEL_KEY_SOURCES)[number];

export const MICROS_PER_DOLLAR = 1_000_000;
/** The largest amount a micro-dollar column holds: 2,000 dollars. Larger readings are clamped. */
export const MODEL_MICROS_MAX = 2_000_000_000;
/**
 * The largest cap an administrator can set: 100 dollars a month. The database refuses more, so
 * raising this is a deliberate migration.
 */
export const MODEL_CAP_MAX_MICROS = 100_000_000;
export const MODEL_MONTHLY_CAP_DEFAULT_MICROS = 100_000_000;
export const MODEL_DAILY_CAP_DEFAULT_MICROS = 10_000_000;
export const MODEL_PRICE_MAX_MICROS = 1_000_000_000;
export const MODEL_OUTPUT_TOKENS_MAX = 100_000;
export const MODEL_CALL_TIMEOUT_DEFAULT_MS = 120_000;
export const MODEL_CALL_TIMEOUT_MAX_MS = 600_000;
/** A reservation that is still open after this long belongs to a process that stopped. */
export const MODEL_RESERVATION_TTL_MS = 900_000;
export const MODEL_KEY_CHECK_INTERVAL_MS = 900_000;
/** The most model ids one ledger row can name. The database refuses more. */
export const MODEL_REQUESTED_MAX = 8;

/** An exact model id such as `vendor/model-1.5` or `vertex_ai/gemini-4-neon`. Patterns and routers are refused. */
export const modelIdSchema = z
  .string()
  .regex(/^[a-z0-9][a-z0-9_-]{0,62}[/][a-z0-9][a-z0-9._-]{0,126}$/)
  .refine((id) => !id.startsWith('openrouter/'), 'a router is not a model');

/**
 * A model name on an AI gateway: `litellm/<alias>` for a flat alias, or the gateway's own name
 * verbatim, such as `vertex_ai/deepseek-ai/deepseek-r1`. Gateways compare names exactly, so the
 * case is kept. Wildcard routes and the OpenRouter routers are not models.
 */
export const gatewayModelIdSchema = z
  .string()
  .max(190)
  .regex(/^[A-Za-z0-9][A-Za-z0-9._:@+-]*(?:[/][A-Za-z0-9][A-Za-z0-9._:@+-]*){1,5}$/)
  .refine((id) => !/^openrouter[/]auto(?:-code)?$/i.test(id), 'a router is not a model');

/** A gateway model id from what a person typed or a gateway listed, or null when it is not one. */
export function normalizeGatewayModelId(raw: string): string | null {
  const name = raw.trim().replace(/^litellm[/]/i, 'litellm/');
  const parsed = gatewayModelIdSchema.safeParse(name.includes('/') ? name : `litellm/${name}`);
  return parsed.success ? parsed.data : null;
}

const price = z.int().min(1).max(MODEL_PRICE_MAX_MICROS);
export const modelProfileSettingsSchema = z.strictObject({
  router: z.enum(MODEL_ROUTERS),
  /** Pinned: the first id is requested and the rest are fallbacks, in order. Auto: the allow-list. */
  models: z
    .array(modelIdSchema)
    .min(1)
    .max(MODEL_REQUESTED_MAX)
    .refine((ids) => new Set(ids).size === ids.length, 'model ids must be distinct'),
  /** The routing policy under Auto. Pinned requests ignore it. */
  cost_tier: z.enum(MODEL_COST_TIERS),
  /** Price ceilings in micro-dollars per million tokens. */
  input_price_micros: price,
  output_price_micros: price,
  /** The most one call may be bounded at before it is refused unsent. */
  call_cap_micros: z.int().min(1).max(MODEL_CAP_MAX_MICROS),
});
export type ModelProfileSettings = z.output<typeof modelProfileSettingsSchema>;

/** A stored override replaces a whole profile. An absent profile uses its default. */
export const modelProfileOverridesSchema = z.strictObject(
  Object.fromEntries(
    MODEL_PROFILES.map((name) => [name, modelProfileSettingsSchema.optional()])
  ) as Record<ModelProfile, z.ZodOptional<typeof modelProfileSettingsSchema>>
);
export type ModelProfileOverrides = z.output<typeof modelProfileOverridesSchema>;

export const modelProfilesSchema = z.strictObject(
  Object.fromEntries(MODEL_PROFILES.map((name) => [name, modelProfileSettingsSchema])) as Record<
    ModelProfile,
    typeof modelProfileSettingsSchema
  >
);
export type ModelProfiles = z.output<typeof modelProfilesSchema>;

/**
 * When an administrator last released the hold on a profile. A profile is held while it has an
 * anomaly that finished after its release time, or any anomaly when it was never released.
 */
const releaseTime = z.iso.datetime().optional();
export const modelHoldReleasesSchema = z.strictObject(
  Object.fromEntries(MODEL_PROFILES.map((name) => [name, releaseTime])) as Record<
    ModelProfile,
    typeof releaseTime
  >
);
export type ModelHoldReleases = z.output<typeof modelHoldReleasesSchema>;

// Model ids and list prices were read from https://openrouter.ai/api/v1/models on 2026-12-17, and
// each id has a zero-retention endpoint in https://openrouter.ai/api/v1/endpoints/zdr on that day.
// Profiles that will carry source code or incident evidence are pinned, because the Auto router's
// decision model reads each request outside the account's retention and provider settings. See
// docs/models.md.
const cheap = ['anthropic/claude-haiku-5.5', 'openai/gpt-6-luna', 'google/gemini-4-hydrogen'];
export const DEFAULT_MODEL_PROFILES: ModelProfiles = Object.freeze({
  triage: {
    router: 'auto',
    models: cheap,
    cost_tier: 'low',
    input_price_micros: 2_000_000,
    output_price_micros: 8_000_000,
    call_cap_micros: 50_000,
  },
  search: {
    router: 'auto',
    models: cheap,
    cost_tier: 'low',
    input_price_micros: 2_000_000,
    output_price_micros: 8_000_000,
    call_cap_micros: 50_000,
  },
  unit_rank: {
    router: 'pinned',
    models: ['anthropic/claude-haiku-5.5', 'openai/gpt-6-luna'],
    cost_tier: 'low',
    input_price_micros: 500_000,
    output_price_micros: 2_000_000,
    call_cap_micros: 100_000,
  },
  investigation: {
    router: 'pinned',
    models: ['anthropic/claude-sonnet-5.5', 'openai/gpt-6.1-sol'],
    cost_tier: 'medium',
    input_price_micros: 5_000_000,
    output_price_micros: 25_000_000,
    call_cap_micros: 500_000,
  },
  audit_review: {
    router: 'pinned',
    models: ['anthropic/claude-opus-5.5', 'openai/gpt-6.1-sol'],
    cost_tier: 'high',
    input_price_micros: 5_000_000,
    output_price_micros: 25_000_000,
    call_cap_micros: 1_000_000,
  },
});

export function effectiveModelProfiles(overrides: ModelProfileOverrides): ModelProfiles {
  return modelProfilesSchema.parse({ ...DEFAULT_MODEL_PROFILES, ...overrides });
}

function wholeNumber(value: number, least: number): boolean {
  return Number.isSafeInteger(value) && value >= least;
}

/**
 * The most a call can cost in micro-dollars, rounded up. Every byte of the serialized request
 * counts as one input token, which no tokenizer exceeds. Input is priced at 1.25 times the profile's
 * ceiling because newer models bill automatic cache writes at that rate
 * (https://openrouter.ai/docs/guides/best-practices/prompt-caching). Reasoning counts as output and
 * is covered by the output limit.
 */
export function modelCallBoundMicros(
  profile: Pick<ModelProfileSettings, 'input_price_micros' | 'output_price_micros'>,
  requestBytes: number,
  maxOutputTokens: number
): number {
  if (!wholeNumber(requestBytes, 0) || !wholeNumber(maxOutputTokens, 1))
    throw new RangeError('A bound needs a whole request size and a positive output limit');
  const input = BigInt(requestBytes) * BigInt(profile.input_price_micros) * 5n;
  const output = BigInt(maxOutputTokens) * BigInt(profile.output_price_micros) * 4n;
  const scale = 4n * 1_000_000n;
  const bound = (input + output + scale - 1n) / scale;
  if (bound > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError('The bound is out of range');
  return Number(bound);
}

/** Provider dollars as whole micro-dollars, rounded up and clamped. Anything else is null. */
export function dollarsToMicros(value: unknown): number | null {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return null;
  // Nine decimal places first, so 0.1 + 0.2 does not round up to an extra micro-dollar.
  const nano = Math.round(Math.min(value, MODEL_MICROS_MAX / MICROS_PER_DOLLAR) * 1e9);
  return Math.min(Math.ceil(nano / 1000), MODEL_MICROS_MAX);
}

/** Micro-dollars as a plain decimal number of dollars, such as `0.5`. */
export function microsToDollarText(micros: number): string {
  if (!wholeNumber(micros, 0)) throw new RangeError('Expected whole micro-dollars');
  const whole = Math.floor(micros / MICROS_PER_DOLLAR);
  const part = String(micros % MICROS_PER_DOLLAR)
    .padStart(6, '0')
    .replace(/0+$/, '');
  return part ? String(whole) + '.' + part : String(whole);
}

/** Repository source code sent to an audit profile. Scrubbed by source-aware redaction before send. */
export interface UntrustedSource {
  readonly untrusted: true;
  readonly kind: 'source';
  readonly text: string;
}

export function untrustedSource(text: string): UntrustedSource {
  return Object.freeze({ untrusted: true, kind: 'source', text });
}

/** Platform text is a string. Outside text keeps its marker until the provider redacts it. */
export type ModelTextPart = string | UntrustedText | UntrustedSource;

export interface ModelMessage {
  readonly role: 'system' | 'user' | 'assistant';
  readonly content: readonly ModelTextPart[];
}

/**
 * One call. `purpose` names what the call is for, such as `job:<id>` or `case:<id>`, and must be an
 * identifier. A tool loop is not part of this contract yet: a later change can add tool
 * definitions here and tool calls to the result without changing the fields below.
 */
export interface ModelRequest<T = unknown> {
  readonly profile: ModelProfile;
  readonly purpose: string;
  readonly messages: readonly ModelMessage[];
  /** Ask for one JSON object. The reply is parsed and checked with this schema. */
  readonly output?: { readonly name: string; readonly schema: z.ZodType<T> };
  readonly maxOutputTokens: number;
  readonly timeoutMs?: number;
}

export interface ModelUsage {
  /** The model that served the call, or null when the provider named none that is an exact id. */
  readonly modelUsed: string | null;
  readonly tokensIn: number | null;
  readonly tokensOut: number | null;
  readonly tokensCached: number | null;
  /** Null when the provider reported no cost. The ledger then settles at the reserved bound. */
  readonly costMicros: number | null;
  readonly providerRequestId: string | null;
}

/**
 * An answer object that passed the request's schema. The marker stays on it because every string
 * inside was written by a model: treat those strings like any text from outside the platform when
 * they are stored, shown or sent into another call. To store, show or forward the whole answer use
 * `untrustedModelJson(answer)` (or `untrustedJson(answer.data)`); wrap any single string taken
 * from it with `untrusted()`.
 */
export interface UntrustedModelObject<T> {
  readonly untrusted: true;
  readonly data: T;
}

export function untrustedModelObject<T>(data: T): UntrustedModelObject<T> {
  return Object.freeze({ data, untrusted: true });
}

/** Converts a validated model answer object into marked untrusted JSON text for storage or forwarding. */
export function untrustedModelJson<T>(answer: UntrustedModelObject<T>): UntrustedText {
  return untrustedJson(answer.data);
}

/**
 * A model's answer is text from outside the platform. As a message part in a later call it is
 * redacted like any other outside text, because it keeps its marker.
 */
export interface ModelResult<T = unknown> extends ModelUsage {
  readonly output:
    | { readonly kind: 'text'; readonly text: UntrustedText }
    | { readonly kind: 'object'; readonly value: UntrustedModelObject<T> };
  readonly finishReason: 'stop' | 'length' | 'content_filter' | 'tool_calls' | 'error' | 'unknown';
}

export type ModelRefusal =
  | {
      readonly kind: 'disabled';
      readonly reason: 'switched_off' | 'zdr_not_enforced' | 'profile_held';
    }
  | { readonly kind: 'budget_exceeded'; readonly window: 'day' | 'month' | 'provider' }
  | { readonly kind: 'per_call_cap'; readonly boundMicros: number; readonly capMicros: number }
  | { readonly kind: 'key_missing' }
  | {
      readonly kind: 'provider_error';
      readonly class: ModelProviderError;
      readonly status: number | null;
      readonly retryAfterMs: number | null;
    }
  | {
      readonly kind: 'invalid_output';
      readonly reason: 'empty' | 'truncated' | 'filtered' | 'not_json' | 'schema';
    };

/**
 * What a call that gave no result may still have cost. `none` means the provider refused before
 * any processing. `unknown` means the request left and its fate is not known, so the ledger keeps
 * counting the reserved bound.
 */
export type ModelCharge =
  | { readonly sent: false }
  | { readonly sent: true; readonly charge: 'none' | 'unknown' }
  | { readonly sent: true; readonly charge: 'reported'; readonly usage: ModelUsage };

export type ModelOutcome<T = unknown> =
  | { readonly ok: true; readonly result: ModelResult<T> }
  | { readonly ok: false; readonly refusal: ModelRefusal; readonly charge: ModelCharge };

/** A redacted, bounded request that has not been sent. */
export interface PreparedModelCall<T = unknown> {
  readonly profile: ModelProfile;
  readonly purpose: string;
  readonly router: ModelRouter;
  readonly requestedModels: readonly string[];
  readonly boundMicros: number;
  /** How many pieces of text the redaction step replaced. */
  readonly redactions: number;
  send(signal?: AbortSignal): Promise<ModelOutcome<T>>;
}

export type ModelPreparation<T = unknown> =
  | { readonly ok: true; readonly call: PreparedModelCall<T> }
  | { readonly ok: false; readonly refusal: ModelRefusal };

export type ModelKeyStatus =
  | {
      readonly ok: true;
      /** The key's own limit, or null when the key has none. */
      readonly limitMicros: number | null;
      readonly limitReset: (typeof MODEL_KEY_RESETS)[number] | null;
      /** What the provider counted for this UTC month and day, or null when it reports neither. */
      readonly usageMonthMicros: number | null;
      readonly usageDayMicros: number | null;
      /** The provider says the key has spent its own limit, whatever window that limit covers. */
      readonly overLimit?: boolean;
      readonly detail?: ModelKeyDetail;
    }
  | {
      readonly ok: false;
      readonly error: Exclude<ModelKeyCheck, 'ok'>;
      readonly detail?: ModelKeyDetail;
    };

/**
 * A provider with an installation credential. `prepare` sends nothing: it redacts every message,
 * builds the request and bounds its cost, so a caller can reserve the bound before `send`.
 */
export interface ModelProvider {
  readonly name: ModelProviderName;
  /** For a gateway, the resolved address its calls go to. Its retention attestation is per address. */
  readonly endpointUrl?: string | null;
  /** Whether the credential is readable and well formed right now. Never returns the credential. */
  keyPresent(): Promise<boolean>;
  /**
   * For a gateway, where the credential in use comes from. With `exchange` false a broker is not
   * asked, so the answer is `none` until a call or a check has made it give a key.
   */
  keySource?(options?: { readonly exchange?: boolean }): Promise<ModelKeySource>;
  prepare<T>(request: ModelRequest<T>, profile: ModelProfileSettings): ModelPreparation<T>;
  keyStatus(signal?: AbortSignal): Promise<ModelKeyStatus>;
}

const micros = z.int().min(0).max(MODEL_MICROS_MAX);
const count = z.int().min(0);
const modelSettingsRow = z.object({
  singleton: z.literal(true),
  revision: z.int().min(1),
  enabled: z.boolean(),
  monthly_cap_micros: micros,
  daily_cap_micros: micros,
  profiles: z.record(z.string(), z.unknown()),
  hold_releases: z.record(z.string(), z.unknown()),
  key_present: z.boolean(),
  file_key_present: z.boolean(),
  key_seen_at: z.date().nullable(),
  key_check: z.enum(MODEL_KEY_CHECKS).nullable(),
  key_checked_at: z.date().nullable(),
  key_limit_micros: micros.nullable(),
  key_limit_reset: z.enum(MODEL_KEY_RESETS).nullable(),
  key_usage_month_micros: micros.nullable(),
  key_usage_day_micros: micros.nullable(),
  changed_by: z.guid().nullable(),
  changed_at: z.date().nullable(),
  active_provider: z.enum(MODEL_PROVIDERS),
  provider_status: z.record(z.string(), z.unknown()),
});
export type ModelSettingsRow = z.output<typeof modelSettingsRow>;
export const modelSettingsFromRow = (input: unknown): ModelSettingsRow =>
  modelSettingsRow.parse(input);

export const modelCallSchema = z.object({
  id: z.guid(),
  provider: z.enum(MODEL_PROVIDERS),
  profile: z.enum(MODEL_PROFILES),
  purpose: z.string(),
  router: z.enum(MODEL_ROUTERS),
  requested_models: z.array(z.string()),
  model_used: z.string().nullable(),
  state: z.enum(MODEL_CALL_STATES),
  reserved_micros: micros,
  cost_micros: micros.nullable(),
  cost_source: z.enum(MODEL_COST_SOURCES).nullable(),
  tokens_in: count.nullable(),
  tokens_out: count.nullable(),
  tokens_cached: count.nullable(),
  provider_request_id: z.string().nullable(),
  error_class: z.enum(MODEL_CALL_ERRORS).nullable(),
  actor_kind: z.enum(ACTOR_KINDS),
  actor_id: z.guid().nullable(),
  reserved_at: z.date(),
  finished_at: z.date().nullable(),
});
export type ModelCall = z.output<typeof modelCallSchema>;
export const modelCallFromRow = (input: unknown): ModelCall => modelCallSchema.parse(input);

const bytes = z.instanceof(Uint8Array);
const modelProviderSecretRow = z.object({
  provider: z.enum(MODEL_PROVIDERS),
  key_version: z.int().min(1),
  iv: bytes,
  ciphertext: bytes,
  auth_tag: bytes,
  key_masked: z.string(),
  key_fingerprint: z.string(),
  updated_at: z.date(),
  updated_by: z.guid().nullable(),
  endpoint_url: z.string().nullable(),
  zdr_enforced: z.boolean(),
  default_model: z.string().nullable(),
  metadata: z.record(z.string(), z.unknown()),
  bound_endpoint_url: z.string().nullable(),
});
export type ModelProviderSecretRow = z.output<typeof modelProviderSecretRow>;
export const modelProviderSecretFromRow = (input: unknown): ModelProviderSecretRow =>
  modelProviderSecretRow.parse(input);

export const modelRecords = {
  model_settings: {
    row: modelSettingsRow,
    schema: modelSettingsRow,
    fromRow: modelSettingsFromRow,
    untrusted: [],
  },
  model_calls: {
    row: modelCallSchema,
    schema: modelCallSchema,
    fromRow: modelCallFromRow,
    untrusted: [],
  },
  model_provider_secrets: {
    row: modelProviderSecretRow,
    schema: modelProviderSecretRow,
    fromRow: modelProviderSecretFromRow,
    untrusted: [],
  },
} as const;
