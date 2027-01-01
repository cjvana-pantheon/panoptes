// Standalone multi-LLM provider management capabilities across all 7 supported providers
// (openrouter, anthropic, openai, gemini, ollama, llamacpp, litellm):
//   models.providers_list, models.provider_select, models.provider_key_set,
//   models.provider_key_clear, models.provider_test, models.provider_models_list
//
// Also exports multi-provider secret resolution and spend-ledger execution recording the exact
// `model_calls.provider` column while preserving every transactional cap & hold invariant.
import {
  GATEWAY_ADDRESS_PROBLEMS,
  IDENTIFIER_PATTERN,
  LITELLM_REASONING_EFFORTS,
  LITELLM_WIRE_PROTOCOLS,
  MODEL_KEY_DETAILS,
  MODEL_KEY_SOURCES,
  MODEL_MICROS_MAX,
  MODEL_PROFILES,
  MODEL_PROVIDERS,
  type LiteLlmProviderMetadata,
  type ModelCallError,
  type ModelKeyDetail,
  type ModelKeySource,
  type ModelOutcome,
  type ModelProfile,
  type ModelProvider,
  type ModelProviderName,
  type ModelRefusal,
  type PreparedModelCall,
  type ModelSettingsRow,
  type ModelUsage,
  PanoptesError,
  defaultProviderZdrEnforced,
  effectiveModelProfiles,
  liteLlmProviderMetadataPatchSchema,
  liteLlmProviderMetadataSchema,
  modelHoldReleasesSchema,
  modelIdSchema,
  modelProfileOverridesSchema,
  modelProviderSecretFromRow,
  modelSettingsFromRow,
  normalizeGatewayModelId,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import {
  LITELLM_EXTERNAL_AUTH_SENTINEL,
  LLAMACPP_NO_AUTH_SENTINEL,
  MODEL_PROVIDER_METADATA,
  OLLAMA_NO_AUTH_SENTINEL,
  type CreateModelProviderOptions,
  type Environment,
  type LiteLlmDiscovery,
  type LiteLlmEndpointPolicy,
  SECRET_BOX_VERSION,
  SavedKeyElsewhereError,
  type SealedModelProviderSecret,
  createModelProvider,
  discoverLiteLlmModels,
  externalKeyMayReach,
  hasModelKeyEncryptionKey,
  isValidProviderKey,
  liteLlmBrokerState,
  liteLlmEndpointPolicyFromEnv,
  liteLlmEnvironmentAddressProblem,
  openModelProviderSecret,
  readModelKeyEncryptionKey,
  readProviderKeyFile,
  resolveLiteLlmEndpoint,
  sealModelProviderSecret,
  servedModelMatchesRequested,
  validateLlamaCppEndpointUrl,
  validateOllamaEndpointUrl,
} from '@panoptes/models';
import { z } from 'zod';
import { auditArgs, redact, writeAudit } from './audit.js';
import {
  type Actor,
  INPUT_REFUSAL_MESSAGE,
  SCOPE_REFUSAL_MESSAGE,
  defineCapability,
  permitsOperation,
  storedTextSchema,
} from './define.js';
import { INVOKE_TIMEOUT_MS } from './invoke.js';
import {
  type CheckedKey,
  type GatewayTarget,
  type ModelCallInput,
  type TrackedModelOutcome,
  failModelCall,
  gatewayRowInForce,
  isProviderZdrEnforced,
  mergeProviderStatus,
  overProviderCap,
  providerStatusOf,
  releaseModelCall,
  savedKeyOf,
  settleModelCall,
} from './models.js';

type Db = Sql | TransactionSql;

function isLocalEndpointProvider(provider: ModelProviderName): provider is 'ollama' | 'llamacpp' {
  return provider === 'ollama' || provider === 'llamacpp';
}

function supportsCustomEndpointProvider(
  provider: ModelProviderName
): provider is 'ollama' | 'llamacpp' | 'litellm' {
  return provider === 'ollama' || provider === 'llamacpp' || provider === 'litellm';
}

function validateCustomProviderEndpoint(
  provider: 'ollama' | 'llamacpp' | 'litellm',
  endpointUrl: string | null | undefined,
  env: Environment
): string | null {
  if (provider === 'ollama') {
    return validateOllamaEndpointUrl(endpointUrl ?? env.PANOPTES_OLLAMA_BASE_URL, {
      allowPrivateHost: env.PANOPTES_OLLAMA_ALLOW_LAN === 'true',
      allowRemoteHttps: env.PANOPTES_OLLAMA_ALLOW_REMOTE_HTTPS === 'true',
    });
  }
  if (provider === 'llamacpp') {
    return validateLlamaCppEndpointUrl(endpointUrl ?? env.PANOPTES_LLAMACPP_BASE_URL, {
      allowPrivateHost:
        env.PANOPTES_LLAMACPP_ALLOW_PRIVATE_NETWORK === 'true' ||
        env.PANOPTES_LLAMACPP_ALLOW_LAN === 'true',
      allowRemoteHttps: env.PANOPTES_LLAMACPP_ALLOW_REMOTE_HTTPS === 'true',
    });
  }
  return resolveLiteLlmEndpoint(endpointUrl, env);
}

function parseStoredLiteLlmMetadata(raw: unknown): LiteLlmProviderMetadata | null {
  if (raw === null || raw === undefined || typeof raw !== 'object') return null;
  const parsed = liteLlmProviderMetadataSchema.safeParse(raw);
  return parsed.success ? parsed.data : null;
}

// A gateway row whose key lives outside the vault, in a mounted file or behind a broker. The key
// columns can't be null, so they hold this marker, which no key can equal.
const LITELLM_EXTERNAL_KEY_COLUMNS: Omit<SealedModelProviderSecret, 'provider'> = {
  keyVersion: 1,
  iv: Buffer.alloc(12),
  ciphertext: Buffer.from(LITELLM_EXTERNAL_AUTH_SENTINEL, 'utf8'),
  authTag: Buffer.alloc(16),
  keyMasked: LITELLM_EXTERNAL_AUTH_SENTINEL,
  keyFingerprint: '0'.repeat(64),
};

function holdsVaultKey(provider: ModelProviderName, row: { key_masked: string } | null): boolean {
  return (
    row !== null && !(provider === 'litellm' && row.key_masked === LITELLM_EXTERNAL_AUTH_SENTINEL)
  );
}

/**
 * Where the key for a gateway address comes from, as far as this process and the worker's last
 * report can tell. A key file wins over the others, so one that may not be sent to the address
 * leaves the gateway without a key.
 */
function gatewayKeySource(
  known: {
    readonly address: string | null;
    readonly fileKey: boolean;
    /** A key in the vault that was saved for this address. */
    readonly savedKey: boolean;
    readonly settings: ModelSettingsRow;
  },
  env: Environment
): ModelKeySource {
  if (known.address === null) return 'none';
  if (known.fileKey) return externalKeyMayReach(known.address, env) ? 'secret_file' : 'none';
  const { key_source: reported } = providerStatusOf(known.settings, 'litellm');
  if (reported === 'secret_file' || reported === 'oidc_broker') return reported;
  return known.savedKey ? 'ui_encrypted' : 'none';
}

/**
 * Forgets what the last check said about a key that is being replaced. The active provider's
 * reading in `model_settings` is cleared by the statement that calls this.
 */
const forgottenCheck = {
  check: null,
  checked_at: null,
  detail: null,
  over_limit: false,
  discovery: null,
} as const;

async function assertActiveAdmin(db: TransactionSql, actor: Actor): Promise<string> {
  const actorId = actor.kind === 'account' ? actor.id : null;
  const [account] = await db<{ active: boolean }[]>`
    select role = 'admin' and disabled_at is null as active
    from accounts
    where id = ${actorId}
    for update`;
  if (actorId === null || account?.active !== true) {
    throw new PanoptesError('forbidden', 'administrator access changed');
  }
  return actorId;
}

export interface ResolveProviderSecretOptions {
  readonly env?: Environment;
  readonly keyFilePath?: string | undefined;
  readonly encryptionKeyFilePath?: string | undefined;
}

/**
 * The key an administrator saved in the vault, or null when there is none that can be opened. A
 * gateway key goes only to the address it was saved for: for another `target` this throws
 * SavedKeyElsewhereError. The address and the key come from one read of the row, so a save that
 * lands in between can't pair one gateway with the key of another.
 */
async function openStoredProviderKey(
  db: Db,
  provider: ModelProviderName,
  encryptionKey: Environment | string,
  target: GatewayTarget
): Promise<string | null> {
  const masterKey = await readModelKeyEncryptionKey(encryptionKey);
  try {
    const [row] = await db`select * from model_provider_secrets where provider = ${provider}`;
    const parsed = row ? modelProviderSecretFromRow(row) : null;
    if (parsed === null || !holdsVaultKey(provider, parsed)) return null;
    if (provider === 'litellm' && !gatewayRowInForce(parsed, target)) {
      throw new SavedKeyElsewhereError();
    }
    if (masterKey === null) return null;
    return openModelProviderSecret(
      provider,
      {
        keyVersion: parsed.key_version,
        iv: Buffer.from(parsed.iv),
        ciphertext: Buffer.from(parsed.ciphertext),
        authTag: Buffer.from(parsed.auth_tag),
      },
      masterKey
    );
  } catch (error) {
    if (error instanceof SavedKeyElsewhereError) throw error;
    return null;
  } finally {
    masterKey?.fill(0);
  }
}

/**
 * Resolves a provider's API key: mounted server-side secret file first, then AES-256-GCM
 * encrypted `model_provider_secrets` row. Never echoes key material or throws crypto details.
 * Throws SavedKeyElsewhereError for a gateway key that was saved for another address.
 */
export async function resolveModelProviderSecret(
  db: Db,
  provider: ModelProviderName,
  options: ResolveProviderSecretOptions = {}
): Promise<string | null> {
  const env = options.env ?? process.env;
  const fromFile = await readProviderKeyFile(provider, env, options.keyFilePath);
  if (fromFile !== null) return fromFile;
  const stored = await openStoredProviderKey(db, provider, options.encryptionKeyFilePath ?? env, {
    env,
  });
  if (stored !== null) return stored;
  if (
    provider === 'llamacpp' &&
    options.keyFilePath === undefined &&
    (env.PANOPTES_LLAMACPP_KEY_FILE === undefined || env.PANOPTES_LLAMACPP_KEY_FILE.trim() === '')
  ) {
    const rawEnvKey = env.PANOPTES_LLAMACPP_API_KEY?.trim();
    if (rawEnvKey && isValidProviderKey('llamacpp', rawEnvKey)) return rawEnvKey;
  }
  return null;
}

export type LoadModelProviderOptions = Pick<
  CreateModelProviderOptions,
  'fetch' | 'ollamaPolicy' | 'llamaCppPolicy' | 'liteLlmPolicy' | 'resolveHost' | 'exchangeIdentity'
>;

export interface LoadedModelProvider {
  readonly name: ModelProviderName;
  readonly provider: ModelProvider;
  readonly zdrEnforced: boolean;
  readonly endpointUrl: string | null;
  readonly defaultModel: string | null;
  /** The saved key and address this adapter was built from, to tell a later save from it. */
  readonly saved: CheckedKey;
  /** Lists a gateway's models with the key its calls use. Only a gateway has it. */
  readonly discover?: (signal?: AbortSignal) => Promise<LiteLlmDiscovery>;
}

/** Builds one provider's adapter from its stored settings and the environment. */
export async function loadModelProvider(
  db: Db,
  name: ModelProviderName,
  env: Environment = process.env,
  options: LoadModelProviderOptions = {}
): Promise<LoadedModelProvider> {
  // Read first: a save that lands before the next read then makes a check of this adapter void.
  const saved = await savedKeyOf(db, name);
  const [meta] = await db<
    {
      endpoint_url: string | null;
      default_model: string | null;
      metadata: Record<string, unknown>;
    }[]
  >`
    select endpoint_url, default_model, metadata
    from model_provider_secrets
    where provider = ${name}`;
  const endpointUrl = meta?.endpoint_url ?? null;
  const defaultModel = meta?.default_model ?? null;
  const { liteLlmPolicy, ollamaPolicy, llamaCppPolicy, ...transport } = options;
  const gateway: GatewayTarget =
    name === 'litellm'
      ? { endpointUrl: resolveLiteLlmEndpoint(endpointUrl, env, liteLlmPolicy), env }
      : {};
  const shared = {
    env,
    ...transport,
    ...(endpointUrl !== null ? { endpointUrl } : {}),
    ...(defaultModel !== null ? { defaultModel } : {}),
    resolveKey: () =>
      name === 'litellm'
        ? openStoredProviderKey(db, name, env, gateway)
        : resolveModelProviderSecret(db, name, { env }),
  };
  const liteLlmMetadata = name === 'litellm' ? parseStoredLiteLlmMetadata(meta?.metadata) : null;
  const provider = createModelProvider(name, {
    ...shared,
    ...(ollamaPolicy ? { ollamaPolicy } : {}),
    ...(llamaCppPolicy ? { llamaCppPolicy } : {}),
    ...(liteLlmPolicy ? { liteLlmPolicy } : {}),
    ...(liteLlmMetadata ? { liteLlmMetadata } : {}),
  });
  return {
    name,
    provider,
    zdrEnforced: await isProviderZdrEnforced(db, name, { endpointUrl: provider.endpointUrl, env }),
    endpointUrl,
    defaultModel,
    saved,
    ...(name === 'litellm'
      ? {
          discover: (signal?: AbortSignal) =>
            discoverLiteLlmModels({
              ...shared,
              ...(liteLlmPolicy ? { policy: liteLlmPolicy } : {}),
              ...(signal ? { signal } : {}),
            }),
        }
      : {}),
  };
}

/**
 * Loads the active LLM provider configured in `model_settings.active_provider` and returns
 * its ready-to-use `ModelProvider` adapter plus ZDR & endpoint metadata.
 */
export async function loadActiveModelProvider(
  db: Db,
  env: Environment = process.env,
  options: LoadModelProviderOptions = {}
): Promise<LoadedModelProvider> {
  const [settingsRaw] = await db`select * from model_settings`;
  return loadModelProvider(db, modelSettingsFromRow(settingsRaw).active_provider, env, options);
}

function windows(now: Date): { day: Date; month: Date } {
  const year = now.getUTCFullYear();
  const month = now.getUTCMonth();
  return {
    day: new Date(Date.UTC(year, month, now.getUTCDate())),
    month: new Date(Date.UTC(year, month, 1)),
  };
}

function refusalError(refusal: ModelRefusal): ModelCallError {
  return refusal.kind === 'provider_error'
    ? refusal.class
    : refusal.kind === 'disabled'
      ? 'invalid_setting'
      : refusal.kind;
}

/** A workflow-specific reservation made in the same transaction as the shared-ledger reservation. */
export interface MultiModelCallInput<T> extends ModelCallInput<T> {
  /** Throw to abort before send; the transaction rolls back every reservation write. */
  readonly reserve?: (tx: TransactionSql, call: PreparedModelCall<T>) => Promise<void>;
  /** Persist only billing metadata before settlement, so a workflow can retry a failed write. */
  readonly persistSettlement?: (settlement: MultiModelSettlement) => Promise<void>;
}

export interface MultiModelSettlement {
  readonly callId: string;
  readonly state: 'settled' | 'released' | 'failed';
  readonly usage: ModelUsage | null;
  readonly error: ModelCallError | null;
  readonly finishedAt: string;
}

/** Idempotent replay of billing metadata; this never calls a model provider. */
export async function recordMultiModelSettlement(
  db: Db,
  settlement: MultiModelSettlement
): Promise<unknown> {
  const finished = new Date(settlement.finishedAt);
  if (settlement.state === 'settled')
    return settleModelCall(db, settlement.callId, settlement.usage, finished, settlement.error);
  if (settlement.error === null) throw new Error('A refused model call requires an error class.');
  const closed = await (settlement.state === 'released'
    ? releaseModelCall(db, settlement.callId, settlement.error, finished)
    : failModelCall(db, settlement.callId, settlement.error, finished));
  if (closed) return true;
  // The global reaper may have conservatively charged an older pending reservation at its
  // bound. A durable unsent/no-charge answer can then replace that abandoned bound with zero.
  return settleModelCall(
    db,
    settlement.callId,
    {
      modelUsed: null,
      tokensIn: null,
      tokensOut: null,
      tokensCached: null,
      costMicros: 0,
      providerRequestId: null,
    },
    finished,
    settlement.error
  );
}

/**
 * Transactional spend-ledger execution wrapper supporting all 7 LLM providers and recording
 * the exact `model_calls.provider` column under the same advisory spend lock, profile holds,
 * daily/monthly caps, and anomaly enforcement as `runModelCallTracked`.
 */
export async function runMultiModelCallTracked<T>(
  input: MultiModelCallInput<T>
): Promise<TrackedModelOutcome<T>> {
  const { db, provider, request, actor } = input;
  const unsent = (
    refusal: ModelRefusal,
    callId: string | null = null,
    boundMicros: number | null = null
  ): TrackedModelOutcome<T> => ({
    outcome: { ok: false, refusal, charge: { sent: false } },
    callId,
    reserved: false,
    boundMicros,
  });

  const [rawSettings] = await db`select * from model_settings`;
  const settingsRow = modelSettingsFromRow(rawSettings);
  if (!settingsRow.enabled) return unsent({ kind: 'disabled', reason: 'switched_off' });
  if (!(await isProviderZdrEnforced(db, provider.name, provider))) {
    return unsent({ kind: 'disabled', reason: 'zdr_not_enforced' });
  }
  const profiles = effectiveModelProfiles(modelProfileOverridesSchema.parse(settingsRow.profiles));
  const profile = profiles[request.profile];

  const prepared = provider.prepare(request, profile);
  const started = input.now();
  const actorCols = {
    actor_kind: actor.kind,
    actor_id: actor.kind === 'system' ? null : actor.id,
  };

  if (!prepared.ok) {
    let callId: string | null = null;
    if (prepared.refusal.kind === 'per_call_cap') {
      const [created] = await db<{ id: string }[]>`
        insert into model_calls ${db({
          provider: provider.name,
          profile: request.profile,
          purpose: request.purpose,
          router: profile.router,
          requested_models: [...profile.models],
          reserved_micros: Math.min(prepared.refusal.boundMicros, MODEL_MICROS_MAX),
          reserved_at: started,
          state: 'refused',
          error_class: 'per_call_cap',
          finished_at: started,
          ...actorCols,
        })} returning id`;
      callId = created?.id ?? null;
    }
    return unsent(
      prepared.refusal,
      callId,
      prepared.refusal.kind === 'per_call_cap' ? prepared.refusal.boundMicros : null
    );
  }

  const { call } = prepared;
  if (!IDENTIFIER_PATTERN.test(call.purpose) || call.requestedModels.length < 1) {
    throw new RangeError('Invalid model call reservation parameters');
  }

  const reservation = await db.begin(
    'isolation level read committed',
    async (
      tx
    ): Promise<
      { ok: true; id: string } | { ok: false; refusal: ModelRefusal; id: string | null }
    > => {
      await tx`select pg_advisory_xact_lock(hashtextextended('model_calls.spend', 0))`;
      const [lockedRaw] = await tx`select * from model_settings`;
      const locked = modelSettingsFromRow(lockedRaw);
      if (!locked.enabled) {
        return { ok: false, refusal: { kind: 'disabled', reason: 'switched_off' }, id: null };
      }
      const currentProfile = effectiveModelProfiles(
        modelProfileOverridesSchema.parse(locked.profiles)
      )[request.profile];
      if (JSON.stringify(currentProfile) !== JSON.stringify(profile)) {
        // A settings save can change models, routing or the per-call cap while the prepared
        // request waits for the spend lock. Let the next job prepare under that current policy.
        return {
          ok: false,
          refusal: {
            kind: 'provider_error',
            class: 'invalid_setting',
            status: null,
            retryAfterMs: null,
          },
          id: null,
        };
      }
      if (!(await isProviderZdrEnforced(tx, provider.name, provider))) {
        return { ok: false, refusal: { kind: 'disabled', reason: 'zdr_not_enforced' }, id: null };
      }
      const releases = modelHoldReleasesSchema.parse(locked.hold_releases);
      const heldRows = await tx<{ profile: ModelProfile }[]>`
        with rel as (
          select key as profile, value::timestamptz as released_at
          from jsonb_each_text(${tx.json(releases)}::jsonb)
        )
        select c.profile
        from model_calls c
        left join rel on rel.profile = c.profile
        where c.state = 'settled'
          and c.error_class in ('cost_over_bound', 'unexpected_model')
        group by c.profile, rel.released_at
        having rel.released_at is null or max(c.finished_at) > rel.released_at`;
      if (heldRows.some((r) => r.profile === call.profile)) {
        return { ok: false, refusal: { kind: 'disabled', reason: 'profile_held' }, id: null };
      }

      const recordRefusal = async (
        windowName: 'day' | 'month' | 'provider'
      ): Promise<{ ok: false; refusal: ModelRefusal; id: string | null }> => {
        const [refused] = await tx<{ id: string }[]>`
          insert into model_calls ${tx({
            provider: provider.name,
            profile: call.profile,
            purpose: call.purpose,
            router: call.router,
            requested_models: [...call.requestedModels],
            reserved_micros: Math.min(call.boundMicros, MODEL_MICROS_MAX),
            reserved_at: started,
            state: 'refused',
            error_class: 'budget_exceeded',
            finished_at: started,
            ...actorCols,
          })} returning id`;
        return {
          ok: false,
          refusal: { kind: 'budget_exceeded', window: windowName },
          id: refused?.id ?? null,
        };
      };

      const isFreeLocal =
        (provider.name === 'ollama' || provider.name === 'llamacpp') && call.boundMicros === 0;
      if (!isFreeLocal) {
        if (overProviderCap(locked)) return recordRefusal('provider');

        const since = windows(started);
        const [spent] = await tx<{ day: string; month: string }[]>`
          select coalesce(sum(coalesce(cost_micros, reserved_micros))
              filter (where reserved_at >= ${since.day}), 0)::bigint as day,
            coalesce(sum(coalesce(cost_micros, reserved_micros)), 0)::bigint as month
          from model_calls
          where state in ('reserved', 'settled') and reserved_at >= ${since.month}`;
        if (Number(spent?.month ?? 0) + call.boundMicros > locked.monthly_cap_micros) {
          return recordRefusal('month');
        }
        if (Number(spent?.day ?? 0) + call.boundMicros > locked.daily_cap_micros) {
          return recordRefusal('day');
        }
      }

      if (input.reserve) await input.reserve(tx, call);

      const [created] = await tx<{ id: string }[]>`
        insert into model_calls ${tx({
          provider: provider.name,
          profile: call.profile,
          purpose: call.purpose,
          router: call.router,
          requested_models: [...call.requestedModels],
          reserved_micros: Math.min(call.boundMicros, MODEL_MICROS_MAX),
          reserved_at: started,
          state: 'reserved',
          ...actorCols,
        })} returning id`;
      if (!created) throw new PanoptesError('internal', 'internal error');
      return { ok: true, id: created.id };
    }
  );

  if (!reservation.ok) return unsent(reservation.refusal, reservation.id, call.boundMicros);

  let outcome: ModelOutcome<T>;
  try {
    outcome = await call.send(input.signal);
  } catch {
    outcome = {
      ok: false,
      refusal: { kind: 'provider_error', class: 'malformed', status: null, retryAfterMs: null },
      charge: { sent: true, charge: 'unknown' },
    };
  }

  const finished = input.now();
  const usage = outcome.ok
    ? outcome.result
    : outcome.charge.sent && outcome.charge.charge === 'reported'
      ? outcome.charge.usage
      : null;
  const listed = (model: string) => servedModelMatchesRequested(call.requestedModels, model);
  const served = usage?.modelUsed ?? null;
  const anomaly: ModelCallError | null =
    usage !== null && usage.costMicros !== null && usage.costMicros > call.boundMicros
      ? 'cost_over_bound'
      : (served === null ? outcome.ok : !listed(served))
        ? 'unexpected_model'
        : null;

  const settlement: MultiModelSettlement = {
    callId: reservation.id,
    state:
      outcome.ok || (outcome.charge.sent && outcome.charge.charge !== 'none')
        ? 'settled'
        : outcome.charge.sent
          ? 'failed'
          : 'released',
    // Do not copy the result object: it also contains untrusted draft output.
    usage:
      usage === null
        ? null
        : {
            modelUsed: usage.modelUsed,
            tokensIn: usage.tokensIn,
            tokensOut: usage.tokensOut,
            tokensCached: usage.tokensCached,
            costMicros: usage.costMicros,
            providerRequestId: usage.providerRequestId,
          },
    error: outcome.ok ? anomaly : (anomaly ?? refusalError(outcome.refusal)),
    finishedAt: finished.toISOString(),
  };
  if (input.persistSettlement) await input.persistSettlement(settlement);
  const record = () => recordMultiModelSettlement(db, settlement);
  await record().catch(() => record().catch(() => undefined));

  return { outcome, callId: reservation.id, reserved: true, boundMicros: call.boundMicros };
}

const gatewayEnvironmentSchema = z.object({
  endpoint_url: untrustedTextSchema.nullable(),
  /** Why the address in the environment is not used. The value itself may hold a credential. */
  endpoint_problem: z.enum(GATEWAY_ADDRESS_PROBLEMS).nullable(),
  default_model: z.string().nullable(),
  /** PANOPTES_LITELLM_MODEL is set and is not a model name, so calls that need it are refused. */
  default_model_invalid: z.boolean(),
  wire_protocol: z.enum(LITELLM_WIRE_PROTOCOLS).nullable(),
  reasoning_effort: z.enum(LITELLM_REASONING_EFFORTS).nullable(),
  allowed_hosts: z.array(z.string()),
  allow_private_network: z.boolean(),
  allow_insecure_private_http: z.boolean(),
  allow_remote_https: z.boolean(),
  broker: z.enum(['off', 'ready', 'invalid']),
});

/** The gateway settings this process was started with, so a reader can tell them from saved ones. */
function gatewayEnvironment(env: Environment): z.output<typeof gatewayEnvironmentSchema> {
  const policy = liteLlmEndpointPolicyFromEnv(env);
  const endpoint = resolveLiteLlmEndpoint(null, env);
  const setting = (name: string) => env[name]?.trim().toLowerCase();
  const namedModel = env.PANOPTES_LITELLM_MODEL?.trim() ?? '';
  const defaultModel = normalizeGatewayModelId(namedModel);
  const wire = setting('PANOPTES_LITELLM_WIRE_PROTOCOL');
  const effort = setting('PANOPTES_LITELLM_REASONING_EFFORT');
  return {
    endpoint_url: endpoint === null ? null : untrusted(endpoint),
    endpoint_problem: liteLlmEnvironmentAddressProblem(env),
    default_model: defaultModel,
    default_model_invalid: namedModel !== '' && defaultModel === null,
    wire_protocol: LITELLM_WIRE_PROTOCOLS.find((value) => value === wire) ?? null,
    reasoning_effort: LITELLM_REASONING_EFFORTS.find((value) => value === effort) ?? null,
    allowed_hosts: [...(policy.allowedHosts ?? [])],
    allow_private_network: policy.allowPrivateHost === true,
    allow_insecure_private_http: policy.allowInsecurePrivateHttp === true,
    allow_remote_https: policy.allowRemoteHttps === true,
    broker: liteLlmBrokerState(env),
  };
}

const providerSummarySchema = z.object({
  provider: z.enum(MODEL_PROVIDERS),
  display_name: z.string(),
  active: z.boolean(),
  requires_api_key: z.boolean(),
  key_present: z.boolean(),
  key_source: z.enum(MODEL_KEY_SOURCES),
  key_masked: z.string().nullable(),
  key_updated_at: z.date().nullable(),
  endpoint_url: untrustedTextSchema.nullable(),
  zdr_enforced: z.boolean(),
  /** The gateway address the stored key and attestation were saved for. Neither goes elsewhere. */
  bound_endpoint_url: untrustedTextSchema.nullable(),
  default_model: z.string().nullable(),
  /** A stored override can equal the environment's current default. */
  default_model_stored: z.boolean(),
  metadata: liteLlmProviderMetadataSchema.nullable(),
  environment: gatewayEnvironmentSchema.nullable(),
  /** The gateway's key is not in the vault, so only the worker can say whether it works. */
  external_key: z.boolean(),
  last_check: z.string().nullable(),
  last_checked_at: z.string().nullable(),
  last_check_detail: z.enum(MODEL_KEY_DETAILS).nullable(),
  check_requested_at: z.string().nullable(),
});

export const modelsProvidersList = defineCapability({
  name: 'models.providers_list',
  title: 'List configured LLM providers',
  description:
    'Returns the active LLM provider and safe masked credential metadata, ZDR posture, ' +
    'endpoint configuration, and last health check for all seven supported providers. ' +
    'Plaintext API keys are never returned.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({}),
  output: z.object({
    as_of: z.date(),
    revision: z.int(),
    enabled: z.boolean(),
    active_provider: z.enum(MODEL_PROVIDERS),
    ui_key_available: z.boolean(),
    providers: z.array(providerSummarySchema),
  }),
  async handler(ctx) {
    const env = ctx.env ?? process.env;
    const [[rawSettings], secretRows, uiKeyAvailable, fileChecks] = await Promise.all([
      ctx.db`select * from model_settings`,
      ctx.db<
        {
          provider: ModelProviderName;
          key_masked: string;
          updated_at: Date;
          endpoint_url: string | null;
          zdr_enforced: boolean;
          default_model: string | null;
          metadata: Record<string, unknown>;
          bound_endpoint_url: string | null;
        }[]
      >`
        select provider, key_masked, updated_at, endpoint_url, zdr_enforced, default_model, metadata,
               bound_endpoint_url
        from model_provider_secrets`,
      hasModelKeyEncryptionKey(env),
      Promise.all(
        MODEL_PROVIDERS.map(async (p) => [p, (await readProviderKeyFile(p, env)) !== null] as const)
      ),
    ]);
    const settings = modelSettingsFromRow(rawSettings);
    const byProvider = new Map(secretRows.map((row) => [row.provider, row] as const));
    const fileMap = new Map(fileChecks);
    const gatewayAttested = await isProviderZdrEnforced(ctx.db, 'litellm', { env });

    const providers = MODEL_PROVIDERS.map((name) => {
      const meta = MODEL_PROVIDER_METADATA[name];
      const stored = byProvider.get(name);
      const filePresent = fileMap.get(name) === true;
      const endpointValid = supportsCustomEndpointProvider(name)
        ? validateCustomProviderEndpoint(name, stored?.endpoint_url, env) !== null
        : false;
      const hasStoredKey = holdsVaultKey(name, stored ?? null);
      const status = providerStatusOf(settings, name);
      const isGateway = name === 'litellm';
      const keySource: ModelKeySource = isGateway
        ? gatewayKeySource(
            {
              address: resolveLiteLlmEndpoint(stored?.endpoint_url, env),
              fileKey: filePresent,
              savedKey: hasStoredKey && stored !== undefined && gatewayRowInForce(stored, { env }),
              settings,
            },
            env
          )
        : filePresent
          ? 'secret_file'
          : hasStoredKey
            ? 'ui_encrypted'
            : 'none';
      const keyPresent = isGateway
        ? keySource !== 'none'
        : filePresent ||
          hasStoredKey ||
          (isLocalEndpointProvider(name) && endpointValid) ||
          (name === settings.active_provider && settings.key_present);
      const environment = isGateway ? gatewayEnvironment(env) : null;
      const boundEndpointUrl = isGateway
        ? (stored?.bound_endpoint_url ?? stored?.endpoint_url ?? null)
        : null;

      return {
        provider: name,
        display_name: meta.displayName,
        active: name === settings.active_provider,
        requires_api_key: meta.requiresApiKey,
        key_present: keyPresent,
        key_source: keySource,
        key_masked: hasStoredKey ? (stored?.key_masked ?? null) : null,
        key_updated_at: hasStoredKey ? (stored?.updated_at ?? null) : null,
        endpoint_url: stored?.endpoint_url ? untrusted(stored.endpoint_url) : null,
        zdr_enforced: isGateway
          ? gatewayAttested
          : (stored?.zdr_enforced ?? defaultProviderZdrEnforced(name)),
        bound_endpoint_url: boundEndpointUrl === null ? null : untrusted(boundEndpointUrl),
        // A gateway without one is sent the first model of each profile.
        default_model:
          stored?.default_model ?? (environment ? environment.default_model : meta.defaultModel),
        default_model_stored: stored?.default_model != null,
        metadata: isGateway ? parseStoredLiteLlmMetadata(stored?.metadata) : null,
        environment,
        external_key: isGateway && !hasStoredKey && !filePresent,
        last_check: status.check,
        last_checked_at: status.checked_at,
        last_check_detail: status.detail,
        check_requested_at: status.requested_at,
      };
    });

    return {
      as_of: ctx.now(),
      revision: settings.revision,
      enabled: settings.enabled,
      active_provider: settings.active_provider,
      ui_key_available: uiKeyAvailable,
      providers,
    };
  },
});

export const modelsProviderSelect = defineCapability({
  name: 'models.provider_select',
  title: 'Select active LLM provider',
  description:
    'Switches the installation active LLM provider among OpenRouter, Anthropic, OpenAI, ' +
    'Google Gemini, local Ollama, local llama.cpp, and LiteLLM AI gateway using optimistic ' +
    'revision checking. Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    revision: z.int().min(1).max(2_147_483_647),
    provider: z.enum(MODEL_PROVIDERS),
  }),
  output: z.object({
    revision: z.int(),
    active_provider: z.enum(MODEL_PROVIDERS),
    key_present: z.boolean(),
    changed_at: z.date(),
  }),
  async handler(ctx, input) {
    const actorId = await assertActiveAdmin(ctx.db, ctx.actor);
    const env = ctx.env ?? process.env;
    const [raw] = await ctx.db`select * from model_settings for update`;
    const current = modelSettingsFromRow(raw);
    if (current.revision !== input.revision) {
      throw new PanoptesError('conflict', 'the model settings changed; read them again');
    }
    const [stored] = await ctx.db<
      {
        provider: string;
        endpoint_url: string | null;
        bound_endpoint_url: string | null;
        key_masked: string;
      }[]
    >`
      select provider, endpoint_url, bound_endpoint_url, key_masked
      from model_provider_secrets where provider = ${input.provider}`;
    const filePresent = (await readProviderKeyFile(input.provider, env)) !== null;
    const hasStoredKey = holdsVaultKey(input.provider, stored ?? null);
    const localReady =
      isLocalEndpointProvider(input.provider) &&
      validateCustomProviderEndpoint(input.provider, stored?.endpoint_url, env) !== null;
    const keyPresent =
      input.provider === 'litellm'
        ? gatewayKeySource(
            {
              address: resolveLiteLlmEndpoint(stored?.endpoint_url, env),
              fileKey: filePresent,
              savedKey: hasStoredKey && stored !== undefined && gatewayRowInForce(stored, { env }),
              settings: current,
            },
            env
          ) !== 'none'
        : filePresent || hasStoredKey || localReady;
    const now = ctx.now();

    const [updated] = await ctx.db`
      update model_settings
      set revision = revision + 1,
          active_provider = ${input.provider},
          key_present = ${keyPresent},
          file_key_present = ${filePresent},
          key_seen_at = ${now},
          key_check = null,
          key_checked_at = null,
          key_limit_micros = null,
          key_limit_reset = null,
          key_usage_month_micros = null,
          key_usage_day_micros = null,
          changed_by = ${actorId},
          changed_at = ${now}
      returning *`;
    const next = modelSettingsFromRow(updated);
    return {
      revision: next.revision,
      active_provider: next.active_provider,
      key_present: next.key_present,
      changed_at: now,
    };
  },
});

export const modelsProviderKeySet = defineCapability({
  name: 'models.provider_key_set',
  title: 'Save encrypted LLM provider credential',
  description:
    'Validates and encrypts an API key for any supported LLM provider with AES-256-GCM under ' +
    'the server-side host master key file and stores optional ZDR attestation, default model, ' +
    'gateway metadata, and local/gateway endpoint configuration. A field left out keeps its ' +
    'stored value, and null removes it. A gateway needs no key here when one is mounted or ' +
    'brokered for the worker. A gateway key or attestation names its address in endpoint_url or ' +
    'expected_endpoint_url, and the request fails with a conflict when calls go elsewhere. ' +
    'Changing the gateway address needs the attestation, and any stored key, in the same ' +
    'request. Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    provider: z.enum(MODEL_PROVIDERS),
    api_key: storedTextSchema(8, 512).optional(),
    endpoint_url: storedTextSchema(8, 500).nullable().optional(),
    /** The gateway address the caller saw, which the key and attestation in this request are for. */
    expected_endpoint_url: storedTextSchema(8, 500).optional(),
    zdr_enforced: z.boolean().optional(),
    default_model: storedTextSchema(1, 190).nullable().optional(),
    metadata: liteLlmProviderMetadataPatchSchema.optional(),
  }),
  output: z.object({
    provider: z.enum(MODEL_PROVIDERS),
    key_source: z.enum(MODEL_KEY_SOURCES),
    key_present: z.boolean(),
    key_masked: z.string(),
    key_fingerprint: z.string(),
    endpoint_url: untrustedTextSchema.nullable(),
    zdr_enforced: z.boolean(),
    default_model: z.string().nullable(),
    metadata: liteLlmProviderMetadataSchema.nullable(),
    updated_at: z.date(),
  }),
  async handler(ctx, input) {
    const actorId = await assertActiveAdmin(ctx.db, ctx.actor);
    const env = ctx.env ?? process.env;
    const isGateway = input.provider === 'litellm';
    // Every writer of a provider row takes this lock first, so the row read here is current.
    const [rawSettings] = await ctx.db`select * from model_settings for update`;
    const current = modelSettingsFromRow(rawSettings);
    const [existingRow] = await ctx.db`
      select * from model_provider_secrets where provider = ${input.provider}`;
    const existing = existingRow ? modelProviderSecretFromRow(existingRow) : null;
    const filePresent = (await readProviderKeyFile(input.provider, env)) !== null;

    if (!isGateway && (input.metadata !== undefined || input.expected_endpoint_url !== undefined)) {
      throw new PanoptesError(
        'invalid_input',
        'gateway metadata and an expected address are only supported for the LiteLLM provider'
      );
    }

    let endpointUrl = existing?.endpoint_url ?? null;
    if (input.endpoint_url === null) {
      endpointUrl = null;
    } else if (input.endpoint_url !== undefined) {
      if (!supportsCustomEndpointProvider(input.provider)) {
        throw new PanoptesError(
          'invalid_input',
          'custom endpoint URLs are only supported for Ollama, llama.cpp, and LiteLLM providers'
        );
      }
      endpointUrl = validateCustomProviderEndpoint(input.provider, input.endpoint_url, env);
      if (endpointUrl === null) {
        throw new PanoptesError(
          'invalid_input',
          'endpoint URL refused by outbound network safety policy'
        );
      }
    }

    let defaultModel = existing?.default_model ?? null;
    if (input.default_model === null) {
      defaultModel = null;
    } else if (input.default_model !== undefined) {
      defaultModel = isGateway
        ? normalizeGatewayModelId(input.default_model)
        : (modelIdSchema.safeParse(input.default_model).data ?? null);
      if (defaultModel === null) {
        throw new PanoptesError('invalid_input', 'the default model is not an exact model id');
      }
    }

    const storedKey = holdsVaultKey(input.provider, existing) ? existing : null;
    let boundEndpointUrl: string | null = null;
    let moved = false;
    if (isGateway) {
      boundEndpointUrl = resolveLiteLlmEndpoint(endpointUrl, env);
      if (boundEndpointUrl === null) {
        throw new PanoptesError(
          'invalid_input',
          'LiteLLM requires a validated gateway endpoint URL'
        );
      }
      const named = input.expected_endpoint_url ?? input.endpoint_url ?? null;
      if (named === null && (input.api_key !== undefined || input.zdr_enforced === true)) {
        throw new PanoptesError(
          'invalid_input',
          'a gateway key or retention attestation names its address in expected_endpoint_url'
        );
      }
      if (named !== null && resolveLiteLlmEndpoint(named, env) !== boundEndpointUrl) {
        throw new PanoptesError('conflict', 'the gateway address changed; read the settings again');
      }
      const boundBefore = existing?.bound_endpoint_url ?? existing?.endpoint_url ?? null;
      moved = existing !== null && boundBefore !== boundEndpointUrl;
      if (
        moved &&
        (input.zdr_enforced === undefined || (storedKey !== null && input.api_key === undefined))
      ) {
        throw new PanoptesError(
          'invalid_input',
          'changing the gateway address needs the retention attestation and any stored key again'
        );
      }
      if (
        input.api_key === undefined &&
        storedKey === null &&
        !externalKeyMayReach(boundEndpointUrl, env)
      ) {
        throw new PanoptesError(
          'invalid_input',
          'a mounted or brokered key goes only to a host in PANOPTES_LITELLM_ALLOWED_HOSTS'
        );
      }
    }

    const keepsStoredKey = isGateway && input.api_key === undefined;
    let keyColumns = LITELLM_EXTERNAL_KEY_COLUMNS;
    if (keepsStoredKey && storedKey !== null) {
      keyColumns = {
        keyVersion: SECRET_BOX_VERSION,
        iv: Buffer.from(storedKey.iv),
        ciphertext: Buffer.from(storedKey.ciphertext),
        authTag: Buffer.from(storedKey.auth_tag),
        keyMasked: storedKey.key_masked,
        keyFingerprint: storedKey.key_fingerprint,
      };
    } else if (!keepsStoredKey) {
      const plaintext =
        input.api_key ??
        (input.provider === 'ollama'
          ? OLLAMA_NO_AUTH_SENTINEL
          : input.provider === 'llamacpp'
            ? LLAMACPP_NO_AUTH_SENTINEL
            : undefined);
      if (
        plaintext === undefined ||
        !isValidProviderKey(input.provider, plaintext) ||
        (isGateway && plaintext === LITELLM_EXTERNAL_AUTH_SENTINEL)
      ) {
        throw new PanoptesError('invalid_input', 'provider API key does not match expected format');
      }
      const masterKey = await readModelKeyEncryptionKey(env);
      if (masterKey === null) {
        throw new PanoptesError('conflict', 'server-side model key encryption is not configured');
      }
      try {
        keyColumns = sealModelProviderSecret(input.provider, plaintext, masterKey);
      } finally {
        masterKey.fill(0);
      }
    }

    const now = ctx.now();
    const zdrEnforced =
      input.zdr_enforced ?? existing?.zdr_enforced ?? defaultProviderZdrEnforced(input.provider);
    const metadata = {
      ...(isGateway ? (parseStoredLiteLlmMetadata(existing?.metadata) ?? {}) : {}),
      ...input.metadata,
    };
    const storedMetadata = Object.fromEntries(
      Object.entries(metadata).filter(([, value]) => value !== null && value !== undefined)
    );

    await ctx.db`
      insert into model_provider_secrets
        (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint,
         endpoint_url, bound_endpoint_url, zdr_enforced, default_model, metadata, updated_at,
         updated_by)
      values
        (${input.provider}, ${keyColumns.keyVersion}, ${keyColumns.iv}, ${keyColumns.ciphertext},
         ${keyColumns.authTag}, ${keyColumns.keyMasked}, ${keyColumns.keyFingerprint},
         ${endpointUrl}, ${boundEndpointUrl}, ${zdrEnforced}, ${defaultModel},
         ${ctx.db.json(storedMetadata)}::jsonb, ${now}, ${actorId})
      on conflict (provider) do update set
        key_version = excluded.key_version,
        iv = excluded.iv,
        ciphertext = excluded.ciphertext,
        auth_tag = excluded.auth_tag,
        key_masked = excluded.key_masked,
        key_fingerprint = excluded.key_fingerprint,
        endpoint_url = excluded.endpoint_url,
        bound_endpoint_url = excluded.bound_endpoint_url,
        zdr_enforced = excluded.zdr_enforced,
        default_model = excluded.default_model,
        metadata = excluded.metadata,
        updated_at = excluded.updated_at,
        updated_by = excluded.updated_by`;
    if (isGateway && (moved || input.api_key !== undefined)) {
      await mergeProviderStatus(ctx.db, 'litellm', forgottenCheck);
    }

    const keySource: ModelKeySource = isGateway
      ? gatewayKeySource(
          {
            address: boundEndpointUrl,
            fileKey: filePresent,
            savedKey: input.api_key !== undefined || storedKey !== null,
            settings: current,
          },
          env
        )
      : filePresent
        ? 'secret_file'
        : 'ui_encrypted';
    const keyPresent = keySource !== 'none';
    if (current.active_provider === input.provider) {
      await ctx.db`
        update model_settings
        set key_present = ${keyPresent},
            file_key_present = ${current.file_key_present || filePresent},
            key_seen_at = ${now},
            key_check = null,
            key_checked_at = null,
            key_limit_micros = null,
            key_limit_reset = null,
            key_usage_month_micros = null,
            key_usage_day_micros = null`;
    }
    return {
      provider: input.provider,
      key_source: keySource,
      key_present: keyPresent,
      key_masked: keyColumns.keyMasked,
      key_fingerprint: keyColumns.keyFingerprint,
      endpoint_url: endpointUrl ? untrusted(endpointUrl) : null,
      zdr_enforced: zdrEnforced,
      default_model: defaultModel,
      metadata: isGateway ? parseStoredLiteLlmMetadata(storedMetadata) : null,
      updated_at: now,
    };
  },
});

export const modelsProviderKeyClear = defineCapability({
  name: 'models.provider_key_clear',
  title: 'Remove encrypted LLM provider credential',
  description:
    'Deletes the encrypted UI-managed credential for the named LLM provider from ' +
    'model_provider_secrets without modifying mounted host secret files. A gateway keeps its ' +
    'address, attestation, default model and metadata. Signed-in administrators only; never ' +
    'exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    provider: z.enum(MODEL_PROVIDERS),
  }),
  output: z.object({
    provider: z.enum(MODEL_PROVIDERS),
    cleared: z.boolean(),
    key_source: z.enum(MODEL_KEY_SOURCES),
    key_present: z.boolean(),
  }),
  async handler(ctx, input) {
    const actorId = await assertActiveAdmin(ctx.db, ctx.actor);
    const env = ctx.env ?? process.env;
    const [rawSettings] = await ctx.db`select * from model_settings for update`;
    const current = modelSettingsFromRow(rawSettings);
    const isGateway = input.provider === 'litellm';
    const external = LITELLM_EXTERNAL_KEY_COLUMNS;
    const removed = isGateway
      ? await ctx.db`
          update model_provider_secrets
          set key_version = ${external.keyVersion}, iv = ${external.iv},
              ciphertext = ${external.ciphertext}, auth_tag = ${external.authTag},
              key_masked = ${external.keyMasked}, key_fingerprint = ${external.keyFingerprint},
              updated_at = ${ctx.now()}, updated_by = ${actorId}
          where provider = 'litellm' and key_masked <> ${external.keyMasked}
          returning provider`
      : await ctx.db`
          delete from model_provider_secrets where provider = ${input.provider} returning provider`;
    if (isGateway) await mergeProviderStatus(ctx.db, 'litellm', forgottenCheck);
    const filePresent = (await readProviderKeyFile(input.provider, env)) !== null;
    let keySource: ModelKeySource = filePresent ? 'secret_file' : 'none';
    if (isGateway) {
      const [row] = await ctx.db<{ endpoint_url: string | null }[]>`
        select endpoint_url from model_provider_secrets where provider = 'litellm'`;
      const address = resolveLiteLlmEndpoint(row?.endpoint_url, env);
      keySource = gatewayKeySource(
        { address, fileKey: filePresent, savedKey: false, settings: current },
        env
      );
    }
    const remainingKeyPresent = keySource !== 'none';
    const now = ctx.now();

    if (current.active_provider === input.provider) {
      if (remainingKeyPresent) {
        await ctx.db`
          update model_settings
          set key_present = true,
              file_key_present = ${filePresent},
              key_seen_at = ${now},
              key_check = null,
              key_checked_at = null`;
      } else {
        await ctx.db`
          update model_settings
          set key_present = false,
              file_key_present = false,
              key_seen_at = ${now},
              key_check = null,
              key_checked_at = null,
              key_limit_micros = null,
              key_limit_reset = null,
              key_usage_month_micros = null,
              key_usage_day_micros = null`;
      }
    }

    return {
      provider: input.provider,
      cleared: removed.length > 0,
      key_source: keySource,
      key_present: remainingKeyPresent,
    };
  },
});

export const modelsProviderTest = defineCapability({
  name: 'models.provider_test',
  title: 'Verify LLM provider credential readiness',
  description:
    'Verifies that the selected LLM provider credential decrypts cleanly (or is mounted as a ' +
    'valid host file), validates local endpoint SSRF rules, records status metadata, and schedules ' +
    'an immediate worker health probe when active. For a gateway it always asks the worker for a ' +
    'check, which also lists the models. It answers not_tested when the gateway key is mounted ' +
    'or brokered for the worker, because this process can not read it, and names in detail a key ' +
    'that may not go to the gateway address. Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    provider: z.enum(MODEL_PROVIDERS),
  }),
  output: z.object({
    provider: z.enum(MODEL_PROVIDERS),
    ready: z.boolean(),
    key_source: z.enum(MODEL_KEY_SOURCES),
    zdr_enforced: z.boolean(),
    check: z.enum(['ok', 'key_missing', 'invalid_setting', 'decrypt_failed', 'not_tested']),
    detail: z.enum(MODEL_KEY_DETAILS).nullable(),
    checked_at: z.date(),
  }),
  async handler(ctx, input) {
    await assertActiveAdmin(ctx.db, ctx.actor);
    const env = ctx.env ?? process.env;
    const now = ctx.now();
    await ctx.db`select singleton from model_settings for update`;
    const [stored] = await ctx.db`
      select * from model_provider_secrets where provider = ${input.provider}`;
    const parsedStored = stored ? modelProviderSecretFromRow(stored) : null;

    const fileKey = await readProviderKeyFile(input.provider, env);
    let keySource: ModelKeySource = 'none';
    let check: 'ok' | 'key_missing' | 'invalid_setting' | 'decrypt_failed' | 'not_tested' =
      'key_missing';
    let detail: ModelKeyDetail | null = null;
    const zdrEnforced = await isProviderZdrEnforced(ctx.db, input.provider, { env });

    if (isLocalEndpointProvider(input.provider)) {
      const endpointOk =
        validateCustomProviderEndpoint(input.provider, parsedStored?.endpoint_url, env) !== null;
      if (!endpointOk) {
        check = 'invalid_setting';
      } else if (fileKey !== null) {
        keySource = 'secret_file';
        check = 'ok';
      } else if (parsedStored !== null) {
        const decrypted = await resolveModelProviderSecret(ctx.db, input.provider, { env });
        keySource = 'ui_encrypted';
        check = decrypted !== null ? 'ok' : 'decrypt_failed';
      } else {
        keySource = 'none';
        check = 'ok';
      }
    } else if (input.provider === 'litellm') {
      const address = resolveLiteLlmEndpoint(parsedStored?.endpoint_url, env);
      if (address === null) {
        check = 'invalid_setting';
      } else if (fileKey !== null) {
        keySource = 'secret_file';
        const allowed = externalKeyMayReach(address, env);
        check = allowed ? 'ok' : 'invalid_setting';
        detail = allowed ? null : 'address_not_allowed';
      } else if (parsedStored !== null && holdsVaultKey('litellm', parsedStored)) {
        if (!gatewayRowInForce(parsedStored, { env })) {
          detail = 'saved_key_elsewhere';
        } else {
          const decrypted = await resolveModelProviderSecret(ctx.db, input.provider, { env });
          keySource = 'ui_encrypted';
          check = decrypted !== null ? 'ok' : 'decrypt_failed';
        }
      } else {
        check = 'not_tested';
      }
    } else if (fileKey !== null) {
      keySource = 'secret_file';
      check = 'ok';
    } else if (parsedStored !== null) {
      const decrypted = await resolveModelProviderSecret(ctx.db, input.provider, { env });
      keySource = 'ui_encrypted';
      check = decrypted !== null ? 'ok' : 'decrypt_failed';
    }

    // The worker's own result stays: this check never contacts the gateway.
    await mergeProviderStatus(
      ctx.db,
      input.provider,
      input.provider === 'litellm'
        ? { requested_at: now.toISOString() }
        : { check, checked_at: now.toISOString(), key_source: keySource }
    );
    await ctx.db`
      update model_settings set key_checked_at = null where active_provider = ${input.provider}`;

    return {
      provider: input.provider,
      ready: check === 'ok',
      key_source: keySource,
      zdr_enforced: zdrEnforced,
      check,
      detail,
      checked_at: now,
    };
  },
});

const discoveredGatewayModelSchema = z.object({
  id: untrustedTextSchema,
  canonical_id: z.string(),
  mode: untrustedTextSchema.nullable(),
  provider: untrustedTextSchema.nullable(),
  max_input_tokens: z.int().nullable(),
  max_output_tokens: z.int().nullable(),
  input_cost_micros_per_million: z.int().nullable(),
  output_cost_micros_per_million: z.int().nullable(),
  supports_reasoning: z.boolean().nullable(),
});

const modelsProviderModelsListOutputSchema = z.object({
  provider: z.literal('litellm'),
  ok: z.boolean(),
  source: z.enum(['model_info', 'v1_models']).nullable(),
  error: z.string().nullable(),
  detail: z.enum(MODEL_KEY_DETAILS).nullable(),
  /** The worker may reach the gateway where this process can't. models.provider_test asks it. */
  ask_worker: z.boolean(),
  models: z.array(discoveredGatewayModelSchema),
  /** Whether the gateway lists more models than are returned here. */
  truncated: z.boolean(),
  /** Listed names that can't be requested, such as wildcard routes. */
  skipped: z.int().min(0),
  /** Which service read the list. The worker reads it when only the worker has the key. */
  checked_by: z.enum(['api', 'worker']),
  checked_at: z.date(),
});
export type ModelsProviderModelsListOutput = z.output<typeof modelsProviderModelsListOutputSchema>;

export const modelsProviderModelsList = defineCapability({
  name: 'models.provider_models_list',
  title: 'Discover models from LiteLLM gateway',
  description:
    'Queries the configured LiteLLM AI gateway over DNS-pinned SSRF-validated transport ' +
    '(/model/info with fallback to /v1/models) outside any database transaction and returns ' +
    'discovered model identifiers, context limits, and pricing metadata. When only the worker ' +
    'has the gateway key, or the gateway is out of reach from here, it returns the list the ' +
    'worker last read; models.provider_test asks for a new one. ask_worker is true when there is ' +
    'no such list yet and the worker may be able to read one. Signed-in administrators only; ' +
    'never exposed over MCP.',
  scope: 'admin',
  write: false,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    provider: z.literal('litellm').default('litellm'),
  }),
  output: modelsProviderModelsListOutputSchema,
  async handler(ctx) {
    const actorId = ctx.actor.kind === 'account' ? ctx.actor.id : null;
    const [account] = await ctx.db<{ active: boolean }[]>`
      select role = 'admin' and disabled_at is null as active
      from accounts
      where id = ${actorId}`;
    if (actorId === null || account?.active !== true) {
      throw new PanoptesError('forbidden', 'administrator access changed');
    }
    throw new PanoptesError(
      'conflict',
      'Gateway model discovery must run outside a database transaction.'
    );
  },
});

const LITELLM_DISCOVERY_COOLDOWN_MS = 3_000;
/** Failures of this process that say nothing about the worker's own access to the gateway. */
const WORKER_CAN_ANSWER = new Set(['key_missing', 'invalid_setting', 'unreachable', 'timeout']);
// Keep at most one current probe and one recent answer per installation. Rotating a key on the
// same URL may change the available models, even within the cooldown.
const discoveryInFlight = new WeakMap<
  Sql,
  { key: string; probe: Promise<ModelsProviderModelsListOutput> }
>();
const discoveryRecent = new WeakMap<
  Sql,
  { key: string; expiresAtMs: number; result: ModelsProviderModelsListOutput }
>();

export interface InvokeLiteLlmModelsDiscoveryOptions {
  readonly db: Sql;
  readonly actor: Actor;
  readonly now: () => Date;
  readonly signal?: AbortSignal;
  readonly env?: Environment;
  readonly timeoutMs?: number;
  readonly fetch?: typeof fetch;
  readonly resolveHost?: (hostname: string) => Promise<readonly string[]>;
  readonly policy?: LiteLlmEndpointPolicy;
}

/**
 * Executes `models.provider_models_list` with active-admin verification in a short read-only
 * transaction, releases the PostgreSQL connection before performing any outbound HTTP, and
 * coalesces concurrent discovery probes per endpoint.
 */
export async function invokeLiteLlmModelsDiscovery(
  options: InvokeLiteLlmModelsDiscoveryOptions,
  rawInput: unknown
): Promise<ModelsProviderModelsListOutput> {
  const { db, actor, now, signal } = options;
  const env = options.env ?? process.env;

  const auditDenied = async (err: PanoptesError): Promise<PanoptesError> => {
    const args = auditArgs(redact(rawInput));
    await writeAudit(db, {
      actor,
      capability: modelsProviderModelsList.name,
      args,
      outcome: err.code === 'forbidden' ? 'denied' : 'error',
      errorCode: err.code,
    }).catch(() => undefined);
    return err;
  };

  if (actor.kind !== 'account' || !permitsOperation(actor, modelsProviderModelsList)) {
    throw await auditDenied(new PanoptesError('forbidden', SCOPE_REFUSAL_MESSAGE));
  }

  let parsedInput: ReturnType<typeof modelsProviderModelsList.input.safeParse>;
  try {
    parsedInput = modelsProviderModelsList.input.safeParse(rawInput ?? {});
  } catch {
    throw await auditDenied(new PanoptesError('invalid_input', INPUT_REFUSAL_MESSAGE));
  }
  if (!parsedInput.success) {
    throw await auditDenied(
      new PanoptesError('invalid_input', INPUT_REFUSAL_MESSAGE, parsedInput.error.issues)
    );
  }

  const timeoutMs =
    options.timeoutMs !== undefined && Number.isFinite(options.timeoutMs) && options.timeoutMs > 0
      ? Math.min(Math.trunc(options.timeoutMs), INVOKE_TIMEOUT_MS)
      : INVOKE_TIMEOUT_MS;

  // Short read-only transaction: verify active admin and read endpoint/key, then release pool slot.
  const precheck = await db.begin('isolation level repeatable read read only', async (tx) => {
    await tx`select set_config('statement_timeout', ${String(timeoutMs)}, true)`;
    const [acct] = await tx<{ active: boolean }[]>`
      select role = 'admin' and disabled_at is null as active
      from accounts
      where id = ${actor.id}`;
    if (acct?.active !== true) {
      return { kind: 'forbidden' as const };
    }
    const { endpointUrl, fingerprint } = await savedKeyOf(tx, 'litellm');
    const [rawSettings] = await tx`select * from model_settings`;
    const [savedKey] = await Promise.allSettled([
      openStoredProviderKey(tx, 'litellm', env, {
        endpointUrl: resolveLiteLlmEndpoint(endpointUrl, env, options.policy),
        env,
      }),
    ]);
    return {
      kind: 'ok' as const,
      endpointUrl,
      fingerprint,
      savedKey,
      workerList: providerStatusOf(modelSettingsFromRow(rawSettings), 'litellm').discovery,
    };
  });

  if (precheck.kind === 'forbidden') {
    throw await auditDenied(new PanoptesError('forbidden', 'administrator access changed'));
  }

  const present = (
    list: Pick<
      Extract<LiteLlmDiscovery, { ok: true }>,
      'source' | 'models' | 'truncated' | 'skipped'
    >,
    checkedBy: 'api' | 'worker',
    checkedAt: Date
  ): ModelsProviderModelsListOutput =>
    modelsProviderModelsListOutputSchema.parse({
      provider: 'litellm',
      ok: true,
      source: list.source,
      error: null,
      detail: null,
      ask_worker: false,
      models: list.models.map((item) => ({
        ...item,
        id: untrusted(item.id),
        mode: item.mode !== null ? untrusted(item.mode) : null,
        provider: item.provider !== null ? untrusted(item.provider) : null,
      })),
      truncated: list.truncated,
      skipped: list.skipped,
      checked_by: checkedBy,
      checked_at: checkedAt,
    });

  const address = resolveLiteLlmEndpoint(precheck.endpointUrl, env, options.policy);
  const cacheKey = JSON.stringify([address, precheck.fingerprint, precheck.workerList?.checked_at]);

  // The probe is shared, so no caller's own disconnect may end it for the others.
  const runProbe = async (): Promise<ModelsProviderModelsListOutput> => {
    const result = await discoverLiteLlmModels({
      env,
      endpointUrl: precheck.endpointUrl,
      ...(options.policy ? { policy: options.policy } : {}),
      ...(options.fetch ? { fetch: options.fetch } : {}),
      ...(options.resolveHost ? { resolveHost: options.resolveHost } : {}),
      // The worker's identity is the only one a broker knows for this installation.
      exchangeIdentity: false,
      resolveKey: () =>
        precheck.savedKey.status === 'fulfilled'
          ? Promise.resolve(precheck.savedKey.value)
          : Promise.reject(precheck.savedKey.reason as Error),
    });
    if (result.ok) return present(result, 'api', now());
    // The worker has the same settings and saved key, so it can't make up for a missing address or
    // use a key that belongs elsewhere either.
    const workerCanAnswer =
      address !== null &&
      WORKER_CAN_ANSWER.has(result.error) &&
      result.detail !== 'saved_key_elsewhere';
    if (workerCanAnswer && precheck.workerList?.endpoint_url === address) {
      return present(precheck.workerList, 'worker', new Date(precheck.workerList.checked_at));
    }
    return {
      provider: 'litellm',
      ok: false,
      source: null,
      error: result.error,
      detail: result.detail ?? null,
      ask_worker: workerCanAnswer,
      models: [],
      truncated: false,
      skipped: 0,
      checked_by: 'api',
      checked_at: now(),
    };
  };

  const untilDisconnect = <T>(work: Promise<T>): Promise<T> => {
    if (signal === undefined) return work;
    return new Promise<T>((resolve, reject) => {
      const leave = () => reject(new PanoptesError('internal', 'the caller went away'));
      if (signal.aborted) leave();
      signal.addEventListener('abort', leave, { once: true });
      work.then(resolve, reject).finally(() => signal.removeEventListener('abort', leave));
    });
  };

  const bypassCache = options.fetch !== undefined || options.resolveHost !== undefined;
  const cached = bypassCache ? undefined : discoveryRecent.get(db);
  if (cached?.key === cacheKey && cached.expiresAtMs > now().getTime()) return cached.result;
  const pending = discoveryInFlight.get(db);
  if (pending?.key === cacheKey) return untilDisconnect(pending.probe);
  const probe = runProbe()
    .then((result) => {
      // A failure is not remembered: the next click comes after somebody fixed something.
      if (result.ok && !bypassCache && discoveryInFlight.get(db)?.probe === probe) {
        discoveryRecent.set(db, {
          key: cacheKey,
          expiresAtMs: now().getTime() + LITELLM_DISCOVERY_COOLDOWN_MS,
          result,
        });
      }
      return result;
    })
    .finally(() => {
      if (discoveryInFlight.get(db)?.probe === probe) discoveryInFlight.delete(db);
    });
  discoveryInFlight.set(db, { key: cacheKey, probe });
  return untilDisconnect(probe);
}

export const modelsMultiCapabilities = [
  modelsProvidersList,
  modelsProviderSelect,
  modelsProviderKeySet,
  modelsProviderKeyClear,
  modelsProviderTest,
] as const;

export const modelsGatewayCapabilities = [modelsProviderModelsList] as const;

// Preserve exact profile reference for Stage 2 health/inspection consumers.
export { MODEL_PROFILES };
