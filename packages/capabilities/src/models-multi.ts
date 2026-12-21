// Standalone multi-LLM provider management capabilities across all 6 supported providers
// (openrouter, anthropic, openai, gemini, ollama, llamacpp):
//   models.providers_list, models.provider_select, models.provider_key_set,
//   models.provider_key_clear, models.provider_test
//
// Also exports multi-provider secret resolution and spend-ledger execution recording the exact
// `model_calls.provider` column while preserving every transactional cap & hold invariant.
import {
  IDENTIFIER_PATTERN,
  MODEL_KEY_SOURCES,
  MODEL_MICROS_MAX,
  MODEL_PROFILES,
  MODEL_PROVIDERS,
  type ModelCallError,
  type ModelKeySource,
  type ModelOutcome,
  type ModelProfile,
  type ModelProvider,
  type ModelProviderName,
  type ModelRefusal,
  PanoptesError,
  effectiveModelProfiles,
  modelHoldReleasesSchema,
  modelIdSchema,
  modelProfileOverridesSchema,
  modelProviderSecretFromRow,
  modelSettingsFromRow,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import {
  LLAMACPP_NO_AUTH_SENTINEL,
  MODEL_PROVIDER_METADATA,
  OLLAMA_NO_AUTH_SENTINEL,
  type CreateModelProviderOptions,
  type Environment,
  createModelProvider,
  hasModelKeyEncryptionKey,
  isValidProviderKey,
  openModelProviderSecret,
  readModelKeyEncryptionKey,
  readProviderKeyFile,
  sealModelProviderSecret,
  servedModelMatchesRequested,
  validateLlamaCppEndpointUrl,
  validateOllamaEndpointUrl,
} from '@panoptes/models';
import { z } from 'zod';
import { type Actor, defineCapability, storedTextSchema } from './define.js';
import {
  type ModelCallInput,
  type TrackedModelOutcome,
  failModelCall,
  isProviderZdrEnforced,
  releaseModelCall,
  settleModelCall,
} from './models.js';

type Db = Sql | TransactionSql;

function isLocalEndpointProvider(provider: ModelProviderName): provider is 'ollama' | 'llamacpp' {
  return provider === 'ollama' || provider === 'llamacpp';
}

function validateLocalProviderEndpoint(
  provider: 'ollama' | 'llamacpp',
  endpointUrl: string | null | undefined,
  env: Environment
): string | null {
  if (provider === 'ollama') {
    return validateOllamaEndpointUrl(endpointUrl ?? env.PANOPTES_OLLAMA_BASE_URL, {
      allowPrivateHost: env.PANOPTES_OLLAMA_ALLOW_LAN === 'true',
      allowRemoteHttps: env.PANOPTES_OLLAMA_ALLOW_REMOTE_HTTPS === 'true',
    });
  }
  return validateLlamaCppEndpointUrl(endpointUrl ?? env.PANOPTES_LLAMACPP_BASE_URL, {
    allowPrivateHost:
      env.PANOPTES_LLAMACPP_ALLOW_PRIVATE_NETWORK === 'true' ||
      env.PANOPTES_LLAMACPP_ALLOW_LAN === 'true',
    allowRemoteHttps: env.PANOPTES_LLAMACPP_ALLOW_REMOTE_HTTPS === 'true',
  });
}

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
 * Resolves a provider's API key: mounted server-side secret file first, then AES-256-GCM
 * encrypted `model_provider_secrets` row. Never echoes key material or throws crypto details.
 */
export async function resolveModelProviderSecret(
  db: Db,
  provider: ModelProviderName,
  options: ResolveProviderSecretOptions = {}
): Promise<string | null> {
  const env = options.env ?? process.env;
  const fromFile = await readProviderKeyFile(provider, env, options.keyFilePath);
  if (fromFile !== null) return fromFile;

  const masterKey = await readModelKeyEncryptionKey(options.encryptionKeyFilePath ?? env);
  if (masterKey !== null) {
    try {
      const [row] = await db`
        select provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint,
               updated_at, updated_by, endpoint_url, zdr_enforced, default_model, metadata
        from model_provider_secrets
        where provider = ${provider}`;
      if (row) {
        const parsed = modelProviderSecretFromRow(row);
        try {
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
        } catch {
          return null;
        }
      }
    } finally {
      masterKey.fill(0);
    }
  }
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

/**
 * Loads the active LLM provider configured in `model_settings.active_provider` and returns
 * its ready-to-use `ModelProvider` adapter plus ZDR & endpoint metadata.
 */
export async function loadActiveModelProvider(
  db: Db,
  env: Environment = process.env,
  options: Pick<
    CreateModelProviderOptions,
    'fetch' | 'ollamaPolicy' | 'llamaCppPolicy' | 'resolveHost'
  > = {}
): Promise<{
  readonly name: ModelProviderName;
  readonly provider: ModelProvider;
  readonly zdrEnforced: boolean;
  readonly endpointUrl: string | null;
  readonly defaultModel: string | null;
}> {
  const [settingsRaw] = await db`select * from model_settings`;
  const settings = modelSettingsFromRow(settingsRaw);
  const name = settings.active_provider;
  const [meta] = await db<
    { endpoint_url: string | null; zdr_enforced: boolean; default_model: string | null }[]
  >`
    select endpoint_url, zdr_enforced, default_model
    from model_provider_secrets
    where provider = ${name}`;
  const endpointUrl = meta?.endpoint_url ?? null;
  const defaultModel = meta?.default_model ?? null;
  const zdrEnforced = meta?.zdr_enforced ?? true;

  const provider = createModelProvider(name, {
    env,
    ...(options.fetch ? { fetch: options.fetch } : {}),
    ...(options.ollamaPolicy ? { ollamaPolicy: options.ollamaPolicy } : {}),
    ...(options.llamaCppPolicy ? { llamaCppPolicy: options.llamaCppPolicy } : {}),
    ...(options.resolveHost ? { resolveHost: options.resolveHost } : {}),
    ...(endpointUrl !== null ? { endpointUrl } : {}),
    ...(defaultModel !== null ? { defaultModel } : {}),
    resolveKey: () => resolveModelProviderSecret(db, name, { env }),
  });

  return { name, provider, zdrEnforced, endpointUrl, defaultModel };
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

/**
 * Transactional spend-ledger execution wrapper supporting all 6 LLM providers and recording
 * the exact `model_calls.provider` column under the same advisory spend lock, profile holds,
 * daily/monthly caps, and anomaly enforcement as `runModelCallTracked`.
 */
export async function runMultiModelCallTracked<T>(
  input: ModelCallInput<T>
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
  if (!(await isProviderZdrEnforced(db, provider.name))) {
    return unsent({ kind: 'disabled', reason: 'switched_off' });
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
      if (!(await isProviderZdrEnforced(tx, provider.name))) {
        return { ok: false, refusal: { kind: 'disabled', reason: 'switched_off' }, id: null };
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
        const providerOver =
          (locked.key_usage_month_micros !== null &&
            locked.key_usage_month_micros >= locked.monthly_cap_micros) ||
          (locked.key_usage_day_micros !== null &&
            locked.key_usage_day_micros >= locked.daily_cap_micros);
        if (providerOver) return recordRefusal('provider');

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

  const record = async (): Promise<unknown> => {
    if (outcome.ok) return settleModelCall(db, reservation.id, usage, finished, anomaly);
    const error = refusalError(outcome.refusal);
    if (!outcome.charge.sent) return releaseModelCall(db, reservation.id, error, finished);
    if (outcome.charge.charge === 'none') return failModelCall(db, reservation.id, error, finished);
    return settleModelCall(db, reservation.id, usage, finished, anomaly ?? error);
  };
  await record().catch(() => record().catch(() => undefined));

  return { outcome, callId: reservation.id, reserved: true, boundMicros: call.boundMicros };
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
  default_model: z.string().nullable(),
  last_check: z.string().nullable(),
  last_checked_at: z.string().nullable(),
});

export const modelsProvidersList = defineCapability({
  name: 'models.providers_list',
  title: 'List configured LLM providers',
  description:
    'Returns the active LLM provider and safe masked credential metadata, ZDR posture, ' +
    'endpoint configuration, and last health check for all six supported providers. ' +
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
        }[]
      >`
        select provider, key_masked, updated_at, endpoint_url, zdr_enforced, default_model
        from model_provider_secrets`,
      hasModelKeyEncryptionKey(env),
      Promise.all(
        MODEL_PROVIDERS.map(async (p) => [p, (await readProviderKeyFile(p, env)) !== null] as const)
      ),
    ]);
    const settings = modelSettingsFromRow(rawSettings);
    const byProvider = new Map(secretRows.map((row) => [row.provider, row] as const));
    const fileMap = new Map(fileChecks);
    const statusMap = settings.provider_status;

    const providers = MODEL_PROVIDERS.map((name) => {
      const meta = MODEL_PROVIDER_METADATA[name];
      const stored = byProvider.get(name);
      const filePresent = fileMap.get(name) === true;
      const endpointValid = isLocalEndpointProvider(name)
        ? validateLocalProviderEndpoint(name, stored?.endpoint_url, env) !== null
        : false;
      const keySource: ModelKeySource = filePresent
        ? 'secret_file'
        : stored !== undefined
          ? 'ui_encrypted'
          : 'none';
      const keyPresent =
        filePresent ||
        stored !== undefined ||
        (isLocalEndpointProvider(name) && endpointValid) ||
        (name === settings.active_provider && settings.key_present);
      const rawStatus = statusMap[name];
      const statusObj =
        rawStatus && typeof rawStatus === 'object' ? (rawStatus as Record<string, unknown>) : null;
      const lastCheck = typeof statusObj?.check === 'string' ? statusObj.check : null;
      const lastCheckedAt = typeof statusObj?.checked_at === 'string' ? statusObj.checked_at : null;

      return {
        provider: name,
        display_name: meta.displayName,
        active: name === settings.active_provider,
        requires_api_key: meta.requiresApiKey,
        key_present: keyPresent,
        key_source: keySource,
        key_masked: stored?.key_masked ?? null,
        key_updated_at: stored?.updated_at ?? null,
        endpoint_url: stored?.endpoint_url ? untrusted(stored.endpoint_url) : null,
        zdr_enforced: stored?.zdr_enforced ?? true,
        default_model: stored?.default_model ?? meta.defaultModel,
        last_check: lastCheck,
        last_checked_at: lastCheckedAt,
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
    'Google Gemini, local Ollama, and local llama.cpp using optimistic revision checking. ' +
    'Signed-in administrators only; never exposed over MCP.',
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
    const [stored] = await ctx.db<{ provider: string; endpoint_url: string | null }[]>`
      select provider, endpoint_url from model_provider_secrets where provider = ${input.provider}`;
    const filePresent = (await readProviderKeyFile(input.provider, env)) !== null;
    const localReady =
      isLocalEndpointProvider(input.provider) &&
      validateLocalProviderEndpoint(input.provider, stored?.endpoint_url, env) !== null;
    const keyPresent = filePresent || stored !== undefined || localReady;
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
    'the server-side host master key file and stores optional ZDR, default model, and local ' +
    'loopback endpoint configuration. Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    provider: z.enum(MODEL_PROVIDERS),
    api_key: storedTextSchema(8, 256).optional(),
    endpoint_url: storedTextSchema(8, 500).nullable().optional(),
    zdr_enforced: z.boolean().default(true),
    default_model: modelIdSchema.nullable().optional(),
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
    updated_at: z.date(),
  }),
  async handler(ctx, input) {
    const actorId = await assertActiveAdmin(ctx.db, ctx.actor);
    const env = ctx.env ?? process.env;
    const plaintext =
      input.api_key ??
      (input.provider === 'ollama'
        ? OLLAMA_NO_AUTH_SENTINEL
        : input.provider === 'llamacpp'
          ? LLAMACPP_NO_AUTH_SENTINEL
          : undefined);
    if (plaintext === undefined || !isValidProviderKey(input.provider, plaintext)) {
      throw new PanoptesError('invalid_input', 'provider API key does not match expected format');
    }

    let endpointUrl: string | null = null;
    if (input.endpoint_url !== undefined && input.endpoint_url !== null) {
      if (!isLocalEndpointProvider(input.provider)) {
        throw new PanoptesError(
          'invalid_input',
          'custom endpoint URLs are only supported for local Ollama and llama.cpp providers'
        );
      }
      const validated = validateLocalProviderEndpoint(input.provider, input.endpoint_url, env);
      if (validated === null) {
        throw new PanoptesError(
          'invalid_input',
          'endpoint URL refused by outbound network safety policy'
        );
      }
      endpointUrl = validated;
    }

    const masterKey = await readModelKeyEncryptionKey(env);
    if (masterKey === null) {
      throw new PanoptesError('conflict', 'server-side model key encryption is not configured');
    }
    let sealed: ReturnType<typeof sealModelProviderSecret>;
    try {
      sealed = sealModelProviderSecret(input.provider, plaintext, masterKey);
    } finally {
      masterKey.fill(0);
    }

    const [rawSettings] = await ctx.db`select * from model_settings for update`;
    const current = modelSettingsFromRow(rawSettings);
    const now = ctx.now();
    const defaultModel = input.default_model ?? null;

    await ctx.db`
      insert into model_provider_secrets
        (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint,
         endpoint_url, zdr_enforced, default_model, updated_at, updated_by)
      values
        (${input.provider}, ${sealed.keyVersion}, ${sealed.iv}, ${sealed.ciphertext},
         ${sealed.authTag}, ${sealed.keyMasked}, ${sealed.keyFingerprint},
         ${endpointUrl}, ${input.zdr_enforced}, ${defaultModel}, ${now}, ${actorId})
      on conflict (provider) do update set
        key_version = excluded.key_version,
        iv = excluded.iv,
        ciphertext = excluded.ciphertext,
        auth_tag = excluded.auth_tag,
        key_masked = excluded.key_masked,
        key_fingerprint = excluded.key_fingerprint,
        endpoint_url = excluded.endpoint_url,
        zdr_enforced = excluded.zdr_enforced,
        default_model = excluded.default_model,
        updated_at = excluded.updated_at,
        updated_by = excluded.updated_by`;

    const filePresent = (await readProviderKeyFile(input.provider, env)) !== null;
    if (current.active_provider === input.provider) {
      await ctx.db`
        update model_settings
        set key_present = true,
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
      key_source: filePresent ? ('secret_file' as const) : ('ui_encrypted' as const),
      key_present: true,
      key_masked: sealed.keyMasked,
      key_fingerprint: sealed.keyFingerprint,
      endpoint_url: endpointUrl ? untrusted(endpointUrl) : null,
      zdr_enforced: input.zdr_enforced,
      default_model: defaultModel,
      updated_at: now,
    };
  },
});

export const modelsProviderKeyClear = defineCapability({
  name: 'models.provider_key_clear',
  title: 'Remove encrypted LLM provider credential',
  description:
    'Deletes the encrypted UI-managed credential for the named LLM provider from ' +
    'model_provider_secrets without modifying mounted host secret files. Signed-in ' +
    'administrators only; never exposed over MCP.',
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
    await assertActiveAdmin(ctx.db, ctx.actor);
    const env = ctx.env ?? process.env;
    const [rawSettings] = await ctx.db`select * from model_settings for update`;
    const current = modelSettingsFromRow(rawSettings);
    const deleted = await ctx.db<{ provider: string }[]>`
      delete from model_provider_secrets where provider = ${input.provider} returning provider`;
    const filePresent = (await readProviderKeyFile(input.provider, env)) !== null;
    const now = ctx.now();

    if (current.active_provider === input.provider) {
      if (filePresent) {
        await ctx.db`
          update model_settings
          set key_present = true,
              file_key_present = true,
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
      cleared: deleted.length > 0,
      key_source: filePresent ? ('secret_file' as const) : ('none' as const),
      key_present: filePresent,
    };
  },
});

export const modelsProviderTest = defineCapability({
  name: 'models.provider_test',
  title: 'Verify LLM provider credential readiness',
  description:
    'Verifies that the selected LLM provider credential decrypts cleanly (or is mounted as a ' +
    'valid host file), validates local endpoint SSRF rules, records status metadata, and schedules ' +
    'an immediate worker health probe when active. Signed-in administrators only; never exposed over MCP.',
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
    check: z.enum(['ok', 'key_missing', 'invalid_setting', 'decrypt_failed']),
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
    let check: 'ok' | 'key_missing' | 'invalid_setting' | 'decrypt_failed' = 'key_missing';
    const zdrEnforced = parsedStored?.zdr_enforced ?? true;

    if (isLocalEndpointProvider(input.provider)) {
      const endpointOk =
        validateLocalProviderEndpoint(input.provider, parsedStored?.endpoint_url, env) !== null;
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
    } else if (fileKey !== null) {
      keySource = 'secret_file';
      check = 'ok';
    } else if (parsedStored !== null) {
      const decrypted = await resolveModelProviderSecret(ctx.db, input.provider, { env });
      keySource = 'ui_encrypted';
      check = decrypted !== null ? 'ok' : 'decrypt_failed';
    }

    const entry = { check, checked_at: now.toISOString(), key_source: keySource };
    await ctx.db`
      update model_settings
      set provider_status = jsonb_set(
            coalesce(provider_status, '{}'::jsonb),
            ${[input.provider]},
            ${ctx.db.json(entry)}::jsonb,
            true
          ),
          key_checked_at = case
            when active_provider = ${input.provider} then null
            else key_checked_at
          end`;

    return {
      provider: input.provider,
      ready: check === 'ok',
      key_source: keySource,
      zdr_enforced: zdrEnforced,
      check,
      checked_at: now,
    };
  },
});

export const modelsMultiCapabilities = [
  modelsProvidersList,
  modelsProviderSelect,
  modelsProviderKeySet,
  modelsProviderKeyClear,
  modelsProviderTest,
] as const;

// Preserve exact profile reference for Stage 2 health/inspection consumers.
export { MODEL_PROFILES };
