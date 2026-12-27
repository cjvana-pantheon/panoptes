// Model use with the installation's own provider credential: the spend ledger, the caps that
// guard it and the operations that show and change them.
//
// A caller never reaches a provider directly. runModelCall reads the settings, lets the provider
// redact and bound the request, commits a reservation for that bound, sends, and records the
// outcome. No transaction is open while the request is away.
//
// Every request that may have reached the provider counts at its reported cost or, while none is
// known, at its full bound. That includes a call whose process stopped mid-call and a call whose
// outcome could not be written: the reaper settles both at the bound. The bound itself rests on
// the provider honouring the price ceilings and the output limit it was sent. A call that costs
// more than its bound is recorded at its real cost and holds its profile. So a cap can be passed
// only by that excess, for the calls of the profile already in flight when the first such answer
// is recorded, and by spend the provider does not report.
import {
  PanoptesError,
  IDENTIFIER_PATTERN,
  MODEL_CALL_STATES,
  MODEL_CAP_MAX_MICROS,
  MODEL_KEY_CHECKS,
  MODEL_KEY_DETAILS,
  MODEL_KEY_RESETS,
  MODEL_KEY_SOURCES,
  MODEL_MICROS_MAX,
  MODEL_PROFILES,
  MODEL_PROVIDERS,
  MODEL_RESERVATION_TTL_MS,
  type ModelCallError,
  type ModelHoldReleases,
  type ModelKeySource,
  type ModelKeyStatus,
  type ModelOutcome,
  type ModelProfile,
  type ModelProfiles,
  type ModelProvider,
  type ModelProviderName,
  type ModelRefusal,
  type ModelRequest,
  type ModelRouter,
  type ModelSettingsRow,
  type ModelUsage,
  defaultProviderZdrEnforced,
  effectiveModelProfiles,
  modelCallBoundMicros,
  modelCallFromRow,
  modelCallSchema,
  modelHoldReleasesSchema,
  modelProfileOverridesSchema,
  modelProfilesSchema,
  modelProviderSecretFromRow,
  modelSettingsFromRow,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import {
  type Environment,
  LITELLM_EXTERNAL_AUTH_SENTINEL,
  OPENROUTER_KEY_SHAPE,
  hasModelKeyEncryptionKey,
  openModelProviderSecret,
  readModelKeyEncryptionKey,
  readOpenRouterKey,
  resolveLiteLlmEndpoint,
  sealModelProviderSecret,
  servedModelMatchesRequested,
} from '@panoptes/models';
import { z } from 'zod';
import {
  type Actor,
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
} from './define.js';

type Db = Sql | TransactionSql;

interface ModelSettings {
  row: ModelSettingsRow;
  profiles: ModelProfiles;
  /** Profiles with a stored override, also when the override equals the default. */
  overridden: ModelProfile[];
  releases: ModelHoldReleases;
}

async function readSettings(db: Db, lock = false): Promise<ModelSettings> {
  const [raw] = await db`select * from model_settings ${lock ? db`for update` : db``}`;
  const row = modelSettingsFromRow(raw);
  const overrides = modelProfileOverridesSchema.parse(row.profiles);
  return {
    row,
    profiles: effectiveModelProfiles(overrides),
    overridden: MODEL_PROFILES.filter((name) => overrides[name] !== undefined),
    releases: modelHoldReleasesSchema.parse(row.hold_releases),
  };
}

function windows(now: Date): { day: Date; month: Date } {
  const year = now.getUTCFullYear();
  const month = now.getUTCMonth();
  return {
    day: new Date(Date.UTC(year, month, now.getUTCDate())),
    month: new Date(Date.UTC(year, month, 1)),
  };
}

function actorColumns(actor: Actor) {
  return { actor_kind: actor.kind, actor_id: actor.kind === 'system' ? null : actor.id };
}

/**
 * A profile is held while it has an anomaly that finished after its hold was last released, or
 * any anomaly when it was never released. The condition is written out, and equals
 * MODEL_HOLD_ERRORS, so that the read stays inside the partial index made for it.
 */
async function heldProfiles(db: Db, releases: ModelHoldReleases): Promise<ModelProfile[]> {
  const rows = await db<{ profile: ModelProfile }[]>`
    with rel as (
      select key as profile, value::timestamptz as released_at
      from jsonb_each_text(${db.json(releases)}::jsonb)
    )
    select c.profile
    from model_calls c
    left join rel on rel.profile = c.profile
    where c.state = 'settled'
      and c.error_class in ('cost_over_bound', 'unexpected_model')
    group by c.profile, rel.released_at
    having rel.released_at is null or max(c.finished_at) > rel.released_at`;
  const active = new Set(rows.map((row) => row.profile));
  return MODEL_PROFILES.filter((name) => active.has(name));
}

const storedGatewayModelSchema = z.object({
  id: z.string(),
  canonical_id: z.string(),
  mode: z.string().nullable(),
  provider: z.string().nullable(),
  max_input_tokens: z.int().nullable(),
  max_output_tokens: z.int().nullable(),
  input_cost_micros_per_million: z.int().nullable(),
  output_cost_micros_per_million: z.int().nullable(),
  supports_reasoning: z.boolean().nullable(),
});
const storedDiscoverySchema = z.object({
  source: z.enum(['model_info', 'v1_models']),
  models: z.array(storedGatewayModelSchema),
  truncated: z.boolean(),
  skipped: z.int().min(0),
  /** The gateway the list came from. It says nothing about another one. */
  endpoint_url: z.string().nullable(),
  checked_at: z.string(),
});

const providerStatusSchema = z.object({
  check: z.string().nullable().catch(null).default(null),
  checked_at: z.string().nullable().catch(null).default(null),
  key_source: z.enum(MODEL_KEY_SOURCES).nullable().catch(null).default(null),
  detail: z.enum(MODEL_KEY_DETAILS).nullable().catch(null).default(null),
  over_limit: z.boolean().catch(false).default(false),
  requested_at: z.string().nullable().catch(null).default(null),
  discovery: storedDiscoverySchema.nullable().catch(null).default(null),
});
export type ProviderStatus = z.output<typeof providerStatusSchema>;

/** What the worker last reported about a provider, from `model_settings.provider_status`. */
export function providerStatusOf(
  row: Pick<ModelSettingsRow, 'provider_status'>,
  provider: ModelProviderName
): ProviderStatus {
  const stored = providerStatusSchema.safeParse(row.provider_status[provider] ?? {});
  return stored.success ? stored.data : providerStatusSchema.parse({});
}

/** Merges fields into one provider's status and leaves the rest of it as it was. */
export async function mergeProviderStatus(
  db: Db,
  provider: ModelProviderName,
  fields: Partial<ProviderStatus>
): Promise<void> {
  await db`
    update model_settings
    set provider_status = jsonb_set(
      provider_status,
      ${[provider]},
      coalesce(provider_status -> ${provider}, '{}'::jsonb) || ${db.json(fields)}::jsonb,
      true
    )`;
}

// The provider's own count of the key's usage, as of the last successful key check. Until the
// next successful check an old reading keeps refusing, also into a new day or month.
export function overProviderCap(row: ModelSettingsRow): boolean {
  const reached = (usage: number | null, limit: number) => usage !== null && usage >= limit;
  return (
    providerStatusOf(row, row.active_provider).over_limit ||
    reached(row.key_usage_month_micros, row.monthly_cap_micros) ||
    reached(row.key_usage_day_micros, row.daily_cap_micros)
  );
}

/** Where a gateway's calls go: an address a provider already resolved, or the settings for one. */
export interface GatewayTarget {
  readonly endpointUrl?: string | null | undefined;
  readonly env?: Environment | undefined;
}

/**
 * Whether calls go to the gateway address that a stored row was saved for. The stored key and the
 * retention attestation are about that address, so neither counts for another one.
 */
export function gatewayRowInForce(
  row: { readonly endpoint_url: string | null; readonly bound_endpoint_url: string | null },
  target: GatewayTarget = {}
): boolean {
  const savedFor = row.bound_endpoint_url ?? row.endpoint_url;
  const inForce =
    target.endpointUrl ?? resolveLiteLlmEndpoint(row.endpoint_url, target.env ?? process.env);
  return savedFor !== null && savedFor === inForce;
}

/**
 * Whether Zero-Data-Retention policy allows calling `provider`. For a gateway this is an
 * administrator's attestation about one address, so it counts only while calls go there.
 */
export async function isProviderZdrEnforced(
  db: Db,
  provider: ModelProviderName,
  target: GatewayTarget = {}
): Promise<boolean> {
  const [row] = await db<
    { zdr_enforced: boolean; endpoint_url: string | null; bound_endpoint_url: string | null }[]
  >`
    select zdr_enforced, endpoint_url, bound_endpoint_url
    from model_provider_secrets where provider = ${provider}`;
  if (!row) return defaultProviderZdrEnforced(provider);
  return row.zdr_enforced && (provider !== 'litellm' || gatewayRowInForce(row, target));
}

/** Which saved key and address a check is about. It is read before the check starts. */
export interface CheckedKey {
  readonly fingerprint: string | null;
  readonly endpointUrl: string | null;
  readonly boundEndpointUrl: string | null;
}

/** The saved key and address of a provider, without the key. */
export async function savedKeyOf(db: Db, provider: ModelProviderName): Promise<CheckedKey> {
  const [row] = await db<
    { key_fingerprint: string; endpoint_url: string | null; bound_endpoint_url: string | null }[]
  >`
    select key_fingerprint, endpoint_url, bound_endpoint_url
    from model_provider_secrets where provider = ${provider}`;
  return {
    fingerprint: row?.key_fingerprint ?? null,
    endpointUrl: row?.endpoint_url ?? null,
    boundEndpointUrl: row?.bound_endpoint_url ?? null,
  };
}

async function sameSavedKey(db: Db, provider: ModelProviderName, basis: CheckedKey) {
  const saved = await savedKeyOf(db, provider);
  return (
    saved.fingerprint === basis.fingerprint &&
    saved.endpointUrl === basis.endpointUrl &&
    saved.boundEndpointUrl === basis.boundEndpointUrl
  );
}

/** Discovery runs after the key check. A newer check, rotation or address change wins. */
export async function recordGatewayDiscovery(
  db: Sql,
  saved: CheckedKey,
  discovery: NonNullable<ProviderStatus['discovery']>
): Promise<void> {
  await db.begin(async (tx) => {
    const { row } = await readSettings(tx, true);
    const status = providerStatusOf(row, 'litellm');
    if (status.check !== 'ok' || status.checked_at !== discovery.checked_at) return;
    if (!(await sameSavedKey(tx, 'litellm', saved))) return;
    await mergeProviderStatus(tx, 'litellm', { discovery });
  });
}

export interface ModelReservationInput {
  provider?: ModelProviderName;
  /** See ModelProvider.endpointUrl. */
  endpointUrl?: string | null | undefined;
  profile: ModelProfile;
  /** What the call is for, such as `job:<id>`. An identifier. */
  purpose: string;
  router: ModelRouter;
  requestedModels: readonly string[];
  boundMicros: number;
  actor: Actor;
  now: Date;
}
export type ModelReservation = { ok: true; id: string } | { ok: false; refusal: ModelRefusal };

function ledgerRow(input: ModelReservationInput) {
  return {
    provider: input.provider ?? 'openrouter',
    profile: input.profile,
    purpose: input.purpose,
    router: input.router,
    requested_models: [...input.requestedModels],
    reserved_micros: Math.min(input.boundMicros, MODEL_MICROS_MAX),
    reserved_at: input.now,
    ...actorColumns(input.actor),
  };
}

async function recordRefusal(
  db: Db,
  input: ModelReservationInput,
  error: ModelCallError
): Promise<string> {
  const [created] = await db<{ id: string }[]>`insert into model_calls ${db({
    ...ledgerRow(input),
    state: 'refused',
    error_class: error,
    finished_at: input.now,
  })} returning id`;
  if (!created) throw new PanoptesError('internal', 'internal error');
  return created.id;
}

type TrackedReservation =
  { ok: true; id: string } | { ok: false; refusal: ModelRefusal; id: string | null };

async function reserveModelCallTracked(
  db: Sql,
  input: ModelReservationInput
): Promise<TrackedReservation> {
  if (
    !Number.isSafeInteger(input.boundMicros) ||
    input.boundMicros < 0 ||
    input.boundMicros > MODEL_MICROS_MAX ||
    !IDENTIFIER_PATTERN.test(input.purpose) ||
    input.requestedModels.length < 1
  )
    throw new RangeError('A reservation needs a whole bound, an identifier and a model');
  return db.begin('isolation level read committed', async (tx): Promise<TrackedReservation> => {
    // One reservation at a time reads the spend and adds to it, across every connection.
    // Explicit read committed ensures each statement after the lock sees what earlier holders
    // committed. The switch, the hold and the caps are read here, under the lock. The profile
    // was read before it, so a change that commits in between applies from the next call.
    await tx`select pg_advisory_xact_lock(hashtextextended('model_calls.spend',0))`;
    const { row: settings, releases } = await readSettings(tx);
    if (!settings.enabled)
      return { ok: false, refusal: { kind: 'disabled', reason: 'switched_off' }, id: null };
    const effectiveProvider = input.provider ?? settings.active_provider;
    if (!(await isProviderZdrEnforced(tx, effectiveProvider, { endpointUrl: input.endpointUrl })))
      return { ok: false, refusal: { kind: 'disabled', reason: 'zdr_not_enforced' }, id: null };
    if ((await heldProfiles(tx, releases)).includes(input.profile))
      return { ok: false, refusal: { kind: 'disabled', reason: 'profile_held' }, id: null };
    const refuse = async (window: 'day' | 'month' | 'provider'): Promise<TrackedReservation> => {
      const id = await recordRefusal(tx, input, 'budget_exceeded');
      return { ok: false, refusal: { kind: 'budget_exceeded', window }, id };
    };
    const isFreeLocal =
      (effectiveProvider === 'ollama' || effectiveProvider === 'llamacpp') &&
      input.boundMicros === 0;
    if (!isFreeLocal) {
      // The provider counts calls this ledger may have missed. Its figure can only stop work.
      if (overProviderCap(settings)) return refuse('provider');
      const since = windows(input.now);
      const [spent] = await tx<{ day: string; month: string }[]>`
        select coalesce(sum(coalesce(cost_micros,reserved_micros))
            filter (where reserved_at>=${since.day}),0)::bigint as day,
          coalesce(sum(coalesce(cost_micros,reserved_micros)),0)::bigint as month
        from model_calls where state in ('reserved','settled') and reserved_at>=${since.month}`;
      if (!spent) throw new PanoptesError('internal', 'internal error');
      if (Number(spent.month) + input.boundMicros > settings.monthly_cap_micros)
        return refuse('month');
      if (Number(spent.day) + input.boundMicros > settings.daily_cap_micros) return refuse('day');
    }
    const [created] = await tx<{ id: string }[]>`insert into model_calls ${tx({
      ...ledgerRow(input),
      state: 'reserved',
    })} returning id`;
    if (!created) throw new PanoptesError('internal', 'internal error');
    return { ok: true, id: created.id };
  });
}

/**
 * Reserves the bound of one call, or refuses. Spend is what reserved and settled calls cost in
 * the current UTC day and month, counting a call whose cost is not known yet at its bound. A
 * refusal for the budget is recorded. A refusal because model use is off writes nothing.
 */
export async function reserveModelCall(
  db: Sql,
  input: ModelReservationInput
): Promise<ModelReservation> {
  const result = await reserveModelCallTracked(db, input);
  return result.ok ? result : { ok: false, refusal: result.refusal };
}

/**
 * Records what a call cost. Without a reported cost the call settles at its reserved bound and is
 * marked. Returns false when the call already has an outcome.
 *
 * One outcome may be replaced: a reservation the reaper gave up is settled at its bound, and an
 * answer that arrives after that replaces the bound with the cost the provider reported. That
 * cost is lower, unless it is recorded as the anomaly that holds the profile. The database
 * refuses every other second write.
 */
export async function settleModelCall(
  db: Db,
  id: string,
  usage: ModelUsage | null,
  _now: Date,
  error: ModelCallError | null = null
): Promise<boolean> {
  const cost = usage?.costMicros ?? null;
  const reported = cost === null ? null : Math.min(cost, MODEL_MICROS_MAX);
  const isHoldAnomaly = error === 'cost_over_bound' || error === 'unexpected_model';
  // Stamp finished_at from the database clock so settlement and hold-release comparisons
  // share one monotonic microsecond clock across API, worker and scanner processes.
  // Hold anomalies serialize with release_holds under the spend advisory lock in one statement.
  const facts =
    () => db`model_used=${usage?.modelUsed ?? null},tokens_in=${usage?.tokensIn ?? null},
    tokens_out=${usage?.tokensOut ?? null},tokens_cached=${usage?.tokensCached ?? null},
    provider_request_id=${usage?.providerRequestId ?? null},error_class=${error},
    finished_at=clock_timestamp()`;
  const first = isHoldAnomaly
    ? await db`
        with locked as (select pg_advisory_xact_lock(hashtextextended('model_calls.spend',0)))
        update model_calls set state='settled',
          cost_micros=coalesce(${reported}::int,reserved_micros),
          cost_source=${reported === null ? 'bound' : 'reported'},${facts()}
        from locked
        where id=${id} and state='reserved' returning id`
    : await db`update model_calls set state='settled',
        cost_micros=coalesce(${reported}::int,reserved_micros),
        cost_source=${reported === null ? 'bound' : 'reported'},${facts()}
      where id=${id} and state='reserved' returning id`;
  if (first.length === 1) return true;
  if (reported === null) {
    if (!isHoldAnomaly) return false;
    const lateAnomaly = await db`
      with locked as (select pg_advisory_xact_lock(hashtextextended('model_calls.spend',0)))
      update model_calls set cost_source='bound',${facts()}
      from locked
      where id=${id} and state='settled'
        and (error_class='abandoned' or error_class is null)
        and cost_source='bound'
      returning id`;
    return lateAnomaly.length === 1;
  }
  const late = isHoldAnomaly
    ? await db`
        with locked as (select pg_advisory_xact_lock(hashtextextended('model_calls.spend',0)))
        update model_calls set cost_micros=${reported}::int,
          cost_source='reported',${facts()}
        from locked
        where id=${id} and state='settled' and error_class='abandoned' and cost_source='bound'
          and (${reported}::int<=cost_micros or ${error}::text='cost_over_bound') returning id`
    : await db`update model_calls set cost_micros=${reported}::int,
        cost_source='reported',${facts()}
      where id=${id} and state='settled' and error_class='abandoned' and cost_source='bound'
        and (${reported}::int<=cost_micros or ${error}::text='cost_over_bound') returning id`;
  return late.length === 1;
}

async function close(
  db: Db,
  id: string,
  state: 'failed' | 'released',
  error: ModelCallError,
  now: Date
): Promise<boolean> {
  const rows = await db`update model_calls set state=${state},error_class=${error},
    finished_at=${now} where id=${id} and state='reserved' returning id`;
  return rows.length === 1;
}

/** The provider refused before any processing. The call counts for nothing. */
export const failModelCall = (db: Db, id: string, error: ModelCallError, now: Date) =>
  close(db, id, 'failed', error, now);

/** The request never left. The call counts for nothing. */
export const releaseModelCall = (db: Db, id: string, error: ModelCallError, now: Date) =>
  close(db, id, 'released', error, now);

/**
 * Gives up reservations older than the longest call can run. Their request may have reached the
 * provider and been billed, so each is settled at its reserved bound and keeps counting in its
 * day and month. An answer that still arrives lowers it to the reported cost. Returns how many
 * were given up.
 */
export async function reapModelCalls(db: Db, now: Date): Promise<number> {
  const before = new Date(now.getTime() - MODEL_RESERVATION_TTL_MS);
  const rows = await db`update model_calls set state='settled',cost_micros=reserved_micros,
    cost_source='bound',error_class='abandoned',finished_at=${now}
    where state='reserved' and reserved_at<${before} returning id`;
  return rows.length;
}

function refusalError(refusal: ModelRefusal): ModelCallError {
  return refusal.kind === 'provider_error'
    ? refusal.class
    : refusal.kind === 'disabled'
      ? 'invalid_setting'
      : refusal.kind;
}

export interface ModelCallInput<T> {
  db: Sql;
  provider: ModelProvider;
  request: ModelRequest<T>;
  actor: Actor;
  now: () => Date;
  signal?: AbortSignal;
}

export interface TrackedModelOutcome<T> {
  /** The ledger row id in `model_calls` when a reservation or refusal row was recorded, else null. */
  readonly callId: string | null;
  /** Whether a spend reservation was committed and the call was attempted against the provider. */
  readonly reserved: boolean;
  /** The reserved or estimated upper bound in micro-dollars, or null if not prepared. */
  readonly boundMicros: number | null;
  readonly outcome: ModelOutcome<T>;
}

export type ModelUnavailableReason =
  'switched_off' | 'zdr_not_enforced' | 'key_missing' | 'profile_held' | 'budget_exceeded';

export interface ModelAvailability {
  readonly enabled: boolean;
  readonly keyPresent: boolean;
  readonly profileHeld: boolean;
  readonly providerOverCap: boolean;
  readonly remainingDayMicros: number;
  readonly remainingMonthMicros: number;
  readonly profile: ModelProfiles[ModelProfile];
  readonly ready: boolean;
  readonly reason: ModelUnavailableReason | null;
}

/**
 * Read-only preflight check for whether a call on `profile` with at least `minOutputTokens`
 * can proceed right now. Used before claiming work or queueing model-backed searches.
 *
 * `keyPresentOverride` as a function runs only while calls are allowed at all, because looking
 * for a gateway key can make a broker issue one.
 */
export async function readModelAvailability(
  db: Db,
  profileName: ModelProfile,
  now: Date,
  minOutputTokens = 0,
  keyPresentOverride?: boolean | (() => Promise<boolean>),
  minRequestBytes = 0,
  target: GatewayTarget = {}
): Promise<ModelAvailability> {
  const { row, profiles, releases } = await readSettings(db);
  const profile = profiles[profileName];
  const isFreeLocal = row.active_provider === 'ollama' || row.active_provider === 'llamacpp';
  const zdrEnforced = await isProviderZdrEnforced(db, row.active_provider, target);
  const reportedPresent = row.key_present || row.file_key_present;
  const keyPresent =
    typeof keyPresentOverride !== 'function'
      ? (keyPresentOverride ?? reportedPresent)
      : row.enabled && zdrEnforced
        ? await keyPresentOverride()
        : reportedPresent;
  const held = await heldProfiles(db, releases);
  const profileHeld = held.includes(profileName);
  const providerOverCap = isFreeLocal ? false : overProviderCap(row);
  const since = windows(now);
  const [spent] = await db<{ day: string; month: string }[]>`
    select coalesce(sum(coalesce(cost_micros,reserved_micros))
        filter (where reserved_at>=${since.day}),0)::bigint as day,
      coalesce(sum(coalesce(cost_micros,reserved_micros)),0)::bigint as month
    from model_calls where state in ('reserved','settled') and reserved_at>=${since.month}`;
  const daySpent = Number(spent?.day ?? 0);
  const monthSpent = Number(spent?.month ?? 0);
  const remainingDayMicros = Math.max(0, row.daily_cap_micros - daySpent);
  const remainingMonthMicros = Math.max(0, row.monthly_cap_micros - monthSpent);
  const minBoundMicros =
    minOutputTokens > 0
      ? Math.min(
          profile.call_cap_micros,
          modelCallBoundMicros(profile, minRequestBytes, minOutputTokens)
        )
      : 0;
  const needed = Math.max(1, minBoundMicros);
  const overBudget =
    !isFreeLocal &&
    (providerOverCap ||
      row.monthly_cap_micros < needed ||
      row.daily_cap_micros < needed ||
      remainingDayMicros < needed ||
      remainingMonthMicros < needed);
  const reason: ModelUnavailableReason | null = !row.enabled
    ? 'switched_off'
    : !zdrEnforced
      ? 'zdr_not_enforced'
      : !keyPresent
        ? 'key_missing'
        : profileHeld
          ? 'profile_held'
          : overBudget
            ? 'budget_exceeded'
            : null;
  return {
    enabled: row.enabled,
    keyPresent,
    profileHeld,
    providerOverCap,
    remainingDayMicros,
    remainingMonthMicros,
    profile,
    ready: reason === null,
    reason,
  };
}

/**
 * Makes one call within the caps, records it in `model_calls`, and returns the outcome, the
 * ledger row id (including recorded refusals), whether a spend reservation was committed, and the
 * call's bound in micro-dollars.
 */
export async function runModelCallTracked<T>(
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
  const settings = await readSettings(db);
  if (!settings.row.enabled) return unsent({ kind: 'disabled', reason: 'switched_off' });
  if (!(await isProviderZdrEnforced(db, provider.name, provider))) {
    return unsent({ kind: 'disabled', reason: 'zdr_not_enforced' });
  }
  const profile = settings.profiles[request.profile];
  const prepared = provider.prepare(request, profile);
  const started = input.now();
  if (!prepared.ok) {
    let callId: string | null = null;
    if (prepared.refusal.kind === 'per_call_cap')
      callId = await recordRefusal(
        db,
        {
          provider: provider.name,
          profile: request.profile,
          purpose: request.purpose,
          router: profile.router,
          requestedModels: profile.models,
          boundMicros: prepared.refusal.boundMicros,
          actor,
          now: started,
        },
        'per_call_cap'
      );
    return unsent(
      prepared.refusal,
      callId,
      prepared.refusal.kind === 'per_call_cap' ? prepared.refusal.boundMicros : null
    );
  }
  const { call } = prepared;
  const reservation = await reserveModelCallTracked(db, {
    provider: provider.name,
    endpointUrl: provider.endpointUrl,
    profile: call.profile,
    purpose: call.purpose,
    router: call.router,
    requestedModels: call.requestedModels,
    boundMicros: call.boundMicros,
    actor,
    now: started,
  });
  if (!reservation.ok) return unsent(reservation.refusal, reservation.id, call.boundMicros);
  let outcome: ModelOutcome<T>;
  try {
    outcome = await call.send(input.signal);
  } catch {
    // A provider must not throw. If it does, the request may have left: keep counting the bound.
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
  // The two checks that guard what the provider documentation leaves open: no call costs more
  // than its bound, and the serving model is on the profile's list. The model is checked on
  // every outcome that names one, also an answer that could not be used. A usable answer that
  // names no model fails the check as well.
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
  // The answer is already paid for, so a database that fails here does not take it from the
  // caller. The write is tried twice. If both fail the reservation stays open at its bound and
  // the reaper settles it there, which counts at least what the call cost.
  await record().catch(() =>
    record().catch(() => {
      process.stderr.write(
        JSON.stringify({
          event: 'model_call.settlement_failed',
          call_id: reservation.id,
          profile: call.profile,
          anomaly,
        }) + '\n'
      );
      return undefined;
    })
  );
  return { outcome, callId: reservation.id, reserved: true, boundMicros: call.boundMicros };
}

/**
 * Makes one call within the caps and records it. Every way out leaves the ledger row in a final
 * state, except a process that stops while the request is away and an outcome that could not be
 * written twice: the reaper settles that row at its bound later.
 */
export async function runModelCall<T>(input: ModelCallInput<T>): Promise<ModelOutcome<T>> {
  return (await runModelCallTracked(input)).outcome;
}

/**
 * Records whether the worker can read the credential file. The worker reports on every pass and
 * the row is written only when the reading changes, or the first time, so an idle installation
 * is not written once a minute. `key_seen_at` is therefore when the reading last changed, not
 * when the worker last looked.
 */
export async function recordModelKeyPresence(
  db: Db,
  now: Date,
  present: boolean,
  fileKeyPresent?: boolean
): Promise<ModelSettingsRow> {
  if (fileKeyPresent !== undefined) {
    const [changed] = await db`
      update model_settings
      set key_present = ${present},
          file_key_present = ${fileKeyPresent},
          key_seen_at = ${now}
      where key_present <> ${present}
         or file_key_present <> ${fileKeyPresent}
         or key_seen_at is null
      returning *`;
    if (changed) return modelSettingsFromRow(changed);
    const [row] = await db`select * from model_settings`;
    return modelSettingsFromRow(row);
  }
  const [changed] = await db`
    update model_settings
    set key_present = ${present},
        file_key_present = case
          when not ${present} then false
          when not exists (select 1 from model_provider_secrets where provider = 'openrouter') then true
          else file_key_present
        end,
        key_seen_at = ${now}
    where key_present <> ${present}
       or key_seen_at is null
       or (not ${present} and file_key_present)
       or (
         ${present}
         and not file_key_present
         and not exists (select 1 from model_provider_secrets where provider = 'openrouter')
       )
    returning *`;
  if (changed) return modelSettingsFromRow(changed);
  const [row] = await db`select * from model_settings`;
  return modelSettingsFromRow(row);
}

/**
 * Stores what the provider said about the key. A failed check keeps the last limit and usage. A
 * change of outcome leaves one audit entry. A check of a provider that is not the active one
 * changes only that provider's status.
 *
 * `basis` is what the check started from. A result about a key or address that was replaced
 * meanwhile is dropped, and a request that arrived meanwhile stays open. Returns whether the
 * result was stored.
 */
export async function recordModelKeyCheck(
  db: Sql,
  now: Date,
  status: ModelKeyStatus,
  provider?: ModelProviderName,
  basis?: { readonly saved: CheckedKey; readonly requestedAt: string | null }
): Promise<boolean> {
  return db.begin(async (tx): Promise<boolean> => {
    // Every writer of a provider row takes this lock first, so the row read below is current.
    const { row: before } = await readSettings(tx, true);
    const check = status.ok ? 'ok' : status.error;
    const checked = provider ?? before.active_provider;
    if (basis !== undefined && !(await sameSavedKey(tx, checked, basis.saved))) return false;
    const { requested_at: requestedAt } = providerStatusOf(before, checked);
    await mergeProviderStatus(tx, checked, {
      check,
      checked_at: now.toISOString(),
      requested_at: basis === undefined || basis.requestedAt === requestedAt ? null : requestedAt,
      detail: status.detail ?? null,
      ...(checked === 'litellm' && (!status.ok || basis?.requestedAt) ? { discovery: null } : {}),
      ...(status.ok ? { over_limit: status.overLimit === true } : {}),
    });
    if (checked !== before.active_provider) return true;
    const [raw] = status.ok
      ? await tx`update model_settings set key_check=${check},key_checked_at=${now},
          key_limit_micros=${status.limitMicros},key_limit_reset=${status.limitReset},
          key_usage_month_micros=${status.usageMonthMicros},
          key_usage_day_micros=${status.usageDayMicros} returning *`
      : await tx`update model_settings set key_check=${check},key_checked_at=${now} returning *`;
    const after = modelSettingsFromRow(raw);
    const summary = {
      check,
      over_cap: overProviderCap(after),
      limited: after.key_limit_micros !== null,
    };
    if (before.key_check === check && overProviderCap(before) === summary.over_cap) return true;
    await tx`insert into audit_log (at,actor_kind,capability,outcome,target_kind,target_id,args)
      values (${now},'system','models.key_check',${status.ok ? 'ok' : 'error'},
        'model_settings',${after.active_provider},${tx.json(summary)})`;
    return true;
  });
}

const settingsOutput = z.object({
  revision: z.int(),
  enabled: z.boolean(),
  monthly_cap_micros: z.int(),
  daily_cap_micros: z.int(),
  profiles: modelProfilesSchema,
  overridden: z.array(z.enum(MODEL_PROFILES)),
  changed_by: z.guid().nullable(),
  changed_at: z.date().nullable(),
});

function settingsView({
  row,
  profiles,
  overridden,
}: ModelSettings): z.output<typeof settingsOutput> {
  return {
    revision: row.revision,
    enabled: row.enabled,
    monthly_cap_micros: row.monthly_cap_micros,
    daily_cap_micros: row.daily_cap_micros,
    profiles,
    overridden,
    changed_by: row.changed_by,
    changed_at: row.changed_at,
  };
}

export const modelsSettingsGet = defineCapability({
  name: 'models.settings_get',
  title: 'Read model settings',
  description:
    'Returns whether the installation may call its model provider, the monthly and daily caps ' +
    'in micro-dollars, the effective routing profile for each kind of work and which profiles ' +
    'have a stored override, also one equal to its default. The provider credential is a ' +
    'server-side file and is never part of this record.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({}),
  output: settingsOutput,
  handler: async (ctx) => settingsView(await readSettings(ctx.db)),
});

const cap = z.int().min(0).max(MODEL_CAP_MAX_MICROS);
const settingsInput = z
  .strictObject({
    revision: z.int().min(1).max(2_147_483_647),
    enabled: z.boolean().optional(),
    monthly_cap_micros: cap.optional(),
    daily_cap_micros: cap.optional(),
    profiles: modelProfileOverridesSchema.optional(),
    /** Profiles whose hold ends with this request. Nothing else ends a hold. */
    release_holds: z
      .array(z.enum(MODEL_PROFILES))
      .min(1)
      .refine((names) => new Set(names).size === names.length, 'name each profile once')
      .optional(),
  })
  .refine(
    (input) =>
      input.enabled !== undefined ||
      input.monthly_cap_micros !== undefined ||
      input.daily_cap_micros !== undefined ||
      input.profiles !== undefined ||
      input.release_holds !== undefined,
    'name at least one setting to change'
  )
  .refine(
    (input) =>
      input.enabled !== true ||
      ((input.monthly_cap_micros ?? 0) > 0 && (input.daily_cap_micros ?? 0) > 0),
    'state both caps to turn model use on'
  );

export const modelsSettingsSet = defineCapability({
  name: 'models.settings_set',
  title: 'Change model settings',
  description:
    'Turns model use on or off, sets the monthly and daily caps in micro-dollars and replaces ' +
    'the routing profile overrides. A cap is at most 100000000, which is 100 dollars, and the ' +
    'daily cap cannot exceed the monthly cap. Turning model use on requires both caps in the ' +
    'same request. The request names the revision it read and fails with a conflict if the ' +
    'settings changed. A profile held after an unexpected model or cost stays held until a ' +
    'request names it in release_holds. No other change releases a hold. Signed-in ' +
    'administrators only. No credential is accepted.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  input: settingsInput,
  output: settingsOutput,
  async handler(ctx, input) {
    // A session opened before a suspension or a role change cannot spend.
    const actorId = ctx.actor.kind === 'account' ? ctx.actor.id : null;
    const [account] = await ctx.db<{ active: boolean }[]>`
      select role='admin' and disabled_at is null as active from accounts
      where id=${actorId} for update`;
    if (account?.active !== true)
      throw new PanoptesError('forbidden', 'administrator access changed');
    const current = await readSettings(ctx.db, true);
    if (current.row.revision !== input.revision)
      throw new PanoptesError('conflict', 'the model settings changed; read them again');
    const monthly = input.monthly_cap_micros ?? current.row.monthly_cap_micros;
    const daily = input.daily_cap_micros ?? current.row.daily_cap_micros;
    if (daily > monthly)
      throw new PanoptesError('invalid_input', 'the daily cap cannot exceed the monthly cap');
    const now = ctx.now();
    // A hold ends only for a profile this request names. Saving anything else keeps every hold.
    // Serialize hold release with anomaly settlement under the spend lock and stamp from the DB clock.
    const releases: ModelHoldReleases = { ...current.releases };
    if (input.release_holds && input.release_holds.length > 0) {
      await ctx.db`select pg_advisory_xact_lock(hashtextextended('model_calls.spend',0))`;
      const [dbClock] = await ctx.db<{ ts: string }[]>`
        select to_char(clock_timestamp() at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as ts`;
      const releaseStamp = dbClock?.ts ?? now.toISOString();
      for (const name of input.release_holds) releases[name] = releaseStamp;
    }
    await ctx.db`update model_settings set revision=revision+1,
      enabled=${input.enabled ?? current.row.enabled},monthly_cap_micros=${monthly},
      daily_cap_micros=${daily},
      profiles=${ctx.db.json(input.profiles ?? modelProfileOverridesSchema.parse(current.row.profiles))},
      hold_releases=${ctx.db.json(releases)},changed_by=${actorId},changed_at=${now}`;
    return settingsView(await readSettings(ctx.db));
  },
});

const window = z.object({
  since: z.date(),
  /** Reserved and settled calls, with a call still in flight counted at its bound. */
  spent_micros: z.int(),
  /** The part of the spend that belongs to calls still in flight. */
  open_micros: z.int(),
  cap_micros: z.int(),
  remaining_micros: z.int(),
});
const profileUsage = z.object({
  profile: z.enum(MODEL_PROFILES),
  calls: z.int(),
  settled: z.int(),
  open: z.int(),
  failed: z.int(),
  refused: z.int(),
  spent_micros: z.int(),
  tokens_in: z.int(),
  tokens_out: z.int(),
});

export const modelsUsageSummary = defineCapability({
  name: 'models.usage_summary',
  title: 'Summarize model spend',
  description:
    'Returns model spend for the current UTC day and month against the caps, with the amount ' +
    'still reserved for calls in flight, the remaining budget and per-profile counts and tokens ' +
    'for the month. Amounts are whole micro-dollars. It also names any profile held after an ' +
    'unexpected model or cost.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({}),
  output: z.object({
    as_of: z.date(),
    enabled: z.boolean(),
    day: window,
    month: window,
    by_profile: z.array(profileUsage),
    held: z.array(z.enum(MODEL_PROFILES)),
  }),
  async handler(ctx) {
    const now = ctx.now();
    const { row, releases } = await readSettings(ctx.db);
    const since = windows(now);
    const rows = await ctx.db<
      (Omit<z.output<typeof profileUsage>, 'spent_micros' | 'tokens_in' | 'tokens_out'> & {
        // Sums arrive as text: a month of tokens can pass the range of one integer.
        tokens_in: string;
        tokens_out: string;
        spent: string;
        day_spent: string;
        day_open: string;
        month_open: string;
      })[]
    >`
      with scoped as (
        select *,state in ('reserved','settled') as counted,
          coalesce(cost_micros,reserved_micros) as amount from model_calls
        where reserved_at>=${since.month}
      )
      select profile,count(*)::int as calls,
        count(*) filter (where state='settled')::int as settled,
        count(*) filter (where state='reserved')::int as open,
        count(*) filter (where state='failed')::int as failed,
        count(*) filter (where state='refused')::int as refused,
        coalesce(sum(amount) filter (where counted),0)::bigint as spent,
        coalesce(sum(amount) filter (where counted and reserved_at>=${since.day}),0)::bigint
          as day_spent,
        coalesce(sum(amount) filter (where state='reserved' and reserved_at>=${since.day}),0)::bigint
          as day_open,
        coalesce(sum(amount) filter (where state='reserved'),0)::bigint as month_open,
        coalesce(sum(tokens_in),0)::bigint as tokens_in,
        coalesce(sum(tokens_out),0)::bigint as tokens_out
      from scoped group by profile`;
    const total = (pick: (entry: (typeof rows)[number]) => string) =>
      rows.reduce((sum, entry) => sum + Number(pick(entry)), 0);
    const view = (start: Date, spent: number, opened: number, limit: number) => ({
      since: start,
      spent_micros: spent,
      open_micros: opened,
      cap_micros: limit,
      remaining_micros: Math.max(0, limit - spent),
    });
    return {
      as_of: now,
      enabled: row.enabled,
      day: view(
        since.day,
        total((entry) => entry.day_spent),
        total((entry) => entry.day_open),
        row.daily_cap_micros
      ),
      month: view(
        since.month,
        total((entry) => entry.spent),
        total((entry) => entry.month_open),
        row.monthly_cap_micros
      ),
      by_profile: MODEL_PROFILES.flatMap((name) =>
        rows
          .filter((entry) => entry.profile === name)
          .map((entry) => ({
            profile: entry.profile,
            calls: entry.calls,
            settled: entry.settled,
            open: entry.open,
            failed: entry.failed,
            refused: entry.refused,
            spent_micros: Number(entry.spent),
            tokens_in: Number(entry.tokens_in),
            tokens_out: Number(entry.tokens_out),
          }))
      ),
      held: await heldProfiles(ctx.db, releases),
    };
  },
});

export const modelsUsageList = defineCapability({
  name: 'models.usage_list',
  title: 'List model calls',
  description:
    'Lists the model call ledger, newest first: profile, purpose reference, router, requested ' +
    'and serving model, state, reserved bound and recorded cost in micro-dollars, token counts, ' +
    'the provider request id and any refusal or error class. Prompts and answers are not stored.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    state: z.enum(MODEL_CALL_STATES).optional(),
    profile: z.enum(MODEL_PROFILES).optional(),
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([cursorTimePart, z.guid()])).optional(),
  }),
  output: pageSchema(modelCallSchema),
  async handler({ db }, input) {
    const rows = await db`
      select *,to_char(reserved_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) as stamp
      from model_calls where true
        ${input.state === undefined ? db`` : db`and state=${input.state}`}
        ${input.profile === undefined ? db`` : db`and profile=${input.profile}`}
        ${input.cursor === undefined ? db`` : db`and (reserved_at,id)<(${input.cursor[0]}::timestamptz,${input.cursor[1]}::uuid)`}
      order by reserved_at desc,id desc limit ${input.limit + 1}`;
    return pageFrom(
      rows,
      input.limit,
      (row) => modelCallFromRow(row),
      (row) => [z.string().parse(row.stamp), z.guid().parse(row.id)]
    );
  },
});

export interface ResolveOpenRouterKeyOptions {
  /** Optional path to a mounted OpenRouter secret file (takes precedence when readable). */
  readonly keyFilePath?: string | undefined;
  /** Optional path to the 32-byte host master key file used to decrypt UI-managed secrets. */
  readonly encryptionKeyFilePath?: string | undefined;
}

/**
 * Resolves the OpenRouter API key for one provider call:
 * 1. Mounted secret file (`PANOPTES_OPENROUTER_KEY_FILE`) first for full backward compatibility.
 * 2. Encrypted UI-managed secret in `model_provider_secrets`, decrypted with the host master key
 *    read from `PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE`.
 * Returns null when neither source yields a usable key. Never throws raw crypto or file details.
 */
export async function resolveOpenRouterKey(
  db: Db,
  options: ResolveOpenRouterKeyOptions = {}
): Promise<string | null> {
  const fromFile = await readOpenRouterKey({
    PANOPTES_OPENROUTER_KEY_FILE: options.keyFilePath,
  });
  if (fromFile !== null) return fromFile;

  const masterKey = await readModelKeyEncryptionKey(options.encryptionKeyFilePath);
  if (masterKey === null) return null;
  try {
    const [row] = await db`
      select provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint,
             updated_at, updated_by, endpoint_url, zdr_enforced, default_model, metadata,
             bound_endpoint_url
      from model_provider_secrets
      where provider = 'openrouter'`;
    if (!row) return null;
    const parsed = modelProviderSecretFromRow(row);
    try {
      return openModelProviderSecret(
        'openrouter',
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
  } finally {
    masterKey.fill(0);
  }
}

async function assertActiveAdmin(db: TransactionSql, actor: Actor): Promise<string> {
  const actorId = actor.kind === 'account' ? actor.id : null;
  const [account] = await db<{ active: boolean }[]>`
    select role='admin' and disabled_at is null as active from accounts
    where id=${actorId} for update`;
  if (actorId === null || account?.active !== true) {
    throw new PanoptesError('forbidden', 'administrator access changed');
  }
  return actorId;
}

export const modelsKeySet = defineCapability({
  name: 'models.key_set',
  title: 'Save OpenRouter API key',
  description:
    'Validates and encrypts an OpenRouter API key with AES-256-GCM using the server-side host ' +
    'encryption key file, stores the ciphertext in model_provider_secrets and marks the provider ' +
    'key present. Plaintext keys are never returned, logged, audited or included in backups. ' +
    'Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    api_key: z
      .string()
      .min(20)
      .max(256)
      .regex(
        OPENROUTER_KEY_SHAPE,
        'the API key must start with sk-or-v1- and use printable ASCII without spaces'
      ),
  }),
  output: z.object({
    provider: z.enum(MODEL_PROVIDERS),
    key_source: z.enum(MODEL_KEY_SOURCES),
    key_present: z.boolean(),
    key_masked: z.string(),
    key_fingerprint: z.string(),
    key_updated_at: z.date(),
  }),
  async handler(ctx, input) {
    const actorId = await assertActiveAdmin(ctx.db, ctx.actor);
    const env = ctx.env ?? process.env;
    const masterKey = await readModelKeyEncryptionKey(env);
    if (masterKey === null) {
      throw new PanoptesError('conflict', 'server-side model key encryption is not configured');
    }
    let sealed: ReturnType<typeof sealModelProviderSecret>;
    try {
      sealed = sealModelProviderSecret('openrouter', input.api_key, masterKey);
    } finally {
      masterKey.fill(0);
    }
    const current = await readSettings(ctx.db, true);
    const now = ctx.now();
    await ctx.db`
      insert into model_provider_secrets
        (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint,
         updated_at, updated_by)
      values
        ('openrouter', ${sealed.keyVersion}, ${sealed.iv}, ${sealed.ciphertext},
         ${sealed.authTag}, ${sealed.keyMasked}, ${sealed.keyFingerprint}, ${now}, ${actorId})
      on conflict (provider) do update set
        key_version = excluded.key_version,
        iv = excluded.iv,
        ciphertext = excluded.ciphertext,
        auth_tag = excluded.auth_tag,
        key_masked = excluded.key_masked,
        key_fingerprint = excluded.key_fingerprint,
        updated_at = excluded.updated_at,
        updated_by = excluded.updated_by`;
    const localFileKeyPresent = (await readOpenRouterKey(env)) !== null;
    const isActiveOpenRouter = current.row.active_provider === 'openrouter';
    const fileKeyPresent = isActiveOpenRouter
      ? current.row.file_key_present || localFileKeyPresent
      : localFileKeyPresent;
    // Mark key_present immediately and clear stale check/spend status only when OpenRouter is active
    // so modifying OpenRouter credentials never clobbers another active provider's status.
    if (isActiveOpenRouter) {
      await ctx.db`
        update model_settings
        set key_present = true,
            file_key_present = ${fileKeyPresent},
            key_seen_at = ${now},
            key_check = null,
            key_checked_at = null,
            key_limit_micros = null,
            key_limit_reset = null,
            key_usage_month_micros = null,
            key_usage_day_micros = null`;
    }
    const keySource: ModelKeySource = fileKeyPresent ? 'secret_file' : 'ui_encrypted';
    return {
      provider: 'openrouter' as const,
      key_source: keySource,
      key_present: true,
      key_masked: sealed.keyMasked,
      key_fingerprint: sealed.keyFingerprint,
      key_updated_at: now,
    };
  },
});

export const modelsKeyClear = defineCapability({
  name: 'models.key_clear',
  title: 'Remove UI OpenRouter API key',
  description:
    'Deletes the encrypted UI-managed OpenRouter API key from model_provider_secrets and updates ' +
    'provider key presence. A mounted host secret file is untouched. Signed-in administrators ' +
    'only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({}),
  output: z.object({
    provider: z.enum(MODEL_PROVIDERS),
    cleared: z.boolean(),
    key_source: z.enum(MODEL_KEY_SOURCES),
    key_present: z.boolean(),
  }),
  async handler(ctx) {
    await assertActiveAdmin(ctx.db, ctx.actor);
    const env = ctx.env ?? process.env;
    const current = await readSettings(ctx.db, true);
    const deleted = await ctx.db<{ provider: string }[]>`
      delete from model_provider_secrets where provider = 'openrouter' returning provider`;
    const localFileKeyPresent = (await readOpenRouterKey(env)) !== null;
    const isActiveOpenRouter = current.row.active_provider === 'openrouter';
    const fileKeyPresent = isActiveOpenRouter
      ? current.row.file_key_present || localFileKeyPresent
      : localFileKeyPresent;
    const now = ctx.now();
    if (isActiveOpenRouter) {
      if (fileKeyPresent) {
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
      provider: 'openrouter' as const,
      cleared: deleted.length > 0,
      key_source: fileKeyPresent ? ('secret_file' as const) : ('none' as const),
      key_present: fileKeyPresent,
    };
  },
});

export const modelsStatusGet = defineCapability({
  name: 'models.status_get',
  title: 'Read model provider status',
  description:
    'Returns whether model use is on, whether a provider key is available (from a mounted secret ' +
    'file or encrypted UI storage), safe masked metadata and updated time for a UI key, whether ' +
    'UI key encryption is configured on the host, the last key check with limit and usage in ' +
    'micro-dollars, whether usage has reached a cap and any held profile. The credential itself ' +
    'is never returned.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({}),
  output: z.object({
    as_of: z.date(),
    enabled: z.boolean(),
    key_present: z.boolean(),
    key_source: z.enum(MODEL_KEY_SOURCES),
    key_masked: z.string().nullable(),
    key_updated_at: z.date().nullable(),
    ui_key_available: z.boolean(),
    key_seen_at: z.date().nullable(),
    key_check: z.enum(MODEL_KEY_CHECKS).nullable(),
    key_checked_at: z.date().nullable(),
    key_limit_micros: z.int().nullable(),
    key_limit_reset: z.enum(MODEL_KEY_RESETS).nullable(),
    key_usage_month_micros: z.int().nullable(),
    key_usage_day_micros: z.int().nullable(),
    provider_over_cap: z.boolean(),
    held: z.array(z.enum(MODEL_PROFILES)),
  }),
  async handler(ctx) {
    const env = ctx.env ?? process.env;
    const { row, releases } = await readSettings(ctx.db);
    const gatewayActive = row.active_provider === 'litellm';
    const [secretRows, fileKey, uiKeyAvailable] = await Promise.all([
      ctx.db<{ key_masked: string; updated_at: Date }[]>`
        select key_masked, updated_at from model_provider_secrets
        where provider = ${gatewayActive ? 'litellm' : 'openrouter'}
          and key_masked <> ${LITELLM_EXTERNAL_AUTH_SENTINEL}`,
      gatewayActive ? null : readOpenRouterKey(env),
      hasModelKeyEncryptionKey(env),
    ]);
    const secretRow = secretRows[0];
    const fileKeyPresent = row.file_key_present || fileKey !== null;
    const keyPresent = fileKeyPresent || secretRow !== undefined || row.key_present;
    const keySource: ModelKeySource = fileKeyPresent
      ? 'secret_file'
      : secretRow !== undefined
        ? 'ui_encrypted'
        : row.key_present
          ? ((gatewayActive ? providerStatusOf(row, 'litellm').key_source : null) ?? 'secret_file')
          : 'none';
    return {
      as_of: ctx.now(),
      enabled: row.enabled,
      key_present: keyPresent,
      key_source: keySource,
      key_masked: secretRow?.key_masked ?? null,
      key_updated_at: secretRow?.updated_at ?? null,
      ui_key_available: uiKeyAvailable,
      key_seen_at: row.key_seen_at,
      key_check: row.key_check,
      key_checked_at: row.key_checked_at,
      key_limit_micros: row.key_limit_micros,
      key_limit_reset: row.key_limit_reset,
      key_usage_month_micros: row.key_usage_month_micros,
      key_usage_day_micros: row.key_usage_day_micros,
      provider_over_cap: overProviderCap(row),
      held: await heldProfiles(ctx.db, releases),
    };
  },
});

export const modelsCapabilities = [
  modelsSettingsGet,
  modelsSettingsSet,
  modelsKeySet,
  modelsKeyClear,
  modelsUsageSummary,
  modelsUsageList,
  modelsStatusGet,
] as const;
