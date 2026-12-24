// The model provider cycle. Every pass gives up reservations a stopped process left behind,
// settling each at its reserved bound, and checks whether this worker can read credentials for
// the active LLM provider (OpenRouter, Anthropic, OpenAI, Google Gemini, local Ollama, local llama.cpp, or LiteLLM).
// While model use is on and credentials are present, it probes key/endpoint health every fifteen
// minutes and updates model_settings + provider_status without holding a DB connection during HTTP.
// An administrator can ask for a gateway check at any time. Only this service has a mounted or
// brokered gateway key, so it also reports where the key comes from and which models it reaches.
// It asks a broker for a key only while model use is on or somebody asked for a check.
import {
  type ProviderStatus,
  mergeProviderStatus,
  providerStatusOf,
  reapModelCalls,
  recordModelKeyCheck,
  recordModelKeyPresence,
} from '@panoptes/capabilities';
import { MODEL_KEY_CHECK_INTERVAL_MS, modelSettingsFromRow } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { type Environment, readOpenRouterKey } from '@panoptes/models';
import { type ActiveWorkerProvider, resolveWorkerProvider } from './models-provider.js';

/** Whether this process can read a valid OpenRouter key from PANOPTES_OPENROUTER_KEY_FILE. */
export async function hasOpenRouterKeyFile(env: Environment): Promise<boolean> {
  return (await readOpenRouterKey(env)) !== null;
}

async function mergeChanged(
  db: Sql,
  { name }: ActiveWorkerProvider,
  before: ProviderStatus,
  after: Partial<Pick<ProviderStatus, 'key_source' | 'check' | 'detail'>>
): Promise<void> {
  const same = (Object.keys(after) as (keyof typeof after)[]).every(
    (field) => before[field] === after[field]
  );
  if (!same) await mergeProviderStatus(db, name, after);
}

async function checkProvider(
  db: Sql,
  now: Date,
  loaded: ActiveWorkerProvider,
  /** When an administrator asked for this check, which then also lists the models. */
  requestedAt: string | null,
  signal?: AbortSignal
): Promise<void> {
  const status = await loaded.provider.keyStatus(signal);
  if (signal?.aborted) return;
  const basis = { saved: loaded.saved, requestedAt };
  const stored = await recordModelKeyCheck(db, now, status, loaded.name, basis);
  if (!stored || !status.ok || requestedAt === null || loaded.discover === undefined) return;
  const found = await loaded.discover(signal);
  if (!found.ok || signal?.aborted) return;
  const { source, models, truncated, skipped } = found;
  await mergeProviderStatus(db, loaded.name, {
    discovery: {
      source,
      models: [...models],
      truncated,
      skipped,
      endpoint_url: loaded.provider.endpointUrl ?? null,
      checked_at: now.toISOString(),
    },
  });
}

export async function modelsCycleWith(
  db: Sql,
  now: Date,
  env: Environment,
  signal?: AbortSignal,
  fetcher?: typeof fetch
): Promise<void> {
  if (signal?.aborted) return;
  await reapModelCalls(db, now);
  if (signal?.aborted) return;

  const transport = fetcher ? { fetch: fetcher } : {};
  const [raw] = await db`select * from model_settings`;
  const current = modelSettingsFromRow(raw);
  const requestedAt = providerStatusOf(current, 'litellm').requested_at;
  const active = await resolveWorkerProvider(db, current.active_provider, env, transport);
  // A gateway key file can be readable and still not usable for the saved address.
  const keySource = await active.provider.keySource?.({
    exchange: current.enabled || requestedAt !== null,
  });
  const filePresent = keySource === undefined ? active.fileKeyPresent : keySource === 'secret_file';
  const present =
    keySource === undefined
      ? filePresent || (await active.provider.keyPresent())
      : keySource !== 'none';
  const settings = await recordModelKeyPresence(db, now, present, filePresent);
  const reported = providerStatusOf(settings, active.name);
  if (keySource !== undefined) {
    await mergeChanged(db, active, reported, { key_source: keySource });
  }
  if (signal?.aborted) return;

  // The administrator who asked for this check may not have selected the gateway or turned model
  // use on yet.
  if (requestedAt !== null) {
    const gateway =
      active.name === 'litellm'
        ? active
        : await resolveWorkerProvider(db, 'litellm', env, transport);
    if (gateway !== active) {
      await mergeProviderStatus(db, 'litellm', {
        key_source: (await gateway.provider.keySource?.()) ?? 'none',
      });
    }
    await checkProvider(db, now, gateway, requestedAt, signal);
    if (gateway === active || signal?.aborted) return;
  }

  if (!settings.enabled) return;
  if (!settings.key_present) {
    // Without this an old "ok" would stay beside a key that is gone.
    const status = await active.provider.keyStatus(signal);
    if (!status.ok && !signal?.aborted) {
      await mergeChanged(db, active, reported, {
        check: status.error,
        detail: status.detail ?? null,
      });
    }
    return;
  }

  const last = settings.key_checked_at;
  const recovered = reported.check === 'key_missing';
  if (!recovered && last !== null && now.getTime() - last.getTime() < MODEL_KEY_CHECK_INTERVAL_MS) {
    return;
  }
  await checkProvider(db, now, active, null, signal);
}

export const modelsCycle = (db: Sql, now: Date, signal?: AbortSignal) =>
  modelsCycleWith(db, now, process.env, signal);
