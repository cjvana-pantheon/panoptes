// The model provider cycle. Every pass gives up reservations a stopped process left behind,
// settling each at its reserved bound, and checks whether this worker can read credentials for
// the active LLM provider (OpenRouter, Anthropic, OpenAI, Google Gemini, local Ollama, or local llama.cpp).
// While model use is on and credentials are present, it probes key/endpoint health every fifteen
// minutes and updates model_settings + provider_status without holding a DB connection during HTTP.
import {
  reapModelCalls,
  recordModelKeyCheck,
  recordModelKeyPresence,
} from '@panoptes/capabilities';
import {
  MODEL_KEY_CHECK_INTERVAL_MS,
  type ModelKeyStatus,
  type ModelProviderName,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { type Environment, readOpenRouterKey } from '@panoptes/models';
import { resolveActiveWorkerProvider } from './models-provider.js';

/** Whether this process can read a valid OpenRouter key from PANOPTES_OPENROUTER_KEY_FILE. */
export async function hasOpenRouterKeyFile(env: Environment): Promise<boolean> {
  return (await readOpenRouterKey(env)) !== null;
}

async function recordProviderStatus(
  db: Sql,
  provider: ModelProviderName,
  now: Date,
  status: ModelKeyStatus
): Promise<void> {
  const entry = {
    check: status.ok ? 'ok' : status.error,
    checked_at: now.toISOString(),
  };
  await db`
    update model_settings
    set provider_status = jsonb_set(
      coalesce(provider_status, '{}'::jsonb),
      ${[provider]},
      ${db.json(entry)}::jsonb,
      true
    )`;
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

  const active = await resolveActiveWorkerProvider(db, env, {
    ...(fetcher ? { fetch: fetcher } : {}),
  });
  const present = active.fileKeyPresent || (await active.provider.keyPresent());
  const settings = await recordModelKeyPresence(db, now, present, active.fileKeyPresent);
  if (signal?.aborted || !settings.enabled || !settings.key_present) return;

  const last = settings.key_checked_at;
  if (last !== null && now.getTime() - last.getTime() < MODEL_KEY_CHECK_INTERVAL_MS) return;
  const status = await active.provider.keyStatus(signal);
  if (signal?.aborted) return;
  await recordModelKeyCheck(db, now, status);
  await recordProviderStatus(db, active.name, now, status);
}

export const modelsCycle = (db: Sql, now: Date, signal?: AbortSignal) =>
  modelsCycleWith(db, now, process.env, signal);
