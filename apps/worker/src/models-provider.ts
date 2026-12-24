// Resolves the active configured LLM provider for worker cycles (models health check
// and server-side case investigations) across all 7 providers:
// OpenRouter, Anthropic, OpenAI, Google Gemini, local/self-hosted Ollama,
// local/self-hosted llama.cpp, and LiteLLM / OpenAI-compatible AI gateways.
import {
  type LoadModelProviderOptions,
  type LoadedModelProvider,
  loadModelProvider,
} from '@panoptes/capabilities';
import { type ModelProviderName, modelSettingsFromRow } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { type Environment, readProviderKeyFile } from '@panoptes/models';

export interface ActiveWorkerProvider extends LoadedModelProvider {
  readonly fileKeyPresent: boolean;
}

export async function resolveWorkerProvider(
  db: Sql,
  name: ModelProviderName,
  env: Environment,
  options: LoadModelProviderOptions = {}
): Promise<ActiveWorkerProvider> {
  const [loaded, fileKey] = await Promise.all([
    loadModelProvider(db, name, env, options),
    readProviderKeyFile(name, env),
  ]);
  return { ...loaded, fileKeyPresent: fileKey !== null };
}

export async function resolveActiveWorkerProvider(
  db: Sql,
  env: Environment,
  options: LoadModelProviderOptions = {}
): Promise<ActiveWorkerProvider> {
  const [settingsRaw] = await db`select * from model_settings`;
  const { active_provider: name } = modelSettingsFromRow(settingsRaw);
  return resolveWorkerProvider(db, name, env, options);
}
