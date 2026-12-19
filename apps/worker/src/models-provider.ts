// Resolves the active configured LLM provider for worker cycles (models health check
// and server-side case investigations) across all 5 providers:
// OpenRouter, Anthropic, OpenAI, Google Gemini, and local/self-hosted Ollama.
import {
  type ModelProvider,
  type ModelProviderName,
  modelProviderSecretFromRow,
  modelSettingsFromRow,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import {
  type CreateModelProviderOptions,
  type Environment,
  createModelProvider,
  openModelProviderSecret,
  readModelKeyEncryptionKey,
  readProviderKeyFile,
} from '@panoptes/models';

export interface ActiveWorkerProvider {
  readonly name: ModelProviderName;
  readonly provider: ModelProvider;
  readonly fileKeyPresent: boolean;
  readonly endpointUrl: string | null;
  readonly defaultModel: string | null;
  readonly zdrEnforced: boolean;
}

export async function resolveWorkerProviderSecret(
  db: Sql,
  provider: ModelProviderName,
  env: Environment
): Promise<string | null> {
  const fromFile = await readProviderKeyFile(provider, env);
  if (fromFile !== null) return fromFile;

  const masterKey = await readModelKeyEncryptionKey(env);
  if (masterKey === null) return null;
  try {
    const [row] = await db`
      select provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint,
             updated_at, updated_by, endpoint_url, zdr_enforced, default_model, metadata
      from model_provider_secrets
      where provider = ${provider}`;
    if (!row) return null;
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
  } finally {
    masterKey.fill(0);
  }
}

export async function resolveActiveWorkerProvider(
  db: Sql,
  env: Environment,
  options: Pick<CreateModelProviderOptions, 'fetch' | 'ollamaPolicy' | 'resolveHost'> = {}
): Promise<ActiveWorkerProvider> {
  const [settingsRaw] = await db`select * from model_settings`;
  const settings = modelSettingsFromRow(settingsRaw);
  const name = settings.active_provider;

  const [secretMeta] = await db<
    { endpoint_url: string | null; zdr_enforced: boolean; default_model: string | null }[]
  >`
    select endpoint_url, zdr_enforced, default_model
    from model_provider_secrets
    where provider = ${name}`;

  const endpointUrl = secretMeta?.endpoint_url ?? null;
  const defaultModel = secretMeta?.default_model ?? null;
  const zdrEnforced = secretMeta?.zdr_enforced ?? true;
  const fileKeyPresent = (await readProviderKeyFile(name, env)) !== null;

  const provider = createModelProvider(name, {
    env,
    ...(options.fetch ? { fetch: options.fetch } : {}),
    ...(options.ollamaPolicy ? { ollamaPolicy: options.ollamaPolicy } : {}),
    ...(options.resolveHost ? { resolveHost: options.resolveHost } : {}),
    ...(endpointUrl !== null ? { endpointUrl } : {}),
    ...(defaultModel !== null ? { defaultModel } : {}),
    resolveKey: () => resolveWorkerProviderSecret(db, name, env),
  });

  return {
    name,
    provider,
    fileKeyPresent,
    endpointUrl,
    defaultModel,
    zdrEnforced,
  };
}
