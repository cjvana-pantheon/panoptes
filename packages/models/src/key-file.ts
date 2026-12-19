// Each provider credential lives in one server-side file. It is read for each call and held only
// for that call. It never comes from an environment value, and no error or log line carries it.
import { open, type FileHandle } from 'node:fs/promises';
import { isAbsolute } from 'node:path';
import type { ModelProviderName } from '@panoptes/core';
import { PROVIDER_KEY_SHAPES } from './secret-box.js';

export type Environment = Readonly<Record<string, string | undefined>>;

// https://openrouter.ai/docs/api_reference/authentication: `sk-or-v1-` followed by 64 lowercase
// hexadecimal characters, 73 characters in total.
const OPENROUTER_FILE_KEY = /^sk-or-v1-[0-9a-f]{64}$/;
const MAX_FILE_BYTES = 512;

export const PROVIDER_KEY_FILE_ENV: Readonly<Record<ModelProviderName, string>> = Object.freeze({
  openrouter: 'PANOPTES_OPENROUTER_KEY_FILE',
  anthropic: 'PANOPTES_ANTHROPIC_KEY_FILE',
  openai: 'PANOPTES_OPENAI_KEY_FILE',
  gemini: 'PANOPTES_GEMINI_KEY_FILE',
  ollama: 'PANOPTES_OLLAMA_KEY_FILE',
});

async function readKeyFromAbsoluteFile(
  path: string | undefined,
  pattern: RegExp,
  maxBytes: number
): Promise<string | null> {
  if (!path || path.includes('\0') || !isAbsolute(path)) return null;
  let file: FileHandle | undefined;
  try {
    file = await open(path, 'r');
    const stats = await file.stat();
    if (!stats.isFile() || stats.size > maxBytes) return null;
    const key = (await file.readFile('utf8')).replace(/\r?\n$/, '');
    return pattern.test(key) ? key : null;
  } catch {
    return null;
  } finally {
    await file?.close().catch(() => undefined);
  }
}

/**
 * The key from the file named by PANOPTES_OPENROUTER_KEY_FILE, or null when the setting is absent or
 * not an absolute path, or the file is missing, unreadable, not a regular file, larger than a key
 * or not exactly one key with an optional final line break.
 */
export async function readOpenRouterKey(env: Environment): Promise<string | null> {
  return readKeyFromAbsoluteFile(env.PANOPTES_OPENROUTER_KEY_FILE, OPENROUTER_FILE_KEY, 256);
}

/**
 * Reads a mounted server-side secret file for any supported LLM provider.
 * OpenRouter retains its strict 64-hex key file format; other providers validate against
 * PROVIDER_KEY_SHAPES.
 */
export async function readProviderKeyFile(
  provider: ModelProviderName,
  env: Environment,
  overridePath?: string
): Promise<string | null> {
  if (provider === 'openrouter') {
    const path = overridePath ?? env.PANOPTES_OPENROUTER_KEY_FILE;
    return readKeyFromAbsoluteFile(path, OPENROUTER_FILE_KEY, 256);
  }
  const envName = PROVIDER_KEY_FILE_ENV[provider];
  const path = overridePath ?? env[envName];
  return readKeyFromAbsoluteFile(path, PROVIDER_KEY_SHAPES[provider], MAX_FILE_BYTES);
}
