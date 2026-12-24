// Each provider credential lives in one server-side file. It is read for each call and held only
// for that call. It never comes from an environment value, and no error or log line carries it.
import { constants } from 'node:fs';
import { lstat, open, readlink, realpath, type FileHandle } from 'node:fs/promises';
import path, { isAbsolute } from 'node:path';
import type { ModelProviderName } from '@panoptes/core';
import { LITELLM_BEARER_SHAPE, PROVIDER_KEY_SHAPES } from './secret-box.js';

export type Environment = Readonly<Record<string, string | undefined>>;

// https://openrouter.ai/docs/api_reference/authentication: `sk-or-v1-` followed by 64 lowercase
// hexadecimal characters, 73 characters in total.
const OPENROUTER_FILE_KEY = /^sk-or-v1-[0-9a-f]{64}$/;
const MAX_FILE_BYTES = 512;
const MAX_GATEWAY_TOKEN_FILE_BYTES = 4096;
const K8S_DATA_LINK_PATTERN = /^\.\.data\/([^/\\\0]+)$/;
const K8S_DATA_DIR_PATTERN = /^\.\.[A-Za-z0-9._-]+$/;

export const PROVIDER_KEY_FILE_ENV: Readonly<Record<ModelProviderName, string>> = Object.freeze({
  openrouter: 'PANOPTES_OPENROUTER_KEY_FILE',
  anthropic: 'PANOPTES_ANTHROPIC_KEY_FILE',
  openai: 'PANOPTES_OPENAI_KEY_FILE',
  gemini: 'PANOPTES_GEMINI_KEY_FILE',
  ollama: 'PANOPTES_OLLAMA_KEY_FILE',
  llamacpp: 'PANOPTES_LLAMACPP_KEY_FILE',
  litellm: 'PANOPTES_LITELLM_KEY_FILE',
});

/**
 * Reads a secret file safely without following arbitrary symlinks, while supporting
 * Kubernetes projected Secret volumes (`..data/<key>` in the same directory) and
 * restricted file permissions (`0400`/`0440`/`0600`/`0640`, rejecting world-readable
 * and group-writable modes). Returns null on any safety violation or I/O error.
 *
 * `allowWorldReadable` is for projected identity tokens only: the kubelet writes them as `0644`
 * unless the pod sets `runAsUser` or `fsGroup`.
 */
export async function readRestrictedSecretFileBytes(
  filePath: string | undefined,
  maxBytes: number,
  { allowWorldReadable = false }: { readonly allowWorldReadable?: boolean } = {}
): Promise<Buffer | null> {
  if (!filePath || filePath.includes('\0') || !isAbsolute(filePath)) return null;
  let file: FileHandle | undefined;
  try {
    try {
      file = await open(filePath, constants.O_RDONLY | constants.O_NOFOLLOW);
    } catch (openError) {
      const code = (openError as NodeJS.ErrnoException | undefined)?.code;
      if (code !== 'ELOOP' && code !== 'EMLINK') return null;
      const linkStat = await lstat(filePath);
      if (!linkStat.isSymbolicLink()) return null;
      const linkTarget = await readlink(filePath);
      const match = K8S_DATA_LINK_PATTERN.exec(linkTarget);
      const keyName = match?.[1];
      if (!keyName || keyName === '.' || keyName === '..') return null;
      const dir = path.dirname(filePath);
      const dataLink = path.join(dir, '..data');
      const dataStat = await lstat(dataLink);
      let targetDir: string;
      if (dataStat.isSymbolicLink()) {
        const dataTarget = await readlink(dataLink);
        if (dataTarget === '..' || !K8S_DATA_DIR_PATTERN.test(dataTarget)) return null;
        targetDir = path.join(dir, dataTarget);
      } else if (dataStat.isDirectory()) {
        targetDir = dataLink;
      } else {
        return null;
      }
      const candidate = path.join(targetDir, keyName);
      const [realDir, realCandidate] = await Promise.all([realpath(dir), realpath(candidate)]);
      const rel = path.relative(realDir, realCandidate);
      if (path.isAbsolute(rel) || rel === '' || rel === '..' || rel.startsWith('..' + path.sep)) {
        return null;
      }
      file = await open(candidate, constants.O_RDONLY | constants.O_NOFOLLOW);
    }
    const stats = await file.stat();
    if (!stats.isFile() || stats.size === 0 || stats.size > maxBytes) return null;
    const forbiddenModes = allowWorldReadable ? 0o022 : 0o027;
    if (process.platform !== 'win32' && (stats.mode & forbiddenModes) !== 0) return null;
    return await file.readFile();
  } catch {
    return null;
  } finally {
    await file?.close().catch(() => undefined);
  }
}

async function readKeyFromAbsoluteFile(
  filePath: string | undefined,
  pattern: RegExp,
  maxBytes: number
): Promise<string | null> {
  const raw = await readRestrictedSecretFileBytes(filePath, maxBytes);
  if (raw === null) return null;
  try {
    const key = new TextDecoder('utf-8', { fatal: true }).decode(raw).replace(/\r?\n$/, '');
    return pattern.test(key) ? key : null;
  } catch {
    return null;
  } finally {
    raw.fill(0);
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
  if (provider === 'litellm') {
    return readKeyFromAbsoluteFile(path, LITELLM_BEARER_SHAPE, MAX_GATEWAY_TOKEN_FILE_BYTES);
  }
  return readKeyFromAbsoluteFile(path, PROVIDER_KEY_SHAPES[provider], MAX_FILE_BYTES);
}
