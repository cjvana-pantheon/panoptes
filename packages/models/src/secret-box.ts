// Envelope AES-256-GCM secret box for UI-managed model provider keys and alert sink credentials.
// The 32-byte host master key is read strictly from the server-side file named by
// PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE (never from an environment value directly).
// Plaintext keys never enter logs, errors, audit records, backups or the database.
import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync } from 'node:crypto';
import { MODEL_PROVIDERS, type ModelProviderName } from '@panoptes/core';
import { type Environment, readRestrictedSecretFileBytes } from './key-file.js';

export const MODEL_KEY_ENCRYPTION_KEY_ENV = 'PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE';
export const SECRET_BOX_VERSION = 1 as const;
export const SECRET_BOX_KEY_BYTES = 32;
export const SECRET_BOX_IV_BYTES = 12;
export const SECRET_BOX_TAG_BYTES = 16;

const MAX_KEY_FILE_BYTES = 256;
const MAX_OPAQUE_SECRET_BYTES = 3072;

// OpenRouter key shape: starts with sk-or-v1-, printable ASCII only (0x21..0x7E, no spaces or
// control characters), total length 20..256 characters.
export const OPENROUTER_KEY_SHAPE = /^sk-or-v1-[!-~]{11,247}$/;
export const ANTHROPIC_KEY_SHAPE = /^sk-ant-[A-Za-z0-9_-]{20,240}$/;
export const OPENAI_KEY_SHAPE = /^sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,240}$/;
export const GEMINI_KEY_SHAPE = /^AIza[0-9A-Za-z_-]{30,60}$/;
export const OLLAMA_NO_AUTH_SENTINEL = 'local-no-auth' as const;
export const OLLAMA_KEY_SHAPE = /^(?:local-no-auth|[!-~]{8,256})$/;
export const LLAMACPP_NO_AUTH_SENTINEL = 'local-no-auth' as const;
export const LLAMACPP_KEY_SHAPE = /^(?:local-no-auth|[!-~]{8,256})$/;
export const LITELLM_EXTERNAL_AUTH_SENTINEL = 'external-auth' as const;
export const LITELLM_KEY_SHAPE = /^[!-~]{8,512}$/;
/**
 * A gateway key from a mounted file, a broker or a local helper. These are never stored, so they
 * can be longer than a vault entry, as a JWT is.
 */
export const LITELLM_BEARER_SHAPE = /^[!-~]{8,4096}$/;

export const PROVIDER_KEY_SHAPES: Readonly<Record<ModelProviderName, RegExp>> = Object.freeze({
  openrouter: OPENROUTER_KEY_SHAPE,
  anthropic: ANTHROPIC_KEY_SHAPE,
  openai: OPENAI_KEY_SHAPE,
  gemini: GEMINI_KEY_SHAPE,
  ollama: OLLAMA_KEY_SHAPE,
  llamacpp: LLAMACPP_KEY_SHAPE,
  litellm: LITELLM_KEY_SHAPE,
});

const HEX_KEY = /^[0-9a-fA-F]{64}$/;
const BASE64_KEY = /^[A-Za-z0-9+/]{43}=$/;

export interface EncryptedModelProviderSecret {
  readonly keyVersion: number;
  readonly iv: Uint8Array;
  readonly ciphertext: Uint8Array;
  readonly authTag: Uint8Array;
}

export interface SealedModelProviderSecret extends EncryptedModelProviderSecret {
  readonly provider: ModelProviderName;
  readonly keyVersion: typeof SECRET_BOX_VERSION;
  readonly iv: Buffer;
  readonly ciphertext: Buffer;
  readonly authTag: Buffer;
  readonly keyMasked: string;
  readonly keyFingerprint: string;
}

export interface SealedOpaqueSecret extends EncryptedModelProviderSecret {
  readonly keyVersion: typeof SECRET_BOX_VERSION;
  readonly iv: Buffer;
  readonly ciphertext: Buffer;
  readonly authTag: Buffer;
  readonly secretMasked: string;
  readonly secretFingerprint: string;
}

function isSupportedProvider(provider: string): provider is ModelProviderName {
  return (MODEL_PROVIDERS as readonly string[]).includes(provider);
}

/** Whether `value` matches the accepted key shape for `provider`. */
export function isValidProviderKey(provider: ModelProviderName, value: string): boolean {
  if (!isSupportedProvider(provider)) return false;
  return PROVIDER_KEY_SHAPES[provider].test(value);
}

/** Whether `value` can be sent to a gateway as a bearer key without ever being stored. */
export function isValidGatewayBearer(value: string): boolean {
  return LITELLM_BEARER_SHAPE.test(value);
}

/** Whether `value` matches the accepted OpenRouter API key shape. */
export function isValidOpenRouterKey(value: string): boolean {
  return OPENROUTER_KEY_SHAPE.test(value);
}

/** Masked display form safe for UI status and metadata (length 4..64). */
export function maskProviderKey(provider: ModelProviderName, apiKey: string): string {
  if (!isValidProviderKey(provider, apiKey)) {
    throw new RangeError(
      provider === 'openrouter'
        ? 'Invalid OpenRouter API key shape'
        : 'Invalid provider API key shape'
    );
  }
  switch (provider) {
    case 'openrouter':
      return `sk-or-v1-...${apiKey.slice(-4)}`;
    case 'anthropic':
      return `sk-ant-...${apiKey.slice(-4)}`;
    case 'openai':
      return apiKey.startsWith('sk-proj-')
        ? `sk-proj-...${apiKey.slice(-4)}`
        : apiKey.startsWith('sk-svcacct-')
          ? `sk-svcacct-...${apiKey.slice(-4)}`
          : `sk-...${apiKey.slice(-4)}`;
    case 'gemini':
      return `AIza...${apiKey.slice(-4)}`;
    case 'ollama':
      return apiKey === OLLAMA_NO_AUTH_SENTINEL ? 'local-no-auth' : `ollama-...${apiKey.slice(-4)}`;
    case 'llamacpp':
      return apiKey === LLAMACPP_NO_AUTH_SENTINEL
        ? 'local-no-auth'
        : `llamacpp-...${apiKey.slice(-4)}`;
    case 'litellm':
      return apiKey === LITELLM_EXTERNAL_AUTH_SENTINEL
        ? LITELLM_EXTERNAL_AUTH_SENTINEL
        : apiKey.startsWith('sk-')
          ? `sk-...${apiKey.slice(-4)}`
          : `litellm-...${apiKey.slice(-4)}`;
  }
}

/** Masked display form (`sk-or-v1-...<last4>`) safe for UI status and metadata. */
export function maskOpenRouterKey(apiKey: string): string {
  return maskProviderKey('openrouter', apiKey);
}

/** Lowercase 64-char hex scrypt fingerprint of a validated provider key. */
export function fingerprintProviderKey(provider: ModelProviderName, apiKey: string): string {
  if (!isValidProviderKey(provider, apiKey)) {
    throw new RangeError(
      provider === 'openrouter'
        ? 'Invalid OpenRouter API key shape'
        : 'Invalid provider API key shape'
    );
  }
  return scryptSync(apiKey, `panoptes:provider_key_fingerprint:v1:${provider}`, 32).toString('hex');
}

/** Lowercase SHA-256 hex fingerprint of the key, safe for deduplication and metadata. */
export function fingerprintOpenRouterKey(apiKey: string): string {
  return fingerprintProviderKey('openrouter', apiKey);
}

function aadFor(provider: ModelProviderName): Buffer {
  return Buffer.from(`panoptes:model_provider_secret:v1:${provider}`, 'utf8');
}

/** Context-bound AAD for an encrypted alert sink secret row. */
export function alertSinkSecretAad(sinkId: string): string {
  return `panoptes:alert_sink_secret:v1:${sinkId}`;
}

/** Safe masked display preview (4..64 chars) for an opaque webhook URL, token, or signing secret. */
export function maskOpaqueSecret(plaintext: string): string {
  const trimmed = plaintext.trim();
  if (trimmed.length === 0) {
    throw new RangeError('Secret value must not be empty');
  }
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      const parsed = new URL(trimmed);
      const tail = trimmed.slice(-4);
      const preview = `${parsed.protocol}//${parsed.host}/...${tail}`;
      return preview.length <= 64 ? preview : `https://...${tail}`;
    } catch {
      // Fall through to generic token masking.
    }
  }
  if (trimmed.length >= 12) {
    return `${trimmed.slice(0, 4)}...${trimmed.slice(-4)}`;
  }
  if (trimmed.length >= 6) {
    return `****${trimmed.slice(-2)}`;
  }
  return '****';
}

export function fingerprintOpaqueSecret(plaintext: string): string {
  return createHash('sha256').update(plaintext, 'utf8').digest('hex');
}

function isAllZero(bytes: Uint8Array): boolean {
  let acc = 0;
  for (const byte of bytes) acc |= byte;
  return acc === 0;
}

/**
 * Parses a 32-byte host encryption key from raw file bytes:
 * - exactly 32 raw bytes, OR
 * - 64 hexadecimal characters (with optional trailing newline), OR
 * - 44 canonical standard base64 characters (with optional trailing newline).
 * Returns null for any other format or an all-zero key.
 */
export function parseModelKeyEncryptionKey(raw: Uint8Array): Buffer | null {
  if (raw.byteLength === 0 || raw.byteLength > MAX_KEY_FILE_BYTES) return null;
  if (raw.byteLength === SECRET_BOX_KEY_BYTES) {
    const key = Buffer.from(raw);
    if (isAllZero(key)) {
      key.fill(0);
      return null;
    }
    return key;
  }
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(raw).replace(/\r?\n$/, '');
  } catch {
    return null;
  }
  let key: Buffer | null = null;
  if (HEX_KEY.test(text)) {
    key = Buffer.from(text, 'hex');
  } else if (BASE64_KEY.test(text)) {
    const decoded = Buffer.from(text, 'base64');
    if (decoded.byteLength === SECRET_BOX_KEY_BYTES && decoded.toString('base64') === text) {
      key = decoded;
    } else {
      decoded.fill(0);
    }
  }
  if (key === null || key.byteLength !== SECRET_BOX_KEY_BYTES) {
    key?.fill(0);
    return null;
  }
  if (isAllZero(key)) {
    key.fill(0);
    return null;
  }
  return key;
}

/**
 * Reads the 32-byte host master key from the file named by PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE
 * (or a direct absolute path). Never reads raw key material from an environment value.
 */
export async function readModelKeyEncryptionKey(
  envOrPath: Environment | string | undefined
): Promise<Buffer | null> {
  const filePath =
    typeof envOrPath === 'string' ? envOrPath : envOrPath?.[MODEL_KEY_ENCRYPTION_KEY_ENV];
  const raw = await readRestrictedSecretFileBytes(filePath, MAX_KEY_FILE_BYTES);
  if (raw === null) return null;
  try {
    return parseModelKeyEncryptionKey(raw);
  } finally {
    raw.fill(0);
  }
}

/** Returns true when a valid 32-byte host encryption key file is configured and readable. */
export async function hasModelKeyEncryptionKey(
  envOrPath: Environment | string | undefined
): Promise<boolean> {
  const key = await readModelKeyEncryptionKey(envOrPath);
  if (key === null) return false;
  key.fill(0);
  return true;
}

/** Encrypts a validated provider API key using AES-256-GCM with fresh 96-bit IV and AAD. */
export function sealModelProviderSecret(
  provider: ModelProviderName,
  plaintext: string,
  masterKey: Uint8Array
): SealedModelProviderSecret {
  if (!isSupportedProvider(provider)) {
    throw new RangeError('Unsupported model provider');
  }
  if (masterKey.byteLength !== SECRET_BOX_KEY_BYTES || isAllZero(masterKey)) {
    throw new RangeError('Invalid encryption key');
  }
  if (!isValidProviderKey(provider, plaintext)) {
    throw new RangeError(
      provider === 'openrouter'
        ? 'Invalid OpenRouter API key shape'
        : 'Invalid provider API key shape'
    );
  }
  const iv = randomBytes(SECRET_BOX_IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', masterKey, iv, {
    authTagLength: SECRET_BOX_TAG_BYTES,
  });
  cipher.setAAD(aadFor(provider));
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    provider,
    keyVersion: SECRET_BOX_VERSION,
    iv,
    ciphertext,
    authTag,
    keyMasked: maskProviderKey(provider, plaintext),
    keyFingerprint: fingerprintProviderKey(provider, plaintext),
  };
}

/** Decrypts and authenticates a stored model provider secret. Never echoes key material on error. */
export function openModelProviderSecret(
  provider: ModelProviderName,
  sealed: EncryptedModelProviderSecret,
  masterKey: Uint8Array
): string {
  if (
    !isSupportedProvider(provider) ||
    masterKey.byteLength !== SECRET_BOX_KEY_BYTES ||
    isAllZero(masterKey) ||
    sealed.keyVersion !== SECRET_BOX_VERSION ||
    sealed.iv.byteLength !== SECRET_BOX_IV_BYTES ||
    sealed.authTag.byteLength !== SECRET_BOX_TAG_BYTES ||
    sealed.ciphertext.byteLength === 0
  ) {
    throw new Error('Could not decrypt stored model provider secret');
  }
  let plainBytes: Buffer | undefined;
  try {
    const decipher = createDecipheriv('aes-256-gcm', masterKey, sealed.iv, {
      authTagLength: SECRET_BOX_TAG_BYTES,
    });
    decipher.setAAD(aadFor(provider));
    decipher.setAuthTag(sealed.authTag);
    plainBytes = Buffer.concat([decipher.update(sealed.ciphertext), decipher.final()]);
    const plaintext = new TextDecoder('utf-8', { fatal: true }).decode(plainBytes);
    if (!isValidProviderKey(provider, plaintext)) {
      throw new Error('Could not decrypt stored model provider secret');
    }
    return plaintext;
  } catch {
    throw new Error('Could not decrypt stored model provider secret');
  } finally {
    plainBytes?.fill(0);
  }
}

/**
 * Encrypts an arbitrary secret (such as an alert sink webhook URL, API token, or HMAC signing key)
 * with AES-256-GCM, a fresh 96-bit IV, and context-bound AAD. Never echoes plaintext on error.
 */
export function sealOpaqueSecret(
  aad: string,
  plaintext: string,
  masterKey: Uint8Array
): SealedOpaqueSecret {
  if (aad.trim().length === 0 || aad.length > 256) {
    throw new RangeError('Invalid secret AAD');
  }
  if (masterKey.byteLength !== SECRET_BOX_KEY_BYTES || isAllZero(masterKey)) {
    throw new RangeError('Invalid encryption key');
  }
  const bytes = Buffer.byteLength(plaintext, 'utf8');
  if (
    bytes === 0 ||
    bytes > MAX_OPAQUE_SECRET_BYTES ||
    plaintext.includes('\0') ||
    !plaintext.isWellFormed()
  ) {
    throw new RangeError('Invalid secret value');
  }
  const iv = randomBytes(SECRET_BOX_IV_BYTES);
  const cipher = createCipheriv('aes-256-gcm', masterKey, iv, {
    authTagLength: SECRET_BOX_TAG_BYTES,
  });
  cipher.setAAD(Buffer.from(aad, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return {
    keyVersion: SECRET_BOX_VERSION,
    iv,
    ciphertext,
    authTag,
    secretMasked: maskOpaqueSecret(plaintext),
    secretFingerprint: fingerprintOpaqueSecret(plaintext),
  };
}

/** Decrypts and authenticates an opaque sealed secret with exact AAD verification. */
export function openOpaqueSecret(
  aad: string,
  sealed: EncryptedModelProviderSecret,
  masterKey: Uint8Array
): string {
  if (
    aad.trim().length === 0 ||
    masterKey.byteLength !== SECRET_BOX_KEY_BYTES ||
    isAllZero(masterKey) ||
    sealed.keyVersion !== SECRET_BOX_VERSION ||
    sealed.iv.byteLength !== SECRET_BOX_IV_BYTES ||
    sealed.authTag.byteLength !== SECRET_BOX_TAG_BYTES ||
    sealed.ciphertext.byteLength === 0
  ) {
    throw new Error('Could not decrypt stored secret');
  }
  let plainBytes: Buffer | undefined;
  try {
    const decipher = createDecipheriv('aes-256-gcm', masterKey, sealed.iv, {
      authTagLength: SECRET_BOX_TAG_BYTES,
    });
    decipher.setAAD(Buffer.from(aad, 'utf8'));
    decipher.setAuthTag(sealed.authTag);
    plainBytes = Buffer.concat([decipher.update(sealed.ciphertext), decipher.final()]);
    const plaintext = new TextDecoder('utf-8', { fatal: true }).decode(plainBytes);
    if (plaintext.length === 0 || plaintext.includes('\0')) {
      throw new Error('Could not decrypt stored secret');
    }
    return plaintext;
  } catch {
    throw new Error('Could not decrypt stored secret');
  } finally {
    plainBytes?.fill(0);
  }
}
