import { randomBytes } from 'node:crypto';
import { chmod, mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  MODEL_KEY_ENCRYPTION_KEY_ENV,
  fingerprintOpenRouterKey,
  hasModelKeyEncryptionKey,
  isValidOpenRouterKey,
  maskOpenRouterKey,
  openModelProviderSecret,
  parseModelKeyEncryptionKey,
  readModelKeyEncryptionKey,
  sealModelProviderSecret,
} from './secret-box.js';

// Assembled from parts; synthetic fixture key only.
const SAMPLE_KEY = ['sk', 'or', 'v1', '0123456789abcdef'.repeat(4)].join('-');
const ALT_KEY = ['sk', 'or', 'v1', 'AbCdEf1234567890_XYZ'].join('-');

let dir: string;

beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'panoptes-secret-box-'));
});

afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe('OpenRouter key shape validation and metadata', () => {
  it('accepts valid sk-or-v1 keys of printable ASCII length 20..256', () => {
    expect(isValidOpenRouterKey(SAMPLE_KEY)).toBe(true);
    expect(isValidOpenRouterKey(ALT_KEY)).toBe(true);
    expect(isValidOpenRouterKey('sk-or-v1-' + 'a'.repeat(11))).toBe(true);
    expect(isValidOpenRouterKey('sk-or-v1-' + 'z'.repeat(247))).toBe(true);
    expect(maskOpenRouterKey(SAMPLE_KEY)).toBe('sk-or-v1-...cdef');
    expect(maskOpenRouterKey(ALT_KEY)).toBe('sk-or-v1-..._XYZ');
    expect(fingerprintOpenRouterKey(SAMPLE_KEY)).toMatch(/^[0-9a-f]{64}$/);
    expect(fingerprintOpenRouterKey(SAMPLE_KEY)).not.toBe(fingerprintOpenRouterKey(ALT_KEY));
  });

  it('rejects malformed, whitespace, control, non-ASCII, short or oversized keys without echoing them', () => {
    const invalid = [
      '',
      'sk-or-v2-' + 'a'.repeat(64),
      'sk-or-v1-' + 'a'.repeat(10),
      'sk-or-v1-' + 'a'.repeat(248),
      ' ' + SAMPLE_KEY,
      SAMPLE_KEY + ' ',
      SAMPLE_KEY + '\n',
      'sk-or-v1-abc def123456789',
      'sk-or-v1-abc\tdef123456789',
      'sk-or-v1-abc\u0000def123456789',
      'sk-or-v1-abc\u00e9def123456789',
    ];
    for (const candidate of invalid) {
      expect(isValidOpenRouterKey(candidate), JSON.stringify(candidate)).toBe(false);
      expect(() => maskOpenRouterKey(candidate)).toThrow('Invalid OpenRouter API key shape');
      expect(() => fingerprintOpenRouterKey(candidate)).toThrow('Invalid OpenRouter API key shape');
    }
  });
});

describe('master encryption key file reading', () => {
  it('reads 32 raw bytes, 64 hex chars and 44 base64 chars from an absolute file path', async () => {
    const raw = randomBytes(32);

    const rawFile = join(dir, 'raw.key');
    await writeFile(rawFile, raw, { mode: 0o600 });
    const readRaw = await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: rawFile });
    expect(readRaw?.equals(raw)).toBe(true);
    expect(await hasModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: rawFile })).toBe(true);

    const hexFile = join(dir, 'hex.key');
    await writeFile(hexFile, raw.toString('hex') + '\n', { mode: 0o600 });
    const readHex = await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: hexFile });
    expect(readHex?.equals(raw)).toBe(true);

    const b64File = join(dir, 'b64.key');
    await writeFile(b64File, raw.toString('base64') + '\r\n', { mode: 0o600 });
    const readB64 = await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: b64File });
    expect(readB64?.equals(raw)).toBe(true);
  });

  it('refuses env-value literals, relative paths, directories, all-zero keys and malformed files', async () => {
    const hexKey = randomBytes(32).toString('hex');
    expect(await readModelKeyEncryptionKey({})).toBeNull();
    expect(await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: '' })).toBeNull();
    expect(await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: hexKey })).toBeNull();
    expect(
      await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: 'relative/key.file' })
    ).toBeNull();
    expect(
      await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: join(dir, 'missing.key') })
    ).toBeNull();

    const subDir = join(dir, 'a-dir');
    await mkdir(subDir);
    expect(await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: subDir })).toBeNull();

    const zeroFile = join(dir, 'zero.key');
    await writeFile(zeroFile, Buffer.alloc(32, 0), { mode: 0o600 });
    expect(
      await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: zeroFile })
    ).toBeNull();

    const badFile = join(dir, 'bad.key');
    await writeFile(badFile, 'not-a-valid-key\n', { mode: 0o600 });
    expect(await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: badFile })).toBeNull();

    const bigFile = join(dir, 'big.key');
    await writeFile(bigFile, randomBytes(300), { mode: 0o600 });
    expect(await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: bigFile })).toBeNull();

    // Non-canonical base64 with non-zero trailing bits is refused.
    const nonCanonical = Buffer.alloc(32, 1).toString('base64');
    const mutated = nonCanonical.slice(0, 42) + 'B=';
    expect(parseModelKeyEncryptionKey(Buffer.from(mutated, 'utf8'))).toBeNull();
  });

  it('supports Kubernetes 0440 group-read and ..data/<key> symlinks while rejecting world-readable, group-writable, and escaping symlinks', async () => {
    const raw = randomBytes(32);

    const groupRead = join(dir, 'group-read.key');
    await writeFile(groupRead, raw.toString('hex') + '\n', { mode: 0o440 });
    await chmod(groupRead, 0o440);
    const readGroup = await readModelKeyEncryptionKey({
      [MODEL_KEY_ENCRYPTION_KEY_ENV]: groupRead,
    });
    expect(readGroup?.equals(raw)).toBe(true);

    const worldRead = join(dir, 'world-read.key');
    await writeFile(worldRead, raw.toString('hex') + '\n', { mode: 0o644 });
    await chmod(worldRead, 0o644);
    if (process.platform !== 'win32') {
      expect(
        await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: worldRead })
      ).toBeNull();
    }

    const groupWrite = join(dir, 'group-write.key');
    await writeFile(groupWrite, raw.toString('hex') + '\n', { mode: 0o660 });
    await chmod(groupWrite, 0o660);
    if (process.platform !== 'win32') {
      expect(
        await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: groupWrite })
      ).toBeNull();
    }

    // Valid Kubernetes projected volume layout: mount/master.key -> ..data/master.key -> ..<ts>/master.key
    const k8sDir = join(dir, 'k8s-mount');
    const k8sSnap = join(k8sDir, '..2026_12_19_00_00_00.654321');
    await mkdir(k8sSnap, { recursive: true });
    const k8sLeaf = join(k8sSnap, 'master.key');
    await writeFile(k8sLeaf, raw.toString('hex') + '\n', { mode: 0o440 });
    await chmod(k8sLeaf, 0o440);
    await symlink('..2026_12_19_00_00_00.654321', join(k8sDir, '..data'));
    const k8sMount = join(k8sDir, 'master.key');
    await symlink('..data/master.key', k8sMount);
    const readK8s = await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: k8sMount });
    expect(readK8s?.equals(raw)).toBe(true);

    // Arbitrary symlink and escaping ..data symlink are both refused.
    const arbitraryLink = join(dir, 'arbitrary.key');
    await symlink(groupRead, arbitraryLink);
    expect(
      await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: arbitraryLink })
    ).toBeNull();

    const escapeDir = join(dir, 'k8s-escape');
    await mkdir(escapeDir, { recursive: true });
    await symlink(dir, join(escapeDir, '..data'));
    const escapeMount = join(escapeDir, 'group-read.key');
    await symlink('..data/group-read.key', escapeMount);
    expect(
      await readModelKeyEncryptionKey({ [MODEL_KEY_ENCRYPTION_KEY_ENV]: escapeMount })
    ).toBeNull();
  });
});

describe('AES-256-GCM envelope sealing and opening', () => {
  it('encrypts with fresh random IVs and authenticates ciphertext, IV, tag and master key', () => {
    const key1 = randomBytes(32);
    const key2 = randomBytes(32);

    const a = sealModelProviderSecret('openrouter', SAMPLE_KEY, key1);
    const b = sealModelProviderSecret('openrouter', SAMPLE_KEY, key1);

    expect(a.keyVersion).toBe(1);
    expect(a.iv.byteLength).toBe(12);
    expect(a.authTag.byteLength).toBe(16);
    expect(a.iv.equals(b.iv)).toBe(false);
    expect(a.ciphertext.equals(b.ciphertext)).toBe(false);
    expect(a.ciphertext.toString('utf8')).not.toContain(SAMPLE_KEY);
    expect(a.keyMasked).toBe('sk-or-v1-...cdef');
    expect(a.keyFingerprint).toBe(fingerprintOpenRouterKey(SAMPLE_KEY));

    expect(openModelProviderSecret('openrouter', a, key1)).toBe(SAMPLE_KEY);
    expect(openModelProviderSecret('openrouter', b, key1)).toBe(SAMPLE_KEY);

    // Wrong master key fails cleanly with fixed message.
    expect(() => openModelProviderSecret('openrouter', a, key2)).toThrow(
      'Could not decrypt stored model provider secret'
    );

    // Tampered ciphertext fails authentication.
    const badCipher = Buffer.from(a.ciphertext);
    badCipher[0] = (badCipher[0] ?? 0) ^ 0xff;
    expect(() =>
      openModelProviderSecret('openrouter', { ...a, ciphertext: badCipher }, key1)
    ).toThrow('Could not decrypt stored model provider secret');

    // Tampered IV fails authentication.
    const badIv = Buffer.from(a.iv);
    badIv[0] = (badIv[0] ?? 0) ^ 0x01;
    expect(() => openModelProviderSecret('openrouter', { ...a, iv: badIv }, key1)).toThrow(
      'Could not decrypt stored model provider secret'
    );

    // Tampered auth tag fails authentication.
    const badTag = Buffer.from(a.authTag);
    badTag[0] = (badTag[0] ?? 0) ^ 0x80;
    expect(() => openModelProviderSecret('openrouter', { ...a, authTag: badTag }, key1)).toThrow(
      'Could not decrypt stored model provider secret'
    );

    // Wrong key version is rejected.
    expect(() => openModelProviderSecret('openrouter', { ...a, keyVersion: 2 }, key1)).toThrow(
      'Could not decrypt stored model provider secret'
    );
  });
});
