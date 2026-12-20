// Local account password policy, scrypt hashing, and constant-time verification.
// Zero third-party dependencies: uses Node.js built-in node:crypto only.

import { randomBytes, scrypt as scryptCallback, timingSafeEqual } from 'node:crypto';
import { PanoptesError } from '@panoptes/core';

export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128;

const SCRYPT_N = 32768;
const SCRYPT_R = 8;
const SCRYPT_P = 1;
const SCRYPT_KEYLEN = 64;
const SCRYPT_SALT_BYTES = 16;
const SCRYPT_MAXMEM = 64 * 1024 * 1024;

const MIN_VERIFY_N = 16384;
const MAX_VERIFY_N = 65536;
const MAX_VERIFY_R = 16;
const MAX_VERIFY_P = 4;
const MAX_VERIFY_ESTIMATED_MEM = 64 * 1024 * 1024;

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const POSITIVE_INT_RE = /^[1-9][0-9]*$/;
const NUL = String.fromCharCode(0);

// Fixed dummy salt/hash used when an account does not exist or has no local password
// so verification timing does not leak account existence.
const DUMMY_SALT = Buffer.alloc(SCRYPT_SALT_BYTES, 0x5a);
const DUMMY_HASH = Buffer.alloc(SCRYPT_KEYLEN, 0xa5);

interface ParsedScryptHash {
  N: number;
  r: number;
  p: number;
  salt: Buffer;
  hash: Buffer;
}

function deriveScrypt(
  password: string,
  salt: Buffer,
  keylen: number,
  options: { N: number; r: number; p: number; maxmem: number }
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scryptCallback(password, salt, keylen, options, (error, derivedKey) => {
      if (error) reject(error);
      else resolve(derivedKey);
    });
  });
}

function parseStrictBase64Url(value: string, minBytes: number, maxBytes: number): Buffer | null {
  if (!BASE64URL_RE.test(value)) return null;
  const decoded = Buffer.from(value, 'base64url');
  if (decoded.length < minBytes || decoded.length > maxBytes) return null;
  if (decoded.toString('base64url') !== value) return null;
  return decoded;
}

function parseStoredHash(storedHash: string): ParsedScryptHash | null {
  const parts = storedHash.split('$');
  if (parts.length !== 6 || parts[0] !== 'scrypt') return null;
  const [, nText, rText, pText, saltText, hashText] = parts;
  if (
    nText === undefined ||
    rText === undefined ||
    pText === undefined ||
    saltText === undefined ||
    hashText === undefined
  ) {
    return null;
  }
  if (
    !POSITIVE_INT_RE.test(nText) ||
    !POSITIVE_INT_RE.test(rText) ||
    !POSITIVE_INT_RE.test(pText)
  ) {
    return null;
  }
  const N = Number(nText);
  const r = Number(rText);
  const p = Number(pText);
  if (
    !Number.isSafeInteger(N) ||
    !Number.isSafeInteger(r) ||
    !Number.isSafeInteger(p) ||
    N < MIN_VERIFY_N ||
    N > MAX_VERIFY_N ||
    (N & (N - 1)) !== 0 ||
    r < 1 ||
    r > MAX_VERIFY_R ||
    p < 1 ||
    p > MAX_VERIFY_P
  ) {
    return null;
  }
  if (128 * N * r * p > MAX_VERIFY_ESTIMATED_MEM) return null;
  const salt = parseStrictBase64Url(saltText, 16, 64);
  const hash = parseStrictBase64Url(hashText, 32, 128);
  if (!salt || !hash) return null;
  return { N, r, p, salt, hash };
}

/**
 * Enforces Panoptes local password policy:
 * - 12 to 128 characters
 * - no NUL bytes or unpaired surrogates
 * - not whitespace-only
 * - not composed of a single repeated character
 */
export function validatePasswordPolicy(plain: string): void {
  if (typeof plain !== 'string') {
    throw new PanoptesError('invalid_input', 'Password must be a string.');
  }
  if (plain.includes(NUL) || !plain.isWellFormed()) {
    throw new PanoptesError(
      'invalid_input',
      'Password must not contain NUL bytes or invalid Unicode characters.'
    );
  }
  if (plain.length < PASSWORD_MIN_LENGTH || plain.length > PASSWORD_MAX_LENGTH) {
    throw new PanoptesError(
      'invalid_input',
      `Password must be between ${PASSWORD_MIN_LENGTH} and ${PASSWORD_MAX_LENGTH} characters.`
    );
  }
  if (plain.trim().length === 0) {
    throw new PanoptesError('invalid_input', 'Password must not be whitespace only.');
  }
  const chars = [...plain];
  if (chars.length > 0 && chars.every((ch) => ch === chars[0])) {
    throw new PanoptesError(
      'invalid_input',
      'Password must not consist of a single repeated character.'
    );
  }
}

/**
 * Validates policy and hashes `plain` using Node.js built-in scrypt
 * (`N=32768, r=8, p=1, keylen=64, 16-byte random salt`).
 */
export async function hashPassword(plain: string): Promise<string> {
  validatePasswordPolicy(plain);
  const salt = randomBytes(SCRYPT_SALT_BYTES);
  const derived = await deriveScrypt(plain, salt, SCRYPT_KEYLEN, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString('base64url')}$${derived.toString('base64url')}`;
}

/**
 * Verifies `plain` against a stored scrypt hash in constant time.
 * Always executes a full scrypt derivation even when `storedHash` is null or invalid
 * so response timing does not leak account existence.
 */
export async function verifyPassword(plain: string, storedHash: string | null): Promise<boolean> {
  const usablePlain =
    typeof plain === 'string' &&
    plain.length > 0 &&
    plain.length <= PASSWORD_MAX_LENGTH &&
    !plain.includes(NUL) &&
    plain.isWellFormed();
  const parsed = storedHash !== null ? parseStoredHash(storedHash) : null;

  if (!usablePlain || !parsed) {
    const dummyInput = typeof plain === 'string' ? plain.slice(0, PASSWORD_MAX_LENGTH) : '';
    const derived = await deriveScrypt(dummyInput, DUMMY_SALT, SCRYPT_KEYLEN, {
      N: SCRYPT_N,
      r: SCRYPT_R,
      p: SCRYPT_P,
      maxmem: SCRYPT_MAXMEM,
    });
    timingSafeEqual(derived, DUMMY_HASH);
    return false;
  }

  const maxmem = Math.min(
    128 * 1024 * 1024,
    Math.max(SCRYPT_MAXMEM, 128 * parsed.N * parsed.r * parsed.p * 2)
  );
  const derived = await deriveScrypt(plain, parsed.salt, parsed.hash.length, {
    N: parsed.N,
    r: parsed.r,
    p: parsed.p,
    maxmem,
  });
  return derived.length === parsed.hash.length && timingSafeEqual(derived, parsed.hash);
}
