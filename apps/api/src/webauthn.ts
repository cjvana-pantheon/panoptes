// Zero-dependency WebAuthn L2/L3 Passkey registration and assertion verification.
// Uses only Node.js built-in node:crypto (P-256 ES256, Ed25519 EdDSA, RSA-2048+ RS256).

import {
  createHash,
  createPublicKey,
  randomBytes,
  timingSafeEqual,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import { PanoptesError } from '@panoptes/core';

export const SUPPORTED_COSE_ALGORITHMS = [-7, -8, -257] as const;
export type CoseAlgorithm = (typeof SUPPORTED_COSE_ALGORITHMS)[number];

export type CborValue =
  number | string | Uint8Array | boolean | null | CborValue[] | Map<string | number, CborValue>;

export interface CborDecodeOptions {
  maxBytes?: number;
  maxDepth?: number;
}

export interface VerifiedRegistration {
  credentialId: string;
  publicKeySpki: Buffer;
  algorithm: CoseAlgorithm;
  signCount: number;
}

export interface VerifiedAuthentication {
  newSignCount: number;
}

const DEFAULT_MAX_CBOR_BYTES = 16_384;
const DEFAULT_MAX_CBOR_DEPTH = 8;
const MAX_CBOR_COLLECTION_ITEMS = 128;
const MAX_CLIENT_DATA_BYTES = 4_096;
const MAX_AUTH_DATA_BYTES = 4_096;
const MAX_SIGNATURE_BYTES = 1_024;
const MAX_CREDENTIAL_ID_BYTES = 1_023;
const MIN_RSA_MODULUS_BITS = 2048;
const MAX_RSA_MODULUS_BITS = 4096;

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

// ASN.1 DER SubjectPublicKeyInfo prefixes:
// P-256 (id-ecPublicKey 1.2.840.10045.2.1 + prime256v1 1.2.840.10045.3.1.7), followed by 65B 04||x||y
const P256_SPKI_PREFIX = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');
// Ed25519 (id-Ed25519 1.3.101.112), followed by 32B raw public key x
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');

// AuthenticatorData flag bits (WebAuthn L2/L3 Section 6.1)
const FLAG_UP = 0x01; // User Present
const FLAG_AT = 0x40; // Attested Credential Data included
const FLAG_ED = 0x80; // Extension Data included

class WebAuthnFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WebAuthnFormatError';
  }
}

export function generateWebAuthnChallenge(): string {
  return randomBytes(32).toString('base64url');
}

export function decodeStrictBase64Url(input: string, maxBytes: number): Buffer {
  if (typeof input !== 'string' || input.length === 0 || !BASE64URL_RE.test(input)) {
    throw new WebAuthnFormatError('Expected canonical base64url input.');
  }
  const maxEncodedChars = Math.ceil((maxBytes * 4) / 3) + 2;
  if (input.length > maxEncodedChars) {
    throw new WebAuthnFormatError('Encoded input exceeds size bound.');
  }
  const decoded = Buffer.from(input, 'base64url');
  if (decoded.length === 0 || decoded.length > maxBytes) {
    throw new WebAuthnFormatError('Decoded input exceeds size bound.');
  }
  if (decoded.toString('base64url') !== input) {
    throw new WebAuthnFormatError('Non-canonical base64url encoding.');
  }
  return decoded;
}

function timingSafeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function readCborArg(
  view: DataView,
  offset: number,
  end: number,
  additionalInfo: number
): { arg: bigint; nextOffset: number } {
  if (additionalInfo < 24) {
    return { arg: BigInt(additionalInfo), nextOffset: offset };
  }
  if (additionalInfo === 24) {
    if (offset + 1 > end) throw new WebAuthnFormatError('Truncated CBOR uint8.');
    return { arg: BigInt(view.getUint8(offset)), nextOffset: offset + 1 };
  }
  if (additionalInfo === 25) {
    if (offset + 2 > end) throw new WebAuthnFormatError('Truncated CBOR uint16.');
    return { arg: BigInt(view.getUint16(offset, false)), nextOffset: offset + 2 };
  }
  if (additionalInfo === 26) {
    if (offset + 4 > end) throw new WebAuthnFormatError('Truncated CBOR uint32.');
    return { arg: BigInt(view.getUint32(offset, false)), nextOffset: offset + 4 };
  }
  if (additionalInfo === 27) {
    if (offset + 8 > end) throw new WebAuthnFormatError('Truncated CBOR uint64.');
    return { arg: view.getBigUint64(offset, false), nextOffset: offset + 8 };
  }
  throw new WebAuthnFormatError('Unsupported CBOR additional info or indefinite length.');
}

function decodeCborItem(
  bytes: Uint8Array,
  view: DataView,
  offset: number,
  depth: number,
  maxDepth: number
): { value: CborValue; nextOffset: number } {
  if (depth > maxDepth) {
    throw new WebAuthnFormatError('CBOR nesting depth exceeded.');
  }
  if (offset >= bytes.length) {
    throw new WebAuthnFormatError('Unexpected end of CBOR data.');
  }
  const initial = bytes[offset]!;
  const majorType = initial >>> 5;
  const additionalInfo = initial & 0x1f;
  const cursor = offset + 1;

  if (majorType === 0) {
    const { arg, nextOffset } = readCborArg(view, cursor, bytes.length, additionalInfo);
    if (arg > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new WebAuthnFormatError('CBOR unsigned integer exceeds safe integer range.');
    }
    return { value: Number(arg), nextOffset };
  }

  if (majorType === 1) {
    const { arg, nextOffset } = readCborArg(view, cursor, bytes.length, additionalInfo);
    const neg = -1n - arg;
    if (neg < BigInt(Number.MIN_SAFE_INTEGER)) {
      throw new WebAuthnFormatError('CBOR negative integer exceeds safe integer range.');
    }
    return { value: Number(neg), nextOffset };
  }

  if (majorType === 2) {
    const { arg, nextOffset } = readCborArg(view, cursor, bytes.length, additionalInfo);
    if (arg > BigInt(bytes.length - nextOffset)) {
      throw new WebAuthnFormatError('Truncated CBOR byte string.');
    }
    const len = Number(arg);
    const slice = bytes.slice(nextOffset, nextOffset + len);
    return { value: slice, nextOffset: nextOffset + len };
  }

  if (majorType === 3) {
    const { arg, nextOffset } = readCborArg(view, cursor, bytes.length, additionalInfo);
    if (arg > BigInt(bytes.length - nextOffset)) {
      throw new WebAuthnFormatError('Truncated CBOR text string.');
    }
    const len = Number(arg);
    let text: string;
    try {
      text = UTF8_DECODER.decode(bytes.subarray(nextOffset, nextOffset + len));
    } catch {
      throw new WebAuthnFormatError('Invalid UTF-8 in CBOR text string.');
    }
    return { value: text, nextOffset: nextOffset + len };
  }

  if (majorType === 4) {
    const { arg, nextOffset: start } = readCborArg(view, cursor, bytes.length, additionalInfo);
    if (arg > BigInt(MAX_CBOR_COLLECTION_ITEMS)) {
      throw new WebAuthnFormatError('CBOR array exceeds item limit.');
    }
    const len = Number(arg);
    const items: CborValue[] = [];
    let pos = start;
    for (let i = 0; i < len; i += 1) {
      const decoded = decodeCborItem(bytes, view, pos, depth + 1, maxDepth);
      items.push(decoded.value);
      pos = decoded.nextOffset;
    }
    return { value: items, nextOffset: pos };
  }

  if (majorType === 5) {
    const { arg, nextOffset: start } = readCborArg(view, cursor, bytes.length, additionalInfo);
    if (arg > BigInt(MAX_CBOR_COLLECTION_ITEMS)) {
      throw new WebAuthnFormatError('CBOR map exceeds item limit.');
    }
    const len = Number(arg);
    const map = new Map<string | number, CborValue>();
    let pos = start;
    for (let i = 0; i < len; i += 1) {
      const keyItem = decodeCborItem(bytes, view, pos, depth + 1, maxDepth);
      if (typeof keyItem.value !== 'string' && typeof keyItem.value !== 'number') {
        throw new WebAuthnFormatError('Unsupported CBOR map key type.');
      }
      if (map.has(keyItem.value)) {
        throw new WebAuthnFormatError('Duplicate key in CBOR map.');
      }
      const valItem = decodeCborItem(bytes, view, keyItem.nextOffset, depth + 1, maxDepth);
      map.set(keyItem.value, valItem.value);
      pos = valItem.nextOffset;
    }
    return { value: map, nextOffset: pos };
  }

  if (majorType === 7) {
    if (additionalInfo === 20) return { value: false, nextOffset: cursor };
    if (additionalInfo === 21) return { value: true, nextOffset: cursor };
    if (additionalInfo === 22) return { value: null, nextOffset: cursor };
    throw new WebAuthnFormatError('Unsupported CBOR simple value or float.');
  }

  throw new WebAuthnFormatError('Unsupported CBOR major type.');
}

/**
 * Decodes a single strictly bounded CBOR value from `bytes`, rejecting trailing bytes,
 * excessive depth/size, duplicate map keys, indefinite-length encodings, and unsupported types.
 */
export function decodeCbor(bytes: Uint8Array, options?: CborDecodeOptions): CborValue {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_CBOR_BYTES;
  const maxDepth = options?.maxDepth ?? DEFAULT_MAX_CBOR_DEPTH;
  if (bytes.byteLength === 0 || bytes.byteLength > maxBytes) {
    throw new WebAuthnFormatError('CBOR payload size out of bounds.');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const { value, nextOffset } = decodeCborItem(bytes, view, 0, 1, maxDepth);
  if (nextOffset !== bytes.byteLength) {
    throw new WebAuthnFormatError('Unexpected trailing bytes in CBOR payload.');
  }
  return value;
}

function decodeCborPrefix(
  bytes: Uint8Array,
  offset: number,
  maxDepth = DEFAULT_MAX_CBOR_DEPTH
): { value: CborValue; nextOffset: number } {
  if (bytes.byteLength > DEFAULT_MAX_CBOR_BYTES || offset >= bytes.byteLength) {
    throw new WebAuthnFormatError('CBOR prefix out of bounds.');
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return decodeCborItem(bytes, view, offset, 1, maxDepth);
}

function stripLeadingZeroByte(bytes: Uint8Array): Uint8Array {
  let start = 0;
  while (start < bytes.length - 1 && bytes[start] === 0) {
    start += 1;
  }
  return start === 0 ? bytes : bytes.subarray(start);
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let acc = 0n;
  for (const byte of bytes) {
    acc = (acc << 8n) | BigInt(byte);
  }
  return acc;
}

/**
 * Converts a decoded COSE_Key map (`-7` ES256, `-8` EdDSA/Ed25519, `-257` RS256 >= 2048-bit)
 * into a validated ASN.1 DER SubjectPublicKeyInfo buffer.
 */
export function cosePublicKeyToSpki(coseKey: Map<string | number, CborValue>): {
  algorithm: CoseAlgorithm;
  publicKeySpki: Buffer;
} {
  const kty = coseKey.get(1);
  const alg = coseKey.get(3);

  if (alg === -7) {
    // ES256: ECDSA P-256 with SHA-256
    const crv = coseKey.get(-1);
    const x = coseKey.get(-2);
    const y = coseKey.get(-3);
    if (
      kty !== 2 ||
      crv !== 1 ||
      !(x instanceof Uint8Array) ||
      !(y instanceof Uint8Array) ||
      x.byteLength !== 32 ||
      y.byteLength !== 32
    ) {
      throw new WebAuthnFormatError('Invalid ES256 COSE public key parameters.');
    }
    const spki = Buffer.concat([P256_SPKI_PREFIX, Buffer.from([0x04]), x, y]);
    // OpenSSL validates that (x, y) is a real point on prime256v1 (not infinity or invalid curve).
    let key: KeyObject;
    try {
      key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    } catch {
      throw new WebAuthnFormatError('Invalid P-256 public key point.');
    }
    if (key.asymmetricKeyType !== 'ec' || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1') {
      throw new WebAuthnFormatError('Unexpected EC key curve.');
    }
    return { algorithm: -7, publicKeySpki: spki };
  }

  if (alg === -8) {
    // EdDSA: Ed25519
    const crv = coseKey.get(-1);
    const x = coseKey.get(-2);
    if (kty !== 1 || crv !== 6 || !(x instanceof Uint8Array) || x.byteLength !== 32) {
      throw new WebAuthnFormatError('Invalid Ed25519 COSE public key parameters.');
    }
    const spki = Buffer.concat([ED25519_SPKI_PREFIX, x]);
    let key: KeyObject;
    try {
      key = createPublicKey({ key: spki, format: 'der', type: 'spki' });
    } catch {
      throw new WebAuthnFormatError('Invalid Ed25519 public key.');
    }
    if (key.asymmetricKeyType !== 'ed25519') {
      throw new WebAuthnFormatError('Unexpected EdDSA key type.');
    }
    return { algorithm: -8, publicKeySpki: spki };
  }

  if (alg === -257) {
    // RS256: RSASSA-PKCS1-v1_5 with SHA-256 (minimum 2048-bit modulus)
    const rawN = coseKey.get(-1);
    const rawE = coseKey.get(-2);
    if (
      kty !== 3 ||
      !(rawN instanceof Uint8Array) ||
      !(rawE instanceof Uint8Array) ||
      rawN.byteLength < 256 ||
      rawN.byteLength > 513 ||
      rawE.byteLength < 1 ||
      rawE.byteLength > 8
    ) {
      throw new WebAuthnFormatError('Invalid RS256 COSE public key parameters.');
    }
    const n = stripLeadingZeroByte(rawN);
    const e = stripLeadingZeroByte(rawE);
    if (n.byteLength < 256 || n.byteLength > 512) {
      throw new WebAuthnFormatError('RS256 modulus must be between 2048 and 4096 bits.');
    }
    const exponent = bytesToBigInt(e);
    if (exponent < 3n || (exponent & 1n) === 0n) {
      throw new WebAuthnFormatError('Invalid RS256 public exponent.');
    }
    let key: KeyObject;
    try {
      key = createPublicKey({
        key: {
          kty: 'RSA',
          n: Buffer.from(n).toString('base64url'),
          e: Buffer.from(e).toString('base64url'),
        },
        format: 'jwk',
      });
    } catch {
      throw new WebAuthnFormatError('Invalid RSA public key.');
    }
    const modulusBits = key.asymmetricKeyDetails?.modulusLength ?? 0;
    if (
      key.asymmetricKeyType !== 'rsa' ||
      modulusBits < MIN_RSA_MODULUS_BITS ||
      modulusBits > MAX_RSA_MODULUS_BITS
    ) {
      throw new WebAuthnFormatError('RS256 key must be 2048 to 4096 bits.');
    }
    const spki = key.export({ format: 'der', type: 'spki' });
    return { algorithm: -257, publicKeySpki: Buffer.from(spki) };
  }

  throw new WebAuthnFormatError('Unsupported WebAuthn COSE algorithm.');
}

function parseClientDataJson(clientDataJSONBase64Url: string): {
  rawBytes: Buffer;
  parsed: Record<string, unknown>;
} {
  const rawBytes = decodeStrictBase64Url(clientDataJSONBase64Url, MAX_CLIENT_DATA_BYTES);
  let text: string;
  try {
    text = UTF8_DECODER.decode(rawBytes);
  } catch {
    throw new WebAuthnFormatError('clientDataJSON is not valid UTF-8.');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new WebAuthnFormatError('clientDataJSON is not valid JSON.');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new WebAuthnFormatError('clientDataJSON must be a JSON object.');
  }
  return { rawBytes, parsed: parsed as Record<string, unknown> };
}

/**
 * Extracts the candidate challenge string from `clientDataJSON` so the server can atomically
 * look up and consume the matching one-time challenge before cryptographic verification.
 */
export function extractChallengeFromClientData(clientDataJSONBase64Url: string): string | null {
  try {
    const { parsed } = parseClientDataJson(clientDataJSONBase64Url);
    const challenge = parsed.challenge;
    if (
      typeof challenge !== 'string' ||
      challenge.length < 32 ||
      challenge.length > 128 ||
      !BASE64URL_RE.test(challenge)
    ) {
      return null;
    }
    return challenge;
  } catch {
    return null;
  }
}

function verifyClientData(
  clientDataJSONBase64Url: string,
  expectedType: 'webauthn.create' | 'webauthn.get',
  expectedChallenge: string,
  expectedOrigins: readonly string[],
  expectedOrigin?: string
): Buffer {
  const { rawBytes, parsed } = parseClientDataJson(clientDataJSONBase64Url);
  if (parsed.type !== expectedType) {
    throw new WebAuthnFormatError('Unexpected WebAuthn clientData type.');
  }
  if (
    typeof parsed.challenge !== 'string' ||
    !timingSafeStringEqual(parsed.challenge, expectedChallenge)
  ) {
    throw new WebAuthnFormatError('WebAuthn challenge mismatch.');
  }
  if (typeof parsed.origin !== 'string' || !expectedOrigins.includes(parsed.origin)) {
    throw new WebAuthnFormatError('WebAuthn origin not allowed.');
  }
  if (expectedOrigin !== undefined && parsed.origin !== expectedOrigin) {
    throw new WebAuthnFormatError('WebAuthn origin does not match request origin.');
  }
  if (parsed.crossOrigin !== undefined && parsed.crossOrigin !== false) {
    throw new WebAuthnFormatError('Cross-origin WebAuthn requests are not permitted.');
  }
  return createHash('sha256').update(rawBytes).digest();
}

function verifyRpIdHash(authData: Buffer, expectedRpId: string): void {
  const rpIdHash = authData.subarray(0, 32);
  const expectedRpIdHash = createHash('sha256').update(expectedRpId, 'utf8').digest();
  if (!timingSafeEqual(rpIdHash, expectedRpIdHash)) {
    throw new WebAuthnFormatError('WebAuthn rpIdHash mismatch.');
  }
}

function parseTrailingExtensions(authData: Buffer, offset: number, hasExtensions: boolean): void {
  if (!hasExtensions) {
    if (offset !== authData.length) {
      throw new WebAuthnFormatError('Unexpected trailing bytes in authenticatorData.');
    }
    return;
  }
  if (offset >= authData.length) {
    throw new WebAuthnFormatError('Missing extension data when ED flag is set.');
  }
  const ext = decodeCborPrefix(authData, offset);
  if (!(ext.value instanceof Map) || ext.nextOffset !== authData.length) {
    throw new WebAuthnFormatError('Invalid authenticatorData extensions CBOR.');
  }
}

/**
 * Verifies a WebAuthn registration (`navigator.credentials.create`) response and extracts the
 * credential ID, validated SPKI DER public key, COSE algorithm, and initial sign count.
 */
export function verifyRegistrationResponse(params: {
  clientDataJSON: string;
  attestationObject: string;
  expectedChallenge: string;
  expectedOrigins: readonly string[];
  expectedOrigin?: string;
  expectedRpId: string;
}): VerifiedRegistration {
  try {
    verifyClientData(
      params.clientDataJSON,
      'webauthn.create',
      params.expectedChallenge,
      params.expectedOrigins,
      params.expectedOrigin
    );

    const attestationBytes = decodeStrictBase64Url(
      params.attestationObject,
      DEFAULT_MAX_CBOR_BYTES
    );
    const attestation = decodeCbor(attestationBytes);
    if (!(attestation instanceof Map)) {
      throw new WebAuthnFormatError('attestationObject must be a CBOR map.');
    }
    const fmt = attestation.get('fmt');
    const authDataRaw = attestation.get('authData');
    const attStmt = attestation.get('attStmt');
    if (
      typeof fmt !== 'string' ||
      fmt.length === 0 ||
      !(authDataRaw instanceof Uint8Array) ||
      !(attStmt instanceof Map)
    ) {
      throw new WebAuthnFormatError('Malformed attestationObject fields.');
    }

    const authData = Buffer.from(authDataRaw);
    if (authData.length < 37 + 16 + 2 || authData.length > MAX_AUTH_DATA_BYTES) {
      throw new WebAuthnFormatError('Invalid registration authenticatorData length.');
    }
    verifyRpIdHash(authData, params.expectedRpId);
    const flags = authData[32]!;
    if ((flags & FLAG_UP) === 0) {
      throw new WebAuthnFormatError('User presence flag (UP) must be set.');
    }
    if ((flags & FLAG_AT) === 0) {
      throw new WebAuthnFormatError('Attested credential data flag (AT) must be set.');
    }
    const signCount = authData.readUInt32BE(33);
    // Bytes 37..53 hold the 16-byte AAGUID.
    const credIdLen = authData.readUInt16BE(53);
    if (credIdLen < 1 || credIdLen > MAX_CREDENTIAL_ID_BYTES) {
      throw new WebAuthnFormatError('Invalid credentialId length.');
    }
    const coseOffset = 55 + credIdLen;
    if (authData.length <= coseOffset) {
      throw new WebAuthnFormatError('Truncated credentialId or public key in authenticatorData.');
    }
    const credentialId = authData.subarray(55, coseOffset).toString('base64url');
    const coseDecoded = decodeCborPrefix(authData, coseOffset);
    if (!(coseDecoded.value instanceof Map)) {
      throw new WebAuthnFormatError('Credential public key must be a CBOR map.');
    }
    parseTrailingExtensions(authData, coseDecoded.nextOffset, (flags & FLAG_ED) !== 0);

    const { algorithm, publicKeySpki } = cosePublicKeyToSpki(coseDecoded.value);
    return { credentialId, publicKeySpki, algorithm, signCount };
  } catch (error) {
    if (error instanceof PanoptesError) throw error;
    throw new PanoptesError('invalid_input', 'Passkey registration could not be verified.');
  }
}

/**
 * Verifies a WebAuthn authentication (`navigator.credentials.get`) assertion against a stored
 * SPKI public key, COSE algorithm, and monotonic sign count.
 */
export function verifyAuthenticationResponse(params: {
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  expectedChallenge: string;
  expectedOrigins: readonly string[];
  expectedOrigin?: string;
  expectedRpId: string;
  publicKeySpki: Uint8Array;
  algorithm: number;
  storedSignCount: number;
}): VerifiedAuthentication {
  try {
    const clientDataHash = verifyClientData(
      params.clientDataJSON,
      'webauthn.get',
      params.expectedChallenge,
      params.expectedOrigins,
      params.expectedOrigin
    );
    const authData = decodeStrictBase64Url(params.authenticatorData, MAX_AUTH_DATA_BYTES);
    if (authData.length < 37) {
      throw new WebAuthnFormatError('Invalid assertion authenticatorData length.');
    }
    verifyRpIdHash(authData, params.expectedRpId);
    const flags = authData[32]!;
    if ((flags & FLAG_UP) === 0) {
      throw new WebAuthnFormatError('User presence flag (UP) must be set.');
    }
    if ((flags & FLAG_AT) !== 0) {
      throw new WebAuthnFormatError('Assertion authenticatorData must not set AT flag.');
    }
    parseTrailingExtensions(authData, 37, (flags & FLAG_ED) !== 0);

    const newSignCount = authData.readUInt32BE(33);
    const signature = decodeStrictBase64Url(params.signature, MAX_SIGNATURE_BYTES);

    const publicKey = createPublicKey({
      key: Buffer.from(params.publicKeySpki),
      format: 'der',
      type: 'spki',
    });

    let hashAlgorithm: string | null;
    if (params.algorithm === -7) {
      if (
        publicKey.asymmetricKeyType !== 'ec' ||
        publicKey.asymmetricKeyDetails?.namedCurve !== 'prime256v1'
      ) {
        throw new WebAuthnFormatError('Stored key does not match ES256 algorithm.');
      }
      hashAlgorithm = 'sha256';
    } else if (params.algorithm === -8) {
      if (publicKey.asymmetricKeyType !== 'ed25519') {
        throw new WebAuthnFormatError('Stored key does not match EdDSA algorithm.');
      }
      hashAlgorithm = null;
    } else if (params.algorithm === -257) {
      if (
        publicKey.asymmetricKeyType !== 'rsa' ||
        (publicKey.asymmetricKeyDetails?.modulusLength ?? 0) < MIN_RSA_MODULUS_BITS
      ) {
        throw new WebAuthnFormatError('Stored key does not match RS256 algorithm.');
      }
      hashAlgorithm = 'sha256';
    } else {
      throw new WebAuthnFormatError('Unsupported stored passkey algorithm.');
    }

    const signedBytes = Buffer.concat([authData, clientDataHash]);
    const valid = cryptoVerify(hashAlgorithm, signedBytes, publicKey, signature);
    if (!valid) {
      throw new WebAuthnFormatError('WebAuthn assertion signature is invalid.');
    }

    // Enforce signCount monotonicity whenever either stored or reported counter is non-zero.
    // Authentic passkey sync providers that do not implement hardware counters report 0 -> 0.
    if (params.storedSignCount > 0 || newSignCount > 0) {
      if (newSignCount <= params.storedSignCount) {
        throw new WebAuthnFormatError('Authenticator signCount did not increase.');
      }
    }

    return { newSignCount };
  } catch (error) {
    if (error instanceof PanoptesError) throw error;
    throw new PanoptesError('unauthenticated', 'Passkey sign-in could not be verified.');
  }
}
