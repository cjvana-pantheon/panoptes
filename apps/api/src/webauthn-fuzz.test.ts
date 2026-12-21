import { createHash, generateKeyPairSync, sign as cryptoSign, type KeyObject } from 'node:crypto';
import { PanoptesError } from '@panoptes/core';
import { describe, expect, it } from 'vitest';
import {
  cosePublicKeyToSpki,
  decodeCbor,
  decodeStrictBase64Url,
  extractChallengeFromClientData,
  generateWebAuthnChallenge,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
  type CborValue,
  type CoseAlgorithm,
} from './webauthn.js';

function resolveFuzzIterations(defaultRuns: number): number {
  const raw = process.env.PANOPTES_FUZZ_ITERATIONS;
  if (!raw) return defaultRuns;
  const parsed = Number.parseInt(raw, 10);
  if (!Number.isFinite(parsed) || parsed < 100) return defaultRuns;
  return Math.min(parsed, 25_000);
}

function resolveFuzzSeed(defaultSeed: number): number {
  const raw = process.env.PANOPTES_FUZZ_SEED;
  if (!raw) return defaultSeed;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) ? parsed >>> 0 : defaultSeed;
}

const FUZZ_ITERATIONS = resolveFuzzIterations(500);
const FUZZ_SEED = resolveFuzzSeed(20261221);

interface SeededRng {
  nextU32(): number;
  nextInt(maxExclusive: number): number;
  pick<T>(items: readonly T[]): T;
  bytes(len: number): Buffer;
}

function createMulberry32(seed: number): SeededRng {
  let state = seed >>> 0;
  const nextU32 = (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return (t ^ (t >>> 14)) >>> 0;
  };
  const nextInt = (maxExclusive: number): number => {
    if (maxExclusive <= 1) return 0;
    return nextU32() % maxExclusive;
  };
  const pick = <T>(items: readonly T[]): T => {
    const chosen = items[nextInt(items.length)];
    if (chosen === undefined) throw new Error('Empty PRNG pool');
    return chosen;
  };
  const bytes = (len: number): Buffer => {
    const out = Buffer.allocUnsafe(len);
    let i = 0;
    while (i + 4 <= len) {
      out.writeUInt32BE(nextU32(), i);
      i += 4;
    }
    while (i < len) {
      out[i] = nextU32() & 0xff;
      i += 1;
    }
    return out;
  };
  return { nextU32, nextInt, pick, bytes };
}

function encodeCborHeader(major: number, length: number): Buffer {
  const prefix = major << 5;
  if (length < 24) return Buffer.from([prefix | length]);
  if (length <= 0xff) return Buffer.from([prefix | 24, length]);
  if (length <= 0xffff) {
    const buf = Buffer.alloc(3);
    buf[0] = prefix | 25;
    buf.writeUInt16BE(length, 1);
    return buf;
  }
  const buf = Buffer.alloc(5);
  buf[0] = prefix | 26;
  buf.writeUInt32BE(length, 1);
  return buf;
}

function encodeCbor(value: unknown): Buffer {
  if (typeof value === 'number') {
    if (value >= 0) return encodeCborHeader(0, value);
    return encodeCborHeader(1, -1 - value);
  }
  if (typeof value === 'string') {
    const raw = Buffer.from(value, 'utf8');
    return Buffer.concat([encodeCborHeader(3, raw.length), raw]);
  }
  if (value instanceof Uint8Array) {
    return Buffer.concat([encodeCborHeader(2, value.byteLength), Buffer.from(value)]);
  }
  if (typeof value === 'boolean') {
    return Buffer.from([value ? 0xf5 : 0xf4]);
  }
  if (value === null) {
    return Buffer.from([0xf6]);
  }
  if (Array.isArray(value)) {
    return Buffer.concat([encodeCborHeader(4, value.length), ...value.map(encodeCbor)]);
  }
  if (value instanceof Map) {
    const parts: Buffer[] = [encodeCborHeader(5, value.size)];
    for (const [k, v] of value.entries()) {
      parts.push(encodeCbor(k), encodeCbor(v));
    }
    return Buffer.concat(parts);
  }
  throw new Error('Unsupported test CBOR value');
}

function assertWebAuthnFormatError(fn: () => unknown): void {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(Error);
  expect(caught).not.toBeInstanceOf(RangeError);
  expect(caught).not.toBeInstanceOf(TypeError);
  expect((caught as Error).name).toBe('WebAuthnFormatError');
}

function assertPanoptesError(fn: () => unknown, code: 'invalid_input' | 'unauthenticated'): void {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(PanoptesError);
  expect((caught as PanoptesError).code).toBe(code);
}

interface SyntheticKeyFixture {
  algorithm: CoseAlgorithm;
  credentialId: Buffer;
  cosePublicKey: Map<string | number, CborValue>;
  publicKeySpki: Buffer;
  privateKey: KeyObject;
}

function createFixture(algorithm: CoseAlgorithm, seedByte: number): SyntheticKeyFixture {
  const credentialId = Buffer.alloc(32, seedByte);
  if (algorithm === -7) {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const jwk = publicKey.export({ format: 'jwk' });
    const cosePublicKey = new Map<string | number, CborValue>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, Buffer.from(jwk.x ?? '', 'base64url')],
      [-3, Buffer.from(jwk.y ?? '', 'base64url')],
    ]);
    const { publicKeySpki } = cosePublicKeyToSpki(cosePublicKey);
    return { algorithm, credentialId, cosePublicKey, publicKeySpki, privateKey };
  }
  if (algorithm === -8) {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const jwk = publicKey.export({ format: 'jwk' });
    const cosePublicKey = new Map<string | number, CborValue>([
      [1, 1],
      [3, -8],
      [-1, 6],
      [-2, Buffer.from(jwk.x ?? '', 'base64url')],
    ]);
    const { publicKeySpki } = cosePublicKeyToSpki(cosePublicKey);
    return { algorithm, credentialId, cosePublicKey, publicKeySpki, privateKey };
  }
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  const cosePublicKey = new Map<string | number, CborValue>([
    [1, 3],
    [3, -257],
    [-1, Buffer.from(jwk.n ?? '', 'base64url')],
    [-2, Buffer.from(jwk.e ?? '', 'base64url')],
  ]);
  const { publicKeySpki } = cosePublicKeyToSpki(cosePublicKey);
  return { algorithm, credentialId, cosePublicKey, publicKeySpki, privateKey };
}

function buildAuthDataForRegistration(
  fixture: SyntheticKeyFixture,
  opts: {
    rpId?: string;
    flags?: number;
    signCount?: number;
    credIdLenOverride?: number;
    coseBytesOverride?: Buffer;
    trailingBytes?: Buffer;
  } = {}
): Buffer {
  const rpIdHash = createHash('sha256')
    .update(opts.rpId ?? 'panoptes.example.test', 'utf8')
    .digest();
  const flags = opts.flags ?? 0x41;
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE((opts.signCount ?? 0) >>> 0, 0);
  const aaguid = Buffer.alloc(16, 0);
  const credLen = Buffer.alloc(2);
  credLen.writeUInt16BE(opts.credIdLenOverride ?? fixture.credentialId.length, 0);
  const coseBytes = opts.coseBytesOverride ?? encodeCbor(fixture.cosePublicKey);
  const trailing = opts.trailingBytes ?? Buffer.alloc(0);
  return Buffer.concat([
    rpIdHash,
    Buffer.from([flags]),
    counter,
    aaguid,
    credLen,
    fixture.credentialId,
    coseBytes,
    trailing,
  ]);
}

function buildClientData(
  type: string,
  challenge: string,
  origin: string,
  extra?: Record<string, unknown>
): Buffer {
  return Buffer.from(JSON.stringify({ type, challenge, origin, ...extra }), 'utf8');
}

function signAssertion(
  fixture: SyntheticKeyFixture,
  authData: Buffer,
  clientDataBytes: Buffer
): Buffer {
  const clientDataHash = createHash('sha256').update(clientDataBytes).digest();
  const signedBytes = Buffer.concat([authData, clientDataHash]);
  return cryptoSign(fixture.algorithm === -8 ? null : 'sha256', signedBytes, fixture.privateKey);
}

describe('WebAuthn adversarial CBOR, COSE, and protocol fuzzing', () => {
  const rpId = 'panoptes.example.test';
  const origin = 'https://panoptes.example.test';
  const allowedOrigins = [origin];
  const es256 = createFixture(-7, 0x11);
  const ed25519 = createFixture(-8, 0x22);
  const rs256 = createFixture(-257, 0x33);

  it('fuzzes decodeCbor against truncated streams, indefinite markers, uint64 overflow, deep nesting, duplicate keys, and invalid UTF-8', () => {
    const rng = createMulberry32(FUZZ_SEED ^ 0xa11ce001);

    // 1. Targeted structural attacks that must NEVER cause RangeError, OOM, or stack overflow
    const targetedBadPayloads: readonly Buffer[] = [
      // Empty & oversized (> 16384 bytes)
      Buffer.alloc(0),
      Buffer.alloc(16_385, 0x00),
      // Indefinite-length markers across bstr/tstr/array/map & stray break
      Buffer.from([0x5f, 0xff]),
      Buffer.from([0x7f, 0xff]),
      Buffer.from([0x9f, 0x01, 0xff]),
      Buffer.from([0xbf, 0x01, 0x02, 0xff]),
      Buffer.from([0xff]),
      // Reserved additional info 28, 29, 30
      Buffer.from([0x1c]),
      Buffer.from([0x1d]),
      Buffer.from([0x1e]),
      // uint64 overflow & MAX_SAFE_INTEGER + 1 / MIN_SAFE_INTEGER - 1
      Buffer.from([0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
      Buffer.from([0x1b, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
      Buffer.from([0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
      Buffer.from([0x3b, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
      // Gigantic length prefixes for bstr / tstr / array / map (OOM guards)
      Buffer.from([0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]),
      Buffer.from([0x7b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x61]),
      Buffer.from([0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
      Buffer.from([0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
      Buffer.from([0x5a, 0xff, 0xff, 0xff, 0xff, 0x41]),
      Buffer.from([0x7a, 0xff, 0xff, 0xff, 0xff, 0x41]),
      Buffer.from([0x9a, 0x00, 0x00, 0x01, 0x00]),
      Buffer.from([0xba, 0x00, 0x00, 0x01, 0x00]),
      // Deeply nested arrays and maps (stack overflow resistance up to 2000 levels)
      Buffer.concat([Buffer.alloc(10, 0x81), Buffer.from([0x00])]),
      Buffer.concat([Buffer.alloc(2000, 0x81), Buffer.from([0x00])]),
      Buffer.concat([
        Buffer.from(Array.from({ length: 1000 }, () => [0xa1, 0x00]).flat()),
        Buffer.from([0x01]),
      ]),
      // Duplicate map keys (positive int, negative int, text string, nested)
      Buffer.from([0xa2, 0x01, 0x00, 0x01, 0x01]),
      Buffer.from([0xa2, 0x20, 0x00, 0x20, 0x01]),
      Buffer.from([0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02]),
      Buffer.from([0xa1, 0x61, 0x61, 0xa2, 0x01, 0x00, 0x01, 0x02]),
      // Non-string/non-number map keys (bstr, array, bool, null)
      Buffer.from([0xa1, 0x41, 0x00, 0x01]),
      Buffer.from([0xa1, 0x80, 0x01]),
      Buffer.from([0xa1, 0xf5, 0x01]),
      Buffer.from([0xa1, 0xf6, 0x01]),
      // Invalid UTF-8 in text string (lone surrogate, overlong, truncated multibyte)
      Buffer.from([0x63, 0xed, 0xa0, 0x80]),
      Buffer.from([0x62, 0xc0, 0xaf]),
      Buffer.from([0x61, 0x80]),
      Buffer.from([0x62, 0xe0, 0x80]),
      Buffer.from([0x64, 0xf4, 0x90, 0x80, 0x80]),
      // Unsupported major type 6 (tags) and type 7 (floats / undefined / simple)
      Buffer.from([0xc0, 0x60]),
      Buffer.from([0xf7]),
      Buffer.from([0xf9, 0x3c, 0x00]),
      Buffer.from([0xfa, 0x3f, 0x80, 0x00, 0x00]),
      Buffer.from([0xfb, 0x3f, 0xf0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]),
      // Trailing bytes after valid scalar
      Buffer.from([0x00, 0x00]),
      Buffer.from([0xa0, 0x01]),
    ];

    for (const payload of targetedBadPayloads) {
      assertWebAuthnFormatError(() => decodeCbor(payload));
    }

    // 2. Exhaustive truncation of authentic attestationObject & COSE keys
    const validAttestation = encodeCbor(
      new Map<string, unknown>([
        ['fmt', 'none'],
        ['attStmt', new Map()],
        ['authData', buildAuthDataForRegistration(es256)],
      ])
    );
    expect(decodeCbor(validAttestation)).toBeInstanceOf(Map);
    for (let cut = 0; cut < validAttestation.length; cut += 1) {
      assertWebAuthnFormatError(() => decodeCbor(validAttestation.subarray(0, cut)));
    }

    // 3. Seeded PRNG adversarial byte-stream mutation & valid round-trip fuzzing
    for (let i = 0; i < FUZZ_ITERATIONS; i += 1) {
      const mode = i % 7;
      if (mode === 0) {
        // Pure random byte streams (bounded crash/hang safety)
        const raw = rng.bytes(1 + rng.nextInt(512));
        try {
          decodeCbor(raw);
        } catch (err) {
          expect(err).toBeInstanceOf(Error);
          expect(err).not.toBeInstanceOf(RangeError);
          expect((err as Error).name).toBe('WebAuthnFormatError');
        }
      } else if (mode === 1) {
        // Random single/multi-byte corruption of valid attestationObject
        const mutated = Buffer.from(validAttestation);
        const edits = 1 + rng.nextInt(4);
        for (let e = 0; e < edits; e += 1) {
          const idx = rng.nextInt(mutated.length);
          mutated[idx] = (mutated[idx] ?? 0) ^ (1 + rng.nextInt(255));
        }
        try {
          decodeCbor(mutated);
        } catch (err) {
          expect(err).toBeInstanceOf(Error);
          expect(err).not.toBeInstanceOf(RangeError);
          expect((err as Error).name).toBe('WebAuthnFormatError');
        }
      } else if (mode === 2) {
        // Random indefinite-length header with arbitrary trailing payload
        const marker = rng.pick([0x5f, 0x7f, 0x9f, 0xbf, 0xff]);
        const payload = Buffer.concat([Buffer.from([marker]), rng.bytes(rng.nextInt(64))]);
        assertWebAuthnFormatError(() => decodeCbor(payload));
      } else if (mode === 3) {
        // Random uint64 / uint32 gigantic length prefix across all major types
        const major = rng.pick([0x1b, 0x3b, 0x5b, 0x7b, 0x9b, 0xbb]);
        const lenBytes = rng.bytes(8);
        lenBytes[0] = (lenBytes[0] ?? 0) | 0x80; // force > MAX_SAFE_INTEGER / huge length
        const payload = Buffer.concat([Buffer.from([major]), lenBytes, rng.bytes(rng.nextInt(16))]);
        assertWebAuthnFormatError(() => decodeCbor(payload));
      } else if (mode === 4) {
        // Random deep nesting beyond maxDepth (9..250)
        const depth = 9 + rng.nextInt(240);
        const parts: Buffer[] = [];
        for (let d = 0; d < depth; d += 1) {
          parts.push(rng.nextInt(2) === 0 ? Buffer.from([0x81]) : Buffer.from([0xa1, 0x00]));
        }
        parts.push(Buffer.from([0x01]));
        assertWebAuthnFormatError(() => decodeCbor(Buffer.concat(parts)));
      } else if (mode === 5) {
        // Random duplicate key CBOR map (int or UTF-8 string key)
        const keyBuf =
          rng.nextInt(2) === 0
            ? encodeCbor(rng.nextInt(500) - 250)
            : encodeCbor('k' + String(rng.nextInt(100)));
        const payload = Buffer.concat([
          Buffer.from([0xa2]),
          keyBuf,
          encodeCbor(rng.nextInt(100)),
          keyBuf,
          encodeCbor(rng.nextInt(100)),
        ]);
        assertWebAuthnFormatError(() => decodeCbor(payload));
      } else {
        // Valid bounded CBOR round-trip property check
        const validMap = new Map<string | number, unknown>([
          [1, rng.nextInt(1000)],
          [-2, rng.bytes(rng.nextInt(48))],
          ['label', 'item-' + String(rng.nextInt(100_000))],
          ['flag', rng.nextInt(2) === 0],
          ['empty', null],
          ['list', [0, -1, rng.nextInt(65_535)]],
        ]);
        const encoded = encodeCbor(validMap);
        const decoded = decodeCbor(encoded);
        expect(decoded).toBeInstanceOf(Map);
        expect((decoded as Map<string | number, CborValue>).get('label')).toBe(
          validMap.get('label')
        );
      }
    }
  });

  it('fuzzes decodeStrictBase64Url and extractChallengeFromClientData against non-canonical encodings and hostile JSON', () => {
    const rng = createMulberry32(FUZZ_SEED ^ 0xb00b1e02);

    const badB64 = [
      '',
      '===',
      'abc=',
      'ab+c',
      'ab/c',
      'ab c',
      'AQ', // valid is 'AQ' (0x01), check non-canonical trailing bits below
      'AR', // 0x01 with trailing non-zero bit -> decodes to [0x01], re-encodes to 'AQ' != 'AR'
      'AB', // decodes to [0x00], re-encodes to 'AA' != 'AB'
      'a'.repeat(10_000),
      'valid\u0000tail',
    ];
    for (const s of badB64) {
      if (s === 'AQ') {
        expect(decodeStrictBase64Url(s, 16)).toEqual(Buffer.from([0x01]));
      } else {
        assertWebAuthnFormatError(() => decodeStrictBase64Url(s, 4_096));
      }
    }

    for (let i = 0; i < FUZZ_ITERATIONS; i += 1) {
      const mode = i % 5;
      if (mode === 0) {
        // Non-canonical base64url trailing bit mutation on 1-byte or 2-byte payloads
        const raw = rng.bytes(1 + rng.nextInt(2));
        const canonical = raw.toString('base64url');
        const lastIdx = canonical.length - 1;
        const lastChar = canonical[lastIdx] ?? 'A';
        const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
        const pos = alphabet.indexOf(lastChar);
        const mutatedChar = alphabet[(pos + 1) % alphabet.length] ?? 'B';
        const mutated = canonical.slice(0, lastIdx) + mutatedChar;
        try {
          const decoded = decodeStrictBase64Url(mutated, 64);
          expect(decoded.toString('base64url')).toBe(mutated);
        } catch (err) {
          expect((err as Error).name).toBe('WebAuthnFormatError');
        }
      } else if (mode === 1) {
        // Hostile JSON inside clientDataJSON (prototype pollution, non-objects, bad UTF-8)
        const payload = rng.pick([
          Buffer.from('{"__proto__":{"polluted":true},"challenge":"' + 'a'.repeat(43) + '"}'),
          Buffer.from('["not","an","object"]'),
          Buffer.from('null'),
          Buffer.from('{"challenge":12345}'),
          Buffer.from('{"challenge":"too_short"}'),
          Buffer.from('{"challenge":"' + 'a'.repeat(130) + '"}'),
          Buffer.from('{"challenge":"' + 'a'.repeat(40) + '===' + '"}'),
          Buffer.from([0xed, 0xa0, 0x80, 0x7b, 0x7d]),
          Buffer.from('{invalid json'),
        ]);
        const res = extractChallengeFromClientData(payload.toString('base64url'));
        if (res !== null) {
          expect(/^[A-Za-z0-9_-]{32,128}$/.test(res)).toBe(true);
        }
        expect(({} as Record<string, unknown>)['polluted']).toBeUndefined();
      } else if (mode === 2) {
        // Random raw bytes encoded as base64url
        const res = extractChallengeFromClientData(
          rng.bytes(1 + rng.nextInt(256)).toString('base64url')
        );
        expect(res === null || typeof res === 'string').toBe(true);
      } else if (mode === 3) {
        // Oversized clientDataJSON (> 4096 bytes) must return null
        const big = Buffer.from(
          JSON.stringify({ challenge: 'a'.repeat(43), pad: 'x'.repeat(4200) })
        ).toString('base64url');
        expect(extractChallengeFromClientData(big)).toBeNull();
      } else {
        // Valid challenge extraction round-trip
        const challenge = generateWebAuthnChallenge();
        const b64 = buildClientData('webauthn.get', challenge, origin).toString('base64url');
        expect(extractChallengeFromClientData(b64)).toBe(challenge);
      }
    }
  });

  it('fuzzes cosePublicKeyToSpki against wrong curves, unsupported algorithms, off-curve EC points, and weak/malformed RSA keys', () => {
    const rng = createMulberry32(FUZZ_SEED ^ 0xc05e0003);

    for (let i = 0; i < FUZZ_ITERATIONS; i += 1) {
      const mode = i % 8;
      let badKey: Map<string | number, CborValue>;

      if (mode === 0) {
        // Unsupported algorithms (ES384 -35, ES512 -36, PS256 -37, RS1 -65535, none 0, random)
        badKey = new Map<string | number, CborValue>([
          [1, rng.pick([1, 2, 3, 4])],
          [3, rng.pick([0, -1, -6, -35, -36, -37, -38, -258, -259, -65535, rng.nextInt(500)])],
          [-1, 1],
          [-2, rng.bytes(32)],
          [-3, rng.bytes(32)],
        ]);
      } else if (mode === 1) {
        // ES256 wrong kty or wrong curve (P-384=2, P-521=3, Ed25519=6, secp256k1=8)
        badKey = new Map<string | number, CborValue>([
          [1, rng.pick([1, 2, 3])],
          [3, -7],
          [-1, rng.pick([0, 2, 3, 6, 8, -1, 'P-256'])],
          [-2, rng.bytes(32)],
          [-3, rng.bytes(32)],
        ]);
        if (badKey.get(1) === 2 && badKey.get(-1) === 1) badKey.set(-1, 2);
      } else if (mode === 2) {
        // ES256 wrong coordinate lengths (0, 16, 31, 33, 64) or non-Uint8Array types
        badKey = new Map<string | number, CborValue>([
          [1, 2],
          [3, -7],
          [-1, 1],
          [-2, rng.pick([rng.bytes(0), rng.bytes(31), rng.bytes(33), 'not-bytes', 123])],
          [-3, rng.pick([rng.bytes(0), rng.bytes(31), rng.bytes(33), null, false])],
        ]);
      } else if (mode === 3) {
        // ES256 off-curve points (infinity all-zero, all-0xff, or random off-curve y)
        const x = rng.pick([Buffer.alloc(32, 0), Buffer.alloc(32, 0xff), rng.bytes(32)]);
        const y = rng.pick([Buffer.alloc(32, 0), Buffer.alloc(32, 0xff), rng.bytes(32)]);
        badKey = new Map<string | number, CborValue>([
          [1, 2],
          [3, -7],
          [-1, 1],
          [-2, x],
          [-3, y],
        ]);
      } else if (mode === 4) {
        // Ed25519 wrong kty/crv/key length
        badKey = new Map<string | number, CborValue>([
          [1, rng.pick([1, 2, 3])],
          [3, -8],
          [-1, rng.pick([1, 6, 7])],
          [-2, rng.pick([rng.bytes(0), rng.bytes(31), rng.bytes(33), rng.bytes(64)])],
        ]);
      } else if (mode === 5) {
        // RS256 weak modulus (< 2048 bits) or leading-zero padded short modulus
        const shortBytes = rng.pick([64, 128, 192, 255]);
        const paddedShort = Buffer.concat([
          Buffer.alloc(256 - shortBytes, 0),
          rng.bytes(shortBytes),
        ]);
        badKey = new Map<string | number, CborValue>([
          [1, 3],
          [3, -257],
          [-1, rng.pick([rng.bytes(shortBytes), paddedShort])],
          [-2, Buffer.from([0x01, 0x00, 0x01])],
        ]);
      } else if (mode === 6) {
        // RS256 oversized modulus (> 4096 bits) or invalid/even/zero exponent
        const badN = rng.bytes(256);
        badN[0] = (badN[0] ?? 0) | 0x80;
        const hugeN = rng.bytes(513);
        hugeN[0] = 0x80;
        badKey = new Map<string | number, CborValue>([
          [1, 3],
          [3, -257],
          [-1, i % 16 === 6 ? hugeN : badN],
          [
            -2,
            rng.pick([
              Buffer.alloc(0),
              Buffer.from([0x00]),
              Buffer.from([0x01]),
              Buffer.from([0x02]),
              Buffer.from([0x04]),
              Buffer.from([0x01, 0x00, 0x00]),
              rng.bytes(9),
            ]),
          ],
        ]);
      } else {
        // Empty or missing required COSE fields
        badKey = new Map<string | number, CborValue>([['kty', 'EC']]);
      }

      assertWebAuthnFormatError(() => cosePublicKeyToSpki(badKey));
    }
  });

  it('fuzzes verifyRegistrationResponse against malformed attestationObjects, authenticatorData, extensions, and rpIdHash', () => {
    const rng = createMulberry32(FUZZ_SEED ^ 0xbeef0004);
    const challenge = generateWebAuthnChallenge();
    const validClientData = buildClientData('webauthn.create', challenge, origin).toString(
      'base64url'
    );

    for (let i = 0; i < FUZZ_ITERATIONS; i += 1) {
      const fixture = i % 2 === 0 ? es256 : ed25519;
      const mode = i % 10;
      let clientDataJSON = validClientData;
      let attestationObject: string;

      if (mode === 0) {
        // Arbitrary random CBOR / raw bytes as attestationObject
        attestationObject = rng.bytes(1 + rng.nextInt(512)).toString('base64url');
      } else if (mode === 1) {
        // Missing or wrong-typed attestationObject top-level fields
        const att = new Map<string | number, unknown>([
          ['fmt', rng.pick(['', 123, null, 'none'])],
          ['attStmt', rng.pick(['bad', [], new Map()])],
          ['authData', rng.pick(['not-bytes', 42, Buffer.alloc(10)])],
        ]);
        attestationObject = encodeCbor(att).toString('base64url');
      } else if (mode === 2) {
        // Truncated authData (< 55 bytes) or oversized (> 4096 bytes)
        const authData =
          i % 20 === 2
            ? rng.bytes(4097)
            : buildAuthDataForRegistration(fixture).subarray(0, rng.nextInt(55));
        attestationObject = encodeCbor(
          new Map<string, unknown>([
            ['fmt', 'none'],
            ['attStmt', new Map()],
            ['authData', authData],
          ])
        ).toString('base64url');
      } else if (mode === 3) {
        // Mismatched rpIdHash (bit flip at random offset in 0..31)
        const authData = buildAuthDataForRegistration(fixture);
        const bitPos = rng.nextInt(32);
        authData[bitPos] = (authData[bitPos] ?? 0) ^ (1 << rng.nextInt(8));
        attestationObject = encodeCbor(
          new Map<string, unknown>([
            ['fmt', 'none'],
            ['attStmt', new Map()],
            ['authData', authData],
          ])
        ).toString('base64url');
      } else if (mode === 4) {
        // Missing UP (0x01) or missing AT (0x40) flags
        const badFlags = rng.pick([0x00, 0x01, 0x04, 0x05, 0x40, 0x44, 0x80, 0xc0]);
        const authData = buildAuthDataForRegistration(fixture, { flags: badFlags });
        attestationObject = encodeCbor(
          new Map<string, unknown>([
            ['fmt', 'none'],
            ['attStmt', new Map()],
            ['authData', authData],
          ])
        ).toString('base64url');
      } else if (mode === 5) {
        // Bad credIdLen (0, > 1023, or larger than remaining buffer)
        const badCredLen = rng.pick([0, 1024, 4096, 65535, fixture.credentialId.length + 50]);
        const authData = buildAuthDataForRegistration(fixture, { credIdLenOverride: badCredLen });
        attestationObject = encodeCbor(
          new Map<string, unknown>([
            ['fmt', 'none'],
            ['attStmt', new Map()],
            ['authData', authData],
          ])
        ).toString('base64url');
      } else if (mode === 6) {
        // Corrupted COSE public key CBOR inside authData
        const badCose = rng.pick([
          Buffer.from([0xbf, 0xff]), // indefinite map
          Buffer.from([0xa2, 0x01, 0x02, 0x01, 0x02]), // duplicate keys
          Buffer.concat([Buffer.alloc(20, 0x81), Buffer.from([0x00])]), // deep nesting
          encodeCbor([1, 2, 3]), // array instead of map
          encodeCbor(
            new Map<number, unknown>([
              [1, 2],
              [3, -35],
            ])
          ), // unsupported alg
          rng.bytes(1 + rng.nextInt(40)),
        ]);
        const authData = buildAuthDataForRegistration(fixture, { coseBytesOverride: badCose });
        attestationObject = encodeCbor(
          new Map<string, unknown>([
            ['fmt', 'none'],
            ['attStmt', new Map()],
            ['authData', authData],
          ])
        ).toString('base64url');
      } else if (mode === 7) {
        // ED flag mismatch or malformed/trailing extension CBOR
        const edSet = i % 14 === 7;
        const authData = buildAuthDataForRegistration(fixture, {
          flags: edSet ? 0xc1 : 0x41,
          trailingBytes: edSet
            ? rng.pick([
                Buffer.alloc(0), // missing extensions when ED=1
                encodeCbor([1, 2]), // non-map extension
                Buffer.from([0xbf, 0xff]), // indefinite extension map
                Buffer.concat([encodeCbor(new Map([['a', 1]])), Buffer.from([0x00])]), // trailing junk after ext
              ])
            : Buffer.from([0x00, 0x01]), // trailing bytes when ED=0
        });
        attestationObject = encodeCbor(
          new Map<string, unknown>([
            ['fmt', 'none'],
            ['attStmt', new Map()],
            ['authData', authData],
          ])
        ).toString('base64url');
      } else if (mode === 8) {
        // Hostile clientDataJSON (wrong type, wrong challenge, wrong origin, crossOrigin: true)
        clientDataJSON = rng.pick([
          buildClientData('webauthn.get', challenge, origin).toString('base64url'),
          buildClientData('webauthn.create', generateWebAuthnChallenge(), origin).toString(
            'base64url'
          ),
          buildClientData('webauthn.create', challenge, 'https://attacker.example').toString(
            'base64url'
          ),
          buildClientData('webauthn.create', challenge, origin, { crossOrigin: true }).toString(
            'base64url'
          ),
          'not!valid+base64',
        ]);
        const authData = buildAuthDataForRegistration(fixture);
        attestationObject = encodeCbor(
          new Map<string, unknown>([
            ['fmt', 'none'],
            ['attStmt', new Map()],
            ['authData', authData],
          ])
        ).toString('base64url');
      } else {
        // Non-canonical base64url / truncated attestationObject
        const full = encodeCbor(
          new Map<string, unknown>([
            ['fmt', 'none'],
            ['attStmt', new Map()],
            ['authData', buildAuthDataForRegistration(fixture)],
          ])
        );
        const cut = Math.max(1, rng.nextInt(full.length));
        attestationObject = full.subarray(0, cut).toString('base64url');
      }

      assertPanoptesError(
        () =>
          verifyRegistrationResponse({
            clientDataJSON,
            attestationObject,
            expectedChallenge: challenge,
            expectedOrigins: allowedOrigins,
            expectedOrigin: origin,
            expectedRpId: rpId,
          }),
        'invalid_input'
      );
    }
  });

  it('fuzzes verifyAuthenticationResponse against signCount rollback, rpIdHash mismatch, flag tampering, algorithm confusion, and corrupted signatures', () => {
    const rng = createMulberry32(FUZZ_SEED ^ 0xdead0005);
    const challenge = generateWebAuthnChallenge();
    const validClientDataBytes = buildClientData('webauthn.get', challenge, origin);
    const validClientDataB64 = validClientDataBytes.toString('base64url');
    const validRpIdHash = createHash('sha256').update(rpId, 'utf8').digest();

    const makeAuthData = (
      flags: number,
      signCount: number,
      rpIdHash: Buffer = validRpIdHash,
      trailing: Buffer = Buffer.alloc(0)
    ): Buffer => {
      const counter = Buffer.alloc(4);
      counter.writeUInt32BE(signCount >>> 0, 0);
      return Buffer.concat([rpIdHash, Buffer.from([flags]), counter, trailing]);
    };

    for (let i = 0; i < FUZZ_ITERATIONS; i += 1) {
      // Mix ES256, Ed25519, and RS256 (keep RS256 periodic so 5000 iterations finish fast)
      const fixture = i % 25 === 0 ? rs256 : i % 2 === 0 ? es256 : ed25519;
      const mode = i % 10;

      if (mode === 0) {
        // Non-monotonic or zeroed signCount with otherwise 100% VALID signature!
        const storedSignCount = rng.pick([1, 2, 5, 100, 0x7fffffff, 0x80000000, 0xffffffff]);
        const newSignCount = rng.pick([
          0,
          storedSignCount,
          storedSignCount > 1 ? storedSignCount - 1 : 0,
          rng.nextInt(Math.min(storedSignCount, 10_000) + 1),
        ]);
        const authData = makeAuthData(0x01, newSignCount);
        const signature = signAssertion(fixture, authData, validClientDataBytes);
        assertPanoptesError(
          () =>
            verifyAuthenticationResponse({
              clientDataJSON: validClientDataB64,
              authenticatorData: authData.toString('base64url'),
              signature: signature.toString('base64url'),
              expectedChallenge: challenge,
              expectedOrigins: allowedOrigins,
              expectedOrigin: origin,
              expectedRpId: rpId,
              publicKeySpki: fixture.publicKeySpki,
              algorithm: fixture.algorithm,
              storedSignCount,
            }),
          'unauthenticated'
        );
      } else if (mode === 1) {
        // Mismatched rpIdHash (signed by real key over wrong RP ID!)
        const wrongHash = Buffer.from(validRpIdHash);
        const flipIdx = rng.nextInt(32);
        wrongHash[flipIdx] = (wrongHash[flipIdx] ?? 0) ^ (1 << rng.nextInt(8));
        const authData = makeAuthData(0x01, 10, wrongHash);
        const signature = signAssertion(fixture, authData, validClientDataBytes);
        assertPanoptesError(
          () =>
            verifyAuthenticationResponse({
              clientDataJSON: validClientDataB64,
              authenticatorData: authData.toString('base64url'),
              signature: signature.toString('base64url'),
              expectedChallenge: challenge,
              expectedOrigins: allowedOrigins,
              expectedRpId: rpId,
              publicKeySpki: fixture.publicKeySpki,
              algorithm: fixture.algorithm,
              storedSignCount: 5,
            }),
          'unauthenticated'
        );
      } else if (mode === 2) {
        // Missing UP flag or forbidden AT flag (0x40) on assertion
        const badFlags = rng.pick([0x00, 0x04, 0x40, 0x41, 0x45, 0xc1]);
        const authData = makeAuthData(badFlags, 10);
        const signature = signAssertion(fixture, authData, validClientDataBytes);
        assertPanoptesError(
          () =>
            verifyAuthenticationResponse({
              clientDataJSON: validClientDataB64,
              authenticatorData: authData.toString('base64url'),
              signature: signature.toString('base64url'),
              expectedChallenge: challenge,
              expectedOrigins: allowedOrigins,
              expectedRpId: rpId,
              publicKeySpki: fixture.publicKeySpki,
              algorithm: fixture.algorithm,
              storedSignCount: 5,
            }),
          'unauthenticated'
        );
      } else if (mode === 3) {
        // Truncated (< 37 bytes) or oversized (> 4096 bytes) authenticatorData
        const authData = i % 20 === 3 ? rng.bytes(4097) : rng.bytes(1 + rng.nextInt(36));
        assertPanoptesError(
          () =>
            verifyAuthenticationResponse({
              clientDataJSON: validClientDataB64,
              authenticatorData: authData.toString('base64url'),
              signature: rng.bytes(64).toString('base64url'),
              expectedChallenge: challenge,
              expectedOrigins: allowedOrigins,
              expectedRpId: rpId,
              publicKeySpki: fixture.publicKeySpki,
              algorithm: fixture.algorithm,
              storedSignCount: 0,
            }),
          'unauthenticated'
        );
      } else if (mode === 4) {
        // Malformed extension CBOR or unexpected trailing bytes
        const edSet = i % 8 === 4;
        const trailing = edSet
          ? rng.pick([
              Buffer.alloc(0),
              Buffer.from([0xbf, 0xff]),
              Buffer.from([0xa2, 0x01, 0x01, 0x01, 0x02]),
              Buffer.concat([Buffer.alloc(16, 0x81), Buffer.from([0x00])]),
              encodeCbor('not-a-map'),
            ])
          : rng.bytes(1 + rng.nextInt(32));
        const authData = makeAuthData(edSet ? 0x81 : 0x01, 10, validRpIdHash, trailing);
        const signature = signAssertion(fixture, authData, validClientDataBytes);
        assertPanoptesError(
          () =>
            verifyAuthenticationResponse({
              clientDataJSON: validClientDataB64,
              authenticatorData: authData.toString('base64url'),
              signature: signature.toString('base64url'),
              expectedChallenge: challenge,
              expectedOrigins: allowedOrigins,
              expectedRpId: rpId,
              publicKeySpki: fixture.publicKeySpki,
              algorithm: fixture.algorithm,
              storedSignCount: 5,
            }),
          'unauthenticated'
        );
      } else if (mode === 5) {
        // Algorithm confusion (mismatched stored algorithm or corrupted SPKI DER)
        const authData = makeAuthData(0x01, 10);
        const signature = signAssertion(fixture, authData, validClientDataBytes);
        const wrongAlg =
          fixture.algorithm === -7
            ? rng.pick([-8, -257, -35, 0])
            : fixture.algorithm === -8
              ? rng.pick([-7, -257, -35, 0])
              : rng.pick([-7, -8, -35, 0]);
        const spki = i % 15 === 5 ? rng.bytes(48) : fixture.publicKeySpki;
        assertPanoptesError(
          () =>
            verifyAuthenticationResponse({
              clientDataJSON: validClientDataB64,
              authenticatorData: authData.toString('base64url'),
              signature: signature.toString('base64url'),
              expectedChallenge: challenge,
              expectedOrigins: allowedOrigins,
              expectedRpId: rpId,
              publicKeySpki: spki,
              algorithm: wrongAlg,
              storedSignCount: 5,
            }),
          'unauthenticated'
        );
      } else if (mode === 6) {
        // Tampered, truncated, oversized (> 1024B), or random signatures
        const authData = makeAuthData(0x01, 10);
        const validSig = signAssertion(fixture, authData, validClientDataBytes);
        const flipped = Buffer.from(validSig);
        const idx = rng.nextInt(flipped.length);
        flipped[idx] = (flipped[idx] ?? 0) ^ (1 << rng.nextInt(8));
        const badSig = rng.pick([
          flipped.toString('base64url'),
          validSig.subarray(0, Math.max(1, validSig.length - 1)).toString('base64url'),
          Buffer.alloc(validSig.length, 0).toString('base64url'),
          rng.bytes(1025).toString('base64url'),
          '',
          'bad+sig/==',
        ]);
        assertPanoptesError(
          () =>
            verifyAuthenticationResponse({
              clientDataJSON: validClientDataB64,
              authenticatorData: authData.toString('base64url'),
              signature: badSig,
              expectedChallenge: challenge,
              expectedOrigins: allowedOrigins,
              expectedRpId: rpId,
              publicKeySpki: fixture.publicKeySpki,
              algorithm: fixture.algorithm,
              storedSignCount: 5,
            }),
          'unauthenticated'
        );
      } else if (mode === 7) {
        // Hostile clientDataJSON (wrong type, wrong challenge, wrong origin, crossOrigin: true)
        const badClient = rng.pick([
          buildClientData('webauthn.create', challenge, origin),
          buildClientData('webauthn.get', generateWebAuthnChallenge(), origin),
          buildClientData('webauthn.get', challenge, 'https://evil.example.test'),
          buildClientData('webauthn.get', challenge, origin, { crossOrigin: true }),
        ]);
        const authData = makeAuthData(0x01, 10);
        const signature = signAssertion(fixture, authData, badClient);
        assertPanoptesError(
          () =>
            verifyAuthenticationResponse({
              clientDataJSON: badClient.toString('base64url'),
              authenticatorData: authData.toString('base64url'),
              signature: signature.toString('base64url'),
              expectedChallenge: challenge,
              expectedOrigins: allowedOrigins,
              expectedOrigin: origin,
              expectedRpId: rpId,
              publicKeySpki: fixture.publicKeySpki,
              algorithm: fixture.algorithm,
              storedSignCount: 5,
            }),
          'unauthenticated'
        );
      } else if (mode === 8) {
        // Cross-key signature (signed with a DIFFERENT authenticator's private key)
        const other = fixture === es256 ? ed25519 : es256;
        const authData = makeAuthData(0x01, 10);
        const wrongSig = signAssertion(other, authData, validClientDataBytes);
        assertPanoptesError(
          () =>
            verifyAuthenticationResponse({
              clientDataJSON: validClientDataB64,
              authenticatorData: authData.toString('base64url'),
              signature: wrongSig.toString('base64url'),
              expectedChallenge: challenge,
              expectedOrigins: allowedOrigins,
              expectedRpId: rpId,
              publicKeySpki: fixture.publicKeySpki,
              algorithm: fixture.algorithm,
              storedSignCount: 5,
            }),
          'unauthenticated'
        );
      } else {
        // Valid monotonic signCount (and 0 -> 0 passkey sync) positive control!
        const zeroSync = i % 20 === 9;
        const stored = zeroSync ? 0 : rng.nextInt(1_000_000);
        const nextCount = zeroSync ? 0 : stored + 1 + rng.nextInt(100);
        const authData = makeAuthData(0x01, nextCount);
        const signature = signAssertion(fixture, authData, validClientDataBytes);
        const verified = verifyAuthenticationResponse({
          clientDataJSON: validClientDataB64,
          authenticatorData: authData.toString('base64url'),
          signature: signature.toString('base64url'),
          expectedChallenge: challenge,
          expectedOrigins: allowedOrigins,
          expectedOrigin: origin,
          expectedRpId: rpId,
          publicKeySpki: fixture.publicKeySpki,
          algorithm: fixture.algorithm,
          storedSignCount: stored,
        });
        expect(verified.newSignCount).toBe(nextCount);
      }
    }
  });
});
