import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  type KeyObject,
} from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
  cosePublicKeyToSpki,
  decodeCbor,
  extractChallengeFromClientData,
  generateWebAuthnChallenge,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from './webauthn.js';

// Minimal test-only CBOR encoder to construct authentic WebAuthn attestationObjects & COSE keys.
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
    const bytes = Buffer.from(value, 'utf8');
    return Buffer.concat([encodeCborHeader(3, bytes.length), bytes]);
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
  throw new Error('Unsupported CBOR test value');
}

interface SyntheticAuthenticator {
  algorithm: -7 | -8 | -257;
  credentialId: Buffer;
  cosePublicKey: Map<number, unknown>;
  privateKey: KeyObject;
}

function createSyntheticAuthenticator(algorithm: -7 | -8 | -257): SyntheticAuthenticator {
  const credentialId = randomBytes(32);
  if (algorithm === -7) {
    const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const jwk = publicKey.export({ format: 'jwk' });
    const x = Buffer.from(jwk.x!, 'base64url');
    const y = Buffer.from(jwk.y!, 'base64url');
    const cosePublicKey = new Map<number, unknown>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, x],
      [-3, y],
    ]);
    return { algorithm, credentialId, cosePublicKey, privateKey };
  }
  if (algorithm === -8) {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const jwk = publicKey.export({ format: 'jwk' });
    const x = Buffer.from(jwk.x!, 'base64url');
    const cosePublicKey = new Map<number, unknown>([
      [1, 1],
      [3, -8],
      [-1, 6],
      [-2, x],
    ]);
    return { algorithm, credentialId, cosePublicKey, privateKey };
  }
  const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  const n = Buffer.from(jwk.n!, 'base64url');
  const e = Buffer.from(jwk.e!, 'base64url');
  const cosePublicKey = new Map<number, unknown>([
    [1, 3],
    [3, -257],
    [-1, n],
    [-2, e],
  ]);
  return { algorithm, credentialId, cosePublicKey, privateKey };
}

function buildRegistrationPayload(
  auth: SyntheticAuthenticator,
  opts: {
    rpId: string;
    origin: string;
    challenge: string;
    signCount?: number;
    flags?: number;
    extensions?: Map<string, unknown>;
    type?: string;
    crossOrigin?: boolean;
  }
) {
  const rpIdHash = createHash('sha256').update(opts.rpId, 'utf8').digest();
  const hasExtensions = opts.extensions !== undefined;
  const flags = opts.flags ?? 0x01 | 0x40 | (hasExtensions ? 0x80 : 0x00);
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(opts.signCount ?? 0, 0);
  const aaguid = Buffer.alloc(16, 0);
  const credLen = Buffer.alloc(2);
  credLen.writeUInt16BE(auth.credentialId.length, 0);
  const coseBytes = encodeCbor(auth.cosePublicKey);
  const extBytes = hasExtensions ? encodeCbor(opts.extensions) : Buffer.alloc(0);
  const authData = Buffer.concat([
    rpIdHash,
    Buffer.from([flags]),
    counter,
    aaguid,
    credLen,
    auth.credentialId,
    coseBytes,
    extBytes,
  ]);
  const attestationObject = encodeCbor(
    new Map<string, unknown>([
      ['fmt', 'none'],
      ['attStmt', new Map()],
      ['authData', authData],
    ])
  );
  const clientDataObj: Record<string, unknown> = {
    type: opts.type ?? 'webauthn.create',
    challenge: opts.challenge,
    origin: opts.origin,
    ...(opts.crossOrigin !== undefined && { crossOrigin: opts.crossOrigin }),
  };
  const clientDataJSON = Buffer.from(JSON.stringify(clientDataObj), 'utf8').toString('base64url');
  return {
    clientDataJSON,
    attestationObject: attestationObject.toString('base64url'),
  };
}

function buildAssertionPayload(
  auth: SyntheticAuthenticator,
  opts: {
    rpId: string;
    origin: string;
    challenge: string;
    signCount?: number;
    flags?: number;
    extensions?: Map<string, unknown>;
    type?: string;
    crossOrigin?: boolean;
  }
) {
  const rpIdHash = createHash('sha256').update(opts.rpId, 'utf8').digest();
  const hasExtensions = opts.extensions !== undefined;
  const flags = opts.flags ?? 0x01 | (hasExtensions ? 0x80 : 0x00);
  const counter = Buffer.alloc(4);
  counter.writeUInt32BE(opts.signCount ?? 0, 0);
  const extBytes = hasExtensions ? encodeCbor(opts.extensions) : Buffer.alloc(0);
  const authData = Buffer.concat([rpIdHash, Buffer.from([flags]), counter, extBytes]);
  const clientDataObj: Record<string, unknown> = {
    type: opts.type ?? 'webauthn.get',
    challenge: opts.challenge,
    origin: opts.origin,
    ...(opts.crossOrigin !== undefined && { crossOrigin: opts.crossOrigin }),
  };
  const clientDataBytes = Buffer.from(JSON.stringify(clientDataObj), 'utf8');
  const clientDataHash = createHash('sha256').update(clientDataBytes).digest();
  const signedBytes = Buffer.concat([authData, clientDataHash]);
  const signature = cryptoSign(
    auth.algorithm === -8 ? null : 'sha256',
    signedBytes,
    auth.privateKey
  );
  return {
    id: auth.credentialId.toString('base64url'),
    clientDataJSON: clientDataBytes.toString('base64url'),
    authenticatorData: authData.toString('base64url'),
    signature: signature.toString('base64url'),
  };
}

describe('WebAuthn zero-dependency CBOR/COSE/SPKI engine', () => {
  const rpId = 'panoptes.example.com';
  const origin = 'https://panoptes.example.com';
  const allowedOrigins = [origin];

  it.each([
    [-7 as const, 'ES256 P-256'],
    [-8 as const, 'EdDSA Ed25519'],
    [-257 as const, 'RS256 RSA-2048'],
  ] as const)('verifies real %s (%s) registration and assertion end-to-end', (alg, label) => {
    expect(label.length).toBeGreaterThan(0);
    const auth = createSyntheticAuthenticator(alg);
    const regChallenge = generateWebAuthnChallenge();
    const regPayload = buildRegistrationPayload(auth, {
      rpId,
      origin,
      challenge: regChallenge,
      signCount: 0,
      extensions: new Map([['credProps', new Map([['rk', true]])]]),
    });
    expect(extractChallengeFromClientData(regPayload.clientDataJSON)).toBe(regChallenge);

    const registered = verifyRegistrationResponse({
      ...regPayload,
      expectedChallenge: regChallenge,
      expectedOrigins: allowedOrigins,
      expectedOrigin: origin,
      expectedRpId: rpId,
    });
    expect(registered.credentialId).toBe(auth.credentialId.toString('base64url'));
    expect(registered.algorithm).toBe(alg);
    expect(registered.signCount).toBe(0);

    // Software passkey 0 -> 0 sign count is accepted.
    const authChallenge1 = generateWebAuthnChallenge();
    const assertion1 = buildAssertionPayload(auth, {
      rpId,
      origin,
      challenge: authChallenge1,
      signCount: 0,
      extensions: new Map([['uvm', []]]),
    });
    const verified1 = verifyAuthenticationResponse({
      clientDataJSON: assertion1.clientDataJSON,
      authenticatorData: assertion1.authenticatorData,
      signature: assertion1.signature,
      expectedChallenge: authChallenge1,
      expectedOrigins: allowedOrigins,
      expectedOrigin: origin,
      expectedRpId: rpId,
      publicKeySpki: registered.publicKeySpki,
      algorithm: registered.algorithm,
      storedSignCount: 0,
    });
    expect(verified1.newSignCount).toBe(0);

    // Hardware monotonic sign count 0 -> 1 -> 4 is accepted.
    const authChallenge2 = generateWebAuthnChallenge();
    const assertion2 = buildAssertionPayload(auth, {
      rpId,
      origin,
      challenge: authChallenge2,
      signCount: 1,
    });
    expect(
      verifyAuthenticationResponse({
        clientDataJSON: assertion2.clientDataJSON,
        authenticatorData: assertion2.authenticatorData,
        signature: assertion2.signature,
        expectedChallenge: authChallenge2,
        expectedOrigins: allowedOrigins,
        expectedOrigin: origin,
        expectedRpId: rpId,
        publicKeySpki: registered.publicKeySpki,
        algorithm: registered.algorithm,
        storedSignCount: 0,
      }).newSignCount
    ).toBe(1);
  });

  it('rejects bad origin, crossOrigin, wrong rpIdHash, missing flags, tampered signature, replayed challenge, and signCount rollback', () => {
    const auth = createSyntheticAuthenticator(-7);
    const challenge = generateWebAuthnChallenge();
    const reg = verifyRegistrationResponse({
      ...buildRegistrationPayload(auth, { rpId, origin, challenge, signCount: 5 }),
      expectedChallenge: challenge,
      expectedOrigins: allowedOrigins,
      expectedRpId: rpId,
    });

    // Bad origin on registration
    expect(() =>
      verifyRegistrationResponse({
        ...buildRegistrationPayload(auth, { rpId, origin: 'https://evil.example', challenge }),
        expectedChallenge: challenge,
        expectedOrigins: allowedOrigins,
        expectedRpId: rpId,
      })
    ).toThrow();

    // crossOrigin: true rejected
    expect(() =>
      verifyRegistrationResponse({
        ...buildRegistrationPayload(auth, { rpId, origin, challenge, crossOrigin: true }),
        expectedChallenge: challenge,
        expectedOrigins: allowedOrigins,
        expectedRpId: rpId,
      })
    ).toThrow();

    // Wrong rpIdHash rejected
    expect(() =>
      verifyRegistrationResponse({
        ...buildRegistrationPayload(auth, { rpId: 'other.example.com', origin, challenge }),
        expectedChallenge: challenge,
        expectedOrigins: allowedOrigins,
        expectedRpId: rpId,
      })
    ).toThrow();

    // Missing UP flag rejected
    expect(() =>
      verifyRegistrationResponse({
        ...buildRegistrationPayload(auth, { rpId, origin, challenge, flags: 0x40 }),
        expectedChallenge: challenge,
        expectedOrigins: allowedOrigins,
        expectedRpId: rpId,
      })
    ).toThrow();

    // Wrong clientData type rejected
    expect(() =>
      verifyRegistrationResponse({
        ...buildRegistrationPayload(auth, { rpId, origin, challenge, type: 'webauthn.get' }),
        expectedChallenge: challenge,
        expectedOrigins: allowedOrigins,
        expectedRpId: rpId,
      })
    ).toThrow();

    const loginChallenge = generateWebAuthnChallenge();
    const goodAssertion = buildAssertionPayload(auth, {
      rpId,
      origin,
      challenge: loginChallenge,
      signCount: 6,
    });

    // Tampered signature rejected
    const sigBuf = Buffer.from(goodAssertion.signature, 'base64url');
    sigBuf[sigBuf.length - 1] = sigBuf[sigBuf.length - 1]! ^ 0xff;
    expect(() =>
      verifyAuthenticationResponse({
        clientDataJSON: goodAssertion.clientDataJSON,
        authenticatorData: goodAssertion.authenticatorData,
        signature: sigBuf.toString('base64url'),
        expectedChallenge: loginChallenge,
        expectedOrigins: allowedOrigins,
        expectedRpId: rpId,
        publicKeySpki: reg.publicKeySpki,
        algorithm: reg.algorithm,
        storedSignCount: 5,
      })
    ).toThrow();

    // Wrong challenge rejected
    expect(() =>
      verifyAuthenticationResponse({
        clientDataJSON: goodAssertion.clientDataJSON,
        authenticatorData: goodAssertion.authenticatorData,
        signature: goodAssertion.signature,
        expectedChallenge: generateWebAuthnChallenge(),
        expectedOrigins: allowedOrigins,
        expectedRpId: rpId,
        publicKeySpki: reg.publicKeySpki,
        algorithm: reg.algorithm,
        storedSignCount: 5,
      })
    ).toThrow();

    // Sign-count equal, rollback, and rollback-to-zero rejected when storedSignCount > 0
    for (const rolledBack of [5, 4, 0]) {
      const rollbackAssertion = buildAssertionPayload(auth, {
        rpId,
        origin,
        challenge: loginChallenge,
        signCount: rolledBack,
      });
      expect(() =>
        verifyAuthenticationResponse({
          clientDataJSON: rollbackAssertion.clientDataJSON,
          authenticatorData: rollbackAssertion.authenticatorData,
          signature: rollbackAssertion.signature,
          expectedChallenge: loginChallenge,
          expectedOrigins: allowedOrigins,
          expectedRpId: rpId,
          publicKeySpki: reg.publicKeySpki,
          algorithm: reg.algorithm,
          storedSignCount: 5,
        })
      ).toThrow();
    }
  });

  it('rejects weak RSA-1024 keys, invalid P-256 curve points, unsupported algorithms, and malformed CBOR', () => {
    // Weak RSA-1024 modulus (128 bytes < 256-byte minimum) rejected
    const weakCose = new Map<string | number, unknown>([
      [1, 3],
      [3, -257],
      [-1, Buffer.alloc(128, 0xab)],
      [-2, Buffer.from([0x01, 0x00, 0x01])],
    ]);
    expect(() => cosePublicKeyToSpki(weakCose as Map<string | number, never>)).toThrow();

    // Invalid P-256 point (all zeros, not on curve) rejected
    const badEc = new Map<string | number, unknown>([
      [1, 2],
      [3, -7],
      [-1, 1],
      [-2, Buffer.alloc(32, 0)],
      [-3, Buffer.alloc(32, 0)],
    ]);
    expect(() => cosePublicKeyToSpki(badEc as Map<string | number, never>)).toThrow();

    // Unsupported COSE algorithm (-35 ES384) rejected
    const unsupportedAlg = new Map<string | number, unknown>([
      [1, 2],
      [3, -35],
    ]);
    expect(() => cosePublicKeyToSpki(unsupportedAlg as Map<string | number, never>)).toThrow();

    // Trailing junk bytes rejected
    expect(() => decodeCbor(Buffer.from([0x01, 0x02]))).toThrow('trailing');

    // Indefinite-length map (0xbf ... 0xff) rejected
    expect(() => decodeCbor(Buffer.from([0xbf, 0xff]))).toThrow();

    // Duplicate map keys rejected (map of 2 pairs: key 1 -> 1, key 1 -> 2)
    expect(() => decodeCbor(Buffer.from([0xa2, 0x01, 0x01, 0x01, 0x02]))).toThrow('Duplicate');

    // Excess nesting depth (> 8) rejected
    const nested = Buffer.from([0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x00]);
    expect(() => decodeCbor(nested)).toThrow('depth');

    // Oversized CBOR (> 16 KiB) rejected
    const oversized = encodeCbor(Buffer.alloc(17_000, 1));
    expect(() => decodeCbor(oversized)).toThrow('bounds');
  });
});
