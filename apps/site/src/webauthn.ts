// Browser-safe WebAuthn (FIDO2 / Passkeys) encoding and invocation helpers.
// Uses standard Web APIs only (zero Node.js Buffer or external dependencies).

export interface PasskeyLoginOptionsPayload {
  readonly challenge: string;
  readonly rpId: string;
  readonly timeout: number;
  readonly userVerification: UserVerificationRequirement;
  readonly allowCredentials: readonly {
    readonly type: 'public-key';
    readonly id: string;
    readonly transports?: readonly string[] | undefined;
  }[];
}

export interface PasskeyLoginAssertionPayload {
  readonly id: string;
  readonly response: {
    readonly clientDataJSON: string;
    readonly authenticatorData: string;
    readonly signature: string;
    readonly userHandle?: string;
  };
}

export interface PasskeyRegisterOptionsPayload {
  readonly challenge: string;
  readonly rp: { readonly id: string; readonly name: string };
  readonly user: {
    readonly id: string;
    readonly name: string;
    readonly displayName: string;
  };
  readonly pubKeyCredParams: readonly { readonly type: 'public-key'; readonly alg: number }[];
  readonly authenticatorSelection: {
    readonly residentKey: ResidentKeyRequirement;
    readonly requireResidentKey: boolean;
    readonly userVerification: UserVerificationRequirement;
  };
  readonly excludeCredentials: readonly {
    readonly type: 'public-key';
    readonly id: string;
    readonly transports?: readonly string[] | undefined;
  }[];
  readonly timeout: number;
  readonly attestation: AttestationConveyancePreference;
}

export interface PasskeyRegisterAttestationPayload {
  readonly clientDataJSON: string;
  readonly attestationObject: string;
  readonly transports?: readonly string[];
}

const KNOWN_TRANSPORTS = new Set<AuthenticatorTransport>([
  'ble',
  'hybrid',
  'internal',
  'nfc',
  'usb',
]);

function filterTransports(
  transports: readonly string[] | undefined
): AuthenticatorTransport[] | undefined {
  if (!transports || transports.length === 0) return undefined;
  const filtered = transports.filter((entry): entry is AuthenticatorTransport =>
    KNOWN_TRANSPORTS.has(entry as AuthenticatorTransport)
  );
  return filtered.length > 0 ? filtered : undefined;
}

/** Decodes canonical or standard base64url text into a standalone ArrayBuffer-backed Uint8Array. */
export function base64UrlToBytes(encoded: string): Uint8Array<ArrayBuffer> {
  const normalized = encoded.replaceAll('-', '+').replaceAll('_', '/');
  const pad = normalized.length % 4;
  const padded = pad === 0 ? normalized : normalized + '='.repeat(4 - pad);
  const binary = atob(padded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** Encodes raw bytes into canonical unpadded base64url text. */
export function bytesToBase64Url(source: ArrayBuffer | ArrayBufferView): string {
  const view =
    source instanceof ArrayBuffer
      ? new Uint8Array(source)
      : new Uint8Array(source.buffer, source.byteOffset, source.byteLength);
  const chunks: string[] = [];
  const step = 0x8000;
  for (let offset = 0; offset < view.length; offset += step) {
    const slice = view.subarray(offset, offset + step);
    let part = '';
    for (let i = 0; i < slice.length; i += 1) {
      part += String.fromCharCode(slice[i]!);
    }
    chunks.push(part);
  }
  return btoa(chunks.join('')).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

/** True when the current browser exposes WebAuthn PublicKeyCredential creation and assertion APIs. */
export function isWebAuthnSupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator !== 'undefined' &&
    Boolean(navigator.credentials) &&
    typeof navigator.credentials.get === 'function' &&
    typeof navigator.credentials.create === 'function'
  );
}

/** Classifies expected browser WebAuthn DOMExceptions into calm operator-facing sentences. */
export function classifyWebAuthnError(
  error: unknown,
  mode: 'login' | 'register'
): { cancelled: boolean; message: string } {
  const name =
    typeof error === 'object' && error !== null && 'name' in error && typeof error.name === 'string'
      ? error.name
      : '';
  if (name === 'NotAllowedError' || name === 'AbortError') {
    return {
      cancelled: true,
      message:
        mode === 'login' ? 'Passkey sign-in was cancelled.' : 'Passkey registration was cancelled.',
    };
  }
  if (name === 'InvalidStateError') {
    return {
      cancelled: false,
      message: 'This authenticator is already registered for your account.',
    };
  }
  if (name === 'SecurityError') {
    return {
      cancelled: false,
      message:
        'Passkeys require HTTPS on a domain name or http://localhost. IP addresses such as 127.0.0.1 are blocked by browser WebAuthn rules.',
    };
  }
  if (name === 'NotSupportedError') {
    return {
      cancelled: false,
      message: 'This browser or authenticator does not support the requested passkey algorithm.',
    };
  }
  return {
    cancelled: false,
    message:
      mode === 'login'
        ? 'Passkey sign-in could not be completed. Try again or use another sign-in method.'
        : 'Passkey registration could not be completed. Try again.',
  };
}

/** Converts API login options into WebAuthn PublicKeyCredentialRequestOptions. */
export function buildPasskeyRequestOptions(
  options: PasskeyLoginOptionsPayload
): PublicKeyCredentialRequestOptions {
  return {
    challenge: base64UrlToBytes(options.challenge),
    rpId: options.rpId,
    timeout: options.timeout,
    userVerification: options.userVerification,
    allowCredentials: options.allowCredentials.map((cred) => {
      const transports = filterTransports(cred.transports);
      return {
        type: 'public-key' as const,
        id: base64UrlToBytes(cred.id),
        ...(transports ? { transports } : {}),
      };
    }),
  };
}

/** Converts API registration options into WebAuthn PublicKeyCredentialCreationOptions. */
export function buildPasskeyCreationOptions(
  options: PasskeyRegisterOptionsPayload
): PublicKeyCredentialCreationOptions {
  return {
    challenge: base64UrlToBytes(options.challenge),
    rp: { id: options.rp.id, name: options.rp.name },
    user: {
      id: base64UrlToBytes(options.user.id),
      name: options.user.name,
      displayName: options.user.displayName,
    },
    pubKeyCredParams: options.pubKeyCredParams.map((entry) => ({
      type: entry.type,
      alg: entry.alg,
    })),
    authenticatorSelection: {
      residentKey: options.authenticatorSelection.residentKey,
      requireResidentKey: options.authenticatorSelection.requireResidentKey,
      userVerification: options.authenticatorSelection.userVerification,
    },
    excludeCredentials: options.excludeCredentials.map((cred) => {
      const transports = filterTransports(cred.transports);
      return {
        type: 'public-key' as const,
        id: base64UrlToBytes(cred.id),
        ...(transports ? { transports } : {}),
      };
    }),
    timeout: options.timeout,
    attestation: options.attestation,
  };
}

/** Invokes navigator.credentials.get() and encodes the assertion for /api/v1/auth/passkey/login/verify. */
export async function invokePasskeyLogin(
  options: PasskeyLoginOptionsPayload
): Promise<PasskeyLoginAssertionPayload> {
  const credential = await navigator.credentials.get({
    publicKey: buildPasskeyRequestOptions(options),
  });
  if (!credential || credential.type !== 'public-key' || !('response' in credential)) {
    throw new DOMException('Passkey sign-in was cancelled.', 'NotAllowedError');
  }
  const publicKeyCredential = credential as PublicKeyCredential;
  const response = publicKeyCredential.response as AuthenticatorAssertionResponse;
  return {
    id: bytesToBase64Url(publicKeyCredential.rawId),
    response: {
      clientDataJSON: bytesToBase64Url(response.clientDataJSON),
      authenticatorData: bytesToBase64Url(response.authenticatorData),
      signature: bytesToBase64Url(response.signature),
      ...(response.userHandle ? { userHandle: bytesToBase64Url(response.userHandle) } : {}),
    },
  };
}

/** Invokes navigator.credentials.create() and encodes the attestation for /api/v1/account/passkeys/verify. */
export async function invokePasskeyRegistration(
  options: PasskeyRegisterOptionsPayload
): Promise<PasskeyRegisterAttestationPayload> {
  const credential = await navigator.credentials.create({
    publicKey: buildPasskeyCreationOptions(options),
  });
  if (!credential || credential.type !== 'public-key' || !('response' in credential)) {
    throw new DOMException('Passkey registration was cancelled.', 'NotAllowedError');
  }
  const publicKeyCredential = credential as PublicKeyCredential;
  const response = publicKeyCredential.response as AuthenticatorAttestationResponse;
  const transports =
    typeof response.getTransports === 'function' ? response.getTransports() : undefined;
  return {
    clientDataJSON: bytesToBase64Url(response.clientDataJSON),
    attestationObject: bytesToBase64Url(response.attestationObject),
    ...(transports && transports.length > 0 ? { transports } : {}),
  };
}
