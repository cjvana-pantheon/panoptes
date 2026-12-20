import { isIP } from 'node:net';
import { createRemoteJWKSet, errors, jwtVerify } from 'jose';
import { z } from 'zod';

// The service is temporarily unable to decide. Never return the upstream
// exception or fall back to an expired key. A later request can recheck.
export class AccessKeysUnavailable extends Error {
  constructor() {
    super('Access keys unavailable');
  }
}

export interface AccessIdentity {
  email: string;
  subject: string;
  expiresAt: Date;
  issuedAt: Date;
  /** False when the upstream assertion omitted `iat` (e.g. AWS ALB OIDC JWTs). Defaults to true. */
  hasIssuedAt?: boolean | undefined;
}

// Why an assertion was refused, for the operator's audit row and request log only. Every code
// is a fixed word from the lists below. No code ever holds a claim value, a part of the
// assertion or a library message, and none is returned to the browser.
const CLAIMS = ['typ', 'iss', 'aud', 'exp', 'nbf', 'iat'] as const;
const KINDS = ['missing', 'invalid', 'check_failed'] as const;
const FIELDS = [
  'type',
  'email',
  'sub',
  'aud',
  'exp',
  'iat',
  'nbf',
  'common_name',
  'service_token_id',
  'service_token_status',
] as const;
const FIXED = [
  'missing',
  'malformed',
  'jws_invalid',
  'jwt_invalid',
  'alg',
  'no_key',
  'many_keys',
  'signature',
  'claim_other',
  'kid',
  'shape_other',
  'not_listed',
  'issued_ahead',
  'expired',
  'other',
] as const;
type ClaimRefusal = `claim_${(typeof CLAIMS)[number]}_${(typeof KINDS)[number]}`;
type ShapeRefusal = `shape_${(typeof FIELDS)[number]}`;
export type AccessRefusal = (typeof FIXED)[number] | ClaimRefusal | ShapeRefusal;
export const ACCESS_REFUSALS: readonly AccessRefusal[] = [
  ...FIXED,
  ...CLAIMS.flatMap((claim) => KINDS.map((kind): ClaimRefusal => `claim_${claim}_${kind}`)),
  ...FIELDS.map((field): ShapeRefusal => `shape_${field}`),
];

export type AccessDecision =
  { identity: AccessIdentity; refused?: never } | { refused: AccessRefusal; identity?: never };

export interface CloudflareAccess {
  verify: (assertion: string | undefined, now: Date) => Promise<AccessIdentity | null>;
  // The same decision with the reason for a refusal. A stand-in may leave it out.
  decide?: (assertion: string | undefined, now: Date) => Promise<AccessDecision>;
}

// A verification error can hold the claims in its message, payload and cause. Read only the
// error class and the library's own claim and reason words, and only through the lists above.
export function refusalFor(error: unknown): AccessRefusal {
  if (error instanceof errors.JWTClaimValidationFailed || error instanceof errors.JWTExpired) {
    const claim = CLAIMS.find((name) => name === error.claim);
    const kind = KINDS.find((name) => name === error.reason);
    return claim && kind ? `claim_${claim}_${kind}` : 'claim_other';
  }
  if (error instanceof errors.JOSEAlgNotAllowed) return 'alg';
  if (error instanceof errors.JWKSNoMatchingKey) return 'no_key';
  if (error instanceof errors.JWKSMultipleMatchingKeys) return 'many_keys';
  if (error instanceof errors.JWSSignatureVerificationFailed) return 'signature';
  if (error instanceof errors.JWSInvalid) return 'jws_invalid';
  if (error instanceof errors.JWTInvalid) return 'jwt_invalid';
  return 'other';
}

// The first field in the list above that failed the identity schema. Only its name is used.
export function shapeRefusal(issues: readonly { path: readonly PropertyKey[] }[]): AccessRefusal {
  const failed = new Set(issues.map((issue) => issue.path[0]));
  const field = FIELDS.find((name) => failed.has(name));
  return field ? `shape_${field}` : 'shape_other';
}

const team = /^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.cloudflareaccess\.com$/;
const address = z.email().max(254).toLowerCase();
const timestamp = z.int().positive().max(8_640_000_000_000); // Date range in seconds
const person = z.object({
  type: z.literal('app'),
  email: address,
  sub: z.string().regex(/^[A-Za-z0-9_.:-]{1,255}$/),
  aud: z.union([z.string(), z.array(z.string())]),
  exp: timestamp,
  iat: timestamp,
  nbf: timestamp,
  // Service tokens also have type "app". Never treat them as a person.
  common_name: z.never().optional(),
  service_token_id: z.never().optional(),
  service_token_status: z.never().optional(),
});

function publicOrigin(value: string) {
  const url = URL.parse(value);
  return (
    url?.protocol === 'https:' &&
    url.origin === value &&
    !url.port &&
    !isIP(url.hostname) &&
    z.hostname().safeParse(url.hostname).success &&
    url.hostname.includes('.') &&
    !url.hostname.endsWith('.') &&
    !/(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(url.hostname)
  );
}

export function readAccessConfig(
  env: Readonly<Record<string, string | undefined>>,
  publicUrl: string
): Required<CloudflareAccess> | undefined {
  const issuer = env.PANOPTES_ACCESS_ISSUER;
  const audience = env.PANOPTES_ACCESS_AUDIENCE;
  const raw = env.PANOPTES_ACCESS_EMAILS;
  if (!issuer && !audience && !raw) return;
  const emails = z
    .array(address)
    .nonempty()
    .safeParse(raw?.split(',').map((s) => s.trim()));
  if (
    !issuer ||
    !team.test(issuer) ||
    !audience ||
    !/^[a-f0-9]{64}$/.test(audience) ||
    !emails.success ||
    new Set(emails.data).size !== emails.data.length ||
    !publicOrigin(publicUrl)
  )
    throw new Error('Check the Cloudflare Access settings and public HTTPS origin.');

  const allowed = new Set(emails.data);
  // Use only the configured team's keys. The resolver shares in-flight requests,
  // rejects redirects and refreshes on a new key ID after a short cooldown.
  const keys = createRemoteJWKSet(new URL('/cdn-cgi/access/certs', issuer), {
    timeoutDuration: 3_000,
    cooldownDuration: 30_000,
    cacheMaxAge: 10 * 60_000,
  });

  const decide = async (assertion: string | undefined, now: Date): Promise<AccessDecision> => {
    if (!assertion) return { refused: 'missing' };
    if (
      assertion.length > 16_384 ||
      !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/.test(assertion)
    )
      return { refused: 'malformed' };
    try {
      const { payload, protectedHeader } = await jwtVerify(
        assertion,
        async (header, token) => {
          try {
            return await keys(header, token);
          } catch (error) {
            if (
              error instanceof errors.JWKSTimeout ||
              error instanceof errors.JWKSInvalid ||
              error instanceof TypeError ||
              (error instanceof errors.JOSEError && error.constructor === errors.JOSEError)
            )
              throw new AccessKeysUnavailable();
            throw error;
          }
        },
        {
          algorithms: ['RS256'],
          issuer,
          audience,
          currentDate: now,
        }
      );
      // Cloudflare Access omits typ in application assertions; allow it to be absent,
      // but refuse any explicit non-JWT type value.
      if (
        protectedHeader.typ !== undefined &&
        (typeof protectedHeader.typ !== 'string' ||
          !/^(?:application\/)?jwt$/i.test(protectedHeader.typ.trim()))
      )
        return { refused: 'claim_typ_check_failed' };
      if (typeof protectedHeader.kid !== 'string' || !protectedHeader.kid.trim())
        return { refused: 'kid' };
      const claims = person.safeParse(payload);
      if (!claims.success) return { refused: shapeRefusal(claims.error.issues) };
      const { email, sub, exp, iat } = claims.data;
      if (!allowed.has(email)) return { refused: 'not_listed' };
      if (iat * 1000 > now.getTime()) return { refused: 'issued_ahead' };
      return {
        identity: {
          email,
          subject: sub,
          expiresAt: new Date(exp * 1000),
          issuedAt: new Date(iat * 1000),
        },
      };
    } catch (error) {
      if (error instanceof AccessKeysUnavailable) throw error;
      // Verification errors may contain claims. Never return their details, only a fixed code.
      return { refused: refusalFor(error) };
    }
  };

  return {
    decide,
    async verify(assertion, now) {
      return (await decide(assertion, now)).identity ?? null;
    },
  };
}
