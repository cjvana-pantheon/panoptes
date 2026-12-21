// Typed REST clients and client-side validators for v1.2.0 authentication flows:
//   - GET  /api/v1/auth/methods
//   - POST /api/v1/session/password
//   - POST /api/v1/auth/passkey/login/{options,verify}
//   - GET  /api/v1/account/security
//   - PUT/DELETE /api/v1/account/password
//   - POST /api/v1/account/passkeys/{options,verify}
//   - DELETE /api/v1/account/passkeys/:id
//   - POST /api/v1/auth/oidc/test
//   - oidc.config_get / oidc.config_save / oidc.config_clear schemas & validation
import { OIDC_TRUST_MODES, type OidcTrustMode } from '@panoptes/core';
import { z } from 'zod';
import { ApiError, accountSchema, requestTimeoutMs, type Account } from './api.js';

export { OIDC_TRUST_MODES, type OidcTrustMode };
import { isIpv4Address, isIpv6Address } from './screens/form-validation.js';
import type {
  PasskeyLoginAssertionPayload,
  PasskeyLoginOptionsPayload,
  PasskeyRegisterAttestationPayload,
  PasskeyRegisterOptionsPayload,
} from './webauthn.js';

export const PASSWORD_MIN_LENGTH = 12;
export const PASSWORD_MAX_LENGTH = 128;

export const authMethodsSchema = z.object({
  password: z.boolean(),
  passkey: z.boolean(),
  gateway: z.boolean(),
  oidc: z.object({
    enabled: z.boolean(),
    label: z.string().min(1).max(48),
  }),
});
export type AuthMethods = z.infer<typeof authMethodsSchema>;

export const DEFAULT_AUTH_METHODS: AuthMethods = {
  password: false,
  passkey: false,
  gateway: false,
  oidc: { enabled: false, label: 'SSO' },
};

export const accountPasskeySchema = z.object({
  id: z.string(),
  label: z.string(),
  created_at: z.string(),
  last_used_at: z.string().nullable(),
});
export type AccountPasskey = z.infer<typeof accountPasskeySchema>;

export const accountSecuritySchema = z.object({
  local_auth_enabled: z.boolean(),
  has_password: z.boolean(),
  password_updated_at: z.string().nullable(),
  passkeys: z.array(accountPasskeySchema),
});
export type AccountSecurity = z.infer<typeof accountSecuritySchema>;

export const oidcConfigSummarySchema = z.object({
  source: z.enum(['env', 'ui', 'none']),
  locked_by_env: z.boolean(),
  gateway_active: z.boolean(),
  vault_configured: z.boolean(),
  enabled: z.boolean(),
  issuer: z.string(),
  client_id: z.string(),
  label: z.string(),
  trust_mode: z.enum(OIDC_TRUST_MODES),
  allowed_domains: z.array(z.string()),
  allowed_emails: z.array(z.string()),
  allowed_groups: z.array(z.string()),
  admin_groups: z.array(z.string()),
  scopes: z.string(),
  has_client_secret: z.boolean(),
  secret_masked: z.string().nullable(),
  callback_url: z.string(),
  updated_at: z.string().nullable(),
});
export type OidcConfigSummary = z.infer<typeof oidcConfigSummarySchema>;

export const oidcDiscoveryTestResultSchema = z.object({
  ok: z.boolean(),
  issuer: z.string().optional(),
  authorization_endpoint: z.string().optional(),
  token_endpoint: z.string().optional(),
  jwks_uri: z.string().optional(),
  error: z.string().optional(),
});
export type OidcDiscoveryTestResult = z.infer<typeof oidcDiscoveryTestResultSchema>;

const passkeyLoginOptionsSchema = z.object({
  challenge: z.string().min(1),
  rpId: z.string().min(1),
  timeout: z.number().positive(),
  userVerification: z.enum(['required', 'preferred', 'discouraged']),
  allowCredentials: z.array(
    z.object({
      type: z.literal('public-key'),
      id: z.string().min(1),
      transports: z.array(z.string()).optional(),
    })
  ),
});

const passkeyRegisterOptionsSchema = z.object({
  challenge: z.string().min(1),
  rp: z.object({ id: z.string().min(1), name: z.string().min(1) }),
  user: z.object({
    id: z.string().min(1),
    name: z.string().min(1),
    displayName: z.string(),
  }),
  pubKeyCredParams: z.array(z.object({ type: z.literal('public-key'), alg: z.number() })),
  authenticatorSelection: z.object({
    residentKey: z.enum(['required', 'preferred', 'discouraged']),
    requireResidentKey: z.boolean(),
    userVerification: z.enum(['required', 'preferred', 'discouraged']),
  }),
  excludeCredentials: z.array(
    z.object({
      type: z.literal('public-key'),
      id: z.string().min(1),
      transports: z.array(z.string()).optional(),
    })
  ),
  timeout: z.number().positive(),
  attestation: z.enum(['none', 'indirect', 'direct', 'enterprise']),
});

const errorEnvelopeSchema = z.object({
  error: z.object({
    code: z.string(),
    details: z
      .array(z.object({ message: z.string().max(200) }))
      .max(100)
      .optional()
      .catch(undefined),
  }),
});

async function authFetchJson<S extends z.ZodType>(
  method: 'GET' | 'POST' | 'PUT' | 'DELETE',
  path: string,
  schema: S,
  body?: object,
  signal?: AbortSignal,
  fetcher: typeof fetch = fetch
): Promise<z.output<S>> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  if (method !== 'GET') headers['Content-Type'] = 'application/json';

  let response: Response;
  try {
    const deadline = AbortSignal.timeout(requestTimeoutMs);
    response = await fetcher(path, {
      method,
      headers,
      credentials: 'same-origin',
      redirect: 'error',
      signal: signal ? AbortSignal.any([signal, deadline]) : deadline,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  } catch {
    throw new ApiError('internal', 0, [], true);
  }

  let raw: unknown;
  try {
    raw = await response.json();
  } catch {
    raw = null;
  }
  signal?.throwIfAborted();

  if (!response.ok) {
    const envelope = errorEnvelopeSchema.safeParse(raw);
    const code = envelope.success ? envelope.data.error.code : 'internal';
    const issues = envelope.success
      ? (envelope.data.error.details ?? []).map((detail) => detail.message)
      : [];
    throw new ApiError(code, response.status, issues);
  }

  const parsed = schema.safeParse(raw);
  if (!parsed.success) {
    throw new ApiError('internal', 200, [], true);
  }
  return parsed.data;
}

export async function fetchAuthMethods(
  signal?: AbortSignal,
  fetcher: typeof fetch = fetch
): Promise<AuthMethods> {
  try {
    return await authFetchJson(
      'GET',
      '/api/v1/auth/methods',
      authMethodsSchema,
      undefined,
      signal,
      fetcher
    );
  } catch {
    return DEFAULT_AUTH_METHODS;
  }
}

export async function signInWithPassword(
  email: string,
  password: string,
  fetcher: typeof fetch = fetch
): Promise<Account> {
  const reply = await authFetchJson(
    'POST',
    '/api/v1/session/password',
    z.object({ account: accountSchema }),
    { email, password },
    undefined,
    fetcher
  );
  return reply.account;
}

export async function requestPasskeyLoginOptions(
  fetcher: typeof fetch = fetch
): Promise<PasskeyLoginOptionsPayload> {
  return authFetchJson(
    'POST',
    '/api/v1/auth/passkey/login/options',
    passkeyLoginOptionsSchema,
    {},
    undefined,
    fetcher
  );
}

export async function verifyPasskeyLogin(
  assertion: PasskeyLoginAssertionPayload,
  fetcher: typeof fetch = fetch
): Promise<Account> {
  const reply = await authFetchJson(
    'POST',
    '/api/v1/auth/passkey/login/verify',
    z.object({ account: accountSchema }),
    assertion,
    undefined,
    fetcher
  );
  return reply.account;
}

export async function fetchAccountSecurity(
  signal?: AbortSignal,
  fetcher: typeof fetch = fetch
): Promise<AccountSecurity> {
  return authFetchJson(
    'GET',
    '/api/v1/account/security',
    accountSecuritySchema,
    undefined,
    signal,
    fetcher
  );
}

export async function setAccountPassword(
  payload: {
    current_password?: string;
    new_password: string;
    revoke_other_sessions?: boolean;
  },
  fetcher: typeof fetch = fetch
): Promise<{ ok: true; updated_at: string }> {
  return authFetchJson(
    'PUT',
    '/api/v1/account/password',
    z.object({ ok: z.literal(true), updated_at: z.string() }),
    payload,
    undefined,
    fetcher
  );
}

export async function removeAccountPassword(
  currentPassword: string,
  fetcher: typeof fetch = fetch
): Promise<{ ok: true }> {
  return authFetchJson(
    'DELETE',
    '/api/v1/account/password',
    z.object({ ok: z.literal(true) }),
    { current_password: currentPassword },
    undefined,
    fetcher
  );
}

export async function requestPasskeyRegisterOptions(
  fetcher: typeof fetch = fetch
): Promise<PasskeyRegisterOptionsPayload> {
  return authFetchJson(
    'POST',
    '/api/v1/account/passkeys/options',
    passkeyRegisterOptionsSchema,
    {},
    undefined,
    fetcher
  );
}

export async function verifyPasskeyRegister(
  label: string,
  response: PasskeyRegisterAttestationPayload,
  fetcher: typeof fetch = fetch
): Promise<AccountPasskey> {
  const reply = await authFetchJson(
    'POST',
    '/api/v1/account/passkeys/verify',
    z.object({ passkey: accountPasskeySchema }),
    { label, response },
    undefined,
    fetcher
  );
  return reply.passkey;
}

export async function deleteAccountPasskey(
  id: string,
  fetcher: typeof fetch = fetch
): Promise<{ ok: true }> {
  return authFetchJson(
    'DELETE',
    `/api/v1/account/passkeys/${encodeURIComponent(id)}`,
    z.object({ ok: z.literal(true) }),
    undefined,
    undefined,
    fetcher
  );
}

export async function testOidcDiscoveryEndpoint(
  issuer?: string,
  fetcher: typeof fetch = fetch
): Promise<OidcDiscoveryTestResult> {
  const trimmed = issuer?.trim();
  return authFetchJson(
    'POST',
    '/api/v1/auth/oidc/test',
    oidcDiscoveryTestResultSchema,
    trimmed ? { issuer: trimmed } : {},
    undefined,
    fetcher
  );
}

/** Validates local password policy matching `packages/capabilities/src/passwords.ts`. */
export function validateLocalPassword(plain: string): string | null {
  if (plain.includes('\0') || !plain.isWellFormed()) {
    return 'Password must not contain control or invalid Unicode characters.';
  }
  if (plain.length < PASSWORD_MIN_LENGTH || plain.length > PASSWORD_MAX_LENGTH) {
    return `Password must be between ${PASSWORD_MIN_LENGTH} and ${PASSWORD_MAX_LENGTH} characters.`;
  }
  if (plain.trim().length === 0) {
    return 'Password must not be whitespace only.';
  }
  const chars = [...plain];
  if (chars.length > 0 && chars.every((ch) => ch === chars[0])) {
    return 'Password must not consist of a single repeated character.';
  }
  return null;
}

const OIDC_DOMAIN_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const OIDC_SCOPE_TOKEN_PATTERN = /^[A-Za-z0-9._:/-]+$/;
const OIDC_LABEL_PATTERN = /^[\x20-\x7e]{1,48}$/;
const oidcEmailSchema = z.email().max(254).toLowerCase();

export function parseCommaSeparatedList(raw: string): string[] {
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

/** Validates an OIDC issuer URL matching `packages/capabilities/src/oidc-config.ts`. */
export function isValidOidcIssuerUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 2048 ||
    trimmed.includes('\0') ||
    trimmed.includes('#') ||
    trimmed.includes('?') ||
    /[\r\n\t]/.test(trimmed)
  ) {
    return false;
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    return false;
  }
  if (url.protocol !== 'https:') return false;
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') {
    return false;
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (
    bare === '' ||
    isIpv4Address(bare) ||
    isIpv6Address(bare) ||
    !bare.includes('.') ||
    bare === 'localhost' ||
    bare.endsWith('.localhost') ||
    bare.endsWith('.local') ||
    bare.endsWith('.internal') ||
    bare.endsWith('.lan') ||
    bare.endsWith('.home.arpa')
  ) {
    return false;
  }
  return true;
}

export interface ValidatedOidcSavePayload {
  readonly enabled: boolean;
  readonly issuer: string;
  readonly client_id: string;
  readonly client_secret?: string;
  readonly clear_client_secret?: boolean;
  readonly label: string;
  readonly trust_mode: OidcTrustMode;
  readonly allowed_domains: string[];
  readonly allowed_emails: string[];
  readonly allowed_groups: string[];
  readonly admin_groups: string[];
  readonly scopes: string;
}

/** Validates the live OIDC settings form mirroring `oidc.config_save` server validation. */
export function validateOidcConfigDraft(input: {
  enabled: boolean;
  issuer: string;
  clientId: string;
  clientSecret: string;
  clearClientSecret: boolean;
  vaultConfigured: boolean;
  label: string;
  trustMode?: OidcTrustMode;
  allowedDomainsText: string;
  allowedEmailsText: string;
  allowedGroupsText?: string;
  adminGroupsText: string;
  scopes: string;
}): { ok: true; payload: ValidatedOidcSavePayload } | { ok: false; error: string } {
  const trustMode: OidcTrustMode = input.trustMode ?? 'allowlist';
  if (!(OIDC_TRUST_MODES as readonly string[]).includes(trustMode)) {
    return {
      ok: false,
      error: 'Select a valid OIDC trust mode.',
    };
  }
  const issuer = input.issuer.trim();
  if (!isValidOidcIssuerUrl(issuer)) {
    return {
      ok: false,
      error:
        'Enter a public HTTPS issuer URL without credentials, query parameters, or fragments (for example https://auth.example.com/application/o/panoptes/).',
    };
  }
  const clientId = input.clientId.trim();
  if (
    clientId.length < 1 ||
    clientId.length > 256 ||
    /\s/.test(clientId) ||
    clientId.includes('\0')
  ) {
    return { ok: false, error: 'Client ID must be 1 to 256 non-whitespace characters.' };
  }
  const label = input.label.trim() || 'SSO';
  if (!OIDC_LABEL_PATTERN.test(label) || /[<>]/.test(label)) {
    return {
      ok: false,
      error: 'Button label must be 1 to 48 printable ASCII characters without angle brackets.',
    };
  }
  const rawDomains = parseCommaSeparatedList(input.allowedDomainsText);
  const domains: string[] = [];
  const seenDomains = new Set<string>();
  for (const item of rawDomains) {
    const normalized = item.toLowerCase();
    if (
      !OIDC_DOMAIN_PATTERN.test(normalized) ||
      isIpv4Address(normalized) ||
      isIpv6Address(normalized)
    ) {
      return {
        ok: false,
        error: `Allowed email domain "${item}" is invalid. Use domains such as example.com.`,
      };
    }
    if (!seenDomains.has(normalized)) {
      seenDomains.add(normalized);
      domains.push(normalized);
    }
  }
  if (domains.length > 200) {
    return { ok: false, error: 'Allowed email domains cannot exceed 200 entries.' };
  }

  const rawEmails = parseCommaSeparatedList(input.allowedEmailsText);
  const emails: string[] = [];
  const seenEmails = new Set<string>();
  for (const item of rawEmails) {
    const parsed = oidcEmailSchema.safeParse(item);
    if (!parsed.success) {
      return { ok: false, error: `Allowed email "${item}" is not a valid email address.` };
    }
    if (!seenEmails.has(parsed.data)) {
      seenEmails.add(parsed.data);
      emails.push(parsed.data);
    }
  }
  if (emails.length > 500) {
    return { ok: false, error: 'Allowed emails cannot exceed 500 entries.' };
  }

  const rawAllowedGroups = parseCommaSeparatedList(input.allowedGroupsText ?? '');
  const allowedGroups: string[] = [];
  const seenAllowedGroups = new Set<string>();
  for (const item of rawAllowedGroups) {
    if (item.length < 1 || item.length > 128 || /[\r\n\0]/.test(item)) {
      return { ok: false, error: 'Allowed groups must be 1 to 128 characters each.' };
    }
    if (!seenAllowedGroups.has(item)) {
      seenAllowedGroups.add(item);
      allowedGroups.push(item);
    }
  }
  if (allowedGroups.length > 100) {
    return { ok: false, error: 'Allowed groups cannot exceed 100 entries.' };
  }

  const rawGroups = parseCommaSeparatedList(input.adminGroupsText);
  const groups: string[] = [];
  const seenGroups = new Set<string>();
  for (const item of rawGroups) {
    if (item.length < 1 || item.length > 128 || /[\r\n\0]/.test(item)) {
      return { ok: false, error: 'Admin groups must be 1 to 128 characters each.' };
    }
    if (!seenGroups.has(item)) {
      seenGroups.add(item);
      groups.push(item);
    }
  }
  if (groups.length > 100) {
    return { ok: false, error: 'Admin groups cannot exceed 100 entries.' };
  }

  const rawScopes = input.scopes.trim() || 'openid email profile';
  const scopeTokens = rawScopes.split(/\s+/).filter(Boolean);
  if (
    scopeTokens.length === 0 ||
    scopeTokens.length > 20 ||
    !scopeTokens.includes('openid') ||
    scopeTokens.some((token) => !OIDC_SCOPE_TOKEN_PATTERN.test(token))
  ) {
    return {
      ok: false,
      error: 'Scopes must include openid and contain up to 20 valid scope tokens.',
    };
  }
  const scopes = scopeTokens.join(' ');
  if (scopes.length > 512) {
    return { ok: false, error: 'Scopes value must be 512 characters or fewer.' };
  }

  if (input.enabled && trustMode === 'allowlist' && domains.length === 0 && emails.length === 0) {
    return {
      ok: false,
      error:
        'Configure at least one allowed email domain or allowed email before enabling OIDC in allowlist mode.',
    };
  }
  if (
    input.enabled &&
    trustMode === 'idp_groups' &&
    allowedGroups.length === 0 &&
    groups.length === 0
  ) {
    return {
      ok: false,
      error:
        'Configure at least one allowed group or admin group before enabling OIDC in IdP groups mode.',
    };
  }

  const hasSecretDraft = input.clientSecret.length > 0;
  if (hasSecretDraft && input.clearClientSecret) {
    return {
      ok: false,
      error: 'Cannot enter a new client secret and clear the saved client secret at the same time.',
    };
  }
  if (hasSecretDraft) {
    if (
      input.clientSecret.trim().length === 0 ||
      input.clientSecret.length > 2048 ||
      /[\r\n\0]/.test(input.clientSecret)
    ) {
      return {
        ok: false,
        error: 'Client secret must not be blank or contain line breaks.',
      };
    }
    if (!input.vaultConfigured) {
      return {
        ok: false,
        error:
          'Server-side secret encryption is not configured (set PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE). Leave Client secret empty for a public PKCE client.',
      };
    }
  }

  return {
    ok: true,
    payload: {
      enabled: input.enabled,
      issuer,
      client_id: clientId,
      ...(hasSecretDraft ? { client_secret: input.clientSecret } : {}),
      ...(input.clearClientSecret ? { clear_client_secret: true } : {}),
      label,
      trust_mode: trustMode,
      allowed_domains: domains,
      allowed_emails: emails,
      allowed_groups: allowedGroups,
      admin_groups: groups,
      scopes,
    },
  };
}
