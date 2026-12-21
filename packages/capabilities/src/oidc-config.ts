// Live, hot-reloaded, database-backed OIDC SSO configuration capabilities:
//   oidc.config_get, oidc.config_save, oidc.config_clear
//
// Optional OIDC client secrets are encrypted at rest with AES-256-GCM in `oidc_client_secrets`
// under PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE with distinct AAD `panoptes:oidc_client_secret:v1`.
// Public PKCE S256 clients (without a client secret) operate even when no host vault key is set.
// Environment-managed OIDC (`PANOPTES_OIDC_ISSUER`) always takes read-only precedence, and any
// active upstream access gateway mutually excludes DB-backed OIDC.
import { createHash, hkdfSync, randomBytes } from 'node:crypto';
import { isIP } from 'node:net';
import { OIDC_TRUST_MODES, type OidcTrustMode, PanoptesError } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import {
  type Environment,
  hasModelKeyEncryptionKey,
  openOpaqueSecret,
  readModelKeyEncryptionKey,
  sealOpaqueSecret,
} from '@panoptes/models';
import { z } from 'zod';
import { type Actor, defineCapability, storedTextSchema } from './define.js';

type Db = Sql | TransactionSql;

export const OIDC_CLIENT_SECRET_AAD = 'panoptes:oidc_client_secret:v1';

const DEFAULT_LABEL = 'SSO';
const DEFAULT_SCOPES = 'openid email profile';
const DEFAULT_TRUST_MODE: OidcTrustMode = 'allowlist';
const DOMAIN_PATTERN =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const SCOPE_TOKEN_PATTERN = /^[A-Za-z0-9._:/-]+$/;
const LABEL_PATTERN = /^[\x20-\x7e]{1,48}$/;
const BASE64URL_PATTERN = /^[A-Za-z0-9_-]+$/;
const HEX_64_PATTERN = /^[0-9a-f]{64}$/;
const emailSchema = z.email().max(254).toLowerCase();

const GATEWAY_ENV_KEYS = [
  'PANOPTES_ACCESS_ISSUER',
  'PANOPTES_TRUSTED_PROXY_PRESET',
  'PANOPTES_GATEWAY_JWT_PROVIDER',
] as const;

export function isEnvOidcConfigured(env: Environment): boolean {
  return Boolean(env.PANOPTES_OIDC_ISSUER?.trim());
}

export function isGatewayEnvActive(env: Environment): boolean {
  return GATEWAY_ENV_KEYS.some((key) => Boolean(env[key]?.trim()));
}

function parseCommaList(raw: string | undefined): string[] {
  if (!raw || raw.trim() === '') return [];
  return raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
}

function parseEnvTrustMode(raw: string | undefined): OidcTrustMode {
  const trimmed = raw?.trim().toLowerCase();
  if (trimmed && (OIDC_TRUST_MODES as readonly string[]).includes(trimmed)) {
    return trimmed as OidcTrustMode;
  }
  return DEFAULT_TRUST_MODE;
}

function buildCallbackUrl(env: Environment): string {
  const rawPublic = env.PANOPTES_PUBLIC_URL?.trim();
  if (rawPublic) {
    const parsed = URL.parse(rawPublic);
    if (parsed && (parsed.protocol === 'http:' || parsed.protocol === 'https:')) {
      return `${parsed.origin}/auth/oidc/callback`;
    }
  }
  const rawPort = env.PANOPTES_PORT?.trim() || '58080';
  const port = /^[1-9][0-9]{0,4}$/.test(rawPort) && Number(rawPort) <= 65535 ? rawPort : '58080';
  return `http://127.0.0.1:${port}/auth/oidc/callback`;
}

function validateOidcIssuerUrl(raw: string): string {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 2048 ||
    trimmed.includes('\0') ||
    trimmed.includes('#') ||
    trimmed.includes('?') ||
    /[\r\n\t]/.test(trimmed)
  ) {
    throw new PanoptesError('invalid_input', 'OIDC issuer must be a valid HTTPS URL.');
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw new PanoptesError('invalid_input', 'OIDC issuer must be a valid HTTPS URL.');
  }
  if (url.protocol !== 'https:') {
    throw new PanoptesError('invalid_input', 'OIDC issuer URL must use HTTPS.');
  }
  if (url.username !== '' || url.password !== '' || url.search !== '' || url.hash !== '') {
    throw new PanoptesError(
      'invalid_input',
      'OIDC issuer URL must not contain credentials, query parameters, or fragments.'
    );
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (bare === '' || isIP(bare) !== 0) {
    throw new PanoptesError('invalid_input', 'OIDC issuer URL must use a public hostname.');
  }
  if (
    !bare.includes('.') ||
    bare === 'localhost' ||
    bare.endsWith('.localhost') ||
    bare.endsWith('.local') ||
    bare.endsWith('.internal') ||
    bare.endsWith('.lan') ||
    bare.endsWith('.home.arpa')
  ) {
    throw new PanoptesError('invalid_input', 'OIDC issuer URL must use a public hostname.');
  }
  return trimmed;
}

function validateClientId(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length < 1 || trimmed.length > 256 || /\s/.test(trimmed) || trimmed.includes('\0')) {
    throw new PanoptesError(
      'invalid_input',
      'OIDC client_id must be 1 to 256 non-whitespace characters.'
    );
  }
  return trimmed;
}

function validateLabel(raw: string | undefined): string {
  const trimmed = raw?.trim() || DEFAULT_LABEL;
  if (!LABEL_PATTERN.test(trimmed) || /[<>]/.test(trimmed)) {
    throw new PanoptesError(
      'invalid_input',
      'OIDC label must be 1 to 48 printable ASCII characters without angle brackets.'
    );
  }
  return trimmed;
}

function validateAllowedDomains(raw: readonly string[] | undefined): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of raw ?? []) {
    const domain = item.trim().toLowerCase();
    if (!DOMAIN_PATTERN.test(domain) || isIP(domain) !== 0) {
      throw new PanoptesError('invalid_input', 'allowed_domains contains an invalid domain.');
    }
    if (!seen.has(domain)) {
      seen.add(domain);
      result.push(domain);
    }
  }
  if (result.length > 200) {
    throw new PanoptesError('invalid_input', 'allowed_domains exceeds the maximum of 200 entries.');
  }
  return result;
}

function validateAllowedEmails(raw: readonly string[] | undefined): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of raw ?? []) {
    const parsed = emailSchema.safeParse(item.trim());
    if (!parsed.success) {
      throw new PanoptesError('invalid_input', 'allowed_emails contains an invalid email address.');
    }
    if (!seen.has(parsed.data)) {
      seen.add(parsed.data);
      result.push(parsed.data);
    }
  }
  if (result.length > 500) {
    throw new PanoptesError('invalid_input', 'allowed_emails exceeds the maximum of 500 entries.');
  }
  return result;
}

function validateGroupList(raw: readonly string[] | undefined, fieldName: string): string[] {
  const seen = new Set<string>();
  const result: string[] = [];
  for (const item of raw ?? []) {
    const group = item.trim();
    if (group.length < 1 || group.length > 128 || /[\r\n\0]/.test(group)) {
      throw new PanoptesError('invalid_input', `${fieldName} contains an invalid group name.`);
    }
    if (!seen.has(group)) {
      seen.add(group);
      result.push(group);
    }
  }
  if (result.length > 100) {
    throw new PanoptesError('invalid_input', `${fieldName} exceeds the maximum of 100 entries.`);
  }
  return result;
}

function validateAllowedGroups(raw: readonly string[] | undefined): string[] {
  return validateGroupList(raw, 'allowed_groups');
}

function validateAdminGroups(raw: readonly string[] | undefined): string[] {
  return validateGroupList(raw, 'admin_groups');
}

function validateScopes(raw: string | undefined): string {
  const trimmed = raw?.trim() || DEFAULT_SCOPES;
  const tokens = trimmed.split(/\s+/).filter(Boolean);
  if (
    tokens.length === 0 ||
    tokens.length > 20 ||
    !tokens.includes('openid') ||
    tokens.some((token) => !SCOPE_TOKEN_PATTERN.test(token))
  ) {
    throw new PanoptesError('invalid_input', 'OIDC scopes must include openid and valid tokens.');
  }
  const joined = tokens.join(' ');
  if (joined.length > 512) {
    throw new PanoptesError('invalid_input', 'OIDC scopes value is too long.');
  }
  return joined;
}

function encodeOidcSecretEnvelope(
  plaintext: string,
  masterKey: Uint8Array
): { ciphertext: string; secretMasked: string; secretFingerprint: string } {
  const sealed = sealOpaqueSecret(OIDC_CLIENT_SECRET_AAD, plaintext, masterKey);
  const ciphertext = `v1.${sealed.iv.toString('base64url')}.${sealed.authTag.toString('base64url')}.${sealed.ciphertext.toString('base64url')}`;
  return {
    ciphertext,
    secretMasked: sealed.secretMasked,
    secretFingerprint: sealed.secretFingerprint,
  };
}

function decodeOidcSecretEnvelope(envelope: string, masterKey: Uint8Array): string {
  const parts = envelope.split('.');
  if (parts.length !== 4 || parts[0] !== 'v1') {
    throw new Error('Could not decrypt stored OIDC client secret');
  }
  const [, ivB64, tagB64, ctB64] = parts as [string, string, string, string];
  if (
    !BASE64URL_PATTERN.test(ivB64) ||
    !BASE64URL_PATTERN.test(tagB64) ||
    !BASE64URL_PATTERN.test(ctB64)
  ) {
    throw new Error('Could not decrypt stored OIDC client secret');
  }
  return openOpaqueSecret(
    OIDC_CLIENT_SECRET_AAD,
    {
      keyVersion: 1,
      iv: Buffer.from(ivB64, 'base64url'),
      authTag: Buffer.from(tagB64, 'base64url'),
      ciphertext: Buffer.from(ctB64, 'base64url'),
    },
    masterKey
  );
}

async function assertActiveAdmin(db: TransactionSql, actor: Actor): Promise<string> {
  const actorId = actor.kind === 'account' ? actor.id : null;
  const [account] = await db<{ active: boolean }[]>`
    select role = 'admin' and disabled_at is null as active
    from accounts
    where id = ${actorId}
    for update`;
  if (actorId === null || account?.active !== true) {
    throw new PanoptesError('forbidden', 'administrator access changed');
  }
  return actorId;
}

const oidcConfigOutputSchema = z.object({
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

export type OidcConfigSummary = z.output<typeof oidcConfigOutputSchema>;

interface StoredOidcConfigRow {
  enabled: boolean;
  issuer: string;
  client_id: string;
  label: string;
  trust_mode: OidcTrustMode;
  allowed_domains: string[];
  allowed_emails: string[];
  allowed_groups: string[];
  admin_groups: string[];
  scopes: string;
  updated_at: Date;
  secret_masked: string | null;
}

async function readOidcConfigSummary(db: Db, env: Environment): Promise<OidcConfigSummary> {
  const gatewayActive = isGatewayEnvActive(env);
  const callbackUrl = buildCallbackUrl(env);
  const vaultConfigured = await hasModelKeyEncryptionKey(env);

  if (isEnvOidcConfigured(env)) {
    const rawScopes = env.PANOPTES_OIDC_SCOPES?.trim();
    const scopes =
      rawScopes && rawScopes.length > 0
        ? rawScopes.split(/\s+/).filter(Boolean).join(' ')
        : DEFAULT_SCOPES;
    return {
      source: 'env',
      locked_by_env: true,
      gateway_active: gatewayActive,
      vault_configured: vaultConfigured,
      enabled: !gatewayActive,
      issuer: env.PANOPTES_OIDC_ISSUER!.trim(),
      client_id: env.PANOPTES_OIDC_CLIENT_ID?.trim() ?? '',
      label: env.PANOPTES_OIDC_LABEL?.trim() || DEFAULT_LABEL,
      trust_mode: parseEnvTrustMode(env.PANOPTES_OIDC_TRUST_MODE),
      allowed_domains: parseCommaList(env.PANOPTES_OIDC_ALLOWED_DOMAINS).map((d) =>
        d.toLowerCase()
      ),
      allowed_emails: parseCommaList(env.PANOPTES_OIDC_ALLOWED_EMAILS).map((e) => e.toLowerCase()),
      allowed_groups: parseCommaList(env.PANOPTES_OIDC_ALLOWED_GROUPS),
      admin_groups: parseCommaList(env.PANOPTES_OIDC_ADMIN_GROUPS),
      scopes,
      has_client_secret: Boolean(env.PANOPTES_OIDC_CLIENT_SECRET_FILE?.trim()),
      secret_masked: null,
      callback_url: callbackUrl,
      updated_at: null,
    };
  }

  const [row] = await db<StoredOidcConfigRow[]>`
    select
      s.enabled,
      s.issuer,
      s.client_id,
      s.label,
      s.trust_mode,
      s.allowed_domains,
      s.allowed_emails,
      s.allowed_groups,
      s.admin_groups,
      s.scopes,
      s.updated_at,
      sec.secret_masked
    from oidc_settings s
    left join oidc_client_secrets sec on sec.singleton = s.singleton
    where s.singleton = true`;

  if (!row) {
    return {
      source: 'none',
      locked_by_env: false,
      gateway_active: gatewayActive,
      vault_configured: vaultConfigured,
      enabled: false,
      issuer: '',
      client_id: '',
      label: DEFAULT_LABEL,
      trust_mode: DEFAULT_TRUST_MODE,
      allowed_domains: [],
      allowed_emails: [],
      allowed_groups: [],
      admin_groups: [],
      scopes: DEFAULT_SCOPES,
      has_client_secret: false,
      secret_masked: null,
      callback_url: callbackUrl,
      updated_at: null,
    };
  }

  return {
    source: 'ui',
    locked_by_env: false,
    gateway_active: gatewayActive,
    vault_configured: vaultConfigured,
    enabled: row.enabled,
    issuer: row.issuer,
    client_id: row.client_id,
    label: row.label,
    trust_mode: row.trust_mode,
    allowed_domains: [...row.allowed_domains],
    allowed_emails: [...row.allowed_emails],
    allowed_groups: [...row.allowed_groups],
    admin_groups: [...row.admin_groups],
    scopes: row.scopes,
    has_client_secret: row.secret_masked !== null,
    secret_masked: row.secret_masked,
    callback_url: callbackUrl,
    updated_at: row.updated_at.toISOString(),
  };
}

export interface RuntimeOidcSettings {
  readonly cacheKey: string;
  readonly enabled: boolean;
  readonly issuer: string;
  readonly clientId: string;
  readonly clientSecret: string | undefined;
  readonly hasClientSecret: boolean;
  readonly secretDecryptionFailed: boolean;
  readonly label: string;
  readonly trustMode: OidcTrustMode;
  readonly allowedDomains: readonly string[];
  readonly allowedEmails: readonly string[];
  readonly allowedGroups: readonly string[];
  readonly adminGroups: readonly string[];
  readonly scopes: string;
  readonly stateCookieKey: Buffer;
}

interface RuntimeOidcRow {
  enabled: boolean;
  issuer: string;
  client_id: string;
  label: string;
  trust_mode: OidcTrustMode;
  allowed_domains: string[];
  allowed_emails: string[];
  allowed_groups: string[];
  admin_groups: string[];
  scopes: string;
  state_cookie_key: string;
  updated_at: Date;
  ciphertext: string | null;
  secret_fingerprint: string | null;
  secret_updated_at: Date | null;
}

/**
 * Loads the live database-backed OIDC settings row (if present) for `apps/api` hot reload.
 * Derives a deterministic multi-replica AES-256-GCM state cookie key via HKDF-SHA256 over the
 * stored `state_cookie_key` (mixed with the host vault key when configured) and decrypts the
 * optional encrypted OIDC client secret when enabled.
 */
export async function loadRuntimeOidcSettings(
  db: Db,
  env: Environment = process.env
): Promise<RuntimeOidcSettings | null> {
  const [row] = await db<RuntimeOidcRow[]>`
    select
      s.enabled,
      s.issuer,
      s.client_id,
      s.label,
      s.trust_mode,
      s.allowed_domains,
      s.allowed_emails,
      s.allowed_groups,
      s.admin_groups,
      s.scopes,
      s.state_cookie_key,
      s.updated_at,
      sec.ciphertext,
      sec.secret_fingerprint,
      sec.updated_at as secret_updated_at
    from oidc_settings s
    left join oidc_client_secrets sec on sec.singleton = s.singleton
    where s.singleton = true`;

  if (!row) return null;

  const hasClientSecret = row.ciphertext !== null;
  let clientSecret: string | undefined;
  let secretDecryptionFailed = false;
  let stateCookieKey = Buffer.alloc(32);
  let hasMasterKey = false;

  if (row.enabled) {
    if (!HEX_64_PATTERN.test(row.state_cookie_key)) {
      return {
        cacheKey: `${row.updated_at.toISOString()}:invalid`,
        enabled: true,
        issuer: row.issuer,
        clientId: row.client_id,
        clientSecret: undefined,
        hasClientSecret,
        secretDecryptionFailed: true,
        label: row.label,
        trustMode: row.trust_mode,
        allowedDomains: [...row.allowed_domains],
        allowedEmails: [...row.allowed_emails],
        allowedGroups: [...row.allowed_groups],
        adminGroups: [...row.admin_groups],
        scopes: row.scopes,
        stateCookieKey,
      };
    }

    const masterKey = await readModelKeyEncryptionKey(env);
    hasMasterKey = masterKey !== null;
    const seed = Buffer.from(row.state_cookie_key, 'hex');
    const ikm = masterKey ? Buffer.concat([seed, masterKey]) : Buffer.from(seed);
    try {
      stateCookieKey = Buffer.from(
        hkdfSync(
          'sha256',
          ikm,
          Buffer.from('panoptes-oidc-cookie-salt-v1', 'ascii'),
          Buffer.from(`panoptes-oidc-state:${row.issuer}:${row.client_id}`, 'utf8'),
          32
        )
      );
      if (row.ciphertext !== null) {
        if (masterKey === null) {
          secretDecryptionFailed = true;
        } else {
          try {
            clientSecret = decodeOidcSecretEnvelope(row.ciphertext, masterKey);
          } catch {
            secretDecryptionFailed = true;
          }
        }
      }
    } finally {
      seed.fill(0);
      ikm.fill(0);
      masterKey?.fill(0);
    }
  }

  const fingerprintDigest = createHash('sha256')
    .update(
      JSON.stringify({
        enabled: row.enabled,
        issuer: row.issuer,
        client_id: row.client_id,
        label: row.label,
        trust_mode: row.trust_mode,
        allowed_domains: row.allowed_domains,
        allowed_emails: row.allowed_emails,
        allowed_groups: row.allowed_groups,
        admin_groups: row.admin_groups,
        scopes: row.scopes,
        state_cookie_key: row.state_cookie_key,
        secret_fingerprint: row.secret_fingerprint,
        has_master_key: hasMasterKey,
      })
    )
    .digest('hex')
    .slice(0, 16);

  return {
    cacheKey: `${row.updated_at.toISOString()}:${row.secret_updated_at?.toISOString() ?? 'none'}:${fingerprintDigest}`,
    enabled: row.enabled,
    issuer: row.issuer,
    clientId: row.client_id,
    clientSecret,
    hasClientSecret,
    secretDecryptionFailed,
    label: row.label,
    trustMode: row.trust_mode,
    allowedDomains: [...row.allowed_domains],
    allowedEmails: [...row.allowed_emails],
    allowedGroups: [...row.allowed_groups],
    adminGroups: [...row.admin_groups],
    scopes: row.scopes,
    stateCookieKey,
  };
}

export const oidcConfigGet = defineCapability({
  name: 'oidc.config_get',
  title: 'Get OIDC SSO configuration',
  description:
    'Returns effective OpenID Connect SSO configuration including trust mode, allowlists, ' +
    'allowed/admin group mappings, environment-lock status, upstream gateway status, host ' +
    'secret-vault readiness, masked client secret preview, and callback URL. Signed-in ' +
    'administrators only; never exposes plaintext secrets or state cookie keys and is never ' +
    'exposed over MCP.',
  scope: 'admin',
  write: false,
  repeatableRead: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({}),
  output: oidcConfigOutputSchema,
  async handler(ctx) {
    const env = ctx.env ?? process.env;
    return readOidcConfigSummary(ctx.db, env);
  },
});

export const oidcConfigSave = defineCapability({
  name: 'oidc.config_save',
  title: 'Save OIDC SSO configuration',
  description:
    'Validates and saves live database-backed OpenID Connect SSO settings including trust mode ' +
    '(allowlist, existing_accounts, idp_groups, or issuer), optional allowed/admin groups, and ' +
    'optional AES-256-GCM encrypted client secret storage under the host vault key file. Refuses ' +
    'when OIDC is managed by environment variables or when an upstream access gateway is active. ' +
    'Signed-in administrators only; never exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    enabled: z.boolean(),
    issuer: storedTextSchema(1, 2048),
    client_id: storedTextSchema(1, 256),
    client_secret: storedTextSchema(1, 2048).optional(),
    clear_client_secret: z.boolean().optional(),
    label: storedTextSchema(1, 48).optional(),
    trust_mode: z.enum(OIDC_TRUST_MODES).optional(),
    allowed_domains: z.array(storedTextSchema(1, 253)).max(200).optional(),
    allowed_emails: z.array(storedTextSchema(3, 254)).max(500).optional(),
    allowed_groups: z.array(storedTextSchema(1, 128)).max(100).optional(),
    admin_groups: z.array(storedTextSchema(1, 128)).max(100).optional(),
    scopes: storedTextSchema(1, 512).optional(),
  }),
  output: oidcConfigOutputSchema,
  async handler(ctx, input) {
    const actorId = await assertActiveAdmin(ctx.db, ctx.actor);
    const env = ctx.env ?? process.env;

    if (isEnvOidcConfigured(env)) {
      throw new PanoptesError('conflict', 'OIDC is managed by environment configuration.');
    }
    if (isGatewayEnvActive(env)) {
      throw new PanoptesError(
        'conflict',
        'OIDC cannot be enabled while an upstream access gateway is active.'
      );
    }
    if (input.client_secret !== undefined && input.clear_client_secret === true) {
      throw new PanoptesError(
        'invalid_input',
        'Cannot supply client_secret and clear_client_secret together.'
      );
    }

    const issuer = validateOidcIssuerUrl(input.issuer);
    const clientId = validateClientId(input.client_id);
    const label = validateLabel(input.label);
    const trustMode: OidcTrustMode = input.trust_mode ?? DEFAULT_TRUST_MODE;
    const allowedDomains = validateAllowedDomains(input.allowed_domains);
    const allowedEmails = validateAllowedEmails(input.allowed_emails);
    const allowedGroups = validateAllowedGroups(input.allowed_groups);
    const adminGroups = validateAdminGroups(input.admin_groups);
    const scopes = validateScopes(input.scopes);

    if (
      input.enabled &&
      trustMode === 'allowlist' &&
      allowedDomains.length === 0 &&
      allowedEmails.length === 0
    ) {
      throw new PanoptesError(
        'invalid_input',
        'Configure at least one allowed domain or allowed email before enabling OIDC in allowlist mode.'
      );
    }
    if (
      input.enabled &&
      trustMode === 'idp_groups' &&
      allowedGroups.length === 0 &&
      adminGroups.length === 0
    ) {
      throw new PanoptesError(
        'invalid_input',
        'Configure at least one allowed group or admin group before enabling OIDC in idp_groups mode.'
      );
    }

    let sealedSecret:
      { ciphertext: string; secretMasked: string; secretFingerprint: string } | undefined;
    if (input.client_secret !== undefined) {
      if (input.client_secret.trim().length === 0 || /[\r\n\0]/.test(input.client_secret)) {
        throw new PanoptesError(
          'invalid_input',
          'OIDC client_secret must not be blank or contain line breaks.'
        );
      }
      const masterKey = await readModelKeyEncryptionKey(env);
      if (masterKey === null) {
        throw new PanoptesError(
          'conflict',
          'Server-side secret encryption is not configured (set PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE).'
        );
      }
      try {
        sealedSecret = encodeOidcSecretEnvelope(input.client_secret, masterKey);
      } finally {
        masterKey.fill(0);
      }
    }

    const now = ctx.now();
    await ctx.db`select pg_advisory_xact_lock(hashtextextended('oidc_settings', 0))`;
    const [existing] = await ctx.db<{ state_cookie_key: string }[]>`
      select state_cookie_key from oidc_settings where singleton = true for update`;
    const stateCookieKey = existing?.state_cookie_key ?? randomBytes(32).toString('hex');

    await ctx.db`
      insert into oidc_settings (
        singleton, enabled, issuer, client_id, label, trust_mode,
        allowed_domains, allowed_emails, allowed_groups, admin_groups, scopes,
        state_cookie_key, updated_by_account_id, updated_at
      )
      values (
        true, ${input.enabled}, ${issuer}, ${clientId}, ${label}, ${trustMode},
        ${allowedDomains}, ${allowedEmails}, ${allowedGroups}, ${adminGroups}, ${scopes},
        ${stateCookieKey}, ${actorId}, ${now}
      )
      on conflict (singleton) do update set
        enabled = excluded.enabled,
        issuer = excluded.issuer,
        client_id = excluded.client_id,
        label = excluded.label,
        trust_mode = excluded.trust_mode,
        allowed_domains = excluded.allowed_domains,
        allowed_emails = excluded.allowed_emails,
        allowed_groups = excluded.allowed_groups,
        admin_groups = excluded.admin_groups,
        scopes = excluded.scopes,
        state_cookie_key = excluded.state_cookie_key,
        updated_by_account_id = excluded.updated_by_account_id,
        updated_at = excluded.updated_at`;

    if (sealedSecret !== undefined) {
      await ctx.db`
        insert into oidc_client_secrets (
          singleton, ciphertext, secret_masked, secret_fingerprint, updated_at
        )
        values (
          true, ${sealedSecret.ciphertext}, ${sealedSecret.secretMasked},
          ${sealedSecret.secretFingerprint}, ${now}
        )
        on conflict (singleton) do update set
          ciphertext = excluded.ciphertext,
          secret_masked = excluded.secret_masked,
          secret_fingerprint = excluded.secret_fingerprint,
          updated_at = excluded.updated_at`;
    } else if (input.clear_client_secret === true) {
      await ctx.db`delete from oidc_client_secrets where singleton = true`;
    }

    return readOidcConfigSummary(ctx.db, env);
  },
});

export const oidcConfigClear = defineCapability({
  name: 'oidc.config_clear',
  title: 'Clear OIDC SSO configuration',
  description:
    'Deletes database-backed OpenID Connect SSO configuration and any encrypted client secret. ' +
    'Refuses when OIDC is managed by environment variables. Signed-in administrators only; never ' +
    'exposed over MCP.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({}),
  output: z.object({
    cleared: z.boolean(),
  }),
  async handler(ctx) {
    await assertActiveAdmin(ctx.db, ctx.actor);
    const env = ctx.env ?? process.env;

    if (isEnvOidcConfigured(env)) {
      throw new PanoptesError('conflict', 'OIDC is managed by environment configuration.');
    }

    await ctx.db`select pg_advisory_xact_lock(hashtextextended('oidc_settings', 0))`;
    await ctx.db`delete from oidc_settings where singleton = true`;
    return { cleared: true };
  },
});

export const oidcConfigCapabilities = [oidcConfigGet, oidcConfigSave, oidcConfigClear] as const;
