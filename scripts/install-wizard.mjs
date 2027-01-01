#!/usr/bin/env node
// Interactive and non-interactive setup wizard for self-hosted Panoptes installations.
// Zero external dependencies; uses Node.js 24 built-ins only.
// Security contract:
// - Never write LLM API keys, the 32-byte AES-256-GCM host vault key, OIDC client secrets,
//   or the scanner GitHub token into .env.
// - Write secret material exclusively to mode 0400 files under secrets/ (mode 0700) and
//   mount them read-only into the minimal required container(s) via compose.local.yaml.
// - Invoke external binaries solely via execFileSync/spawnSync argv arrays (zero shell).
import { spawnSync } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { parseEnv } from 'node:util';
import { isIP } from 'node:net';
import { isCommand } from './entrypoint.mjs';

export const REPO_URL = 'https://github.com/eventools-io/panoptes';
export const DESK_IMAGE_REPO = 'ghcr.io/eventools-io/panoptes/desk';
export const SCANNER_IMAGE_REPO = 'ghcr.io/eventools-io/panoptes/scanner';
export const CHART_OCI_REF = 'oci://ghcr.io/eventools-io/charts/panoptes';

export const DEFAULT_INSTALL_DIR = join(homedir(), '.local', 'share', 'panoptes');
export const DEFAULT_PORT = 8080;
export const DEFAULT_CLIENT_PORT = 8081;
export const DEFAULT_DB_PORT = 55432;
export const DEFAULT_PROJECT_NAME = 'panoptes';
export const DEFAULT_DB_NAME = 'panoptes';
export const DEFAULT_CHANNEL = 'latest';
export const DEFAULT_DAILY_CAP_USD = 10;
export const DEFAULT_MONTHLY_CAP_USD = 100;
export const DEFAULT_BACKUP_RETAIN_DAYS = 14;
export const DEFAULT_OLLAMA_URL = 'http://127.0.0.1:11434';
export const DEFAULT_LLAMACPP_URL = 'http://127.0.0.1:8080';
export const DEFAULT_K8S_NAMESPACE = 'panoptes';
export const DEFAULT_K8S_RELEASE = 'panoptes';
export const DEFAULT_K8S_STORAGE_SIZE = '20Gi';

export const SUPPORTED_MODES = Object.freeze([
  'docker',
  'podman',
  'nerdctl',
  'bare-metal',
  'kubernetes',
]);
export const SUPPORTED_K8S_DB_MODES = Object.freeze(['bundled', 'cnpg', 'external']);
export const SUPPORTED_OIDC_PRESETS = Object.freeze([
  'authentik',
  'authelia',
  'keycloak',
  'okta',
  'google',
  'entra',
  'generic',
]);

export const OIDC_PROVIDER_PRESETS = Object.freeze({
  authentik: Object.freeze({
    id: 'authentik',
    displayName: 'Authentik',
    defaultLabel: 'Authentik',
    issuerPlaceholder: 'https://auth.example.com/application/o/panoptes/',
    defaultScopes: 'openid email profile',
    requiresEmailVerifiedHint: true,
    notes: Object.freeze([
      'In Authentik, create an OAuth2/OpenID Provider (Confidential or Public PKCE S256) with "Include claims in ID token" enabled.',
      'REQUIRED Authentik email_verified Scope Mapping: Authentik\'s default OpenID "email" mapping emits email_verified: false, which Panoptes rejects fail-closed (HTTP 401 email_unverified). Create a custom Scope Mapping for scope "email" returning {"email": request.user.email, "email_verified": True} (or bool(request.user.attributes.get("email_verified", False))) and REMOVE Authentik\'s default OpenID "email" mapping from the provider.',
      'See docs/oidc-sso.md#authentik-oidc-setup for full Scope Mapping examples.',
    ]),
  }),
  authelia: Object.freeze({
    id: 'authelia',
    displayName: 'Authelia',
    defaultLabel: 'Authelia',
    issuerPlaceholder: 'https://auth.example.com',
    defaultScopes: 'openid email profile groups',
    requiresEmailVerifiedHint: false,
    notes: Object.freeze([
      'In Authelia identity_providers.oidc.clients, enable require_pkce: true with pkce_challenge_method: S256 and grant_types: [authorization_code].',
      'Register the exact Redirect URI shown above and allow scopes openid, email, profile (plus groups if using PANOPTES_OIDC_ADMIN_GROUPS).',
    ]),
  }),
  keycloak: Object.freeze({
    id: 'keycloak',
    displayName: 'Keycloak',
    defaultLabel: 'Keycloak',
    issuerPlaceholder: 'https://keycloak.example.com/realms/ops',
    defaultScopes: 'openid email profile',
    requiresEmailVerifiedHint: false,
    notes: Object.freeze([
      'In Keycloak, create an OpenID Connect client with Standard Flow enabled and PKCE Code Challenge Method set to S256.',
      'Ensure users have Email Verified enabled so id_token carries email_verified: true.',
    ]),
  }),
  okta: Object.freeze({
    id: 'okta',
    displayName: 'Okta',
    defaultLabel: 'Okta',
    issuerPlaceholder: 'https://example-org.okta.com/oauth2/default',
    defaultScopes: 'openid email profile',
    requiresEmailVerifiedHint: false,
    notes: Object.freeze([
      'In Okta, create an OIDC Web Application with Authorization Code grant and register the exact Sign-in redirect URI shown above.',
      'Optional: add a "groups" claim to your Okta Authorization Server to map PANOPTES_OIDC_ADMIN_GROUPS.',
    ]),
  }),
  google: Object.freeze({
    id: 'google',
    displayName: 'Google Workspace',
    defaultLabel: 'Google',
    issuerPlaceholder: 'https://accounts.google.com',
    defaultScopes: 'openid email profile',
    requiresEmailVerifiedHint: false,
    notes: Object.freeze([
      'In Google Cloud Console -> APIs & Services -> Credentials, create an OAuth 2.0 Web application client and add the exact Authorized redirect URI shown above.',
      'Set PANOPTES_OIDC_ALLOWED_DOMAINS to your Google Workspace domain to restrict sign-in.',
    ]),
  }),
  entra: Object.freeze({
    id: 'entra',
    displayName: 'Microsoft Entra ID',
    defaultLabel: 'Entra ID',
    issuerPlaceholder: 'https://login.microsoftonline.com/<tenant-id>/v2.0',
    defaultScopes: 'openid email profile',
    requiresEmailVerifiedHint: false,
    notes: Object.freeze([
      'In Microsoft Entra ID App registrations, add a Web Redirect URI matching the exact callback URL shown above and use the v2.0 issuer URL.',
      'Under Token configuration, include optional email claims and verified domain policies.',
    ]),
  }),
  generic: Object.freeze({
    id: 'generic',
    displayName: 'Generic OIDC',
    defaultLabel: 'SSO',
    issuerPlaceholder: 'https://id.example.com',
    defaultScopes: 'openid email profile',
    requiresEmailVerifiedHint: false,
    notes: Object.freeze([
      'Provider must publish /.well-known/openid-configuration, support PKCE S256, sign id_token with RS256/ES256/EdDSA, and assert email_verified: true.',
    ]),
  }),
});
export const SUPPORTED_CHANNELS = Object.freeze(['latest', 'main', 'nightly']);
export const SUPPORTED_AI_PROVIDERS = Object.freeze([
  'none',
  'openrouter',
  'anthropic',
  'openai',
  'gemini',
  'ollama',
  'llamacpp',
  'litellm',
]);
export const SUPPORTED_ACCESS_MODES = Object.freeze([
  'localhost',
  'tailscale',
  'cloudflare-access',
  'reverse-proxy',
  'oidc',
  'gateway-jwt',
  'vpn-lan',
]);
export const SUPPORTED_PROXY_TYPES = Object.freeze([
  'caddy',
  'nginx',
  'traefik',
  'pangolin',
  'haproxy',
]);
export const SUPPORTED_PROXY_AUTH_MODES = Object.freeze([
  'builtin',
  'authelia',
  'authentik',
  'oauth2-proxy',
  'pangolin',
  'custom',
]);
export const SUPPORTED_TAILSCALE_AUTH_MODES = Object.freeze(['tailscale-identity', 'builtin']);
export const SUPPORTED_GATEWAY_JWT_PROVIDERS = Object.freeze([
  'pomerium',
  'google-iap',
  'aws-alb',
  'custom-jwt',
]);
export const SUPPORTED_VPN_TLS_TEMPLATES = Object.freeze(['none', 'caddy', 'nginx']);

export const PROVIDER_KEY_FILE_ENV = Object.freeze({
  openrouter: 'PANOPTES_OPENROUTER_KEY_FILE',
  anthropic: 'PANOPTES_ANTHROPIC_KEY_FILE',
  openai: 'PANOPTES_OPENAI_KEY_FILE',
  gemini: 'PANOPTES_GEMINI_KEY_FILE',
  ollama: 'PANOPTES_OLLAMA_KEY_FILE',
  llamacpp: 'PANOPTES_LLAMACPP_KEY_FILE',
  litellm: 'PANOPTES_LITELLM_KEY_FILE',
});

export const PROVIDER_KEY_SHAPES = Object.freeze({
  openrouter: /^sk-or-v1-[0-9a-f]{64}$/,
  anthropic: /^sk-ant-[A-Za-z0-9_-]{20,240}$/,
  openai: /^sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,240}$/,
  gemini: /^AIza[0-9A-Za-z_-]{30,60}$/,
  ollama: /^(?:local-no-auth|[!-~]{8,256})$/,
  llamacpp: /^(?:local-no-auth|[!-~]{8,256})$/,
  litellm: /^[!-~]{8,4096}$/,
});

const CHANNEL_TAG_RE = /^(?:latest|main|nightly|v[0-9]+(?:\.[0-9]+){0,2}(?:-[A-Za-z0-9.-]+)?)$/;
const PROJECT_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const DB_NAME_RE = /^[a-z][a-z0-9_]{0,62}$/;
const HOST_ALLOWLIST_RE =
  /^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const AWS_ACCOUNT_ID_RE = /^[0-9]{12}$/;
const AWS_REGION_RE = /^[a-z]{2}(?:-[a-z]+)+-[0-9]$/;
const AWS_ACCOUNT_REGION_RE = /^[0-9]{12}:[a-z]{2}(?:-[a-z]+)+-[0-9]$/;
const AWS_ACCESS_KEY_RE = /^[A-Z0-9]{16,128}$/;
const GCP_PROJECT_RE = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const UUID_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const CLOUDFLARE_ACCOUNT_RE = /^[a-f0-9]{32}$/i;
const GITHUB_REPO_RE = /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9_.-]{1,100}$/i;
const GITLAB_PROJECT_RE = /^[a-z0-9][a-z0-9._-]{0,63}(?:\/[a-z0-9][a-z0-9._-]{0,100})+$/i;
const SUPABASE_REF_RE = /^[a-z0-9]{20}$/;
const VERCEL_PROJECT_RE = /^[a-z0-9][a-z0-9._-]{1,100}$/i;
const OKTA_ORG_RE = /^[a-z0-9][a-z0-9-]{0,62}\.(?:okta\.com|oktapreview\.com|okta-emea\.com)$/i;
const AUTH0_DOMAIN_RE = /^[a-z0-9][a-z0-9-]{0,62}\.(?:(?:us|eu|au|jp|uk)\.)?auth0\.com$/i;
const GWORKSPACE_CUSTOMER_RE = /^(?:my_customer|c[a-z0-9]{6,16})$/i;
const SENTRY_ORG_RE = /^[a-z0-9][a-z0-9_-]{0,62}(?:\/[a-z0-9][a-z0-9_-]{0,62})?$/i;
const DATADOG_SITE_RE =
  /^(?:datadoghq\.com|us3\.datadoghq\.com|us5\.datadoghq\.com|datadoghq\.eu|ap1\.datadoghq\.com|ddog-gov\.com)$/i;
const STRIPE_KEY_RE = /^rk_(?:test|live)_[a-zA-Z0-9]{8,300}$/;
const ACCESS_AUD_RE = /^[a-f0-9]{64}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DOMAIN_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const HEADER_NAME_RE = /^[a-z0-9-]{1,64}$/i;
const RESERVED_PROXY_HEADERS = new Set([
  'host',
  'authorization',
  'cookie',
  'content-type',
  'content-length',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'forwarded',
]);
const GATEWAY_AWS_REGION_RE = /^[a-z]{2}-[a-z]+-[0-9]$/;
const GATEWAY_AWS_SIGNER_RE =
  /^arn:aws[a-z-]*:elasticloadbalancing:[a-z]{2}-[a-z]+-[0-9]:[0-9]{12}:loadbalancer\/app\/[A-Za-z0-9-]{1,32}\/[0-9a-f]{16}$/;
const GOOGLE_IAP_AUD_RES = [
  /^\/projects\/[0-9]{1,20}\/global\/backendServices\/[0-9]{1,20}$/,
  /^\/projects\/[0-9]{1,20}\/regions\/[a-z0-9-]{2,32}\/backendServices\/[0-9]{1,20}$/,
  /^\/projects\/[0-9]{1,20}\/apps\/[a-z0-9-]{4,64}$/,
];
const CIDR_IPV4_RE = /^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/;
const CIDR_PREFIX_RE = /^(?:0|[1-9][0-9]{0,2})$/;
const K8S_NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const K8S_STORAGE_RE = /^[1-9][0-9]{0,4}(?:Mi|Gi|Ti)$/;
const OIDC_SCOPE_TOKEN_RE = /^[a-zA-Z0-9._:/-]{1,64}$/;
const TOKEN_RE = /^[!-~]{1,4096}$/;
const CONTROL_CHAR_RE = /[\r\n\0]/;

export class WizardError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'WizardError';
    this.code = code;
  }
}

export function generateUrlSafePassword(bytes = 24) {
  return randomBytes(bytes).toString('base64url');
}

export function generateVaultKeyHex() {
  return randomBytes(32).toString('hex');
}

function assertSingleLine(value, label) {
  if (typeof value !== 'string' || CONTROL_CHAR_RE.test(value)) {
    throw new WizardError('invalid_input', `${label} must not contain line breaks or null bytes.`);
  }
  return value.trim();
}

export function validatePort(raw, label) {
  const text = assertSingleLine(String(raw ?? ''), label);
  if (!/^[1-9][0-9]{0,4}$/.test(text)) {
    throw new WizardError('invalid_port', `Choose a port from 1 to 65535 for ${label}.`);
  }
  const num = Number.parseInt(text, 10);
  if (!Number.isSafeInteger(num) || num < 1 || num > 65535) {
    throw new WizardError('invalid_port', `Choose a port from 1 to 65535 for ${label}.`);
  }
  return num;
}

export function validatePublicUrl(raw, label = 'PANOPTES_PUBLIC_URL') {
  const text = assertSingleLine(String(raw ?? ''), label).replace(/\/+$/, '');
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    throw new WizardError('invalid_url', `${label} must be an http or https origin.`);
  }
  if (
    (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    (parsed.pathname !== '/' && parsed.pathname !== '') ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    throw new WizardError(
      'invalid_url',
      `${label} must be an http or https origin with no credentials, path, query, or fragment.`
    );
  }
  return parsed.origin;
}

function gatewayHost(url) {
  return new URL(url).hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '');
}

/** Whether a gateway address names a host that only a private network can reach. */
export function isPrivateGatewayUrl(url) {
  const host = gatewayHost(url);
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') return false;
  if (isIP(host) === 4) return /^(?:10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/.test(host);
  if (isIP(host) === 6) return /^f[cd]/.test(host);
  return !host.includes('.') || /\.(?:local|internal|lan|svc)$/.test(host);
}

/** A LiteLLM base URL. Unlike a public origin it may carry a path, such as /proxy/v1. */
export function validateGatewayUrl(raw, label = '--litellm-url') {
  const text = assertSingleLine(String(raw ?? ''), label).trim();
  const parsed = URL.parse(text);
  if (
    parsed === null ||
    (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    /[?#\\]|%2f|%5c|%00/i.test(text) ||
    /(?:^|\/)\.\.?(?:\/|$)/.test(text) ||
    !/^(?:\/[A-Za-z0-9._-]+)*\/?$/.test(parsed.pathname) ||
    parsed.pathname.length > 160
  ) {
    throw new WizardError(
      'invalid_url',
      `${label} must be an http or https URL with no credentials, query, or fragment. A path such as /proxy/v1 is fine.`
    );
  }
  const url = `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, '');
  const host = gatewayHost(url);
  const loopback = host === 'localhost' || host === '127.0.0.1' || host === '::1';
  if (parsed.protocol === 'http:' && !loopback && !isPrivateGatewayUrl(url)) {
    throw new WizardError('invalid_url', `${label} must use https:// for a public gateway.`);
  }
  return url;
}

/** The gateway settings an installation needs, for .env. Every service reads them from there. */
export function renderGatewaySettings(ai) {
  if (ai.provider !== 'litellm') return [];
  const lines = [
    '',
    '# LiteLLM AI gateway. The API, worker and scanner all read these. See docs/models.md.',
  ];
  if (!ai.litellmUrl) {
    lines.push('PANOPTES_LITELLM_BASE_URL=', 'PANOPTES_LITELLM_ALLOWED_HOSTS=');
    return lines;
  }
  lines.push(
    envLine('PANOPTES_LITELLM_BASE_URL', ai.litellmUrl),
    envLine('PANOPTES_LITELLM_ALLOWED_HOSTS', gatewayHost(ai.litellmUrl))
  );
  if (ai.litellmPrivateNetwork) lines.push('PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK=true');
  if (ai.litellmInsecureHttp) lines.push('PANOPTES_LITELLM_ALLOW_INSECURE_PRIVATE_HTTP=true');
  return lines;
}

export function validateHttpsOrigin(raw, label) {
  const origin = validatePublicUrl(raw, label);
  if (!origin.startsWith('https://')) {
    throw new WizardError('invalid_url', `${label} must use https://.`);
  }
  return origin;
}

export function validateHttpsOriginOrPath(raw, label) {
  const text = assertSingleLine(String(raw ?? ''), label);
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    throw new WizardError('invalid_url', `${label} must be a valid https:// URL.`);
  }
  const bare = parsed.hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '');
  if (
    parsed.protocol !== 'https:' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.search !== '' ||
    parsed.hash !== '' ||
    !bare.includes('.') ||
    isIP(bare) !== 0 ||
    bare === 'localhost' ||
    bare.endsWith('.localhost') ||
    bare.endsWith('.local') ||
    bare.endsWith('.internal') ||
    bare.endsWith('.lan') ||
    bare.endsWith('.home.arpa')
  ) {
    throw new WizardError(
      'invalid_url',
      `${label} must be a public https:// URL with no credentials, query parameters, fragments, IP literals, or internal hosts.`
    );
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  return cleanPath ? `${parsed.origin}${cleanPath}` : parsed.origin;
}

export function validateNucleiHosts(raw) {
  const text = assertSingleLine(String(raw ?? ''), 'PANOPTES_SCANNER_NUCLEI_HOSTS');
  if (!text) {
    throw new WizardError(
      'invalid_nuclei_hosts',
      'Enter at least one owned public hostname for PANOPTES_SCANNER_NUCLEI_HOSTS.'
    );
  }
  const normalized = [];
  for (const part of text.split(',')) {
    const host = part.trim().toLowerCase().replace(/\.$/, '');
    if (!host) continue;
    const bare = host.startsWith('*.') ? host.slice(2) : host;
    if (
      !HOST_ALLOWLIST_RE.test(host) ||
      isIP(bare) !== 0 ||
      bare === 'localhost' ||
      bare.endsWith('.localhost') ||
      bare.endsWith('.local') ||
      bare.endsWith('.internal')
    ) {
      throw new WizardError(
        'invalid_nuclei_hosts',
        `Invalid host "${part.trim()}". List public hostnames or *.domain patterns only (no IPs or local names).`
      );
    }
    if (!normalized.includes(host)) normalized.push(host);
  }
  if (normalized.length === 0) {
    throw new WizardError(
      'invalid_nuclei_hosts',
      'Enter at least one owned public hostname for PANOPTES_SCANNER_NUCLEI_HOSTS.'
    );
  }
  return normalized;
}

export function validateTrustedProxyCidrs(raw, label = 'PANOPTES_TRUSTED_PROXY_IPS') {
  const text = assertSingleLine(String(raw ?? ''), label);
  if (!text) return '127.0.0.1,::1';
  const normalized = [];
  for (const part of text.split(',')) {
    const token = part.trim();
    if (!token || token === '*' || token.toLowerCase() === 'any') {
      throw new WizardError(
        'invalid_cidr',
        `${label} refuses wildcard or empty entries (for example, *, 0.0.0.0/0, ::/0).`
      );
    }
    const pieces = token.split('/');
    if (pieces.length > 2) {
      throw new WizardError('invalid_cidr', `${label} contains an invalid CIDR "${token}".`);
    }
    const addr = pieces[0] ?? '';
    const prefixStr = pieces[1];
    if (addr.includes('%') || addr.includes('[') || addr.includes(']')) {
      throw new WizardError('invalid_cidr', `${label} contains an invalid IP "${token}".`);
    }
    const family = isIP(addr);
    if (family === 4) {
      if (!CIDR_IPV4_RE.test(addr)) {
        throw new WizardError('invalid_cidr', `${label} contains a non-canonical IPv4 "${token}".`);
      }
      const prefix = prefixStr === undefined ? 32 : Number.parseInt(prefixStr, 10);
      if (
        prefixStr !== undefined &&
        (!CIDR_PREFIX_RE.test(prefixStr) || !Number.isInteger(prefix) || prefix < 0 || prefix > 32)
      ) {
        throw new WizardError('invalid_cidr', `${label} contains an invalid IPv4 CIDR "${token}".`);
      }
      if (prefix === 0 || (prefix === 32 && addr === '0.0.0.0')) {
        throw new WizardError('invalid_cidr', `${label} refuses wildcard/unspecified "${token}".`);
      }
    } else if (family === 6) {
      const prefix = prefixStr === undefined ? 128 : Number.parseInt(prefixStr, 10);
      if (
        prefixStr !== undefined &&
        (!CIDR_PREFIX_RE.test(prefixStr) || !Number.isInteger(prefix) || prefix < 0 || prefix > 128)
      ) {
        throw new WizardError('invalid_cidr', `${label} contains an invalid IPv6 CIDR "${token}".`);
      }
      const lower = addr.toLowerCase();
      if (
        prefix === 0 ||
        (prefix === 128 && (lower === '::' || lower === '0:0:0:0:0:0:0:0')) ||
        (prefix === 96 && (lower === '::ffff:0:0' || lower === '::ffff:0.0.0.0'))
      ) {
        throw new WizardError('invalid_cidr', `${label} refuses wildcard/unspecified "${token}".`);
      }
    } else {
      throw new WizardError('invalid_cidr', `${label} contains an invalid IP or CIDR "${token}".`);
    }
    if (!normalized.includes(token)) normalized.push(token);
  }
  return normalized.join(',');
}

export function validateAllowedHosts(raw, label = 'PANOPTES_ALLOWED_HOSTS') {
  const text = assertSingleLine(String(raw ?? ''), label);
  if (!text) return '';
  const normalized = [];
  for (const part of text.split(',')) {
    const entry = part.trim();
    if (
      !entry ||
      entry.length > 255 ||
      /\s/.test(entry) ||
      entry.includes('*') ||
      entry.includes('/') ||
      entry.includes('?') ||
      entry.includes('#') ||
      entry.includes('@')
    ) {
      throw new WizardError(
        'invalid_host',
        `${label} contains an invalid host entry "${part.trim()}". Use hostname or hostname:port without wildcards or schemes.`
      );
    }
    let parsed;
    try {
      parsed = new URL('https://' + entry);
    } catch {
      throw new WizardError('invalid_host', `${label} contains an invalid host "${entry}".`);
    }
    if (
      parsed.username !== '' ||
      parsed.password !== '' ||
      parsed.pathname !== '/' ||
      parsed.search !== '' ||
      parsed.hash !== '' ||
      parsed.host.toLowerCase() !== entry.toLowerCase()
    ) {
      throw new WizardError('invalid_host', `${label} contains a non-canonical host "${entry}".`);
    }
    const bare =
      parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']')
        ? parsed.hostname.slice(1, -1)
        : parsed.hostname;
    if (bare.endsWith('.') || (isIP(bare) === 0 && !/^[a-z0-9.-]+$/i.test(bare))) {
      throw new WizardError('invalid_host', `${label} contains an invalid hostname "${entry}".`);
    }
    const lower = parsed.host.toLowerCase();
    if (!normalized.includes(lower)) normalized.push(lower);
  }
  return normalized.join(',');
}

export function validateBindAddress(raw, label = '--bind') {
  const text = assertSingleLine(String(raw ?? ''), label);
  if (!text) return '127.0.0.1';
  if (text.includes('%') || text.includes('[') || text.includes(']') || isIP(text) === 0) {
    throw new WizardError(
      'invalid_bind',
      `${label} must be a valid IPv4 or IPv6 bind address (for example, 127.0.0.1 or 10.8.0.1).`
    );
  }
  return text;
}

export function validateProxyHeaderName(raw, label) {
  const text = assertSingleLine(String(raw ?? ''), label).toLowerCase();
  if (!HEADER_NAME_RE.test(text) || RESERVED_PROXY_HEADERS.has(text)) {
    throw new WizardError(
      'invalid_access',
      `${label} must be a valid non-reserved HTTP header name (for example, x-remote-email).`
    );
  }
  return text;
}

export function normalizeTailscaleOrigin(raw) {
  const trimmed = assertSingleLine(String(raw ?? ''), 'Tailscale HTTPS origin').replace(/\/+$/, '');
  if (!trimmed) {
    throw new WizardError(
      'invalid_access',
      'Enter your Tailscale HTTPS origin or MagicDNS hostname (for example, https://panoptes.tail1234.ts.net).'
    );
  }
  if (/^https?:\/\//i.test(trimmed)) {
    return validateHttpsOrigin(trimmed, 'PANOPTES_PUBLIC_URL');
  }
  return validateHttpsOrigin(`https://${trimmed}`, 'PANOPTES_PUBLIC_URL');
}

function validateEmailList(raw, label) {
  const text = assertSingleLine(String(raw ?? ''), label);
  if (!text) return '';
  const items = [];
  for (const part of text.split(',')) {
    const email = part.trim().toLowerCase();
    if (!email || !EMAIL_RE.test(email)) {
      throw new WizardError(
        'invalid_access',
        `${label} contains an invalid email "${part.trim()}".`
      );
    }
    if (!items.includes(email)) items.push(email);
  }
  return items.join(',');
}

function validateDomainList(raw, label) {
  const text = assertSingleLine(String(raw ?? ''), label);
  if (!text) return '';
  const items = [];
  for (const part of text.split(',')) {
    const domain = part.trim().toLowerCase();
    if (!domain || !DOMAIN_RE.test(domain) || isIP(domain) !== 0) {
      throw new WizardError(
        'invalid_access',
        `${label} contains an invalid domain "${part.trim()}".`
      );
    }
    if (!items.includes(domain)) items.push(domain);
  }
  return items.join(',');
}

function validateGatewayAwsRegion(raw) {
  const region = assertSingleLine(String(raw ?? ''), '--gateway-jwt-aws-region');
  if (!GATEWAY_AWS_REGION_RE.test(region)) {
    throw new WizardError(
      'invalid_access',
      'AWS ALB region must match ^[a-z]{2}-[a-z]+-[0-9]$ (for example, us-east-1).'
    );
  }
  return region;
}

function validateGoogleIapAudience(raw) {
  const aud = assertSingleLine(String(raw ?? ''), '--gateway-jwt-audience');
  if (!GOOGLE_IAP_AUD_RES.some((re) => re.test(aud))) {
    throw new WizardError(
      'invalid_access',
      'Google Cloud IAP audience must match /projects/<num>/global/backendServices/<id> or /projects/<num>/apps/<app-id>.'
    );
  }
  return aud;
}

export function validateOidcPreset(raw) {
  const preset = assertSingleLine(String(raw ?? ''), '--oidc-preset').toLowerCase();
  if (!SUPPORTED_OIDC_PRESETS.includes(preset)) {
    throw new WizardError(
      'invalid_argument',
      `Unsupported --oidc-preset "${preset}". Choose: ${SUPPORTED_OIDC_PRESETS.join(', ')}.`
    );
  }
  return preset;
}

export function validateOidcScopes(raw) {
  const text = assertSingleLine(String(raw ?? ''), '--oidc-scopes');
  if (!text) return '';
  const tokens = text.split(/\s+/).filter(Boolean);
  if (!tokens.includes('openid') || tokens.some((tok) => !OIDC_SCOPE_TOKEN_RE.test(tok))) {
    throw new WizardError(
      'invalid_access',
      'PANOPTES_OIDC_SCOPES must include "openid" and space-separated valid scope tokens.'
    );
  }
  return tokens.join(' ');
}

export function validateK8sName(raw, label) {
  const value = assertSingleLine(String(raw ?? ''), label).toLowerCase();
  if (!K8S_NAME_RE.test(value)) {
    throw new WizardError(
      'invalid_argument',
      `${label} must be a lowercase RFC 1123 DNS label (letters, digits, dashes; max 63 chars).`
    );
  }
  return value;
}

export function validateK8sStorageSize(raw, label = '--k8s-storage-size') {
  const value = assertSingleLine(String(raw ?? ''), label);
  if (!K8S_STORAGE_RE.test(value)) {
    throw new WizardError(
      'invalid_argument',
      `${label} must be a Kubernetes storage quantity such as 20Gi or 500Mi.`
    );
  }
  return value;
}

export function validateEgressCidrs(raw, label = '--k8s-egress-cidrs') {
  const text = assertSingleLine(String(raw ?? ''), label);
  if (!text) return [];
  const entries = text
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);
  const normalized = [];
  for (const entry of entries) {
    if (entry === '0.0.0.0/0' || entry === '::/0') {
      throw new WizardError(
        'invalid_argument',
        `${label} cannot contain wildcard ${entry}; specify explicit peer CIDRs.`
      );
    }
    const slash = entry.indexOf('/');
    if (slash < 0) {
      const family = isIP(entry);
      if (family === 4) {
        normalized.push(`${entry}/32`);
      } else if (family === 6) {
        normalized.push(`${entry}/128`);
      } else {
        throw new WizardError('invalid_argument', `${label} contains invalid CIDR "${entry}".`);
      }
      continue;
    }
    const host = entry.slice(0, slash);
    const prefixRaw = entry.slice(slash + 1);
    const family = isIP(host);
    if (family === 0 || !CIDR_PREFIX_RE.test(prefixRaw)) {
      throw new WizardError('invalid_argument', `${label} contains invalid CIDR "${entry}".`);
    }
    const prefix = Number.parseInt(prefixRaw, 10);
    const maxPrefix = family === 4 ? 32 : 128;
    if (prefix <= 0 || prefix > maxPrefix) {
      throw new WizardError(
        'invalid_argument',
        `${label} prefix must be between 1 and ${maxPrefix} for "${entry}".`
      );
    }
    normalized.push(`${host}/${prefix}`);
  }
  return [...new Set(normalized)];
}

export function validateProviderKey(provider, value) {
  const pattern = PROVIDER_KEY_SHAPES[provider];
  if (!pattern) return false;
  if (typeof value !== 'string' || CONTROL_CHAR_RE.test(value)) return false;
  return pattern.test(value.trim());
}

export function maskSecretValue(value, provider = '') {
  const text = String(value ?? '').trim();
  if (!text) return '';
  if (provider === 'openrouter' && text.startsWith('sk-or-v1-')) {
    return `sk-or-v1-...${text.slice(-4)}`;
  }
  if (provider === 'anthropic' && text.startsWith('sk-ant-')) {
    return `sk-ant-...${text.slice(-4)}`;
  }
  if (provider === 'openai') {
    if (text.startsWith('sk-proj-')) return `sk-proj-...${text.slice(-4)}`;
    if (text.startsWith('sk-svcacct-')) return `sk-svcacct-...${text.slice(-4)}`;
    return `sk-...${text.slice(-4)}`;
  }
  if (provider === 'gemini' && text.startsWith('AIza')) {
    return `AIza...${text.slice(-4)}`;
  }
  if (provider === 'ollama') {
    return text === 'local-no-auth' ? 'local-no-auth' : `ollama-...${text.slice(-4)}`;
  }
  if (provider === 'llamacpp') {
    return text === 'local-no-auth' ? 'local-no-auth' : `llamacpp-...${text.slice(-4)}`;
  }
  if (provider === 'litellm') {
    return text.startsWith('sk-') ? `sk-...${text.slice(-4)}` : `litellm-...${text.slice(-4)}`;
  }
  if (text.length >= 12) return `${text.slice(0, 4)}...${text.slice(-4)}`;
  return '****';
}

export function usageText() {
  return [
    'Usage: node scripts/install-wizard.mjs [options]',
    '',
    'Options:',
    '  --non-interactive              Run without interactive prompts',
    '  --yes, -y                      Accept defaults (implies --non-interactive)',
    '  --dry-run                      Generate and validate configs without pulling or starting services',
    '  --no-launch                    Write configs and validate compose without launching services',
    '  --no-service-enable            Write systemd/launchd unit files without enabling them',
    '  --demo                         Configure Interactive Demo Sandbox (skips API keys/providers)',
    '  --mode <runtime>               docker | podman | nerdctl | bare-metal | kubernetes',
    '  --dir <path>                   Installation directory (default: ~/.local/share/panoptes)',
    '  --host-dir <path>              Host path label when wizard runs inside a container',
    '  --port <1-65535>               Loopback browser console port (default: 8080)',
    '  --client-port <1-65535>        Private loopback MCP/CLI port (default: 8081)',
    '  --db-port <1-65535>            Loopback PostgreSQL port (default: 55432; published on 127.0.0.1 only with compose.db-loopback.yaml)',
    '  --public-url <url>             Public origin URL (default: http://127.0.0.1:<port>)',
    '  --project-name <name>          Compose project name (default: panoptes)',
    '  --db-name <name>               PostgreSQL database name (default: panoptes)',
    '  --channel <tag>                Image channel: latest | main | nightly | vX.Y.Z',
    '  --enable-scanner               Enable the 10-engine security scanner suite',
    '  --enable-nuclei-passive        Opt in to passive Nuclei checks (requires --nuclei-hosts)',
    '  --nuclei-hosts <hosts>         Comma-separated owned public hostnames for passive Nuclei',
    '  --access-mode <mode>           localhost | tailscale | cloudflare-access | reverse-proxy | oidc | gateway-jwt | vpn-lan',
    '  --allowed-hosts <hosts>        Comma-separated extra allowed Host headers (PANOPTES_ALLOWED_HOSTS)',
    '  --bind <ip>                    Explicit host bind address for vpn-lan mode (default: 127.0.0.1)',
    '  --vpn-tls-template <type>      none | caddy | nginx (optional internal TLS config for vpn-lan)',
    '  --tailscale-auth <mode>        tailscale-identity | builtin (for tailscale mode)',
    '  --proxy-type <type>            caddy | nginx | traefik | pangolin | haproxy (for reverse-proxy)',
    '  --proxy-auth <mode>            builtin | authelia | authentik | oauth2-proxy | pangolin | custom',
    '  --trusted-proxy-ips <cidrs>    Comma-separated IPv4/IPv6 proxy CIDRs (default: 127.0.0.1,::1)',
    '  --trusted-proxy-emails <list>  Comma-separated approved emails for trusted-proxy / Tailscale',
    '  --trusted-proxy-domains <list> Comma-separated approved domains for trusted-proxy / Tailscale',
    '  --trusted-proxy-required-group <group> Exact required group in proxy groups header',
    '  --trusted-proxy-email-header <hdr>  Custom email header (for --proxy-auth custom)',
    '  --trusted-proxy-name-header <hdr>   Optional custom display name header',
    '  --trusted-proxy-groups-header <hdr> Optional custom groups header',
    '  --cf-team <domain>             Cloudflare Access team domain or issuer URL',
    '  --cf-aud <hex64>               Cloudflare Access 64-hex application AUD tag',
    '  --cf-emails <emails>           Comma-separated approved Access emails',
    '  --oidc-preset <name>           OIDC preset: authentik | authelia | keycloak | okta | google | entra | generic',
    '  --oidc-issuer <url>            OIDC HTTPS issuer URL',
    '  --oidc-client-id <id>          OIDC client ID',
    '  --oidc-secret-file <path>      Host file containing OIDC client secret (never pass raw secret)',
    '  --oidc-allowed-domains <list>  Comma-separated email domains allowed for OIDC sign-in',
    '  --oidc-allowed-emails <list>   Comma-separated explicit emails allowed for OIDC sign-in',
    '  --oidc-admin-groups <list>     Optional comma-separated OIDC groups granting admin role',
    '  --oidc-scopes <scopes>         Optional space-separated OIDC scopes (must include openid)',
    '  --oidc-label <label>           Optional OIDC sign-in button label (default: preset name or SSO)',
    '  --gateway-jwt-provider <name>  pomerium | google-iap | aws-alb | custom-jwt (for gateway-jwt)',
    '  --gateway-jwt-header <hdr>     Explicit JWT header name (for custom-jwt)',
    '  --gateway-jwt-jwks-url <url>   HTTPS JWKS URL (for custom-jwt or optional pomerium override)',
    '  --gateway-jwt-issuer <iss>     Expected JWT issuer (iss)',
    '  --gateway-jwt-audience <aud>   Expected JWT audience (aud)',
    '  --gateway-jwt-aws-region <reg> AWS region matching ^[a-z]{2}-[a-z]+-[0-9]$ (for aws-alb)',
    '  --gateway-jwt-aws-signer <arn> Optional AWS ALB ARN signer pin (for aws-alb)',
    '  --gateway-jwt-emails <list>    Comma-separated approved emails for gateway-jwt',
    '  --gateway-jwt-domains <list>   Comma-separated approved domains for gateway-jwt',
    '  --ai-provider <name>           none | openrouter | anthropic | openai | gemini | ollama | llamacpp | litellm',
    '  --ai-key-file <path>           Host file containing LLM provider key (copied to secrets/)',
    '  --ollama-url <url>             Local Ollama endpoint URL (default: http://127.0.0.1:11434)',
    '  --llamacpp-url <url>           Local llama.cpp (llama-server) endpoint URL (default: http://127.0.0.1:8080)',
    '  --litellm-url <url>            LiteLLM AI gateway base URL (HTTPS or loopback; a path is fine)',
    '  --litellm-private-network      The LiteLLM gateway name resolves to a private address',
    '  --litellm-insecure-http        Allow plain HTTP to a LiteLLM gateway on a private network',
    '  --daily-cap <usd>              Optional daily AI spend cap preference (0-100)',
    '  --monthly-cap <usd>            Optional monthly AI spend cap preference (0-100)',
    '  --zdr / --no-zdr               Zero Data Retention routing preference (default: --zdr)',
    '  --autoupdate <mode>            latest | main | nightly | manual',
    '  --daily-backup / --no-daily-backup  Configure automated daily local backup timer',
    '  --mcp-config / --no-mcp-config Generate redacted mcp-quickstart.json snippet',
    '  --bootstrap-admin              Create initial local admin safely via --password-stdin',
    '  --admin-email <email>          Initial local admin email (for --bootstrap-admin)',
    '  --admin-name <name>            Initial local admin display name (for --bootstrap-admin)',
    '  --admin-password-file <path>   Host file containing admin password (piped to stdin, never argv)',
    '  --k8s-namespace <ns>           Kubernetes namespace for --mode kubernetes (default: panoptes)',
    '  --k8s-release <name>           Helm release name for --mode kubernetes (default: panoptes)',
    '  --k8s-db-mode <mode>           Kubernetes DB: bundled | cnpg | external (default: bundled)',
    '  --k8s-cnpg-cluster <name>      CloudNativePG cluster name (default: panoptes-pg)',
    '  --k8s-cnpg-namespace <ns>      CloudNativePG namespace (default: --k8s-namespace)',
    '  --k8s-db-host <host>           External Postgres hostname for --k8s-db-mode external',
    '  --k8s-db-cidr <cidrs>          External Postgres NetworkPolicy CIDRs (comma-separated)',
    '  --k8s-ingress-class <class>    Kubernetes Ingress className (e.g. nginx, traefik)',
    '  --k8s-ingress-ns <ns>          Ingress controller namespace selector (e.g. ingress-nginx)',
    '  --k8s-external-tls             External proxy terminates TLS (emits ingress.tls: [])',
    '  --no-k8s-external-tls          Manage TLS secret on Ingress (default)',
    '  --k8s-egress-cidrs <cidrs>     Pin networkPolicy.externalHttpsEgressCidrs (comma-separated)',
    '  --k8s-ipv6-egress / --no-k8s-ipv6-egress  Toggle IPv6 egress NetworkPolicy rules',
    '  --k8s-storage-size <size>      PVC size for bundled Postgres (default: 20Gi)',
    '  --k8s-values-out <path>        Output path for generated panoptes-values.yaml',
    '  --run-daily-backup             Execute one daily backup and prune old archives',
    '  --retain-days <days>           Daily backup retention days (default: 14)',
    '  --json                         Emit final summary as JSON',
    '  --help, -h                     Show this help text',
  ].join('\n');
}

function validateProjectName(raw) {
  const project = assertSingleLine(raw, '--project-name');
  if (!PROJECT_RE.test(project)) {
    throw new WizardError(
      'invalid_argument',
      'Choose a lowercase --project-name using letters, numbers, underscores, or dashes.'
    );
  }
  return project;
}

function validateDbName(raw) {
  const dbName = assertSingleLine(raw, '--db-name');
  if (!DB_NAME_RE.test(dbName) || /^(?:pg_|postgres$|template[01]$)/.test(dbName)) {
    throw new WizardError(
      'invalid_argument',
      'Choose a lowercase --db-name using letters, numbers, and underscores.'
    );
  }
  return dbName;
}

function assertDistinctPorts({ port, clientPort, dbPort }) {
  if (port === clientPort || port === dbPort || clientPort === dbPort) {
    throw new WizardError(
      'invalid_port',
      'Browser port, private MCP/CLI port, and PostgreSQL port must be distinct.'
    );
  }
}

// Settings that .env keeps from the first run. Each one has a flag of its own.
const SAVED_SETTINGS = [
  { option: 'port', key: 'PANOPTES_PORT', read: (raw) => validatePort(raw, 'PANOPTES_PORT') },
  {
    option: 'clientPort',
    key: 'PANOPTES_CLIENT_PORT',
    read: (raw) => validatePort(raw, 'PANOPTES_CLIENT_PORT'),
  },
  {
    option: 'dbPort',
    key: 'PANOPTES_DB_PORT',
    read: (raw) => validatePort(raw, 'PANOPTES_DB_PORT'),
  },
  { option: 'dbName', key: 'PANOPTES_DB_NAME', read: validateDbName },
  { option: 'projectName', key: 'COMPOSE_PROJECT_NAME', read: validateProjectName },
  { option: 'publicUrl', key: 'PANOPTES_PUBLIC_URL', read: (raw) => validatePublicUrl(raw) },
];

// The .env key that only one access mode writes.
const ACCESS_MODE_KEYS = {
  'cloudflare-access': 'PANOPTES_ACCESS_AUDIENCE',
  oidc: 'PANOPTES_OIDC_ISSUER',
  'gateway-jwt': 'PANOPTES_GATEWAY_JWT_PROVIDER',
  'vpn-lan': 'PANOPTES_BIND_ADDRESS',
};
const TRUSTED_PROXY_KEY = 'PANOPTES_TRUSTED_PROXY_PRESET';

function readSavedAccess(env, installDir) {
  const mode = Object.keys(ACCESS_MODE_KEYS).find((name) => env[ACCESS_MODE_KEYS[name]]);
  if (mode) return { mode, key: ACCESS_MODE_KEYS[mode] };
  const preset = env[TRUSTED_PROXY_KEY];
  if (preset === 'tailscale') {
    return { mode: 'tailscale', tailscaleAuth: 'tailscale-identity', key: TRUSTED_PROXY_KEY };
  }
  if (preset) return { mode: 'reverse-proxy', proxyAuth: preset, key: TRUSTED_PROXY_KEY };
  // Built-in sign-in behind Tailscale or a proxy adds no key, only a helper file.
  if (existsSync(join(installDir, 'tailscale-serve.sh'))) {
    return { mode: 'tailscale', tailscaleAuth: 'builtin' };
  }
  if (existsSync(join(installDir, 'proxy'))) return { mode: 'reverse-proxy', proxyAuth: 'builtin' };
  return { mode: 'localhost' };
}

/**
 * Reads what an earlier run saved in .env. Setup never rewrites that file, so these are the
 * settings the desk really uses. Returns null when there is no .env to read.
 */
function readSavedSettings(installDir) {
  let text;
  try {
    // A symlink is never followed. The protected write refuses it later with a clear message.
    const fd = openSync(
      join(installDir, '.env'),
      fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0)
    );
    try {
      if (!fstatSync(fd).isFile()) return null;
      text = readFileSync(fd, 'utf8');
    } finally {
      closeSync(fd);
    }
  } catch (error) {
    if (error?.code === 'ENOENT' || error?.code === 'ELOOP') return null;
    throw error;
  }
  const env = parseEnv(text);
  const settings = {};
  for (const { option, key, read } of SAVED_SETTINGS) {
    try {
      if (env[key]) settings[option] = read(env[key]);
    } catch {
      // An unusable value counts as missing, so the normal default applies.
    }
  }
  const list = (raw, separator) =>
    (raw ?? '')
      .split(separator)
      .map((item) => item.trim())
      .filter(Boolean);
  return {
    env,
    settings,
    composeFiles: list(env.COMPOSE_FILE, ':'),
    profiles: list(env.COMPOSE_PROFILES, ','),
    access: readSavedAccess(env, installDir),
  };
}

/** Stops a run whose flags or answers contradict .env, because they would have no effect. */
function assertMatchesSaved(saved, chosen, envPath) {
  const stop = (key) => {
    throw new WizardError(
      'saved_setting_conflict',
      `${envPath} already sets a different ${key}, and setup never rewrites that file. Leave the option out to keep the saved value. To change it, edit ${key} there and the matching lines in compose.local.yaml. No settings were changed.`
    );
  };
  for (const { option, key } of SAVED_SETTINGS) {
    if (saved.settings[option] !== undefined && chosen[option] !== saved.settings[option]) {
      stop(key);
    }
  }
}

/** Localhost and built-in sign-in behind a proxy look the same in .env, so they never conflict. */
function assertAccessMatchesSaved(saved, access, envPath) {
  const trusted = isTrustedProxyAccess(access);
  const key = trusted ? TRUSTED_PROXY_KEY : ACCESS_MODE_KEYS[access.mode];
  const preset = access.mode === 'tailscale' ? 'tailscale' : access.proxyAuth;
  if (!key && !saved.access.key) return;
  if (key && (trusted ? saved.env[key] === preset : saved.env[key])) return;
  throw new WizardError(
    'saved_setting_conflict',
    `${envPath} is set up for ${saved.access.mode} access, not ${access.mode} (see ${key ?? saved.access.key}), and setup never rewrites that file. Leave out --access-mode to keep it. To change it, edit the access settings there and in compose.local.yaml. No settings were changed.`
  );
}

export function parseWizardArgs(argv, env = process.env) {
  const defaultDir = env.PANOPTES_INSTALL_DIR
    ? resolve(env.PANOPTES_INSTALL_DIR)
    : DEFAULT_INSTALL_DIR;

  const opts = {
    help: false,
    nonInteractive: false,
    yes: false,
    dryRun: false,
    noLaunch: false,
    noServiceEnable: false,
    demo: false,
    json: false,
    runDailyBackup: false,
    retainDays: DEFAULT_BACKUP_RETAIN_DAYS,
    mode: '',
    installDir: defaultDir,
    hostDir: '',
    port: DEFAULT_PORT,
    clientPort: DEFAULT_CLIENT_PORT,
    dbPort: DEFAULT_DB_PORT,
    publicUrl: '',
    projectName: DEFAULT_PROJECT_NAME,
    dbName: DEFAULT_DB_NAME,
    channel: env.PANOPTES_CHANNEL || DEFAULT_CHANNEL,
    enableScanner: false,
    enableNucleiPassive: false,
    nucleiHosts: [],
    accessMode: 'localhost',
    allowedHosts: '',
    bindAddress: '127.0.0.1',
    vpnTlsTemplate: 'none',
    tailscaleAuth: 'tailscale-identity',
    proxyType: 'caddy',
    proxyAuth: 'builtin',
    trustedProxyIps: '127.0.0.1,::1',
    trustedProxyEmails: '',
    trustedProxyDomains: '',
    trustedProxyRequiredGroup: '',
    trustedProxyEmailHeader: '',
    trustedProxyNameHeader: '',
    trustedProxyGroupsHeader: '',
    cfTeam: '',
    cfAud: '',
    cfEmails: '',
    oidcPreset: 'generic',
    oidcIssuer: '',
    oidcClientId: '',
    oidcSecretFile: '',
    oidcAllowedDomains: '',
    oidcAllowedEmails: '',
    oidcAdminGroups: '',
    oidcScopes: '',
    oidcLabel: 'SSO',
    bootstrapAdmin: false,
    adminEmail: '',
    adminName: '',
    adminPasswordFile: '',
    k8sNamespace: DEFAULT_K8S_NAMESPACE,
    k8sRelease: DEFAULT_K8S_RELEASE,
    k8sDbMode: 'bundled',
    k8sCnpgCluster: 'panoptes-pg',
    k8sCnpgNamespace: '',
    k8sDbHost: 'db.example.internal',
    k8sDbCidrs: [],
    k8sIngressClass: '',
    k8sIngressNs: '',
    k8sExternalTls: false,
    k8sEgressCidrs: [],
    k8sIpv6Egress: true,
    k8sStorageSize: DEFAULT_K8S_STORAGE_SIZE,
    k8sValuesOut: '',
    gatewayJwtProvider: 'pomerium',
    gatewayJwtHeader: '',
    gatewayJwtJwksUrl: '',
    gatewayJwtIssuer: '',
    gatewayJwtAudience: '',
    gatewayJwtAwsRegion: '',
    gatewayJwtAwsSigner: '',
    gatewayJwtEmails: '',
    gatewayJwtDomains: '',
    aiProvider: 'none',
    aiKeyFile: '',
    ollamaUrl: DEFAULT_OLLAMA_URL,
    llamacppUrl: DEFAULT_LLAMACPP_URL,
    litellmUrl: '',
    litellmPrivateNetwork: false,
    litellmInsecureHttp: false,
    dailyCapUsd: DEFAULT_DAILY_CAP_USD,
    monthlyCapUsd: DEFAULT_MONTHLY_CAP_USD,
    zdr: true,
    autoupdate: '',
    dailyBackup: null,
    mcpConfig: null,
    explicitFlags: new Set(),
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token) continue;
    const eq = token.indexOf('=');
    const flag = eq >= 0 ? token.slice(0, eq) : token;
    const inline = eq >= 0 ? token.slice(eq + 1) : null;
    const nextValue = () => {
      if (inline !== null) return inline;
      i += 1;
      const value = argv[i];
      if (value === undefined || value.startsWith('--')) {
        throw new WizardError('invalid_argument', `Missing value for ${flag}.`);
      }
      return value;
    };

    switch (flag) {
      case '--help':
      case '-h':
        opts.help = true;
        break;
      case '--non-interactive':
        opts.nonInteractive = true;
        break;
      case '--yes':
      case '-y':
        opts.yes = true;
        opts.nonInteractive = true;
        break;
      case '--dry-run':
        opts.dryRun = true;
        break;
      case '--no-launch':
        opts.noLaunch = true;
        break;
      case '--no-service-enable':
        opts.noServiceEnable = true;
        break;
      case '--demo':
        opts.demo = true;
        opts.explicitFlags.add('demo');
        break;
      case '--json':
        opts.json = true;
        break;
      case '--run-daily-backup':
        opts.runDailyBackup = true;
        break;
      case '--retain-days': {
        const days = Number.parseInt(nextValue(), 10);
        if (!Number.isSafeInteger(days) || days < 1 || days > 365) {
          throw new WizardError('invalid_argument', '--retain-days must be between 1 and 365.');
        }
        opts.retainDays = days;
        break;
      }
      case '--mode': {
        const mode = nextValue().trim().toLowerCase();
        if (!SUPPORTED_MODES.includes(mode)) {
          throw new WizardError(
            'invalid_argument',
            `Unsupported --mode "${mode}". Choose one of: ${SUPPORTED_MODES.join(', ')}.`
          );
        }
        opts.mode = mode;
        opts.explicitFlags.add('mode');
        break;
      }
      case '--dir':
        opts.installDir = resolve(assertSingleLine(nextValue(), '--dir'));
        opts.explicitFlags.add('dir');
        break;
      case '--host-dir':
        opts.hostDir = resolve(assertSingleLine(nextValue(), '--host-dir'));
        break;
      case '--port':
        opts.port = validatePort(nextValue(), '--port');
        opts.explicitFlags.add('port');
        break;
      case '--client-port':
        opts.clientPort = validatePort(nextValue(), '--client-port');
        opts.explicitFlags.add('clientPort');
        break;
      case '--db-port':
        opts.dbPort = validatePort(nextValue(), '--db-port');
        opts.explicitFlags.add('dbPort');
        break;
      case '--public-url':
        opts.publicUrl = validatePublicUrl(nextValue(), '--public-url');
        opts.explicitFlags.add('publicUrl');
        break;
      case '--project-name':
        opts.projectName = validateProjectName(nextValue());
        opts.explicitFlags.add('projectName');
        break;
      case '--db-name':
        opts.dbName = validateDbName(nextValue());
        opts.explicitFlags.add('dbName');
        break;
      case '--channel': {
        const channel = assertSingleLine(nextValue(), '--channel');
        if (!CHANNEL_TAG_RE.test(channel) || channel.includes('..')) {
          throw new WizardError(
            'invalid_argument',
            `Invalid --channel "${channel}". Use latest, main, nightly, or a release tag (vX.Y.Z).`
          );
        }
        opts.channel = channel;
        opts.explicitFlags.add('channel');
        break;
      }
      case '--enable-scanner':
      case '--scanner':
        opts.enableScanner = true;
        opts.explicitFlags.add('enableScanner');
        break;
      case '--enable-nuclei-passive':
        opts.enableNucleiPassive = true;
        opts.explicitFlags.add('enableNucleiPassive');
        break;
      case '--nuclei-hosts':
        opts.nucleiHosts = validateNucleiHosts(nextValue());
        opts.explicitFlags.add('nucleiHosts');
        break;
      case '--access-mode': {
        const accessMode = nextValue().trim().toLowerCase();
        if (!SUPPORTED_ACCESS_MODES.includes(accessMode)) {
          throw new WizardError(
            'invalid_argument',
            `Unsupported --access-mode "${accessMode}". Choose: ${SUPPORTED_ACCESS_MODES.join(', ')}.`
          );
        }
        opts.accessMode = accessMode;
        opts.explicitFlags.add('accessMode');
        break;
      }
      case '--proxy-type': {
        const proxyType = nextValue().trim().toLowerCase();
        if (!SUPPORTED_PROXY_TYPES.includes(proxyType)) {
          throw new WizardError(
            'invalid_argument',
            `Unsupported --proxy-type "${proxyType}". Choose: ${SUPPORTED_PROXY_TYPES.join(', ')}.`
          );
        }
        opts.proxyType = proxyType;
        break;
      }
      case '--proxy-auth': {
        const proxyAuth = nextValue().trim().toLowerCase();
        if (!SUPPORTED_PROXY_AUTH_MODES.includes(proxyAuth)) {
          throw new WizardError(
            'invalid_argument',
            `Unsupported --proxy-auth "${proxyAuth}". Choose: ${SUPPORTED_PROXY_AUTH_MODES.join(', ')}.`
          );
        }
        opts.proxyAuth = proxyAuth;
        break;
      }
      case '--tailscale-auth': {
        const tsAuth = nextValue().trim().toLowerCase();
        if (!SUPPORTED_TAILSCALE_AUTH_MODES.includes(tsAuth)) {
          throw new WizardError(
            'invalid_argument',
            `Unsupported --tailscale-auth "${tsAuth}". Choose: ${SUPPORTED_TAILSCALE_AUTH_MODES.join(', ')}.`
          );
        }
        opts.tailscaleAuth = tsAuth;
        break;
      }
      case '--allowed-hosts':
        opts.allowedHosts = validateAllowedHosts(nextValue(), '--allowed-hosts');
        break;
      case '--bind':
        opts.bindAddress = validateBindAddress(nextValue(), '--bind');
        break;
      case '--vpn-tls-template': {
        const tpl = nextValue().trim().toLowerCase();
        if (!SUPPORTED_VPN_TLS_TEMPLATES.includes(tpl)) {
          throw new WizardError(
            'invalid_argument',
            `Unsupported --vpn-tls-template "${tpl}". Choose: ${SUPPORTED_VPN_TLS_TEMPLATES.join(', ')}.`
          );
        }
        opts.vpnTlsTemplate = tpl;
        break;
      }
      case '--trusted-proxy-ips':
        opts.trustedProxyIps = validateTrustedProxyCidrs(nextValue(), '--trusted-proxy-ips');
        opts.explicitFlags.add('trustedProxyIps');
        break;
      case '--trusted-proxy-emails':
        opts.trustedProxyEmails = validateEmailList(nextValue(), '--trusted-proxy-emails');
        break;
      case '--trusted-proxy-domains':
        opts.trustedProxyDomains = validateDomainList(nextValue(), '--trusted-proxy-domains');
        break;
      case '--trusted-proxy-required-group':
        opts.trustedProxyRequiredGroup = assertSingleLine(
          nextValue(),
          '--trusted-proxy-required-group'
        );
        break;
      case '--trusted-proxy-email-header':
        opts.trustedProxyEmailHeader = validateProxyHeaderName(
          nextValue(),
          '--trusted-proxy-email-header'
        );
        break;
      case '--trusted-proxy-name-header':
        opts.trustedProxyNameHeader = validateProxyHeaderName(
          nextValue(),
          '--trusted-proxy-name-header'
        );
        break;
      case '--trusted-proxy-groups-header':
        opts.trustedProxyGroupsHeader = validateProxyHeaderName(
          nextValue(),
          '--trusted-proxy-groups-header'
        );
        break;
      case '--gateway-jwt-provider': {
        const provider = nextValue().trim().toLowerCase();
        if (!SUPPORTED_GATEWAY_JWT_PROVIDERS.includes(provider)) {
          throw new WizardError(
            'invalid_argument',
            `Unsupported --gateway-jwt-provider "${provider}". Choose: ${SUPPORTED_GATEWAY_JWT_PROVIDERS.join(', ')}.`
          );
        }
        opts.gatewayJwtProvider = provider;
        break;
      }
      case '--gateway-jwt-header':
        opts.gatewayJwtHeader = validateProxyHeaderName(nextValue(), '--gateway-jwt-header');
        break;
      case '--gateway-jwt-jwks-url':
        opts.gatewayJwtJwksUrl = assertSingleLine(nextValue(), '--gateway-jwt-jwks-url');
        break;
      case '--gateway-jwt-issuer':
        opts.gatewayJwtIssuer = assertSingleLine(nextValue(), '--gateway-jwt-issuer');
        break;
      case '--gateway-jwt-audience':
        opts.gatewayJwtAudience = assertSingleLine(nextValue(), '--gateway-jwt-audience');
        break;
      case '--gateway-jwt-aws-region':
        opts.gatewayJwtAwsRegion = validateGatewayAwsRegion(nextValue());
        break;
      case '--gateway-jwt-aws-signer': {
        const signer = assertSingleLine(nextValue(), '--gateway-jwt-aws-signer');
        if (!GATEWAY_AWS_SIGNER_RE.test(signer)) {
          throw new WizardError(
            'invalid_argument',
            '--gateway-jwt-aws-signer must be a valid AWS ALB ARN.'
          );
        }
        opts.gatewayJwtAwsSigner = signer;
        break;
      }
      case '--gateway-jwt-emails':
        opts.gatewayJwtEmails = validateEmailList(nextValue(), '--gateway-jwt-emails');
        break;
      case '--gateway-jwt-domains':
        opts.gatewayJwtDomains = validateDomainList(nextValue(), '--gateway-jwt-domains');
        break;
      case '--cf-team':
        opts.cfTeam = assertSingleLine(nextValue(), '--cf-team');
        break;
      case '--cf-aud':
        opts.cfAud = assertSingleLine(nextValue(), '--cf-aud').toLowerCase();
        break;
      case '--cf-emails':
        opts.cfEmails = assertSingleLine(nextValue(), '--cf-emails');
        break;
      case '--oidc-preset':
        opts.oidcPreset = validateOidcPreset(nextValue());
        opts.explicitFlags.add('oidcPreset');
        break;
      case '--oidc-issuer':
        opts.oidcIssuer = validateHttpsOriginOrPath(nextValue(), '--oidc-issuer');
        break;
      case '--oidc-client-id':
        opts.oidcClientId = assertSingleLine(nextValue(), '--oidc-client-id');
        break;
      case '--oidc-secret-file':
        opts.oidcSecretFile = resolve(assertSingleLine(nextValue(), '--oidc-secret-file'));
        break;
      case '--oidc-allowed-domains':
        opts.oidcAllowedDomains = assertSingleLine(
          nextValue(),
          '--oidc-allowed-domains'
        ).toLowerCase();
        break;
      case '--oidc-allowed-emails':
        opts.oidcAllowedEmails = assertSingleLine(
          nextValue(),
          '--oidc-allowed-emails'
        ).toLowerCase();
        break;
      case '--oidc-admin-groups':
        opts.oidcAdminGroups = assertSingleLine(nextValue(), '--oidc-admin-groups');
        break;
      case '--oidc-scopes':
        opts.oidcScopes = validateOidcScopes(nextValue());
        break;
      case '--oidc-label':
        opts.oidcLabel = assertSingleLine(nextValue(), '--oidc-label') || 'SSO';
        opts.explicitFlags.add('oidcLabel');
        break;
      case '--bootstrap-admin':
        opts.bootstrapAdmin = true;
        break;
      case '--admin-email': {
        const email = assertSingleLine(nextValue(), '--admin-email').toLowerCase();
        if (!EMAIL_RE.test(email)) {
          throw new WizardError('invalid_argument', '--admin-email must be a valid email address.');
        }
        opts.adminEmail = email;
        break;
      }
      case '--admin-name':
        opts.adminName = assertSingleLine(nextValue(), '--admin-name');
        break;
      case '--admin-password-file':
        opts.adminPasswordFile = resolve(assertSingleLine(nextValue(), '--admin-password-file'));
        break;
      case '--admin-password':
        throw new WizardError(
          'invalid_argument',
          'Passing passwords on CLI argv (--admin-password) is refused for security. Use --admin-password-file or interactive --password-stdin.'
        );
      case '--k8s-namespace':
        opts.k8sNamespace = validateK8sName(nextValue(), '--k8s-namespace');
        break;
      case '--k8s-release':
        opts.k8sRelease = validateK8sName(nextValue(), '--k8s-release');
        break;
      case '--k8s-db-mode': {
        const dbMode = nextValue().trim().toLowerCase();
        if (!SUPPORTED_K8S_DB_MODES.includes(dbMode)) {
          throw new WizardError(
            'invalid_argument',
            `Unsupported --k8s-db-mode "${dbMode}". Choose: ${SUPPORTED_K8S_DB_MODES.join(', ')}.`
          );
        }
        opts.k8sDbMode = dbMode;
        opts.explicitFlags.add('k8sDbMode');
        break;
      }
      case '--k8s-cnpg-cluster':
        opts.k8sCnpgCluster = validateK8sName(nextValue(), '--k8s-cnpg-cluster');
        break;
      case '--k8s-cnpg-namespace':
        opts.k8sCnpgNamespace = validateK8sName(nextValue(), '--k8s-cnpg-namespace');
        break;
      case '--k8s-db-host':
        opts.k8sDbHost = assertSingleLine(nextValue(), '--k8s-db-host');
        break;
      case '--k8s-db-cidr':
        opts.k8sDbCidrs = validateEgressCidrs(nextValue(), '--k8s-db-cidr');
        break;
      case '--k8s-ingress-class':
        opts.k8sIngressClass = validateK8sName(nextValue(), '--k8s-ingress-class');
        break;
      case '--k8s-ingress-ns':
        opts.k8sIngressNs = validateK8sName(nextValue(), '--k8s-ingress-ns');
        break;
      case '--k8s-external-tls':
        opts.k8sExternalTls = true;
        opts.explicitFlags.add('k8sExternalTls');
        break;
      case '--no-k8s-external-tls':
        opts.k8sExternalTls = false;
        opts.explicitFlags.add('k8sExternalTls');
        break;
      case '--k8s-egress-cidrs':
        opts.k8sEgressCidrs = validateEgressCidrs(nextValue(), '--k8s-egress-cidrs');
        break;
      case '--k8s-ipv6-egress':
        opts.k8sIpv6Egress = true;
        break;
      case '--no-k8s-ipv6-egress':
        opts.k8sIpv6Egress = false;
        break;
      case '--k8s-storage-size':
        opts.k8sStorageSize = validateK8sStorageSize(nextValue(), '--k8s-storage-size');
        break;
      case '--k8s-values-out':
        opts.k8sValuesOut = resolve(assertSingleLine(nextValue(), '--k8s-values-out'));
        break;
      case '--ai-provider': {
        const aiProvider = nextValue().trim().toLowerCase();
        if (!SUPPORTED_AI_PROVIDERS.includes(aiProvider)) {
          throw new WizardError(
            'invalid_argument',
            `Unsupported --ai-provider "${aiProvider}". Choose: ${SUPPORTED_AI_PROVIDERS.join(', ')}.`
          );
        }
        opts.aiProvider = aiProvider;
        opts.explicitFlags.add('aiProvider');
        break;
      }
      case '--ai-key-file':
        opts.aiKeyFile = resolve(assertSingleLine(nextValue(), '--ai-key-file'));
        break;
      case '--ollama-url':
        opts.ollamaUrl = validatePublicUrl(nextValue(), '--ollama-url');
        break;
      case '--llamacpp-url':
        opts.llamacppUrl = validatePublicUrl(nextValue(), '--llamacpp-url');
        break;
      case '--litellm-url':
        opts.litellmUrl = validateGatewayUrl(nextValue(), '--litellm-url');
        break;
      case '--litellm-private-network':
        opts.litellmPrivateNetwork = true;
        break;
      case '--litellm-insecure-http':
        opts.litellmInsecureHttp = true;
        break;
      case '--daily-cap': {
        const cap = Number(nextValue());
        if (!Number.isFinite(cap) || cap < 0 || cap > 100) {
          throw new WizardError('invalid_argument', '--daily-cap must be a number from 0 to 100.');
        }
        opts.dailyCapUsd = cap;
        break;
      }
      case '--monthly-cap': {
        const cap = Number(nextValue());
        if (!Number.isFinite(cap) || cap < 0 || cap > 100) {
          throw new WizardError(
            'invalid_argument',
            '--monthly-cap must be a number from 0 to 100.'
          );
        }
        opts.monthlyCapUsd = cap;
        break;
      }
      case '--zdr':
        opts.zdr = true;
        break;
      case '--no-zdr':
        opts.zdr = false;
        break;
      case '--autoupdate': {
        const mode = assertSingleLine(nextValue(), '--autoupdate').toLowerCase();
        if (mode !== 'manual' && (!CHANNEL_TAG_RE.test(mode) || mode.includes('..'))) {
          throw new WizardError(
            'invalid_argument',
            'Invalid --autoupdate value. Choose latest, main, nightly, or manual.'
          );
        }
        opts.autoupdate = mode;
        opts.explicitFlags.add('autoupdate');
        break;
      }
      case '--daily-backup':
        opts.dailyBackup = true;
        opts.explicitFlags.add('dailyBackup');
        break;
      case '--no-daily-backup':
        opts.dailyBackup = false;
        opts.explicitFlags.add('dailyBackup');
        break;
      case '--mcp-config':
        opts.mcpConfig = true;
        opts.explicitFlags.add('mcpConfig');
        break;
      case '--no-mcp-config':
        opts.mcpConfig = false;
        opts.explicitFlags.add('mcpConfig');
        break;
      default:
        throw new WizardError('invalid_argument', `Unknown argument: ${flag}.`);
    }
  }

  if (opts.help || opts.runDailyBackup) return opts;

  assertDistinctPorts(opts);
  if (opts.dailyCapUsd > opts.monthlyCapUsd) {
    throw new WizardError('invalid_argument', '--daily-cap cannot exceed --monthly-cap.');
  }
  if (opts.enableNucleiPassive && opts.nonInteractive && opts.nucleiHosts.length === 0) {
    throw new WizardError(
      'invalid_nuclei_hosts',
      '--enable-nuclei-passive requires --nuclei-hosts with at least one owned public hostname.'
    );
  }
  if (opts.enableNucleiPassive && !opts.enableScanner) {
    opts.enableScanner = true;
  }

  return opts;
}

function defaultExecSync(file, args, options = {}) {
  const hasStdin = typeof options.input === 'string';
  const result = spawnSync(file, args, {
    cwd: options.cwd,
    env: options.env,
    input: hasStdin ? options.input : undefined,
    encoding: 'utf8',
    timeout: options.timeoutMs ?? 15_000,
    stdio: hasStdin
      ? ['pipe', 'pipe', 'pipe']
      : options.inheritStdio
        ? 'inherit'
        : ['ignore', 'pipe', 'pipe'],
  });
  return {
    status: result.status ?? (result.error ? 127 : 1),
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    error: result.error,
  };
}

export function bareMetalInstallHints(platform = process.platform, osReleaseText = '') {
  if (platform === 'darwin') {
    return {
      os: 'macOS',
      command: 'brew install node@24 pnpm git postgresql@17',
    };
  }
  const lower = osReleaseText.toLowerCase();
  if (
    lower.includes('fedora') ||
    lower.includes('rhel') ||
    lower.includes('rocky') ||
    lower.includes('alma')
  ) {
    return {
      os: 'Fedora / RHEL',
      command: 'sudo dnf install -y nodejs pnpm git postgresql-server',
    };
  }
  return {
    os: 'Debian / Ubuntu',
    command:
      'sudo apt-get update && sudo apt-get install -y git postgresql-17 curl ca-certificates && corepack enable pnpm',
  };
}

export function detectBareMetalPrerequisites(deps = {}) {
  const exec = deps.exec ?? defaultExecSync;
  const platform = deps.platform ?? process.platform;
  let osReleaseText = deps.osReleaseText ?? '';
  if (!osReleaseText && platform === 'linux') {
    try {
      osReleaseText = readFileSync('/etc/os-release', 'utf8');
    } catch {
      osReleaseText = '';
    }
  }

  const nodeRes = exec('node', ['--version']);
  const nodeVersion = nodeRes.status === 0 ? nodeRes.stdout.trim() : '';
  const nodeMajorMatch = /^v?([0-9]+)\./.exec(nodeVersion);
  const nodeMajor = nodeMajorMatch?.[1] ? Number.parseInt(nodeMajorMatch[1], 10) : 0;

  const pnpmRes = exec('pnpm', ['--version']);
  const gitRes = exec('git', ['--version']);
  const psqlRes = exec('psql', ['--version']);
  const pgReadyRes = exec('pg_isready', ['--version']);

  const checks = {
    node24: {
      ok: nodeRes.status === 0 && nodeMajor >= 24,
      version: nodeVersion || null,
    },
    pnpm: {
      ok: pnpmRes.status === 0,
      version: pnpmRes.status === 0 ? pnpmRes.stdout.trim() : null,
    },
    git: {
      ok: gitRes.status === 0,
      version: gitRes.status === 0 ? gitRes.stdout.trim() : null,
    },
    postgres: {
      ok: psqlRes.status === 0 || pgReadyRes.status === 0,
      version:
        psqlRes.status === 0
          ? psqlRes.stdout.trim()
          : pgReadyRes.status === 0
            ? pgReadyRes.stdout.trim()
            : null,
    },
  };

  const missing = Object.entries(checks)
    .filter(([, entry]) => !entry.ok)
    .map(([name]) => name);

  return {
    checks,
    missing,
    installHint: bareMetalInstallHints(platform, osReleaseText),
  };
}

/**
 * Auto-detects container runtime in strict priority order:
 *   1. docker + docker compose (verifies daemon reachable via `docker info`)
 *   2. podman + (podman compose | podman-compose) (rootless-ready)
 *   3. nerdctl + nerdctl compose
 *   4. bare-metal fallback
 */
export function detectRuntime(deps = {}) {
  const exec = deps.exec ?? defaultExecSync;
  const diagnostics = [];

  // 1. Docker + Docker Compose v2
  const dockerVersion = exec('docker', ['--version']);
  if (dockerVersion.status === 0) {
    const dockerCompose = exec('docker', ['compose', 'version']);
    if (dockerCompose.status === 0) {
      const dockerInfo = exec('docker', ['info', '--format', '{{.ServerVersion}}']);
      if (dockerInfo.status === 0) {
        const rootless = /rootless/i.test(dockerInfo.stdout + dockerInfo.stderr);
        return {
          mode: 'docker',
          binary: 'docker',
          composeBinary: 'docker',
          composeArgs: ['compose'],
          rootless,
          version: dockerVersion.stdout.trim(),
          composeVersion: dockerCompose.stdout.trim(),
          diagnostics,
        };
      }
      diagnostics.push({
        runtime: 'docker',
        status: 'warn',
        detail: 'Docker CLI and Compose found, but the Docker daemon is not reachable.',
      });
    } else {
      diagnostics.push({
        runtime: 'docker',
        status: 'warn',
        detail: 'Docker CLI found, but docker compose v2 plugin is unavailable.',
      });
    }
  }

  // 2. Podman + (podman compose | podman-compose)
  const podmanVersion = exec('podman', ['--version']);
  if (podmanVersion.status === 0) {
    const podmanInfo = exec('podman', ['info']);
    if (podmanInfo.status === 0) {
      const rootless = /rootless:\s*true/i.test(podmanInfo.stdout) || process.getuid?.() !== 0;
      const podmanCompose = exec('podman', ['compose', 'version']);
      if (podmanCompose.status === 0) {
        return {
          mode: 'podman',
          binary: 'podman',
          composeBinary: 'podman',
          composeArgs: ['compose'],
          rootless,
          version: podmanVersion.stdout.trim(),
          composeVersion: podmanCompose.stdout.trim(),
          diagnostics,
        };
      }
      const standalonePodmanCompose = exec('podman-compose', ['--version']);
      if (standalonePodmanCompose.status === 0) {
        return {
          mode: 'podman',
          binary: 'podman',
          composeBinary: 'podman-compose',
          composeArgs: [],
          rootless,
          version: podmanVersion.stdout.trim(),
          composeVersion: standalonePodmanCompose.stdout.trim(),
          diagnostics,
        };
      }
      diagnostics.push({
        runtime: 'podman',
        status: 'warn',
        detail: 'Podman is reachable, but neither podman compose nor podman-compose is available.',
      });
    } else {
      diagnostics.push({
        runtime: 'podman',
        status: 'warn',
        detail: 'Podman CLI found, but podman info failed (machine may be stopped).',
      });
    }
  }

  // 3. nerdctl + nerdctl compose
  const nerdctlVersion = exec('nerdctl', ['--version']);
  if (nerdctlVersion.status === 0) {
    const nerdctlCompose = exec('nerdctl', ['compose', 'version']);
    const nerdctlInfo = exec('nerdctl', ['info']);
    if (nerdctlCompose.status === 0 && nerdctlInfo.status === 0) {
      return {
        mode: 'nerdctl',
        binary: 'nerdctl',
        composeBinary: 'nerdctl',
        composeArgs: ['compose'],
        rootless: /rootless/i.test(nerdctlInfo.stdout),
        version: nerdctlVersion.stdout.trim(),
        composeVersion: nerdctlCompose.stdout.trim(),
        diagnostics,
      };
    }
    diagnostics.push({
      runtime: 'nerdctl',
      status: 'warn',
      detail: 'nerdctl found, but containerd or nerdctl compose is not reachable.',
    });
  }

  // 4. Bare-metal fallback
  const bareMetal = detectBareMetalPrerequisites(deps);
  return {
    mode: 'bare-metal',
    binary: null,
    composeBinary: null,
    composeArgs: [],
    rootless: true,
    version: bareMetal.checks.node24.version || '',
    composeVersion: '',
    diagnostics,
    bareMetal,
  };
}

export function runtimeSpecForMode(mode, detected, deps = {}) {
  if (mode === detected.mode) return detected;
  if (mode === 'bare-metal') {
    return {
      mode: 'bare-metal',
      binary: null,
      composeBinary: null,
      composeArgs: [],
      rootless: true,
      version: '',
      composeVersion: '',
      diagnostics: detected.diagnostics,
      bareMetal: detectBareMetalPrerequisites(deps),
    };
  }
  if (mode === 'kubernetes') {
    const exec = deps.exec ?? defaultExecSync;
    const helmVer = exec('helm', ['version', '--short']);
    return {
      mode: 'kubernetes',
      binary: 'helm',
      composeBinary: null,
      composeArgs: [],
      rootless: true,
      version: helmVer.status === 0 ? helmVer.stdout.trim() : '',
      composeVersion: '',
      diagnostics: detected.diagnostics,
    };
  }
  const exec = deps.exec ?? defaultExecSync;
  if (mode === 'podman') {
    const podmanCompose = exec('podman', ['compose', 'version']);
    if (podmanCompose.status !== 0 && exec('podman-compose', ['--version']).status === 0) {
      return {
        mode: 'podman',
        binary: 'podman',
        composeBinary: 'podman-compose',
        composeArgs: [],
        rootless: true,
        version: '',
        composeVersion: '',
        diagnostics: detected.diagnostics,
      };
    }
  }
  return {
    mode,
    binary: mode,
    composeBinary: mode,
    composeArgs: ['compose'],
    rootless: mode !== 'docker',
    version: '',
    composeVersion: '',
    diagnostics: detected.diagnostics,
  };
}

function createFormatter(stdout, env = process.env) {
  const useColor =
    !env.NO_COLOR &&
    env.TERM !== 'dumb' &&
    Boolean(stdout && typeof stdout.isTTY === 'boolean' && stdout.isTTY);
  const wrap = (code, text) => (useColor ? `\x1b[${code}m${text}\x1b[0m` : text);
  return {
    useColor,
    bold: (t) => wrap('1', t),
    dim: (t) => wrap('2', t),
    signal: (t) => (useColor ? `\x1b[38;5;209m${t}\x1b[0m` : t),
    pass: (t) => wrap('32', t),
    warn: (t) => wrap('33', t),
    fail: (t) => wrap('31', t),
    pill(status, label) {
      const text = `[${label ?? status}]`;
      if (status === 'pass') return this.pass(text);
      if (status === 'warn') return this.warn(text);
      if (status === 'fail') return this.fail(text);
      return this.dim(text);
    },
  };
}

/**
 * Creates a clean line/secret prompt reader supporting both real TTYs (with raw-mode
 * masked input for secrets that NEVER echoes plaintext) and scripted streams in tests.
 */
export function createPrompter(input, output) {
  const isTTY = Boolean(input && input.isTTY);
  let buffer = '';
  let closed = false;
  const waiters = [];

  const flush = () => {
    while (waiters.length > 0) {
      const newlineIdx = buffer.indexOf('\n');
      if (newlineIdx >= 0) {
        const line = buffer.slice(0, newlineIdx).replace(/\r$/, '');
        buffer = buffer.slice(newlineIdx + 1);
        const resolveWaiter = waiters.shift();
        resolveWaiter(line);
      } else if (closed) {
        const line = buffer.replace(/\r$/, '');
        buffer = '';
        const resolveWaiter = waiters.shift();
        resolveWaiter(line);
      } else {
        break;
      }
    }
  };

  let rawSecretMode = false;
  const onData = (chunk) => {
    if (rawSecretMode) return;
    buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
    flush();
  };
  const onEnd = () => {
    closed = true;
    flush();
  };

  if (input && !isTTY) {
    input.setEncoding?.('utf8');
    input.on('data', onData);
    input.on('end', onEnd);
    input.resume?.();
  }

  async function readLineRaw() {
    if (!input) return '';
    if (!isTTY) {
      return new Promise((resolvePromise) => {
        waiters.push(resolvePromise);
        flush();
      });
    }
    return new Promise((resolvePromise, rejectPromise) => {
      let line = '';
      const cleanup = () => {
        input.off('data', handleChunk);
        input.off('end', handleEnd);
        input.pause?.();
      };
      const handleEnd = () => {
        cleanup();
        resolvePromise(line.replace(/\r$/, ''));
      };
      const handleChunk = (chunk) => {
        const text = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
        if (text.includes('\x03')) {
          cleanup();
          rejectPromise(new WizardError('cancelled', 'Setup cancelled by user.'));
          return;
        }
        line += text;
        const idx = line.indexOf('\n');
        if (idx >= 0) {
          cleanup();
          resolvePromise(line.slice(0, idx).replace(/\r$/, ''));
        }
      };
      input.on('data', handleChunk);
      input.on('end', handleEnd);
      input.resume?.();
    });
  }

  async function ask(question, defaultValue = '') {
    const suffix = defaultValue !== '' ? ` [${defaultValue}]` : '';
    output.write(`${question}${suffix}: `);
    const answer = (await readLineRaw()).trim();
    return answer === '' ? defaultValue : answer;
  }

  async function confirm(question, defaultYes = false) {
    const hint = defaultYes ? '[Y/n]' : '[y/N]';
    for (;;) {
      output.write(`${question} ${hint}: `);
      const raw = (await readLineRaw()).trim().toLowerCase();
      if (raw === '') return defaultYes;
      if (raw === 'y' || raw === 'yes') return true;
      if (raw === 'n' || raw === 'no') return false;
      output.write('  Enter y or n.\n');
    }
  }

  async function askSecret(question) {
    output.write(`${question} (hidden input): `);
    if (!input) return '';
    if (!isTTY || typeof input.setRawMode !== 'function') {
      const line = (await readLineRaw()).trim();
      output.write(line ? '[entered]\n' : '[skipped]\n');
      return line;
    }

    rawSecretMode = true;
    input.setRawMode(true);
    input.resume?.();
    return new Promise((resolvePromise, rejectPromise) => {
      let value = '';
      const cleanup = () => {
        input.off('data', handleRaw);
        try {
          input.setRawMode(false);
        } catch {
          // Ignore terminal teardown errors.
        }
        input.pause?.();
        rawSecretMode = false;
      };
      const handleRaw = (chunk) => {
        const text = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
        for (const ch of text) {
          if (ch === '\x03') {
            cleanup();
            output.write('\n');
            rejectPromise(new WizardError('cancelled', 'Setup cancelled by user.'));
            return;
          }
          if (ch === '\r' || ch === '\n') {
            cleanup();
            output.write('\n');
            resolvePromise(value.trim());
            return;
          }
          if (ch === '\x7f' || ch === '\b') {
            if (value.length > 0) {
              value = value.slice(0, -1);
              output.write('\b \b');
            }
            continue;
          }
          if (ch >= ' ' && ch <= '~') {
            value += ch;
            output.write('*');
          }
        }
      };
      input.on('data', handleRaw);
    });
  }

  function close() {
    if (input && !isTTY) {
      input.off('data', onData);
      input.off('end', onEnd);
    }
  }

  return { ask, confirm, askSecret, close };
}

/**
 * Atomically creates a new file with strict permissions without following symlinks
 * and without ever overwriting an existing file. Returns 'created' or 'preserved'.
 */
export function writeProtectedFileOnce(filePath, content, mode) {
  const existing = lstatSync(filePath, { throwIfNoEntry: false });
  if (existing) {
    if (!existing.isFile()) {
      throw new WizardError(
        'unsafe_path',
        `Existing path ${filePath} is not a regular file. Refusing to modify it.`
      );
    }
    return 'preserved';
  }
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tempPath = join(dir, `.${basename(filePath)}.${randomUUID()}.tmp`);
  const createMode = mode === 0o400 ? 0o600 : mode;
  const fd = openSync(tempPath, 'wx', createMode);
  try {
    try {
      if (process.platform !== 'win32') fchmodSync(fd, createMode);
      writeFileSync(fd, content, 'utf8');
      if (process.platform !== 'win32' && mode !== createMode) fchmodSync(fd, mode);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    try {
      linkSync(tempPath, filePath);
      return 'created';
    } catch (error) {
      if (error?.code === 'EEXIST') return 'preserved';
      throw error;
    }
  } finally {
    try {
      unlinkSync(tempPath);
    } catch {
      // Temp file cleanup best-effort.
    }
  }
}

export function writeFileAtomic(filePath, content, mode = 0o600) {
  const existing = lstatSync(filePath, { throwIfNoEntry: false });
  if (existing && !existing.isFile()) {
    throw new WizardError(
      'unsafe_path',
      `Existing path ${filePath} is not a regular file. Refusing to modify it.`
    );
  }
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tempPath = join(dir, `.${basename(filePath)}.${randomUUID()}.tmp`);
  const createMode = mode === 0o400 ? 0o600 : mode;
  const fd = openSync(tempPath, 'wx', createMode);
  try {
    try {
      if (process.platform !== 'win32') fchmodSync(fd, createMode);
      writeFileSync(fd, content, 'utf8');
      if (process.platform !== 'win32' && mode !== createMode) fchmodSync(fd, mode);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tempPath, filePath);
  } catch (error) {
    try {
      unlinkSync(tempPath);
    } catch {
      // Ignore cleanup failure.
    }
    throw error;
  }
}

function copySecretFileOnce(sourcePath, destPath) {
  const existing = lstatSync(destPath, { throwIfNoEntry: false });
  if (existing) {
    if (!existing.isFile()) {
      throw new WizardError('unsafe_path', `Existing path ${destPath} is not a regular file.`);
    }
    return 'preserved';
  }
  let rawBytes;
  let srcFd = -1;
  try {
    srcFd = openSync(sourcePath, 'r');
    const srcStat = fstatSync(srcFd);
    if (!srcStat.isFile() || srcStat.size === 0 || srcStat.size > 64 * 1024) {
      throw new WizardError(
        'invalid_secret_file',
        `Secret file ${sourcePath} is missing, empty, or larger than 64 KiB.`
      );
    }
    rawBytes = readFileSync(srcFd);
  } catch (error) {
    if (error instanceof WizardError) throw error;
    throw new WizardError(
      'invalid_secret_file',
      `Secret file ${sourcePath} is missing, unreadable, or larger than 64 KiB.`
    );
  } finally {
    if (srcFd >= 0) closeSync(srcFd);
  }
  const dir = dirname(destPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tempPath = join(dir, `.${basename(destPath)}.${randomUUID()}.tmp`);
  const dstFd = openSync(tempPath, 'wx', 0o600);
  try {
    try {
      if (process.platform !== 'win32') fchmodSync(dstFd, 0o600);
      writeFileSync(dstFd, rawBytes);
      if (process.platform !== 'win32') fchmodSync(dstFd, 0o400);
      fsyncSync(dstFd);
    } finally {
      closeSync(dstFd);
    }
    linkSync(tempPath, destPath);
    return 'created';
  } catch (error) {
    if (error?.code === 'EEXIST') return 'preserved';
    throw error;
  } finally {
    rawBytes.fill(0);
    try {
      unlinkSync(tempPath);
    } catch {
      // Ignore cleanup failure.
    }
  }
}

function yamlQuote(value) {
  return JSON.stringify(String(value));
}

function envLine(key, value) {
  const safe = assertSingleLine(String(value ?? ''), key);
  return `${key}=${safe}`;
}

export function normalizeCloudflareTeamIssuer(raw) {
  const trimmed = assertSingleLine(raw, 'Cloudflare Access team').replace(/\/+$/, '');
  if (!trimmed) {
    throw new WizardError('invalid_access', 'Enter your Cloudflare Access team domain.');
  }
  if (/^https:\/\//i.test(trimmed)) {
    return validateHttpsOrigin(trimmed, 'PANOPTES_ACCESS_ISSUER');
  }
  const domain = trimmed.includes('.') ? trimmed : `${trimmed}.cloudflareaccess.com`;
  return validateHttpsOrigin(`https://${domain}`, 'PANOPTES_ACCESS_ISSUER');
}

function isTrustedProxyAccess(access) {
  return (
    (access.mode === 'tailscale' && access.tailscaleAuth === 'tailscale-identity') ||
    (access.mode === 'reverse-proxy' && Boolean(access.proxyAuth) && access.proxyAuth !== 'builtin')
  );
}

function isNonCloudflareGatewayAccess(access) {
  return isTrustedProxyAccess(access) || access.mode === 'gateway-jwt';
}

export function renderDotEnv(plan) {
  const composeFiles = ['docker-compose.yml'];
  if (plan.access.mode === 'cloudflare-access') composeFiles.push('compose.access.yaml');
  composeFiles.push('compose.local.yaml');

  const lines = [
    '# Generated by Panoptes setup wizard. Keep this file private (mode 0600).',
    '# Never place LLM API keys, host vault encryption keys, OIDC client secrets, or proxy secrets here.',
    envLine('COMPOSE_PROJECT_NAME', plan.projectName),
    envLine('COMPOSE_FILE', composeFiles.join(':')),
  ];
  if (plan.scanner.enabled) {
    lines.push(envLine('COMPOSE_PROFILES', 'scanner'));
  }
  lines.push(
    envLine('PANOPTES_IMAGE_TAG', plan.channel),
    envLine('PANOPTES_PORT', String(plan.port)),
    envLine('PANOPTES_CLIENT_PORT', String(plan.clientPort)),
    envLine('PANOPTES_DB_PORT', String(plan.dbPort)),
    envLine('PANOPTES_DB_NAME', plan.dbName),
    envLine('POSTGRES_PASSWORD', plan.secrets.postgresPassword),
    envLine('PANOPTES_APP_DB_PASSWORD', plan.secrets.appDbPassword),
    envLine('PANOPTES_SCANNER_DB_PASSWORD', plan.secrets.scannerDbPassword),
    '',
    '# Loopback URLs for host CLI tools (with compose.db-loopback.yaml) and bare-metal processes.',
    envLine(
      'DATABASE_URL',
      `postgresql://postgres:${plan.secrets.postgresPassword}@127.0.0.1:${plan.dbPort}/${plan.dbName}`
    ),
    envLine(
      'PANOPTES_APP_DATABASE_URL',
      `postgresql://panoptes_app:${plan.secrets.appDbPassword}@127.0.0.1:${plan.dbPort}/${plan.dbName}`
    ),
    envLine(
      'PANOPTES_SCANNER_DATABASE_URL',
      `postgresql://panoptes_scanner:${plan.secrets.scannerDbPassword}@127.0.0.1:${plan.dbPort}/${plan.dbName}`
    ),
    envLine('PANOPTES_PUBLIC_URL', plan.publicUrl),
    envLine('PANOPTES_INVESTIGATOR_ORIGIN', plan.publicUrl)
  );
  if (plan.access.allowedHosts) {
    lines.push(envLine('PANOPTES_ALLOWED_HOSTS', plan.access.allowedHosts));
  }
  lines.push(
    '',
    '# Product usage sharing starts off by default.',
    'PANOPTES_USAGE_ENABLED=false',
    'PANOPTES_POSTHOG_HOST=',
    'PANOPTES_POSTHOG_KEY=',
    'PANOPTES_POSTHOG_FINGERPRINT=',
    envLine('PANOPTES_USAGE_SECRET', plan.secrets.usageSecret)
  );

  if (plan.demo) {
    lines.push('', '# Interactive Demo Sandbox synthetic seed flag.', 'PANOPTES_DEMO_SEED=true');
  }

  if (plan.access.mode === 'cloudflare-access') {
    lines.push(
      '',
      '# Cloudflare Access Zero Trust settings (used with compose.access.yaml).',
      envLine('PANOPTES_ACCESS_ORIGIN', plan.publicUrl),
      envLine('PANOPTES_ACCESS_ISSUER', plan.access.cfIssuer),
      envLine('PANOPTES_ACCESS_AUDIENCE', plan.access.cfAud),
      envLine('PANOPTES_ACCESS_EMAILS', plan.access.cfEmails)
    );
  } else if (plan.access.mode === 'oidc') {
    const oidcCallback = `${String(plan.publicUrl || '').replace(/\/+$/, '')}/auth/oidc/callback`;
    lines.push(
      '',
      '# Standard OIDC SSO settings (client secret stored strictly in secrets/oidc-client-secret.private).',
      `# Callback URL: ${oidcCallback}`
    );
    if (plan.access.oidcPreset === 'authentik') {
      lines.push(
        '# Authentik note: configure a custom "email" Scope Mapping returning email_verified: true',
        '# and remove Authentik\'s default OpenID "email" mapping (see docs/oidc-sso.md#authentik-oidc-setup).'
      );
    }
    lines.push(
      envLine('PANOPTES_OIDC_ISSUER', plan.access.oidcIssuer),
      envLine('PANOPTES_OIDC_CLIENT_ID', plan.access.oidcClientId),
      envLine('PANOPTES_OIDC_LABEL', plan.access.oidcLabel || 'SSO')
    );
    if (plan.access.oidcAllowedDomains) {
      lines.push(envLine('PANOPTES_OIDC_ALLOWED_DOMAINS', plan.access.oidcAllowedDomains));
    }
    if (plan.access.oidcAllowedEmails) {
      lines.push(envLine('PANOPTES_OIDC_ALLOWED_EMAILS', plan.access.oidcAllowedEmails));
    }
    if (plan.access.oidcAdminGroups) {
      lines.push(envLine('PANOPTES_OIDC_ADMIN_GROUPS', plan.access.oidcAdminGroups));
    }
    if (plan.access.oidcScopes) {
      lines.push(envLine('PANOPTES_OIDC_SCOPES', plan.access.oidcScopes));
    }
    if (plan.mode === 'bare-metal') {
      lines.push(
        envLine(
          'PANOPTES_OIDC_CLIENT_SECRET_FILE',
          join(plan.installDir, 'secrets', 'oidc-client-secret.private')
        )
      );
    }
  } else if (isTrustedProxyAccess(plan.access)) {
    const preset = plan.access.mode === 'tailscale' ? 'tailscale' : plan.access.proxyAuth;
    lines.push(
      '',
      '# Trusted forward-auth / identity-header proxy settings (fail-closed peer CIDR + allowlist).',
      envLine('PANOPTES_TRUSTED_PROXY_PRESET', preset),
      envLine('PANOPTES_TRUSTED_PROXY_IPS', plan.access.trustedProxyIps || '127.0.0.1,::1')
    );
    if (plan.access.trustedProxyEmails) {
      lines.push(envLine('PANOPTES_TRUSTED_PROXY_EMAILS', plan.access.trustedProxyEmails));
    }
    if (plan.access.trustedProxyDomains) {
      lines.push(envLine('PANOPTES_TRUSTED_PROXY_DOMAINS', plan.access.trustedProxyDomains));
    }
    if (plan.access.trustedProxyRequiredGroup) {
      lines.push(
        envLine('PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP', plan.access.trustedProxyRequiredGroup)
      );
    }
    if (plan.access.trustedProxyEmailHeader) {
      lines.push(
        envLine('PANOPTES_TRUSTED_PROXY_EMAIL_HEADER', plan.access.trustedProxyEmailHeader)
      );
    }
    if (plan.access.trustedProxyNameHeader) {
      lines.push(envLine('PANOPTES_TRUSTED_PROXY_NAME_HEADER', plan.access.trustedProxyNameHeader));
    }
    if (plan.access.trustedProxyGroupsHeader) {
      lines.push(
        envLine('PANOPTES_TRUSTED_PROXY_GROUPS_HEADER', plan.access.trustedProxyGroupsHeader)
      );
    }
    if (plan.mode === 'bare-metal') {
      lines.push(envLine('PANOPTES_ACCESS_CLIENT_PORT', String(plan.clientPort)));
      if (plan.access.hasTrustedProxySecret) {
        lines.push(
          envLine(
            'PANOPTES_TRUSTED_PROXY_SECRET_FILE',
            join(plan.installDir, 'secrets', 'trusted_proxy_secret')
          )
        );
      }
    }
  } else if (plan.access.mode === 'gateway-jwt') {
    lines.push(
      '',
      '# Cloud / zero-trust Gateway JWT verification settings.',
      envLine('PANOPTES_GATEWAY_JWT_PROVIDER', plan.access.gatewayJwtProvider)
    );
    if (plan.access.gatewayJwtHeader) {
      lines.push(envLine('PANOPTES_GATEWAY_JWT_HEADER', plan.access.gatewayJwtHeader));
    }
    if (plan.access.gatewayJwtJwksUrl) {
      lines.push(envLine('PANOPTES_GATEWAY_JWT_JWKS_URL', plan.access.gatewayJwtJwksUrl));
    }
    if (plan.access.gatewayJwtIssuer) {
      lines.push(envLine('PANOPTES_GATEWAY_JWT_ISSUER', plan.access.gatewayJwtIssuer));
    }
    if (plan.access.gatewayJwtAudience) {
      lines.push(envLine('PANOPTES_GATEWAY_JWT_AUDIENCE', plan.access.gatewayJwtAudience));
    }
    if (plan.access.gatewayJwtAwsRegion) {
      lines.push(envLine('PANOPTES_GATEWAY_JWT_AWS_REGION', plan.access.gatewayJwtAwsRegion));
    }
    if (plan.access.gatewayJwtAwsSigner) {
      lines.push(envLine('PANOPTES_GATEWAY_JWT_AWS_SIGNER', plan.access.gatewayJwtAwsSigner));
    }
    if (plan.access.gatewayJwtEmails) {
      lines.push(envLine('PANOPTES_GATEWAY_JWT_EMAILS', plan.access.gatewayJwtEmails));
    }
    if (plan.access.gatewayJwtDomains) {
      lines.push(envLine('PANOPTES_GATEWAY_JWT_DOMAINS', plan.access.gatewayJwtDomains));
    }
    if (plan.access.trustedProxyIps && plan.access.trustedProxyIps !== '127.0.0.1,::1') {
      lines.push(envLine('PANOPTES_GATEWAY_JWT_TRUSTED_IPS', plan.access.trustedProxyIps));
    }
    if (plan.mode === 'bare-metal') {
      lines.push(envLine('PANOPTES_ACCESS_CLIENT_PORT', String(plan.clientPort)));
    }
  } else if (plan.access.mode === 'vpn-lan') {
    lines.push(
      '',
      '# Private network / WireGuard / VPN / LAN bind settings.',
      '# Security notice: restrict this port with host firewalling (WireGuard/VPN interface only)',
      '# and terminate TLS before serving browser sessions across shared LAN segments.',
      envLine('PANOPTES_BIND_ADDRESS', plan.access.bindAddress || '127.0.0.1')
    );
    if (plan.mode === 'bare-metal') {
      lines.push(envLine('PANOPTES_BIND', plan.access.bindAddress || '127.0.0.1'));
    }
  }

  if (plan.mode === 'bare-metal') {
    lines.push(
      '',
      '# Bare-metal file paths to 0400 secret files (never raw key material).',
      envLine(
        'PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE',
        join(plan.installDir, 'secrets', 'model-key-encryption.private')
      )
    );
    if (
      plan.ai.provider !== 'none' &&
      plan.ai.provider !== 'ollama' &&
      plan.ai.provider !== 'llamacpp' &&
      plan.ai.hasKeyFile
    ) {
      lines.push(
        envLine(
          PROVIDER_KEY_FILE_ENV[plan.ai.provider],
          join(plan.installDir, 'secrets', `${plan.ai.provider}.key`)
        )
      );
    }
    if (plan.ai.provider === 'ollama') {
      lines.push(envLine('PANOPTES_OLLAMA_BASE_URL', plan.ai.ollamaUrl));
      if (plan.ai.hasKeyFile) {
        lines.push(
          envLine('PANOPTES_OLLAMA_KEY_FILE', join(plan.installDir, 'secrets', 'ollama.key'))
        );
      }
    }
    if (plan.ai.provider === 'llamacpp') {
      lines.push(
        envLine('PANOPTES_LLAMACPP_BASE_URL', plan.ai.llamacppUrl ?? DEFAULT_LLAMACPP_URL)
      );
      if (plan.ai.hasKeyFile) {
        lines.push(
          envLine('PANOPTES_LLAMACPP_KEY_FILE', join(plan.installDir, 'secrets', 'llamacpp.key'))
        );
      }
    }
  } else {
    lines.push(
      '',
      '# Server-side secret file paths are mounted via compose.local.yaml under /run/secrets/.',
      'PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE='
    );
  }
  lines.push(...renderGatewaySettings(plan.ai));

  lines.push('');
  return lines.join('\n');
}

export function renderScannerEnv(plan) {
  const nucleiEnabled = Boolean(plan.scanner.nucleiPassive && plan.scanner.nucleiHosts.length > 0);
  const lines = [
    '# Generated by Panoptes setup wizard (mode 0600).',
    '# Full 10-engine defensive scanner settings. Passive Nuclei stays off unless explicitly opted in.',
    'PANOPTES_SCANNER_INVENTORY_ENABLED=true',
    'PANOPTES_SCANNER_POSTURE_ENABLED=true',
    'PANOPTES_SCANNER_INTEL_ENABLED=true',
    'PANOPTES_SCANNER_SUPPLY_ENABLED=true',
    'PANOPTES_SCANNER_IMAGES_ENABLED=true',
    'PANOPTES_SCANNER_CODE_ENABLED=true',
    'PANOPTES_SCANNER_TRIVY_ENABLED=true',
    'PANOPTES_SCANNER_KINGFISHER_ENABLED=true',
    'PANOPTES_SCANNER_SYFT_ENABLED=true',
    'PANOPTES_SCANNER_OSV_ENABLED=true',
    'PANOPTES_SCANNER_ZIZMOR_ENABLED=true',
    'PANOPTES_SCANNER_ACTIONLINT_ENABLED=true',
    'PANOPTES_SCANNER_PQC_ENABLED=true',
    'PANOPTES_SCANNER_CLOUD_POSTURE_ENABLED=true',
    'PANOPTES_SCANNER_K8S_POSTURE_ENABLED=true',
    'PANOPTES_SCANNER_HOST_CIS_ENABLED=true',
    `PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED=${nucleiEnabled ? 'true' : 'false'}`,
    envLine(
      'PANOPTES_SCANNER_NUCLEI_HOSTS',
      nucleiEnabled ? plan.scanner.nucleiHosts.join(',') : ''
    ),
  ];

  const driftHosts = plan.providers.hostedDriftHosts ?? [];
  if (driftHosts.length > 0) {
    lines.push(
      'PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED=true',
      envLine('PANOPTES_SCANNER_HOSTED_DRIFT_HOSTS', driftHosts.join(','))
    );
  }

  if (plan.mode === 'bare-metal') {
    if (plan.providers.githubTokenFile) {
      lines.push(
        envLine(
          'PANOPTES_SCANNER_GITHUB_TOKEN_FILE',
          join(plan.installDir, 'secrets', 'scanner-github-token.private')
        )
      );
    }
    if (plan.providers.awsCredsFile) {
      lines.push(
        envLine('PANOPTES_AWS_CREDS_FILE', join(plan.installDir, 'secrets', 'aws-creds.json'))
      );
    }
    if (plan.providers.gcpSaFile) {
      lines.push(envLine('PANOPTES_GCP_SA_FILE', join(plan.installDir, 'secrets', 'gcp-sa.json')));
    }
    if (plan.providers.azureCredsFile) {
      lines.push(
        envLine('PANOPTES_AZURE_CREDS_FILE', join(plan.installDir, 'secrets', 'azure-creds.json'))
      );
    }
  }

  lines.push('');
  return lines.join('\n');
}

export function renderWorkerEnv(plan) {
  const entries = Object.entries(plan.providers.workerEnv);
  if (entries.length === 0) return '';
  const lines = [
    '# Generated by Panoptes setup wizard (mode 0600).',
    '# Worker-only read-only provider collectors and optional alert webhook settings.',
  ];
  for (const [key, value] of entries) {
    lines.push(envLine(key, value));
  }
  lines.push('');
  return lines.join('\n');
}

export function renderComposeLocalYaml(plan) {
  const secretsBlock = {
    model_key_encryption_key: './secrets/model-key-encryption.private',
  };

  const apiEnv = {
    PANOPTES_PORT: String(plan.port),
    PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: '/run/secrets/model_key_encryption_key',
  };
  const apiSecrets = [
    { source: 'model_key_encryption_key', target: '/run/secrets/model_key_encryption_key' },
  ];

  if (plan.demo) {
    apiEnv.PANOPTES_DEMO_SEED = 'true';
  }
  if (plan.access.allowedHosts) {
    apiEnv.PANOPTES_ALLOWED_HOSTS = plan.access.allowedHosts;
  }

  let apiPortsOverride = [`127.0.0.1:${plan.port}:${plan.port}`];
  if (plan.access.mode === 'cloudflare-access') {
    apiPortsOverride = [
      `127.0.0.1:${plan.port}:${plan.port}`,
      `127.0.0.1:${plan.clientPort}:${plan.clientPort}`,
    ];
  } else if (plan.access.mode === 'oidc') {
    apiEnv.PANOPTES_OIDC_ISSUER = plan.access.oidcIssuer;
    apiEnv.PANOPTES_OIDC_CLIENT_ID = plan.access.oidcClientId;
    apiEnv.PANOPTES_OIDC_LABEL = plan.access.oidcLabel || 'SSO';
    if (plan.access.oidcAllowedDomains) {
      apiEnv.PANOPTES_OIDC_ALLOWED_DOMAINS = plan.access.oidcAllowedDomains;
    }
    if (plan.access.oidcAllowedEmails) {
      apiEnv.PANOPTES_OIDC_ALLOWED_EMAILS = plan.access.oidcAllowedEmails;
    }
    if (plan.access.oidcAdminGroups) {
      apiEnv.PANOPTES_OIDC_ADMIN_GROUPS = plan.access.oidcAdminGroups;
    }
    if (plan.access.oidcScopes) {
      apiEnv.PANOPTES_OIDC_SCOPES = plan.access.oidcScopes;
    }
    if (plan.access.hasOidcSecret) {
      secretsBlock.oidc_client_secret = './secrets/oidc-client-secret.private';
      apiEnv.PANOPTES_OIDC_CLIENT_SECRET_FILE = '/run/secrets/oidc_client_secret';
      apiSecrets.push({ source: 'oidc_client_secret', target: '/run/secrets/oidc_client_secret' });
    }
  } else if (isTrustedProxyAccess(plan.access)) {
    const preset = plan.access.mode === 'tailscale' ? 'tailscale' : plan.access.proxyAuth;
    apiEnv.PANOPTES_ACCESS_CLIENT_PORT = String(plan.clientPort);
    apiEnv.PANOPTES_CHATGPT_LOCAL_DIR = '';
    apiEnv.PANOPTES_TRUSTED_PROXY_PRESET = preset;
    apiEnv.PANOPTES_TRUSTED_PROXY_IPS = plan.access.trustedProxyIps || '127.0.0.1,::1';
    if (plan.access.trustedProxyEmails) {
      apiEnv.PANOPTES_TRUSTED_PROXY_EMAILS = plan.access.trustedProxyEmails;
    }
    if (plan.access.trustedProxyDomains) {
      apiEnv.PANOPTES_TRUSTED_PROXY_DOMAINS = plan.access.trustedProxyDomains;
    }
    if (plan.access.trustedProxyRequiredGroup) {
      apiEnv.PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP = plan.access.trustedProxyRequiredGroup;
    }
    if (plan.access.trustedProxyEmailHeader) {
      apiEnv.PANOPTES_TRUSTED_PROXY_EMAIL_HEADER = plan.access.trustedProxyEmailHeader;
    }
    if (plan.access.trustedProxyNameHeader) {
      apiEnv.PANOPTES_TRUSTED_PROXY_NAME_HEADER = plan.access.trustedProxyNameHeader;
    }
    if (plan.access.trustedProxyGroupsHeader) {
      apiEnv.PANOPTES_TRUSTED_PROXY_GROUPS_HEADER = plan.access.trustedProxyGroupsHeader;
    }
    if (plan.access.hasTrustedProxySecret) {
      secretsBlock.trusted_proxy_secret = './secrets/trusted_proxy_secret';
      apiEnv.PANOPTES_TRUSTED_PROXY_SECRET_FILE = '/run/secrets/trusted_proxy_secret';
      apiSecrets.push({
        source: 'trusted_proxy_secret',
        target: '/run/secrets/trusted_proxy_secret',
      });
    }
    apiPortsOverride = [
      `127.0.0.1:${plan.port}:${plan.port}`,
      `127.0.0.1:${plan.clientPort}:${plan.clientPort}`,
    ];
  } else if (plan.access.mode === 'gateway-jwt') {
    apiEnv.PANOPTES_ACCESS_CLIENT_PORT = String(plan.clientPort);
    apiEnv.PANOPTES_CHATGPT_LOCAL_DIR = '';
    apiEnv.PANOPTES_GATEWAY_JWT_PROVIDER = plan.access.gatewayJwtProvider;
    if (plan.access.gatewayJwtHeader) {
      apiEnv.PANOPTES_GATEWAY_JWT_HEADER = plan.access.gatewayJwtHeader;
    }
    if (plan.access.gatewayJwtJwksUrl) {
      apiEnv.PANOPTES_GATEWAY_JWT_JWKS_URL = plan.access.gatewayJwtJwksUrl;
    }
    if (plan.access.gatewayJwtIssuer) {
      apiEnv.PANOPTES_GATEWAY_JWT_ISSUER = plan.access.gatewayJwtIssuer;
    }
    if (plan.access.gatewayJwtAudience) {
      apiEnv.PANOPTES_GATEWAY_JWT_AUDIENCE = plan.access.gatewayJwtAudience;
    }
    if (plan.access.gatewayJwtAwsRegion) {
      apiEnv.PANOPTES_GATEWAY_JWT_AWS_REGION = plan.access.gatewayJwtAwsRegion;
    }
    if (plan.access.gatewayJwtAwsSigner) {
      apiEnv.PANOPTES_GATEWAY_JWT_AWS_SIGNER = plan.access.gatewayJwtAwsSigner;
    }
    if (plan.access.gatewayJwtEmails) {
      apiEnv.PANOPTES_GATEWAY_JWT_EMAILS = plan.access.gatewayJwtEmails;
    }
    if (plan.access.gatewayJwtDomains) {
      apiEnv.PANOPTES_GATEWAY_JWT_DOMAINS = plan.access.gatewayJwtDomains;
    }
    if (plan.access.trustedProxyIps && plan.access.trustedProxyIps !== '127.0.0.1,::1') {
      apiEnv.PANOPTES_GATEWAY_JWT_TRUSTED_IPS = plan.access.trustedProxyIps;
    }
    apiPortsOverride = [
      `127.0.0.1:${plan.port}:${plan.port}`,
      `127.0.0.1:${plan.clientPort}:${plan.clientPort}`,
    ];
  } else if (
    plan.access.mode === 'vpn-lan' &&
    plan.access.bindAddress &&
    plan.access.bindAddress !== '127.0.0.1'
  ) {
    const bindAddr = plan.access.bindAddress;
    const bindHost = isIP(bindAddr) === 6 ? `[${bindAddr}]` : bindAddr;
    // Wildcard binds (0.0.0.0 / ::) already cover loopback; specific private interface binds
    // also publish 127.0.0.1 so local /healthz, /mcp, and autoupdate checks always succeed.
    if (bindAddr === '0.0.0.0' || bindAddr === '::') {
      apiPortsOverride = [`${bindHost}:${plan.port}:${plan.port}`];
    } else {
      apiPortsOverride = [
        `127.0.0.1:${plan.port}:${plan.port}`,
        `${bindHost}:${plan.port}:${plan.port}`,
      ];
    }
  }

  const workerEnv = {
    PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: '/run/secrets/model_key_encryption_key',
  };
  const workerSecrets = [
    { source: 'model_key_encryption_key', target: '/run/secrets/model_key_encryption_key' },
  ];

  if (plan.ai.provider !== 'none') {
    if (plan.ai.provider === 'ollama') {
      workerEnv.PANOPTES_OLLAMA_BASE_URL = plan.ai.ollamaUrl;
    }
    if (plan.ai.provider === 'llamacpp') {
      workerEnv.PANOPTES_LLAMACPP_BASE_URL = plan.ai.llamacppUrl ?? DEFAULT_LLAMACPP_URL;
    }
    if (plan.ai.hasKeyFile) {
      const secretKey = `${plan.ai.provider}_key`;
      secretsBlock[secretKey] = `./secrets/${plan.ai.provider}.key`;
      workerEnv[PROVIDER_KEY_FILE_ENV[plan.ai.provider]] = `/run/secrets/${secretKey}`;
      workerSecrets.push({ source: secretKey, target: `/run/secrets/${secretKey}` });
    }
  }

  if (plan.providers.gcpSaFile) {
    secretsBlock.gcp_sa = './secrets/gcp-sa.json';
    workerSecrets.push({ source: 'gcp_sa', target: '/run/secrets/gcp_sa' });
  }
  if (plan.providers.googleWorkspaceSaFile) {
    secretsBlock.google_workspace_sa = './secrets/google-workspace-sa.json';
    workerSecrets.push({
      source: 'google_workspace_sa',
      target: '/run/secrets/google_workspace_sa',
    });
  }

  const lines = [
    '# Host-local Panoptes overlay generated by scripts/install-wizard.mjs (mode 0600).',
    '# Preserved across updates by scripts/autoupdate.mjs.',
    'services:',
    '  migrate:',
    '    environment:',
    '      PANOPTES_SCANNER_DB_PASSWORD: ${PANOPTES_SCANNER_DB_PASSWORD:-}',
    '  api:',
    '    environment:',
  ];
  for (const [key, value] of Object.entries(apiEnv)) {
    lines.push(`      ${key}: ${yamlQuote(value)}`);
  }
  if (apiPortsOverride) {
    lines.push('    ports: !override');
    for (const mapping of apiPortsOverride) {
      lines.push(`      - ${yamlQuote(mapping)}`);
    }
  }
  lines.push('    secrets:');
  for (const sec of apiSecrets) {
    lines.push(`      - source: ${sec.source}`, `        target: ${sec.target}`);
  }

  lines.push('  worker:', '    environment:');
  for (const [key, value] of Object.entries(workerEnv)) {
    lines.push(`      ${key}: ${yamlQuote(value)}`);
  }
  if (plan.providers.hasWorkerEnv) {
    lines.push('    env_file:', '      - ./worker.env');
  }
  lines.push('    secrets:');
  for (const sec of workerSecrets) {
    lines.push(`      - source: ${sec.source}`, `        target: ${sec.target}`);
  }

  if (plan.scanner.enabled) {
    const scannerEnv = {
      PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: '/run/secrets/model_key_encryption_key',
    };
    const scannerSecrets = [
      { source: 'model_key_encryption_key', target: '/run/secrets/model_key_encryption_key' },
    ];
    if (['openrouter', 'litellm'].includes(plan.ai.provider) && plan.ai.hasKeyFile) {
      const secretKey = `${plan.ai.provider}_key`;
      scannerEnv[PROVIDER_KEY_FILE_ENV[plan.ai.provider]] = `/run/secrets/${secretKey}`;
      scannerSecrets.push({ source: secretKey, target: `/run/secrets/${secretKey}` });
    }
    if (plan.providers.githubTokenFile) {
      secretsBlock.scanner_github_token = './secrets/scanner-github-token.private';
      scannerEnv.PANOPTES_SCANNER_GITHUB_TOKEN_FILE = '/run/secrets/scanner_github_token';
      scannerSecrets.push({
        source: 'scanner_github_token',
        target: '/run/secrets/scanner_github_token',
      });
    }
    if (plan.providers.awsCredsFile) {
      secretsBlock.aws_creds = './secrets/aws-creds.json';
      scannerEnv.PANOPTES_AWS_CREDS_FILE = '/run/secrets/aws_creds';
      scannerSecrets.push({ source: 'aws_creds', target: '/run/secrets/aws_creds' });
    }
    if (plan.providers.gcpSaFile) {
      secretsBlock.gcp_sa = './secrets/gcp-sa.json';
      scannerEnv.PANOPTES_GCP_SA_FILE = '/run/secrets/gcp_sa';
      scannerSecrets.push({ source: 'gcp_sa', target: '/run/secrets/gcp_sa' });
    }
    if (plan.providers.azureCredsFile) {
      secretsBlock.azure_creds = './secrets/azure-creds.json';
      scannerEnv.PANOPTES_AZURE_CREDS_FILE = '/run/secrets/azure_creds';
      scannerSecrets.push({ source: 'azure_creds', target: '/run/secrets/azure_creds' });
    }

    lines.push('  scanner:', '    environment:');
    lines.push(
      '      PANOPTES_SCANNER_DATABASE_URL: postgresql://panoptes_scanner:${PANOPTES_SCANNER_DB_PASSWORD}@db:5432/${PANOPTES_DB_NAME:-panoptes}'
    );
    for (const [key, value] of Object.entries(scannerEnv)) {
      lines.push(`      ${key}: ${yamlQuote(value)}`);
    }
    lines.push('    env_file:', '      - ./scanner.env');
    lines.push('    secrets:');
    for (const sec of scannerSecrets) {
      lines.push(`      - source: ${sec.source}`, `        target: ${sec.target}`);
    }
  }

  lines.push('secrets:');
  for (const [name, filePath] of Object.entries(secretsBlock)) {
    lines.push(`  ${name}:`, `    file: ${yamlQuote(filePath)}`);
  }
  lines.push('');
  return lines.join('\n');
}

function xmlEscape(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

// The units name no health address. The updater reads the port from .env on every run, so a unit
// that repeated it would go stale when the port changes, and the next update would be rolled back.
export function renderLinuxAutoupdateUnits({ installDir, channel, nodePath = '/usr/bin/node' }) {
  const safeDir = assertSingleLine(installDir, 'installDir');
  const safeChannel = assertSingleLine(channel, 'channel');
  const safeNode = assertSingleLine(nodePath, 'nodePath');
  const service = [
    '[Unit]',
    'Description=Panoptes verified GHCR container auto-updater',
    `Documentation=${REPO_URL}/blob/main/docs/auto-updates.md`,
    'After=network-online.target',
    'Wants=network-online.target',
    '',
    '[Service]',
    'Type=oneshot',
    `WorkingDirectory=${safeDir}`,
    `Environment=PANOPTES_AUTOUPDATE_CHANNEL=${safeChannel}`,
    `Environment=PANOPTES_AUTOUPDATE_STATE_DIR=${safeDir}/backups/autoupdate`,
    `Environment=PANOPTES_AUTOUPDATE_BACKUP_DIR=${safeDir}/backups/autoupdate`,
    `Environment=PANOPTES_AUTOUPDATE_LOCK_FILE=${safeDir}/backups/autoupdate/panoptes-autoupdate.lock`,
    `EnvironmentFile=-${safeDir}/.env`,
    `EnvironmentFile=-${safeDir}/autoupdate.env`,
    `ExecStart=${safeNode} ${safeDir}/scripts/autoupdate.mjs --compose-dir ${safeDir} --channel \${PANOPTES_AUTOUPDATE_CHANNEL} --json`,
    'TimeoutStartSec=600',
    'UMask=0077',
    'NoNewPrivileges=yes',
    'PrivateTmp=yes',
    'StandardOutput=journal',
    'StandardError=journal',
    'SyslogIdentifier=panoptes-autoupdate',
    '',
  ].join('\n');

  const timer = [
    '[Unit]',
    'Description=Check for verified Panoptes updates every 15 minutes',
    `Documentation=${REPO_URL}/blob/main/docs/auto-updates.md`,
    '',
    '[Timer]',
    'OnBootSec=3min',
    'OnUnitActiveSec=15min',
    'RandomizedDelaySec=120',
    'AccuracySec=30s',
    'Persistent=true',
    'Unit=panoptes-autoupdate.service',
    '',
    '[Install]',
    'WantedBy=timers.target',
    '',
  ].join('\n');

  return { service, timer };
}

export function renderLinuxBackupUnits({
  installDir,
  retainDays = DEFAULT_BACKUP_RETAIN_DAYS,
  nodePath = '/usr/bin/node',
}) {
  const safeDir = assertSingleLine(installDir, 'installDir');
  const safeNode = assertSingleLine(nodePath, 'nodePath');
  const service = [
    '[Unit]',
    'Description=Panoptes daily verified local database backup',
    `Documentation=${REPO_URL}/blob/main/docs/recovery.md`,
    '',
    '[Service]',
    'Type=oneshot',
    `WorkingDirectory=${safeDir}`,
    `EnvironmentFile=-${safeDir}/.env`,
    `ExecStart=${safeNode} ${safeDir}/scripts/install-wizard.mjs --run-daily-backup --dir ${safeDir} --retain-days ${retainDays}`,
    'TimeoutStartSec=300',
    'UMask=0077',
    'NoNewPrivileges=yes',
    'PrivateTmp=yes',
    'StandardOutput=journal',
    'StandardError=journal',
    'SyslogIdentifier=panoptes-backup',
    '',
  ].join('\n');

  const timer = [
    '[Unit]',
    'Description=Run Panoptes daily local database backup',
    `Documentation=${REPO_URL}/blob/main/docs/recovery.md`,
    '',
    '[Timer]',
    'OnCalendar=daily',
    'RandomizedDelaySec=600',
    'Persistent=true',
    'Unit=panoptes-backup.service',
    '',
    '[Install]',
    'WantedBy=timers.target',
    '',
  ].join('\n');

  return { service, timer };
}

export function renderMacLaunchAgentAutoupdate({
  installDir,
  channel,
  nodePath = '/opt/homebrew/bin/node',
}) {
  const safeDir = assertSingleLine(installDir, 'installDir');
  const safeChannel = assertSingleLine(channel, 'channel');
  const safeNode = assertSingleLine(nodePath, 'nodePath');
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>Label</key>',
    '  <string>io.eventools.panoptes.autoupdate</string>',
    '  <key>WorkingDirectory</key>',
    `  <string>${xmlEscape(safeDir)}</string>`,
    '  <key>ProgramArguments</key>',
    '  <array>',
    `    <string>${xmlEscape(safeNode)}</string>`,
    `    <string>${xmlEscape(join(safeDir, 'scripts', 'autoupdate.mjs'))}</string>`,
    '    <string>--compose-dir</string>',
    `    <string>${xmlEscape(safeDir)}</string>`,
    '    <string>--json</string>',
    '  </array>',
    '  <key>EnvironmentVariables</key>',
    '  <dict>',
    '    <key>PATH</key>',
    '    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>',
    '    <key>PANOPTES_AUTOUPDATE_CHANNEL</key>',
    `    <string>${xmlEscape(safeChannel)}</string>`,
    '  </dict>',
    '  <key>StartInterval</key>',
    '  <integer>900</integer>',
    '  <key>RunAtLoad</key>',
    '  <false/>',
    '  <key>Umask</key>',
    '  <integer>63</integer>',
    '  <key>StandardOutPath</key>',
    `  <string>${xmlEscape(join(safeDir, 'logs', 'autoupdate.log'))}</string>`,
    '  <key>StandardErrorPath</key>',
    `  <string>${xmlEscape(join(safeDir, 'logs', 'autoupdate.err.log'))}</string>`,
    '</dict>',
    '</plist>',
    '',
  ].join('\n');
}

export function renderMacLaunchAgentBackup({
  installDir,
  retainDays = DEFAULT_BACKUP_RETAIN_DAYS,
  nodePath = '/opt/homebrew/bin/node',
}) {
  const safeDir = assertSingleLine(installDir, 'installDir');
  const safeNode = assertSingleLine(nodePath, 'nodePath');
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>Label</key>',
    '  <string>io.eventools.panoptes.backup</string>',
    '  <key>WorkingDirectory</key>',
    `  <string>${xmlEscape(safeDir)}</string>`,
    '  <key>ProgramArguments</key>',
    '  <array>',
    `    <string>${xmlEscape(safeNode)}</string>`,
    `    <string>${xmlEscape(join(safeDir, 'scripts', 'install-wizard.mjs'))}</string>`,
    '    <string>--run-daily-backup</string>',
    '    <string>--dir</string>',
    `    <string>${xmlEscape(safeDir)}</string>`,
    '    <string>--retain-days</string>',
    `    <string>${xmlEscape(String(retainDays))}</string>`,
    '  </array>',
    '  <key>EnvironmentVariables</key>',
    '  <dict>',
    '    <key>PATH</key>',
    '    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>',
    '  </dict>',
    '  <key>StartCalendarInterval</key>',
    '  <dict>',
    '    <key>Hour</key>',
    '    <integer>3</integer>',
    '    <key>Minute</key>',
    '    <integer>15</integer>',
    '  </dict>',
    '  <key>Umask</key>',
    '  <integer>63</integer>',
    '  <key>StandardOutPath</key>',
    `  <string>${xmlEscape(join(safeDir, 'logs', 'backup.log'))}</string>`,
    '  <key>StandardErrorPath</key>',
    `  <string>${xmlEscape(join(safeDir, 'logs', 'backup.err.log'))}</string>`,
    '</dict>',
    '</plist>',
    '',
  ].join('\n');
}

export function renderBareMetalServiceTemplates({
  installDir,
  platform = process.platform,
  nodePath = process.execPath,
  includeScanner = false,
  bindAddress = '127.0.0.1',
}) {
  const safeDir = assertSingleLine(installDir, 'installDir');
  const safeNode = assertSingleLine(nodePath, 'nodePath');
  const safeBind = validateBindAddress(bindAddress || '127.0.0.1', 'PANOPTES_BIND');
  if (platform === 'darwin') {
    const plist = (role, label, entryRel, extraEnv = {}, extraEnvFiles = []) => {
      const envEntries = Object.entries({
        PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin',
        NODE_ENV: 'production',
        ...extraEnv,
      })
        .map(([k, v]) => `    <key>${xmlEscape(k)}</key>\n    <string>${xmlEscape(v)}</string>`)
        .join('\n');
      const envFileArgs = extraEnvFiles.map(
        (rel) => `    <string>--env-file-if-exists=${xmlEscape(join(safeDir, rel))}</string>`
      );
      return [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0">',
        '<dict>',
        '  <key>Label</key>',
        `  <string>${xmlEscape(label)}</string>`,
        '  <key>WorkingDirectory</key>',
        `  <string>${xmlEscape(safeDir)}</string>`,
        '  <key>ProgramArguments</key>',
        '  <array>',
        `    <string>${xmlEscape(safeNode)}</string>`,
        `    <string>--env-file=${xmlEscape(join(safeDir, '.env'))}</string>`,
        ...envFileArgs,
        `    <string>${xmlEscape(join(safeDir, entryRel))}</string>`,
        '  </array>',
        '  <key>EnvironmentVariables</key>',
        '  <dict>',
        envEntries,
        '  </dict>',
        '  <key>KeepAlive</key>',
        '  <true/>',
        '  <key>RunAtLoad</key>',
        '  <true/>',
        '  <key>Umask</key>',
        '  <integer>63</integer>',
        '  <key>StandardOutPath</key>',
        `  <string>${xmlEscape(join(safeDir, 'logs', `${role}.log`))}</string>`,
        '  <key>StandardErrorPath</key>',
        `  <string>${xmlEscape(join(safeDir, 'logs', `${role}.err.log`))}</string>`,
        '</dict>',
        '</plist>',
        '',
      ].join('\n');
    };
    const templates = {
      'io.eventools.panoptes.api.plist': plist(
        'api',
        'io.eventools.panoptes.api',
        'apps/api/dist/bin/main.js',
        { PANOPTES_SITE_DIR: join(safeDir, 'apps/site/dist'), PANOPTES_BIND: safeBind }
      ),
      'io.eventools.panoptes.worker.plist': plist(
        'worker',
        'io.eventools.panoptes.worker',
        'apps/worker/dist/bin/main.js',
        {},
        ['worker.env']
      ),
    };
    if (includeScanner) {
      templates['io.eventools.panoptes.scanner.plist'] = plist(
        'scanner',
        'io.eventools.panoptes.scanner',
        'apps/scanner/dist/bin/main.js',
        {},
        ['scanner.env']
      );
    }
    return templates;
  }

  const unit = (desc, entryRel, preEnvLines = [], postEnvLines = []) =>
    [
      '[Unit]',
      `Description=${desc}`,
      'After=network-online.target postgresql.service',
      'Wants=network-online.target',
      '',
      '[Service]',
      'Type=simple',
      `WorkingDirectory=${safeDir}`,
      'Environment=NODE_ENV=production',
      ...preEnvLines,
      `EnvironmentFile=${safeDir}/.env`,
      ...postEnvLines,
      `ExecStart=${safeNode} ${safeDir}/${entryRel}`,
      'Restart=on-failure',
      'RestartSec=5',
      'UMask=0077',
      'NoNewPrivileges=yes',
      'PrivateTmp=yes',
      '',
      '[Install]',
      'WantedBy=default.target',
      '',
    ].join('\n');

  const templates = {
    'panoptes-api.service': unit(
      'Panoptes API and web console (bare-metal)',
      'apps/api/dist/bin/main.js',
      [`Environment=PANOPTES_BIND=${safeBind}`],
      [`Environment=PANOPTES_SITE_DIR=${safeDir}/apps/site/dist`]
    ),
    'panoptes-worker.service': unit(
      'Panoptes background worker (bare-metal)',
      'apps/worker/dist/bin/main.js',
      [],
      [`EnvironmentFile=-${safeDir}/worker.env`]
    ),
  };
  if (includeScanner) {
    templates['panoptes-scanner.service'] = unit(
      'Panoptes read-only scanner (bare-metal)',
      'apps/scanner/dist/bin/main.js',
      [],
      [`EnvironmentFile=-${safeDir}/scanner.env`]
    );
  }
  return templates;
}

export function proxyConfigFilename(proxyType) {
  if (proxyType === 'nginx') return 'nginx.conf';
  if (proxyType === 'traefik') return 'traefik-dynamic.yml';
  if (proxyType === 'haproxy') return 'haproxy.cfg';
  if (proxyType === 'pangolin') return 'pangolin-notes.md';
  return 'Caddyfile';
}

export function renderTailscaleServeScript({
  publicUrl,
  port,
  tailscaleAuth = 'tailscale-identity',
}) {
  const safePort = validatePort(port, 'PANOPTES_PORT');
  const host = new URL(publicUrl).host;
  const authNote =
    tailscaleAuth === 'tailscale-identity'
      ? '# Tailscale Serve injects Tailscale-User-Login and Tailscale-User-Name headers on verified tailnet requests.'
      : '# Panoptes built-in one-time sign-in links are active over Tailscale HTTPS.';
  return [
    '#!/usr/bin/env sh',
    '# Generated by Panoptes setup wizard (mode 0700).',
    '# Publishes Panoptes privately to your Tailscale tailnet over HTTPS using Tailscale Serve.',
    '# Keep the private MCP/CLI port on loopback; expose only the browser listener.',
    authNote,
    '# Do NOT run "tailscale funnel" unless you intentionally want public internet exposure.',
    'set -eu',
    '',
    'if ! command -v tailscale >/dev/null 2>&1; then',
    '  echo "tailscale CLI not found in PATH. Install Tailscale first." >&2',
    '  exit 1',
    'fi',
    '',
    'case "${1:-up}" in',
    '  up|start)',
    `    echo "Configuring private Tailscale Serve for https://${host} -> http://127.0.0.1:${safePort}"`,
    `    tailscale serve --bg --https=443 "http://127.0.0.1:${safePort}"`,
    '    tailscale serve status',
    '    ;;',
    '  status)',
    '    tailscale serve status',
    '    ;;',
    '  reset|down|stop)',
    '    tailscale serve reset',
    '    ;;',
    '  *)',
    '    echo "Usage: $0 [up|status|reset]" >&2',
    '    exit 2',
    '    ;;',
    'esac',
    '',
  ].join('\n');
}

function forwardAuthSpec(proxyAuth, customHeaders = {}) {
  if (proxyAuth === 'authelia') {
    const headers = ['Remote-User', 'Remote-Email', 'Remote-Name', 'Remote-Groups'];
    return {
      label: 'Authelia',
      upstreamHost: 'http://authelia:9091',
      uri: '/api/authz/forward-auth',
      traefikAuthUrl: 'http://authelia:9091/api/authz/forward-auth',
      nginxAuthUrl: 'http://authelia:9091/api/authz/auth-request',
      headers,
      stripHeaders: headers,
    };
  }
  if (proxyAuth === 'authentik') {
    const headers = [
      'X-Authentik-Email',
      'X-Authentik-Name',
      'X-Authentik-Username',
      'X-Authentik-Groups',
    ];
    return {
      label: 'Authentik',
      upstreamHost: 'http://authentik-server:9000',
      uri: '/outpost.goauthentik.io/auth/caddy',
      traefikAuthUrl: 'http://authentik-server:9000/outpost.goauthentik.io/auth/traefik',
      nginxAuthUrl: 'http://authentik-server:9000/outpost.goauthentik.io/auth/nginx',
      headers,
      stripHeaders: headers,
    };
  }
  if (proxyAuth === 'oauth2-proxy') {
    const headers = ['X-Auth-Request-Email', 'X-Auth-Request-User', 'X-Auth-Request-Groups'];
    return {
      label: 'oauth2-proxy',
      upstreamHost: 'http://oauth2-proxy:4180',
      uri: '/oauth2/auth',
      traefikAuthUrl: 'http://oauth2-proxy:4180/oauth2/auth',
      nginxAuthUrl: 'http://oauth2-proxy:4180/oauth2/auth',
      headers,
      stripHeaders: [...headers, 'X-Forwarded-Email'],
    };
  }
  if (proxyAuth === 'pangolin') {
    const headers = ['Remote-Email', 'Remote-Name', 'Remote-User', 'Remote-Role'];
    return {
      label: 'Pangolin',
      upstreamHost: 'http://pangolin:3001',
      uri: '/api/v1/auth/verify',
      traefikAuthUrl: 'http://pangolin:3001/api/v1/auth/verify',
      nginxAuthUrl: 'http://pangolin:3001/api/v1/auth/verify',
      headers,
      stripHeaders: headers,
    };
  }
  if (proxyAuth === 'custom') {
    const hdrs = [
      customHeaders.emailHeader || 'X-Remote-Email',
      ...(customHeaders.nameHeader ? [customHeaders.nameHeader] : []),
      ...(customHeaders.groupsHeader ? [customHeaders.groupsHeader] : []),
    ];
    return {
      label: 'Custom Forward-Auth Proxy',
      upstreamHost: 'http://auth-proxy.internal:8080',
      uri: '/verify',
      traefikAuthUrl: 'http://auth-proxy.internal:8080/verify',
      nginxAuthUrl: 'http://auth-proxy.internal:8080/verify',
      headers: hdrs,
      stripHeaders: hdrs,
    };
  }
  return null;
}

export function renderReverseProxySnippet({
  proxyType,
  publicUrl,
  port,
  proxyAuth = 'builtin',
  trustedProxyIps = '127.0.0.1,::1',
  emailHeader = '',
  nameHeader = '',
  groupsHeader = '',
  secretFileRel = 'secrets/trusted_proxy_secret',
  internalTls = false,
}) {
  const parsedPublic = new URL(publicUrl);
  const host = parsedPublic.host;
  const hostname = parsedPublic.hostname;
  const auth = forwardAuthSpec(proxyAuth, { emailHeader, nameHeader, groupsHeader });
  const secretPlaceholder = `<READ_FROM_${secretFileRel}>`;

  if (proxyType === 'nginx') {
    const lines = [
      '# Hardened Nginx reverse proxy for Panoptes browser listener only (keep MCP/CLI port on loopback).',
      ...(internalTls
        ? [
            '# VPN / LAN internal TLS template: supply your internal CA certificate and restrict port 443 via host firewall.',
          ]
        : []),
      ...(auth
        ? [
            `# Forward-Auth mode: ${auth.label} (PANOPTES_TRUSTED_PROXY_IPS=${trustedProxyIps}).`,
            `# Load X-Panoptes-Proxy-Secret from ${secretFileRel} (mode 0400, never commit).`,
          ]
        : []),
      'server {',
      '    listen 443 ssl http2;',
      `    server_name ${hostname};`,
      ...(internalTls
        ? [
            '    ssl_certificate /etc/panoptes/tls/internal-fullchain.pem;',
            '    ssl_certificate_key /etc/panoptes/tls/internal-privkey.pem;',
          ]
        : []),
      '    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;',
      '    add_header X-Content-Type-Options "nosniff" always;',
      '    add_header X-Frame-Options "DENY" always;',
      '    add_header Referrer-Policy "no-referrer" always;',
      '',
    ];
    if (auth) {
      lines.push(
        '    location = /internal-auth-verify {',
        '        internal;',
        `        proxy_pass ${auth.nginxAuthUrl};`,
        '        proxy_pass_request_body off;',
        '        proxy_set_header Content-Length "";',
        '        proxy_set_header X-Original-Method $request_method;',
        '        proxy_set_header X-Original-URL $scheme://$http_host$request_uri;',
        '        proxy_set_header X-Forwarded-For $remote_addr;',
        '    }',
        ''
      );
    }
    lines.push(
      '    location / {',
      ...(auth
        ? [
            '        auth_request /internal-auth-verify;',
            ...auth.headers.map((hdr, idx) => {
              const varName = `auth_hdr_${idx}`;
              const upstreamVar = `$upstream_http_${hdr.toLowerCase().replaceAll('-', '_')}`;
              return `        auth_request_set $${varName} ${upstreamVar};`;
            }),
            '        # Strip any client-spoofed identity or proxy secret headers before setting verified values.',
            '        proxy_set_header X-Panoptes-Proxy-Secret "";',
            ...auth.stripHeaders.map((hdr) => `        proxy_set_header ${hdr} "";`),
            `        proxy_set_header X-Panoptes-Proxy-Secret "${secretPlaceholder}";`,
            ...auth.headers.map((hdr, idx) => `        proxy_set_header ${hdr} $auth_hdr_${idx};`),
          ]
        : []),
      `        proxy_pass http://127.0.0.1:${port};`,
      '        proxy_http_version 1.1;',
      '        proxy_set_header Host $host;',
      '        proxy_set_header Upgrade $http_upgrade;',
      '        proxy_set_header Connection "upgrade";',
      '        proxy_set_header X-Real-IP $remote_addr;',
      '        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
      '        proxy_set_header X-Forwarded-Proto $scheme;',
      '        proxy_buffering off;',
      '        proxy_read_timeout 3600s;',
      '    }',
      '}',
      ''
    );
    return lines.join('\n');
  }

  if (proxyType === 'traefik') {
    const lines = [
      '# Hardened Traefik dynamic file provider config for Panoptes browser listener only.',
      ...(auth
        ? [
            `# Forward-Auth mode: ${auth.label} (PANOPTES_TRUSTED_PROXY_IPS=${trustedProxyIps}).`,
            `# Replace ${secretPlaceholder} with the contents of ${secretFileRel} (mode 0400).`,
          ]
        : []),
      'http:',
      '  middlewares:',
      ...(auth
        ? [
            '    panoptes-strip-auth-headers:',
            '      headers:',
            '        customRequestHeaders:',
            '          X-Panoptes-Proxy-Secret: ""',
            ...auth.stripHeaders.map((hdr) => `          ${hdr}: ""`),
          ]
        : []),
      '    panoptes-security-headers:',
      '      headers:',
      '        stsSeconds: 31536000',
      '        stsIncludeSubdomains: true',
      '        contentTypeNosniff: true',
      '        frameDeny: true',
      '        referrerPolicy: "no-referrer"',
      ...(auth
        ? [
            '        customRequestHeaders:',
            `          X-Panoptes-Proxy-Secret: "${secretPlaceholder}"`,
            '    panoptes-forward-auth:',
            '      forwardAuth:',
            `        address: "${auth.traefikAuthUrl}"`,
            '        trustForwardHeader: true',
            '        authResponseHeaders:',
            ...auth.headers.map((hdr) => `          - "${hdr}"`),
          ]
        : []),
      '  routers:',
      '    panoptes:',
      `      rule: "Host(\`${hostname}\`)"`,
      '      entryPoints: [websecure]',
      '      tls: {}',
      '      middlewares:',
      ...(auth ? ['        - panoptes-strip-auth-headers', '        - panoptes-forward-auth'] : []),
      '        - panoptes-security-headers',
      '      service: panoptes-api',
      '  services:',
      '    panoptes-api:',
      '      loadBalancer:',
      '        responseForwarding:',
      '          flushInterval: "-1"',
      '        servers:',
      `          - url: "http://127.0.0.1:${port}"`,
      '',
    ];
    return lines.join('\n');
  }

  if (proxyType === 'haproxy') {
    const lines = [
      '# Hardened HAProxy configuration snippet for Panoptes browser listener only.',
      '# Keep PostgreSQL and the private MCP/CLI listener bound strictly to 127.0.0.1.',
      ...(auth
        ? [
            `# Forward-Auth mode: ${auth.label} (PANOPTES_TRUSTED_PROXY_IPS=${trustedProxyIps}).`,
            `# Inject X-Panoptes-Proxy-Secret from ${secretFileRel} (mode 0400) via env PANOPTES_PROXY_SECRET.`,
          ]
        : []),
      'frontend panoptes_https',
      '    bind :443 ssl crt /etc/panoptes/tls/panoptes.pem alpn h2,http/1.1',
      '    mode http',
      `    acl is_panoptes hdr(host) -i ${host}`,
      '    http-response set-header Strict-Transport-Security "max-age=31536000; includeSubDomains"',
      '    http-response set-header X-Content-Type-Options "nosniff"',
      '    http-response set-header X-Frame-Options "DENY"',
      '    http-response set-header Referrer-Policy "no-referrer"',
      ...(auth
        ? [
            '    # Strip untrusted client-supplied identity and secret headers before SPOE/Lua auth.',
            '    http-request del-header X-Panoptes-Proxy-Secret',
            ...auth.stripHeaders.map((hdr) => `    http-request del-header ${hdr}`),
            `    # Wire your ${auth.label} SPOE/Lua forward-auth filter here, then stamp the shared secret:`,
            '    http-request set-header X-Panoptes-Proxy-Secret %[env(PANOPTES_PROXY_SECRET)]',
          ]
        : []),
      '    use_backend panoptes_api if is_panoptes',
      '',
      'backend panoptes_api',
      '    mode http',
      '    option http-keep-alive',
      '    timeout tunnel 3600s',
      '    timeout server 120s',
      '    http-request set-header X-Forwarded-Proto https',
      `    server panoptes 127.0.0.1:${port} check`,
      '',
    ];
    return lines.join('\n');
  }

  if (proxyType === 'pangolin') {
    const lines = [
      '# Pangolin / Newt Reverse Proxy & Zero-Trust Tunnel Notes for Panoptes',
      '',
      `Public origin: \`${publicUrl}\``,
      `Upstream browser target: \`http://127.0.0.1:${port}\` (do NOT expose the private MCP/CLI port)`,
      '',
      '## 1. Create a Pangolin Resource',
      '',
      `- Domain: \`${host}\` with automatic HTTPS enabled.`,
      `- Target: Newt tunnel pointing to \`127.0.0.1:${port}\` on the Panoptes host.`,
      '- Enable WebSocket / SSE passthrough and preserve the original `Host` header.',
      '',
      '## 2. Security Headers & Hardening',
      '',
      '- Configure Pangolin / Traefik middleware to send `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy: no-referrer`.',
      '- Keep PostgreSQL internal to Compose (or bound strictly to `127.0.0.1` if `compose.db-loopback.yaml` is enabled) and restrict private MCP/CLI (`PANOPTES_ACCESS_CLIENT_PORT`) strictly to `127.0.0.1`.',
      '',
    ];
    if (proxyAuth === 'pangolin' && auth) {
      lines.push(
        '## 3. Native Pangolin Forward-Auth (`PANOPTES_TRUSTED_PROXY_PRESET=pangolin`) + Shared Proxy Secret',
        '',
        '- Pangolin natively injects `Remote-Email`, `Remote-Name`, `Remote-User`, and `Remote-Role` headers on authenticated requests (for email-only OTP logins where `Remote-User` is omitted, Panoptes derives the subject cleanly from `Remote-Email`).',
        `- Keep \`PANOPTES_TRUSTED_PROXY_IPS=${trustedProxyIps}\` scoped strictly to your Newt/Traefik peer IP or CIDR.`,
        `- Read the generated 32-byte shared secret from \`${secretFileRel}\` (mode \`0400\`) and configure Pangolin/Traefik to strip client-sent identity headers (${auth.stripHeaders.map((h) => `\`${h}\``).join(', ')}) and inject \`X-Panoptes-Proxy-Secret: ${secretPlaceholder}\` on every authenticated request.`,
        `- Forward verified identity headers: ${auth.headers.map((h) => `\`${h}\``).join(', ')}.`,
        '- Optional role gating: set `PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP` to require an exact role in `Remote-Role`.',
        ''
      );
    } else if (auth) {
      lines.push(
        `## 3. Forward-Auth (${auth.label}) + Shared Proxy Secret`,
        '',
        `- Keep \`PANOPTES_TRUSTED_PROXY_IPS=${trustedProxyIps}\` scoped strictly to your Newt/Traefik peer IP or CIDR.`,
        `- Read the generated 32-byte shared secret from \`${secretFileRel}\` (mode \`0400\`) and configure Pangolin/Traefik to strip client-sent identity headers (${auth.stripHeaders.map((h) => `\`${h}\``).join(', ')}) and inject \`X-Panoptes-Proxy-Secret: ${secretPlaceholder}\` on every authenticated request.`,
        `- Forward verified identity headers: ${auth.headers.map((h) => `\`${h}\``).join(', ')}.`,
        ''
      );
    } else {
      lines.push(
        '## 3. Authentication Layer',
        '',
        '- Panoptes built-in one-time sign-in links (or Pangolin SSO gate in front) protect browser sessions.',
        '- For Pangolin native identity headers (`Remote-Email`, `Remote-Name`, `Remote-User`, `Remote-Role`), re-run with `--proxy-auth pangolin` (or `authelia|authentik|oauth2-proxy|custom`).',
        ''
      );
    }
    return lines.join('\n');
  }

  // Default: Caddyfile (valid Caddy v2 syntax with split upstreamHost + uri subdirective)
  const lines = [
    '# Hardened Caddyfile snippet for Panoptes browser listener only (keep MCP/CLI port on loopback).',
    ...(internalTls
      ? [
          '# VPN / LAN internal TLS template: uses Caddy local CA ("tls internal"). Restrict access via WireGuard/VPN firewall.',
        ]
      : []),
    ...(auth
      ? [
          `# Forward-Auth mode: ${auth.label} (PANOPTES_TRUSTED_PROXY_IPS=${trustedProxyIps}).`,
          `# Export PANOPTES_PROXY_SECRET="$(cat ${secretFileRel})" in the Caddy service environment.`,
        ]
      : []),
    `${host} {`,
    ...(internalTls ? ['    tls internal'] : []),
    '    header {',
    '        Strict-Transport-Security "max-age=31536000; includeSubDomains"',
    '        X-Content-Type-Options "nosniff"',
    '        X-Frame-Options "DENY"',
    '        Referrer-Policy "no-referrer"',
    '    }',
    ...(auth
      ? [
          '    # Strip client-supplied identity and shared secret headers before forward_auth.',
          '    request_header -X-Panoptes-Proxy-Secret',
          ...auth.stripHeaders.map((hdr) => `    request_header -${hdr}`),
          `    forward_auth ${auth.upstreamHost} {`,
          `        uri ${auth.uri}`,
          `        copy_headers ${auth.headers.join(' ')}`,
          '    }',
        ]
      : []),
    `    reverse_proxy 127.0.0.1:${port} {`,
    '        flush_interval -1',
    ...(auth
      ? [
          '        header_up -X-Panoptes-Proxy-Secret',
          '        header_up X-Panoptes-Proxy-Secret {$PANOPTES_PROXY_SECRET}',
        ]
      : []),
    '    }',
    '}',
    '',
  ];
  return lines.join('\n');
}

export function renderMcpQuickstartConfig({ mcpUrl }) {
  const placeholder = '<PASTE_TOKEN_FROM_/tokens>';
  const payload = {
    note: 'Generate a least-privilege bearer token in Panoptes under /tokens and replace the placeholder below. Keep this file private (mode 0600).',
    endpoint: mcpUrl,
    claudeCode: {
      command: `claude mcp add --transport http panoptes ${mcpUrl} --header "Authorization: Bearer ${placeholder}"`,
      mcpServers: {
        panoptes: {
          type: 'http',
          url: mcpUrl,
          headers: {
            Authorization: `Bearer ${placeholder}`,
          },
        },
      },
    },
    codex: {
      mcp_servers: {
        panoptes: {
          url: mcpUrl,
          bearer_token_env_var: 'PANOPTES_MCP_TOKEN',
        },
      },
    },
    cursor: {
      mcpServers: {
        panoptes: {
          url: mcpUrl,
          headers: {
            Authorization: `Bearer ${placeholder}`,
          },
        },
      },
    },
    antigravity: {
      mcpServers: {
        panoptes: {
          serverUrl: mcpUrl,
          headers: {
            Authorization: `Bearer ${placeholder}`,
          },
        },
      },
    },
  };
  return JSON.stringify(payload, null, 2) + '\n';
}

export function renderOidcPresetTemplate({
  preset = 'generic',
  publicUrl = 'https://panoptes.example.com',
  issuer = '',
  clientId = '<YOUR_OIDC_CLIENT_ID>',
  secretFilePath = '/run/secrets/oidc_client_secret',
  allowedDomains = 'example.com',
  allowedEmails = '',
  adminGroups = '',
  scopes = '',
  label = '',
} = {}) {
  const normalizedPreset = SUPPORTED_OIDC_PRESETS.includes(preset) ? preset : 'generic';
  const meta = OIDC_PROVIDER_PRESETS[normalizedPreset];
  const callbackUrl = `${String(publicUrl || 'https://panoptes.example.com').replace(/\/+$/, '')}/auth/oidc/callback`;
  const effectiveIssuer = issuer || meta.issuerPlaceholder;
  const effectiveLabel = label || meta.defaultLabel;
  const effectiveScopes = scopes || meta.defaultScopes;

  const envLines = [
    `# OIDC Provider Preset: ${meta.displayName}`,
    `# Register exact callback URL: ${callbackUrl}`,
  ];
  if (meta.requiresEmailVerifiedHint) {
    envLines.push(
      '# Authentik required: configure a custom "email" Scope Mapping returning email_verified: true',
      '# and remove Authentik\'s default OpenID "email" mapping from the provider.'
    );
  }
  envLines.push(
    envLine('PANOPTES_OIDC_ISSUER', effectiveIssuer),
    envLine('PANOPTES_OIDC_CLIENT_ID', clientId),
    envLine('PANOPTES_OIDC_CLIENT_SECRET_FILE', secretFilePath),
    envLine('PANOPTES_OIDC_LABEL', effectiveLabel)
  );
  if (allowedDomains) envLines.push(envLine('PANOPTES_OIDC_ALLOWED_DOMAINS', allowedDomains));
  if (allowedEmails) envLines.push(envLine('PANOPTES_OIDC_ALLOWED_EMAILS', allowedEmails));
  if (adminGroups) envLines.push(envLine('PANOPTES_OIDC_ADMIN_GROUPS', adminGroups));
  if (effectiveScopes && effectiveScopes !== 'openid email profile') {
    envLines.push(envLine('PANOPTES_OIDC_SCOPES', effectiveScopes));
  }

  return {
    preset: normalizedPreset,
    displayName: meta.displayName,
    label: effectiveLabel,
    callbackUrl,
    issuerExample: meta.issuerPlaceholder,
    scopes: effectiveScopes,
    requiresEmailVerifiedHint: meta.requiresEmailVerifiedHint,
    notes: [...meta.notes],
    envTemplate: envLines.join('\n') + '\n',
  };
}

export function renderAdminBootstrapCommand({
  mode = 'docker',
  composeBinary = 'docker',
  namespace = DEFAULT_K8S_NAMESPACE,
  releaseName = DEFAULT_K8S_RELEASE,
  email = 'owner@example.com',
  name = 'Desk owner',
} = {}) {
  const safeEmail = assertSingleLine(email, 'admin email');
  const safeName = assertSingleLine(name, 'admin name').replaceAll('"', '\\"');
  if (mode === 'kubernetes') {
    return [
      `IFS= read -rs -p 'Initial admin password (12-128 chars): ' PW; printf '\\n'`,
      `printf '%s\\n' "$PW" | kubectl -n ${namespace} exec -i deploy/${releaseName}-api -- node /opt/desk/api/bin/admin-create.js --email ${safeEmail} --name "${safeName}" --password-stdin`,
      'unset PW',
    ].join('\n');
  }
  if (mode === 'bare-metal') {
    return [
      `IFS= read -rs -p 'Initial admin password (12-128 chars): ' PW; printf '\\n'`,
      `printf '%s\\n' "$PW" | pnpm admin:create --email ${safeEmail} --name "${safeName}" --password-stdin`,
      'unset PW',
    ].join('\n');
  }
  const composePrefix =
    composeBinary === 'podman-compose' ? 'podman-compose' : `${composeBinary || 'docker'} compose`;
  return [
    `IFS= read -rs -p 'Initial admin password (12-128 chars): ' PW; printf '\\n'`,
    `printf '%s\\n' "$PW" | ${composePrefix} exec -T api node /opt/desk/api/bin/admin-create.js --email ${safeEmail} --name "${safeName}" --password-stdin`,
    'unset PW',
  ].join('\n');
}

export function bootstrapLocalAdmin(
  { mode = 'docker', runtime, composeArgs = [], installDir, email, name, password },
  deps = {}
) {
  const exec = deps.exec ?? defaultExecSync;
  const cleanEmail = assertSingleLine(String(email ?? ''), 'admin email').toLowerCase();
  const cleanName = assertSingleLine(String(name ?? ''), 'admin name');
  const cleanPassword = String(password ?? '');

  if (!EMAIL_RE.test(cleanEmail)) {
    throw new WizardError('invalid_argument', 'Admin email must be a valid email address.');
  }
  if (!cleanName || cleanName.length > 120) {
    throw new WizardError('invalid_argument', 'Admin display name must be 1 to 120 characters.');
  }
  if (
    CONTROL_CHAR_RE.test(cleanPassword) ||
    cleanPassword.length < 12 ||
    cleanPassword.length > 128
  ) {
    throw new WizardError(
      'invalid_argument',
      'Admin password must be 12 to 128 single-line characters.'
    );
  }

  let file;
  let args;
  if (mode === 'bare-metal') {
    file = 'pnpm';
    args = ['admin:create', '--email', cleanEmail, '--name', cleanName, '--password-stdin'];
  } else {
    file = runtime?.composeBinary || 'docker';
    const baseCompose =
      composeArgs.length > 0 ? composeArgs : [...(runtime?.composeArgs ?? ['compose'])];
    args = [
      ...baseCompose,
      'exec',
      '-T',
      'api',
      'node',
      '/opt/desk/api/bin/admin-create.js',
      '--email',
      cleanEmail,
      '--name',
      cleanName,
      '--password-stdin',
    ];
  }

  // Pass password strictly over stdin (never on argv, never logged).
  const res = exec(file, args, {
    cwd: installDir,
    input: `${cleanPassword}\n`,
    timeoutMs: 30_000,
  });
  if (res.status !== 0) {
    return {
      ok: false,
      email: cleanEmail,
      detail: (res.stderr || res.stdout || 'admin bootstrap command failed').trim(),
    };
  }
  return {
    ok: true,
    email: cleanEmail,
    detail: 'Administrator bootstrapped safely via --password-stdin.',
  };
}

export function renderKubernetesValuesYaml(plan) {
  const k8s = plan.kubernetes;
  const release = k8s.releaseName || DEFAULT_K8S_RELEASE;
  const namespace = k8s.namespace || DEFAULT_K8S_NAMESPACE;
  const dbMode = k8s.dbMode || 'bundled';
  const cnpgCluster = k8s.cnpgCluster || 'panoptes-pg';
  const cnpgNamespace = k8s.cnpgNamespace || namespace;
  const publicUrl = plan.publicUrl || 'https://panoptes.example.com';
  const parsedPublic = new URL(publicUrl);
  const publicHost = parsedPublic.hostname;
  const hasExternalAccess =
    plan.access.mode === 'cloudflare-access' ||
    plan.access.mode === 'oidc' ||
    isTrustedProxyAccess(plan.access) ||
    plan.access.mode === 'gateway-jwt';
  const ingressEnabled =
    Boolean(k8s.ingressClass) ||
    (parsedPublic.protocol === 'https:' && !['127.0.0.1', 'localhost', '::1'].includes(publicHost));
  const egressCidrs = Array.isArray(k8s.egressCidrs) ? k8s.egressCidrs : [];
  const apiNeedsHttpsEgress =
    plan.access.mode === 'oidc' ||
    plan.access.mode === 'cloudflare-access' ||
    plan.access.mode === 'gateway-jwt' ||
    egressCidrs.length > 0;

  const lines = [
    '# Hardened Panoptes Helm values generated by scripts/install-wizard.mjs (--mode kubernetes).',
    '# Zero plaintext secrets belong in this file. Create Secrets via k8s-create-secrets.sh or ExternalSecrets.',
    '',
    'serviceAccount:',
    '  create: true',
    '  automountServiceAccountToken: false',
    '',
  ];

  if (dbMode === 'bundled') {
    lines.push(
      '# Bundled hardened PostgreSQL 17 StatefulSet (UID 999, readOnlyRootFilesystem, SCRAM-SHA-256).',
      'postgresql:',
      '  enabled: true',
      `  database: ${yamlQuote(plan.dbName || DEFAULT_DB_NAME)}`,
      `  existingSecret: ${yamlQuote(`${release}-postgresql`)}`,
      '  persistence:',
      '    enabled: true',
      `    size: ${yamlQuote(k8s.storageSize || DEFAULT_K8S_STORAGE_SIZE)}`,
      ''
    );
  } else if (dbMode === 'cnpg') {
    lines.push(
      `# External CloudNativePG PostgreSQL 17 via cluster-internal DNS (${cnpgCluster}-rw.${cnpgNamespace}.svc.cluster.local:5432).`,
      'postgresql:',
      '  enabled: false',
      '',
      'database:',
      `  existingSecret: ${yamlQuote(`${release}-db`)}`,
      '  port: 5432',
      ''
    );
  } else {
    lines.push(
      `# External managed PostgreSQL 17 (${k8s.dbHost || 'db.example.internal'}:5432).`,
      'postgresql:',
      '  enabled: false',
      '',
      'database:',
      `  existingSecret: ${yamlQuote(`${release}-db`)}`,
      '  port: 5432',
      ''
    );
  }

  lines.push(
    'secrets:',
    `  modelKeyEncryptionExistingSecret: ${yamlQuote(`${release}-vault-key`)}`,
    '  modelKeyEncryptionKey: encryption.key',
    '',
    'config:',
    `  publicUrl: ${yamlQuote(publicUrl)}`,
    '  localAuthEnabled: true'
  );
  if (plan.access.allowedHosts) {
    lines.push(`  allowedHosts: ${yamlQuote(plan.access.allowedHosts)}`);
  }

  if (plan.access.mode === 'cloudflare-access') {
    lines.push(
      '  access:',
      '    enabled: true',
      `    issuer: ${yamlQuote(plan.access.cfIssuer)}`,
      `    audience: ${yamlQuote(plan.access.cfAud)}`,
      `    emails: ${yamlQuote(plan.access.cfEmails)}`
    );
  } else if (plan.access.mode === 'oidc') {
    const oidcTpl = renderOidcPresetTemplate({
      preset: plan.access.oidcPreset,
      publicUrl,
      issuer: plan.access.oidcIssuer,
      clientId: plan.access.oidcClientId,
      allowedDomains: plan.access.oidcAllowedDomains,
      allowedEmails: plan.access.oidcAllowedEmails,
      adminGroups: plan.access.oidcAdminGroups,
      scopes: plan.access.oidcScopes,
      label: plan.access.oidcLabel,
    });
    lines.push(`  # OIDC SSO (${oidcTpl.displayName}) -- Callback URL: ${oidcTpl.callbackUrl}`);
    if (oidcTpl.requiresEmailVerifiedHint) {
      lines.push(
        '  # Authentik required: configure a custom "email" Scope Mapping returning email_verified: true',
        '  # and remove Authentik\'s default OpenID "email" mapping from the provider.'
      );
    }
    lines.push(
      '  oidc:',
      '    enabled: true',
      `    issuer: ${yamlQuote(plan.access.oidcIssuer || oidcTpl.issuerExample)}`,
      `    clientId: ${yamlQuote(plan.access.oidcClientId || 'panoptes')}`,
      `    label: ${yamlQuote(oidcTpl.label)}`,
      `    allowedDomains: ${yamlQuote(plan.access.oidcAllowedDomains || '')}`,
      `    allowedEmails: ${yamlQuote(plan.access.oidcAllowedEmails || '')}`,
      `    adminGroups: ${yamlQuote(plan.access.oidcAdminGroups || '')}`,
      `    scopes: ${yamlQuote(plan.access.oidcScopes || '')}`,
      `    clientSecretExistingSecret: ${yamlQuote(`${release}-oidc`)}`,
      '    clientSecretKey: oidc-client-secret'
    );
  } else if (isTrustedProxyAccess(plan.access)) {
    const preset = plan.access.mode === 'tailscale' ? 'tailscale' : plan.access.proxyAuth;
    lines.push(
      '  trustedProxy:',
      '    enabled: true',
      `    preset: ${yamlQuote(preset)}`,
      `    ips: ${yamlQuote(plan.access.trustedProxyIps || '10.42.0.0/16')}`,
      `    emails: ${yamlQuote(plan.access.trustedProxyEmails || '')}`,
      `    domains: ${yamlQuote(plan.access.trustedProxyDomains || '')}`,
      `    requiredGroup: ${yamlQuote(plan.access.trustedProxyRequiredGroup || '')}`,
      `    secretExistingSecret: ${yamlQuote(`${release}-trusted-proxy`)}`,
      '    secretKey: trusted-proxy-secret'
    );
  } else if (plan.access.mode === 'gateway-jwt') {
    lines.push(
      '  gatewayJwt:',
      '    enabled: true',
      `    provider: ${yamlQuote(plan.access.gatewayJwtProvider)}`,
      `    header: ${yamlQuote(plan.access.gatewayJwtHeader || '')}`,
      `    jwksUrl: ${yamlQuote(plan.access.gatewayJwtJwksUrl || '')}`,
      `    issuer: ${yamlQuote(plan.access.gatewayJwtIssuer || '')}`,
      `    audience: ${yamlQuote(plan.access.gatewayJwtAudience || '')}`,
      `    awsRegion: ${yamlQuote(plan.access.gatewayJwtAwsRegion || '')}`,
      `    awsSigner: ${yamlQuote(plan.access.gatewayJwtAwsSigner || '')}`,
      `    emails: ${yamlQuote(plan.access.gatewayJwtEmails || '')}`,
      `    domains: ${yamlQuote(plan.access.gatewayJwtDomains || '')}`
    );
  }

  lines.push(
    '',
    'api:',
    '  replicaCount: 2',
    '  port: 58080',
    '  mcpPort:',
    `    enabled: ${hasExternalAccess ? 'true' : 'false'}`,
    '    port: 58081',
    '',
    'scanner:',
    `  enabled: ${plan.scanner.enabled ? 'true' : 'false'}`,
    '',
    'service:',
    '  type: ClusterIP',
    '  port: 80',
    '  mcp:',
    `    enabled: ${hasExternalAccess ? 'true' : 'false'}`,
    '    port: 58081',
    '',
    'ingress:',
    `  enabled: ${ingressEnabled ? 'true' : 'false'}`
  );
  if (k8s.ingressClass) {
    lines.push(`  className: ${yamlQuote(k8s.ingressClass)}`);
  }
  if (ingressEnabled) {
    lines.push(
      '  hosts:',
      `    - host: ${yamlQuote(publicHost)}`,
      '      paths:',
      '        - path: /',
      '          pathType: Prefix'
    );
    if (k8s.externalTls) {
      lines.push(
        '  # External reverse proxy terminates TLS upstream; keep ingress.tls empty while publicUrl stays HTTPS.',
        '  tls: []'
      );
    } else {
      lines.push(
        '  tls:',
        `    - secretName: ${yamlQuote(`${release}-tls`)}`,
        '      hosts:',
        `        - ${yamlQuote(publicHost)}`
      );
    }
  } else {
    lines.push('  tls: []');
  }

  lines.push('', 'networkPolicy:', '  enabled: true');
  if (k8s.ingressNs) {
    lines.push(
      '  ingressControllerNamespaceSelector:',
      `    kubernetes.io/metadata.name: ${yamlQuote(k8s.ingressNs)}`
    );
  }
  if (dbMode === 'cnpg') {
    lines.push('  databasePodSelector:', `    cnpg.io/cluster: ${yamlQuote(cnpgCluster)}`);
    if (cnpgNamespace !== namespace) {
      lines.push(
        '  databaseNamespaceSelector:',
        `    kubernetes.io/metadata.name: ${yamlQuote(cnpgNamespace)}`
      );
    }
  } else if (dbMode === 'external' && Array.isArray(k8s.dbCidrs) && k8s.dbCidrs.length > 0) {
    lines.push('  databaseCidrs:');
    for (const cidr of k8s.dbCidrs) {
      lines.push(`    - ${yamlQuote(cidr)}`);
    }
  }

  lines.push(
    '  allowExternalHttpsEgress:',
    `    api: ${apiNeedsHttpsEgress ? 'true' : 'false'}`,
    '    worker: false',
    `    scanner: ${plan.scanner.enabled ? 'true' : 'false'}`,
    `  enableIpv6Egress: ${k8s.ipv6Egress ? 'true' : 'false'}`
  );
  if (egressCidrs.length > 0) {
    lines.push('  externalHttpsEgressCidrs:');
    for (const cidr of egressCidrs) {
      lines.push(`    - ${yamlQuote(cidr)}`);
    }
  } else {
    lines.push('  externalHttpsEgressCidrs: []');
  }

  lines.push('');
  return lines.join('\n');
}

export function renderKubernetesSecretsScript(plan) {
  const k8s = plan.kubernetes;
  const release = k8s.releaseName || DEFAULT_K8S_RELEASE;
  const namespace = k8s.namespace || DEFAULT_K8S_NAMESPACE;
  const dbName = plan.dbName || DEFAULT_DB_NAME;
  const dbMode = k8s.dbMode || 'bundled';
  const cnpgCluster = k8s.cnpgCluster || 'panoptes-pg';
  const cnpgNamespace = k8s.cnpgNamespace || namespace;
  const dbHost = k8s.dbHost || 'db.example.internal';
  const valuesFile = basename(k8s.valuesPath || 'panoptes-values.yaml');

  const lines = [
    '#!/bin/sh',
    '# Generated by Panoptes setup wizard (--mode kubernetes).',
    '# Generates URL-safe hex passwords (never base64) and creates Kubernetes Secrets without storing plaintext in YAML.',
    'set -eu',
    'umask 077',
    '',
    `NAMESPACE="${namespace}"`,
    `RELEASE="${release}"`,
    '',
    'kubectl create namespace "$NAMESPACE" --dry-run=client -o yaml | kubectl apply -f -',
    '',
    '# 1. Create 32-byte AES-256-GCM host vault key Secret (mode 0440 mount in pods).',
    'VAULT_KEY="$(openssl rand -hex 32)"',
    'kubectl -n "$NAMESPACE" create secret generic "${RELEASE}-vault-key" \\',
    '  --from-literal=encryption.key="$VAULT_KEY" \\',
    '  --dry-run=client -o yaml | kubectl apply -f -',
    'unset VAULT_KEY',
    '',
  ];

  if (dbMode === 'bundled') {
    lines.push(
      '# 2. Create bundled PostgreSQL 17 credentials Secret (URL-safe hex passwords).',
      'PG_PW="$(openssl rand -hex 24)"',
      'APP_PW="$(openssl rand -hex 24)"',
      'kubectl -n "$NAMESPACE" create secret generic "${RELEASE}-postgresql" \\',
      '  --from-literal=POSTGRES_PASSWORD="$PG_PW" \\',
      '  --from-literal=PANOPTES_APP_DB_PASSWORD="$APP_PW" \\',
      '  --dry-run=client -o yaml | kubectl apply -f -',
      'unset PG_PW APP_PW',
      ''
    );
  } else if (dbMode === 'cnpg') {
    const cnpgDns = `${cnpgCluster}-rw.${cnpgNamespace}.svc.cluster.local:5432`;
    lines.push(
      `# 2. Build external CloudNativePG database Secret using cluster-internal Service DNS (${cnpgDns}).`,
      `# Always use <cluster>-superuser for DATABASE_URL (CREATEROLE required) and internal DNS (avoid LoadBalancer hairpin NAT).`,
      `SUPER_PW="$(kubectl -n ${cnpgNamespace} get secret ${cnpgCluster}-superuser -o jsonpath='{.data.password}' | base64 -d)"`,
      'APP_PW="$(openssl rand -hex 24)"',
      'kubectl -n "$NAMESPACE" create secret generic "${RELEASE}-db" \\',
      `  --from-literal=DATABASE_URL="postgresql://postgres:\${SUPER_PW}@${cnpgDns}/${dbName}?sslmode=no-verify" \\`,
      '  --from-literal=PANOPTES_APP_DB_PASSWORD="$APP_PW" \\',
      `  --from-literal=PANOPTES_APP_DATABASE_URL="postgresql://panoptes_app:\${APP_PW}@${cnpgDns}/${dbName}?sslmode=no-verify" \\`,
      '  --dry-run=client -o yaml | kubectl apply -f -',
      'unset SUPER_PW APP_PW',
      ''
    );
  } else {
    lines.push(
      `# 2. Create external managed PostgreSQL Secret (${dbHost}:5432).`,
      '# Supply OWNER_PW in your shell or replace the prompt below before running.',
      'if [ -z "${OWNER_PW:-}" ]; then',
      '  printf "External PostgreSQL superuser/owner password: " >/dev/tty',
      '  stty -echo </dev/tty 2>/dev/null || true',
      '  IFS= read -r OWNER_PW </dev/tty',
      '  stty echo </dev/tty 2>/dev/null || true',
      '  printf "\\n" >/dev/tty',
      'fi',
      'APP_PW="$(openssl rand -hex 24)"',
      'kubectl -n "$NAMESPACE" create secret generic "${RELEASE}-db" \\',
      `  --from-literal=DATABASE_URL="postgresql://postgres:\${OWNER_PW}@${dbHost}:5432/${dbName}?sslmode=require" \\`,
      '  --from-literal=PANOPTES_APP_DB_PASSWORD="$APP_PW" \\',
      `  --from-literal=PANOPTES_APP_DATABASE_URL="postgresql://panoptes_app:\${APP_PW}@${dbHost}:5432/${dbName}?sslmode=require" \\`,
      '  --dry-run=client -o yaml | kubectl apply -f -',
      'unset OWNER_PW APP_PW',
      ''
    );
  }

  if (plan.access.mode === 'oidc') {
    lines.push(
      '# 3. Create OIDC client secret Kubernetes Secret (never placed in panoptes-values.yaml).',
      'if [ -z "${OIDC_CLIENT_SECRET:-}" ]; then',
      '  printf "OIDC client secret: " >/dev/tty',
      '  stty -echo </dev/tty 2>/dev/null || true',
      '  IFS= read -r OIDC_CLIENT_SECRET </dev/tty',
      '  stty echo </dev/tty 2>/dev/null || true',
      '  printf "\\n" >/dev/tty',
      'fi',
      'kubectl -n "$NAMESPACE" create secret generic "${RELEASE}-oidc" \\',
      '  --from-literal=oidc-client-secret="$OIDC_CLIENT_SECRET" \\',
      '  --dry-run=client -o yaml | kubectl apply -f -',
      'unset OIDC_CLIENT_SECRET',
      ''
    );
  } else if (isTrustedProxyAccess(plan.access)) {
    lines.push(
      '# 3. Create shared trusted-proxy header verification Secret.',
      'PROXY_SECRET="$(openssl rand -hex 24)"',
      'kubectl -n "$NAMESPACE" create secret generic "${RELEASE}-trusted-proxy" \\',
      '  --from-literal=trusted-proxy-secret="$PROXY_SECRET" \\',
      '  --dry-run=client -o yaml | kubectl apply -f -',
      'unset PROXY_SECRET',
      ''
    );
  }

  lines.push(
    '# Deploy Panoptes with Helm:',
    `#   helm upgrade --install ${release} ${CHART_OCI_REF} --namespace ${namespace} --values ${valuesFile} --wait`,
    '#',
    '# Bootstrap initial administrator safely via --password-stdin (never CLI argv):',
    `#   printf '%s\\n' 'REPLACE_WITH_STRONG_PASSWORD' | kubectl -n ${namespace} exec -i deploy/${release}-api -- node /opt/desk/api/bin/admin-create.js --email owner@example.com --name "Desk owner" --password-stdin`,
    ''
  );
  return lines.join('\n');
}

export function runDailyBackup({ installDir, retainDays = DEFAULT_BACKUP_RETAIN_DAYS }, deps = {}) {
  const exec = deps.exec ?? defaultExecSync;
  const now = deps.now ?? (() => new Date());
  const backupScript = deps.backupScript ?? join(installDir, 'scripts', 'backup.mjs');
  const backupDir = join(installDir, 'backups', 'daily');
  mkdirSync(backupDir, { recursive: true, mode: 0o700 });

  const stamp = now()
    .toISOString()
    .replaceAll(':', '-')
    .replace(/\.[0-9]+Z$/, 'Z');
  const archivePath = join(backupDir, `panoptes-daily-${stamp}.desk.gz`);
  const result = exec(process.execPath, [backupScript, archivePath], {
    cwd: installDir,
    timeoutMs: 300_000,
  });
  if (result.status !== 0) {
    throw new WizardError(
      'backup_failed',
      `Daily backup failed: ${(result.stderr || result.stdout || 'unknown error').trim()}`
    );
  }

  const cutoffMs = now().getTime() - retainDays * 24 * 60 * 60 * 1000;
  const entries = readdirSync(backupDir)
    .filter((name) => name.startsWith('panoptes-daily-') && name.endsWith('.desk.gz'))
    .map((name) => {
      const fullPath = join(backupDir, name);
      const info = statSync(fullPath);
      return { name, fullPath, mtimeMs: info.mtimeMs };
    })
    .sort((a, b) => b.mtimeMs - a.mtimeMs);

  const pruned = [];
  // Always keep at least the single newest archive.
  for (let idx = 1; idx < entries.length; idx += 1) {
    const entry = entries[idx];
    if (entry && entry.mtimeMs < cutoffMs) {
      unlinkSync(entry.fullPath);
      pruned.push(entry.fullPath);
    }
  }
  return { archivePath, pruned };
}

async function promptProviderMenu(prompter, output, fmt, mode, scannerEnabled) {
  const workerEnv = {};
  const secretWrites = [];
  const configured = [];
  let hostedDriftHosts = [];
  let githubTokenFile = false;
  let awsCredsFile = false;
  let gcpSaFile = false;
  let azureCredsFile = false;
  let googleWorkspaceSaFile = false;

  const askOptionalSaOrToken = async (label, secretFileName, containerPath) => {
    output.write(
      `  [1] Service Account JSON file path (copied to secrets/${secretFileName}, 0400)\n`
    );
    output.write('  [2] OAuth / access token (masked input -> worker.env, 0600)\n');
    const authChoice = await prompter.ask(`  ${label} authentication [1-2]`, '1');
    if (authChoice === '1') {
      const srcPath = await prompter.ask(`  Path to ${label} Service Account JSON file`);
      if (!srcPath) return null;
      const resolvedSrc = resolve(srcPath);
      if (!existsSync(resolvedSrc)) {
        output.write(`  ${fmt.pill('warn', 'warn')} File not found: ${resolvedSrc}. Skipped.\n`);
        return null;
      }
      secretWrites.push({
        type: 'copy',
        source: resolvedSrc,
        destRel: join('secrets', secretFileName),
      });
      return {
        type: 'file',
        envValue: mode === 'bare-metal' ? null : containerPath,
        destRel: join('secrets', secretFileName),
      };
    }
    const token = await prompter.askSecret(`  ${label} read-only token`);
    if (!token || !TOKEN_RE.test(token)) {
      output.write(`  ${fmt.pill('warn', 'warn')} Token empty or invalid. Skipped.\n`);
      return null;
    }
    return { type: 'token', value: token };
  };

  for (;;) {
    output.write(
      '\n  Optional read-only providers and alert sinks (all stay off unless configured):\n'
    );
    output.write('    [1] AWS (IAM, CloudTrail, S3, EC2, Security Hub)\n');
    output.write('    [2] GCP (Cloud Audit, IAM, GCS, Compute)\n');
    output.write('    [3] Azure / Entra ID (Tenant, Subscription, Directory Audit)\n');
    output.write('    [4] Cloudflare (Account Audit Logs)\n');
    output.write('    [5] GitHub (Deployments, Repositories & Scanner Token)\n');
    output.write('    [6] Netlify (Site Deploys & Optional Hosted Drift Hosts)\n');
    output.write(
      '    [7] More SaaS & Identity (Supabase, Vercel, GitLab, Okta, Auth0, Google Workspace, Stripe, Sentry, Datadog)\n'
    );
    output.write('    [8] Alert Sinks (Discord webhook / encrypted UI sinks at /providers)\n');
    output.write('    [0] Done / skip\n');
    if (configured.length > 0) {
      output.write(`  Configured so far: ${configured.join(', ')}\n`);
    }

    const choice = (await prompter.ask('  Select provider to configure', '0')).trim();
    if (choice === '0' || choice.toLowerCase() === 'done' || choice.toLowerCase() === 'skip') {
      break;
    }

    if (choice === '1') {
      output.write('  AWS read-only collector (leave blank to cancel):\n');
      const accountId = await prompter.ask('    12-digit AWS account ID (e.g. 123456789012)');
      if (!accountId) continue;
      const region = await prompter.ask('    AWS region', 'us-east-1');
      const accountEntry = AWS_ACCOUNT_REGION_RE.test(accountId)
        ? accountId
        : `${accountId}:${region}`;
      if (
        !AWS_ACCOUNT_REGION_RE.test(accountEntry) &&
        !(AWS_ACCOUNT_ID_RE.test(accountId) && AWS_REGION_RE.test(region))
      ) {
        output.write(
          `  ${fmt.pill('warn', 'warn')} Enter a 12-digit account ID and valid region (e.g. 123456789012 and us-east-1).\n`
        );
        continue;
      }
      const accessKeyId = await prompter.ask('    Read-only IAM Access Key ID');
      if (!AWS_ACCESS_KEY_RE.test(accessKeyId)) {
        output.write(
          `  ${fmt.pill('warn', 'warn')} Access Key ID must be 16-128 uppercase letters or digits.\n`
        );
        continue;
      }
      const secretAccessKey = await prompter.askSecret('    Read-only IAM Secret Access Key');
      if (!secretAccessKey || !TOKEN_RE.test(secretAccessKey)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Secret Access Key is required.\n`);
        continue;
      }
      const s3Buckets = await prompter.ask('    Optional S3 bucket names (comma-separated)', '');
      workerEnv.PANOPTES_PROVIDER_AWS_ACCOUNTS = accountEntry;
      workerEnv.PANOPTES_PROVIDER_AWS_ACCESS_KEY_ID = accessKeyId;
      workerEnv.PANOPTES_PROVIDER_AWS_SECRET_ACCESS_KEY = secretAccessKey;
      if (s3Buckets) workerEnv.PANOPTES_PROVIDER_AWS_S3_BUCKETS = s3Buckets;
      if (scannerEnabled) {
        secretWrites.push({
          type: 'content',
          destRel: join('secrets', 'aws-creds.json'),
          content: JSON.stringify({ accessKeyId, secretAccessKey }, null, 2) + '\n',
        });
        awsCredsFile = true;
      }
      configured.push(`aws (${accountEntry})`);
      output.write(
        `  ${fmt.pill('pass', 'pass')} AWS configured (${maskSecretValue(accessKeyId)}).\n`
      );
    } else if (choice === '2') {
      output.write('  GCP read-only collector (leave blank to cancel):\n');
      const projectId = (
        await prompter.ask('    GCP project ID (e.g. acme-prod-123)')
      ).toLowerCase();
      if (!projectId) continue;
      if (!GCP_PROJECT_RE.test(projectId)) {
        output.write(
          `  ${fmt.pill('warn', 'warn')} Project ID must be 6-30 lowercase letters, digits, or dashes.\n`
        );
        continue;
      }
      const auth = await askOptionalSaOrToken('GCP', 'gcp-sa.json', '/run/secrets/gcp_sa');
      if (!auth) continue;
      workerEnv.PANOPTES_PROVIDER_GCP_PROJECTS = projectId;
      if (auth.type === 'file') {
        workerEnv.PANOPTES_PROVIDER_GCP_SA_FILE = auth.envValue ?? '__BARE_METAL_GCP_SA__';
        gcpSaFile = true;
      } else {
        workerEnv.PANOPTES_PROVIDER_GCP_TOKEN = auth.value;
      }
      configured.push(`gcp (${projectId})`);
      output.write(`  ${fmt.pill('pass', 'pass')} GCP configured (${projectId}).\n`);
    } else if (choice === '3') {
      output.write('  Azure / Entra ID read-only collector (leave blank to cancel):\n');
      const tenantId = (await prompter.ask('    Entra tenant ID (UUID)')).toLowerCase();
      if (!tenantId) continue;
      if (!UUID_RE.test(tenantId)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Tenant ID must be a valid UUID.\n`);
        continue;
      }
      const subId = (await prompter.ask('    Optional subscription ID (UUID)', '')).toLowerCase();
      if (subId && !UUID_RE.test(subId)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Subscription ID must be a valid UUID.\n`);
        continue;
      }
      const clientId = (await prompter.ask('    App registration Client ID (UUID)')).toLowerCase();
      if (!UUID_RE.test(clientId)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Client ID must be a valid UUID.\n`);
        continue;
      }
      const clientSecret = await prompter.askSecret('    Client Secret');
      if (!clientSecret || !TOKEN_RE.test(clientSecret)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Client Secret is required.\n`);
        continue;
      }
      const tenantEntry = subId ? `${tenantId}:${subId}` : tenantId;
      workerEnv.PANOPTES_PROVIDER_AZURE_TENANTS = tenantEntry;
      workerEnv.PANOPTES_PROVIDER_AZURE_CLIENT_ID = clientId;
      workerEnv.PANOPTES_PROVIDER_AZURE_CLIENT_SECRET = clientSecret;
      if (scannerEnabled) {
        secretWrites.push({
          type: 'content',
          destRel: join('secrets', 'azure-creds.json'),
          content:
            JSON.stringify(
              {
                tenantId,
                ...(subId ? { subscriptionId: subId } : {}),
                clientId,
                clientSecret,
              },
              null,
              2
            ) + '\n',
        });
        azureCredsFile = true;
      }
      configured.push('azure');
      output.write(`  ${fmt.pill('pass', 'pass')} Azure / Entra ID configured.\n`);
    } else if (choice === '4') {
      output.write('  Cloudflare read-only audit collector (leave blank to cancel):\n');
      const accountId = (
        await prompter.ask('    Cloudflare Account ID (32 hex chars)')
      ).toLowerCase();
      if (!accountId) continue;
      if (!CLOUDFLARE_ACCOUNT_RE.test(accountId)) {
        output.write(
          `  ${fmt.pill('warn', 'warn')} Account ID must be 32 hexadecimal characters.\n`
        );
        continue;
      }
      const token = await prompter.askSecret('    Cloudflare read-only API token');
      if (!token || !TOKEN_RE.test(token)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Token is required.\n`);
        continue;
      }
      workerEnv.PANOPTES_PROVIDER_CLOUDFLARE_ACCOUNT = accountId;
      workerEnv.PANOPTES_PROVIDER_CLOUDFLARE_TOKEN = token;
      configured.push('cloudflare');
      output.write(`  ${fmt.pill('pass', 'pass')} Cloudflare configured.\n`);
    } else if (choice === '5') {
      output.write('  GitHub read-only collector and scanner token (leave blank to cancel):\n');
      const repos = await prompter.ask(
        '    Repositories (comma-separated owner/repo, optional for scanner-only token)',
        ''
      );
      if (repos) {
        const repoList = repos.split(',').map((r) => r.trim());
        if (repoList.some((r) => !GITHUB_REPO_RE.test(r))) {
          output.write(
            `  ${fmt.pill('warn', 'warn')} Use owner/repo format (e.g. demo/api-service).\n`
          );
          continue;
        }
      }
      const token = await prompter.askSecret('    Read-only GitHub token');
      if (!token || !TOKEN_RE.test(token)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Token is required.\n`);
        continue;
      }
      secretWrites.push({
        type: 'content',
        destRel: join('secrets', 'scanner-github-token.private'),
        content: `${token}\n`,
      });
      githubTokenFile = true;
      if (repos) {
        workerEnv.PANOPTES_PROVIDER_GITHUB_REPOS = repos;
        workerEnv.PANOPTES_PROVIDER_GITHUB_TOKEN = token;
      }
      configured.push('github');
      output.write(
        `  ${fmt.pill('pass', 'pass')} GitHub token staged (${maskSecretValue(token)} -> secrets/scanner-github-token.private, 0400).\n`
      );
    } else if (choice === '6') {
      output.write(
        '  Netlify read-only collector and optional hosted drift check (leave blank to cancel):\n'
      );
      const sitesRaw = (
        await prompter.ask('    Netlify site UUIDs (comma-separated, optional Label=uuid)')
      ).trim();
      if (!sitesRaw) continue;
      const siteEntries = sitesRaw.split(',').map((s) => s.trim());
      const validSites = siteEntries.every((entry) => {
        const parts = entry.split('=');
        const id = (parts.length === 2 ? parts[1] : parts[0])?.toLowerCase() ?? '';
        return parts.length <= 2 && UUID_RE.test(id);
      });
      if (!validSites) {
        output.write(
          `  ${fmt.pill('warn', 'warn')} Enter valid Netlify site UUIDs (e.g. 11111111-2222-4333-8444-555555555555).\n`
        );
        continue;
      }
      const token = await prompter.askSecret('    Netlify Personal Access Token (read-only)');
      if (!token || !TOKEN_RE.test(token)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Token is required.\n`);
        continue;
      }
      workerEnv.PANOPTES_PROVIDER_NETLIFY_SITES = sitesRaw;
      workerEnv.PANOPTES_PROVIDER_NETLIFY_TOKEN = token;
      if (scannerEnabled) {
        const driftRaw = (
          await prompter.ask(
            '    Optional Netlify hosted drift hostnames (comma-separated, e.g. app.example.com)',
            ''
          )
        ).trim();
        if (driftRaw) {
          try {
            hostedDriftHosts = validateNucleiHosts(driftRaw);
          } catch (err) {
            output.write(
              `  ${fmt.pill('warn', 'warn')} ${err instanceof Error ? err.message : 'Invalid host list.'} Hosted drift skipped.\n`
            );
          }
        }
      }
      configured.push('netlify');
      output.write(`  ${fmt.pill('pass', 'pass')} Netlify configured.\n`);
    } else if (choice === '7') {
      output.write('  Additional SaaS & Identity providers:\n');
      output.write('    [1] Supabase    [2] Vercel   [3] GitLab   [4] Okta    [5] Auth0\n');
      output.write('    [6] Google Workspace  [7] Stripe  [8] Sentry  [9] Datadog\n');
      output.write('    [0] Back\n');
      const sub = (await prompter.ask('    Choose provider', '0')).trim();
      if (sub === '1') {
        const refs = (
          await prompter.ask('    Supabase project refs (comma-separated, 20 chars)')
        ).toLowerCase();
        if (!refs || refs.split(',').some((r) => !SUPABASE_REF_RE.test(r.trim()))) {
          output.write(`  ${fmt.pill('warn', 'warn')} Enter 20-character lowercase refs.\n`);
          continue;
        }
        const token = await prompter.askSecret('    Supabase Management API token');
        if (!token || !TOKEN_RE.test(token)) continue;
        workerEnv.PANOPTES_PROVIDER_SUPABASE_REFS = refs;
        workerEnv.PANOPTES_PROVIDER_SUPABASE_TOKEN = token;
        configured.push('supabase');
      } else if (sub === '2') {
        const projects = await prompter.ask('    Vercel project IDs/names (comma-separated)');
        if (!projects || projects.split(',').some((p) => !VERCEL_PROJECT_RE.test(p.trim()))) {
          output.write(`  ${fmt.pill('warn', 'warn')} Enter valid Vercel project names.\n`);
          continue;
        }
        const token = await prompter.askSecret('    Vercel read-only token');
        if (!token || !TOKEN_RE.test(token)) continue;
        const teamId = await prompter.ask('    Optional Vercel Team ID', '');
        workerEnv.PANOPTES_PROVIDER_VERCEL_PROJECTS = projects;
        workerEnv.PANOPTES_PROVIDER_VERCEL_TOKEN = token;
        if (teamId) workerEnv.PANOPTES_PROVIDER_VERCEL_TEAM_ID = teamId;
        configured.push('vercel');
      } else if (sub === '3') {
        const projects = await prompter.ask('    GitLab projects (comma-separated group/project)');
        if (!projects || projects.split(',').some((p) => !GITLAB_PROJECT_RE.test(p.trim()))) {
          output.write(`  ${fmt.pill('warn', 'warn')} Use group/project format.\n`);
          continue;
        }
        const token = await prompter.askSecret('    GitLab read-only token');
        if (!token || !TOKEN_RE.test(token)) continue;
        const origin = await prompter.ask('    GitLab HTTPS origin', 'https://gitlab.com');
        workerEnv.PANOPTES_PROVIDER_GITLAB_PROJECTS = projects;
        workerEnv.PANOPTES_PROVIDER_GITLAB_TOKEN = token;
        if (origin && origin !== 'https://gitlab.com') {
          workerEnv.PANOPTES_PROVIDER_GITLAB_ORIGIN = validateHttpsOrigin(
            origin,
            'PANOPTES_PROVIDER_GITLAB_ORIGIN'
          );
        }
        configured.push('gitlab');
      } else if (sub === '4') {
        const org = (await prompter.ask('    Okta domain (e.g. acme.okta.com)')).toLowerCase();
        if (!OKTA_ORG_RE.test(org)) {
          output.write(
            `  ${fmt.pill('warn', 'warn')} Enter a *.okta.com, *.oktapreview.com, or *.okta-emea.com domain.\n`
          );
          continue;
        }
        const token = await prompter.askSecret('    Okta read-only API token');
        if (!token || !TOKEN_RE.test(token)) continue;
        workerEnv.PANOPTES_PROVIDER_OKTA_ORG = org;
        workerEnv.PANOPTES_PROVIDER_OKTA_TOKEN = token;
        configured.push('okta');
      } else if (sub === '5') {
        const domain = (
          await prompter.ask('    Auth0 tenant domain (e.g. acme.us.auth0.com)')
        ).toLowerCase();
        if (!AUTH0_DOMAIN_RE.test(domain)) {
          output.write(`  ${fmt.pill('warn', 'warn')} Enter a valid *.auth0.com domain.\n`);
          continue;
        }
        const token = await prompter.askSecret('    Auth0 read-only Management API token');
        if (!token || !TOKEN_RE.test(token)) continue;
        workerEnv.PANOPTES_PROVIDER_AUTH0_DOMAIN = domain;
        workerEnv.PANOPTES_PROVIDER_AUTH0_TOKEN = token;
        configured.push('auth0');
      } else if (sub === '6') {
        const customer = await prompter.ask('    Google Workspace customer ID', 'my_customer');
        if (!GWORKSPACE_CUSTOMER_RE.test(customer)) {
          output.write(
            `  ${fmt.pill('warn', 'warn')} Use my_customer or a C-prefixed customer ID.\n`
          );
          continue;
        }
        const auth = await askOptionalSaOrToken(
          'Google Workspace',
          'google-workspace-sa.json',
          '/run/secrets/google_workspace_sa'
        );
        if (!auth) continue;
        const subject = await prompter.ask('    Optional delegated admin email', '');
        workerEnv.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_CUSTOMER = customer;
        if (auth.type === 'file') {
          workerEnv.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_SA_FILE =
            auth.envValue ?? '__BARE_METAL_GWS_SA__';
          googleWorkspaceSaFile = true;
        } else {
          workerEnv.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_TOKEN = auth.value;
        }
        if (subject && EMAIL_RE.test(subject)) {
          workerEnv.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_SUBJECT = subject;
        }
        configured.push('google_workspace');
      } else if (sub === '7') {
        const key = await prompter.askSecret(
          '    Stripe restricted Events key (rk_live_... or rk_test_...)'
        );
        if (!STRIPE_KEY_RE.test(key)) {
          output.write(
            `  ${fmt.pill('warn', 'warn')} Stripe key must start with rk_live_ or rk_test_.\n`
          );
          continue;
        }
        const scope = await prompter.ask('    Optional Stripe scope label', '');
        workerEnv.PANOPTES_PROVIDER_STRIPE_KEY = key;
        if (scope) workerEnv.PANOPTES_PROVIDER_STRIPE_SCOPE = scope;
        configured.push('stripe');
      } else if (sub === '8') {
        const org = await prompter.ask('    Sentry org slug (or org/project)');
        if (!SENTRY_ORG_RE.test(org)) {
          output.write(`  ${fmt.pill('warn', 'warn')} Enter a valid Sentry org slug.\n`);
          continue;
        }
        const token = await prompter.askSecret('    Sentry read-only token');
        if (!token || !TOKEN_RE.test(token)) continue;
        workerEnv.PANOPTES_PROVIDER_SENTRY_ORG = org;
        workerEnv.PANOPTES_PROVIDER_SENTRY_TOKEN = token;
        configured.push('sentry');
      } else if (sub === '9') {
        const site = (await prompter.ask('    Datadog site', 'datadoghq.com')).toLowerCase();
        if (!DATADOG_SITE_RE.test(site)) {
          output.write(
            `  ${fmt.pill('warn', 'warn')} Choose a supported Datadog site (e.g. datadoghq.com, datadoghq.eu).\n`
          );
          continue;
        }
        const apiKey = await prompter.askSecret('    Datadog API key');
        const appKey = await prompter.askSecret('    Datadog Application key (read-only)');
        if (!apiKey || !appKey || !TOKEN_RE.test(apiKey) || !TOKEN_RE.test(appKey)) continue;
        workerEnv.PANOPTES_PROVIDER_DATADOG_SITE = site;
        workerEnv.PANOPTES_PROVIDER_DATADOG_API_KEY = apiKey;
        workerEnv.PANOPTES_PROVIDER_DATADOG_APP_KEY = appKey;
        configured.push('datadog');
      }
    } else if (choice === '8') {
      output.write(
        '  Alert sinks: Slack, PagerDuty, Linear, Jira, and HMAC-SHA256 webhooks can be added\n' +
          '  encrypted-at-rest (AES-256-GCM) in the web console under /providers right after sign-in.\n'
      );
      const addDiscord = await prompter.confirm(
        '  Configure an optional Discord webhook URL now?',
        false
      );
      if (addDiscord) {
        const webhook = await prompter.askSecret(
          '    Discord webhook URL (https://discord.com/api/webhooks/...)'
        );
        if (!/^https:\/\/discord\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_-]+$/.test(webhook)) {
          output.write(
            `  ${fmt.pill('warn', 'warn')} Webhook must start with https://discord.com/api/webhooks/.\n`
          );
          continue;
        }
        workerEnv.PANOPTES_DISCORD_WEBHOOK_URL = webhook;
        configured.push('discord-webhook');
        output.write(
          `  ${fmt.pill('pass', 'pass')} Discord webhook staged in worker.env (0600).\n`
        );
      }
    }
  }

  return {
    workerEnv,
    secretWrites,
    configured,
    hostedDriftHosts,
    hasWorkerEnv: Object.keys(workerEnv).length > 0,
    githubTokenFile,
    awsCredsFile,
    gcpSaFile,
    azureCredsFile,
    googleWorkspaceSaFile,
  };
}

async function waitForHealth(healthUrl, timeoutSec, deps = {}) {
  const fetchFn = deps.fetch ?? fetch;
  const sleepFn = deps.sleep ?? delay;
  const nowMs = deps.nowMs ?? (() => Date.now());
  const deadline = nowMs() + timeoutSec * 1000;
  let lastReason = 'Health endpoint did not respond before timeout.';

  while (nowMs() <= deadline) {
    try {
      const response = await fetchFn(healthUrl, {
        signal: globalThis.AbortSignal.timeout(4000),
      });
      if (response.ok) {
        const body = await response.json();
        if (
          body &&
          body.ok === true &&
          Array.isArray(body.migrations) &&
          body.migrations.length > 0
        ) {
          return { ok: true, migrations: body.migrations.length };
        }
        lastReason = 'Health endpoint returned ok !== true or empty migrations.';
      } else {
        lastReason = `GET ${healthUrl} returned HTTP ${response.status}.`;
      }
    } catch (error) {
      lastReason = error instanceof Error ? error.message : String(error);
    }
    if (nowMs() >= deadline) break;
    await sleepFn(2000);
  }
  return { ok: false, reason: lastReason };
}

function describeAiSetup(result) {
  if (result.aiProvider === 'none') {
    return 'Deterministic-only (configure later in Settings -> Models & budget)';
  }
  const caps = `caps $${result.dailyCapUsd}/day, $${result.monthlyCapUsd}/mo`;
  if (result.aiProvider !== 'litellm') {
    return `${result.aiProvider} (key file 0400; ${caps}, ZDR=${result.zdr ? 'on' : 'off'})`;
  }
  const address = result.litellmUrl || 'no address yet, set PANOPTES_LITELLM_BASE_URL in .env';
  const key = result.hasAiKeyFile
    ? 'key file 0400'
    : 'no key file, save a key in Settings -> Models & budget or set up an OIDC broker';
  return `litellm (${address}; ${key}; ${caps}; ZDR not attested, calls stay blocked until an administrator attests it in Settings -> Models & budget)`;
}

/** Turns a path inside the wizard's own container into the path the operator sees on the host. */
function pathOnHost(path, { installDir, hostDir }) {
  const inside = relative(installDir, path);
  if (!hostDir || inside.startsWith('..') || isAbsolute(inside)) return path;
  return join(hostDir, inside);
}

export function renderSummaryCard(result, fmt) {
  const displayDir = result.hostDir || result.installDir;
  const onHost = (path) => pathOnHost(path, result);
  if (result.mode === 'kubernetes' && result.kubernetes) {
    const k8s = result.kubernetes;
    const lines = [
      '',
      fmt.bold('======================================================================'),
      fmt.bold('  Panoptes Kubernetes Helm Configuration Summary'),
      fmt.bold('======================================================================'),
      `  Mode:             kubernetes (Helm chart ${CHART_OCI_REF})`,
      `  Namespace:        ${k8s.namespace}`,
      `  Helm release:     ${k8s.releaseName}`,
      `  Database mode:    ${k8s.dbMode}${k8s.dbMode === 'cnpg' ? ` (${k8s.cnpgCluster}-rw.${k8s.cnpgNamespace}.svc.cluster.local:5432)` : ''}`,
      `  Public URL:       ${result.publicUrl}`,
      `  Access mode:      ${result.accessMode}${result.oidcPreset ? ` (preset: ${result.oidcPreset})` : ''}`,
      `  Ingress TLS:      ${k8s.externalTls ? 'External reverse-proxy termination (ingress.tls: [])' : 'Cluster-managed TLS Secret'}`,
      `  HTTPS egress pin: ${k8s.egressCidrs.length > 0 ? k8s.egressCidrs.join(', ') : 'chart default (public-only when enabled)'}`,
      `  Values YAML:      ${result.kubernetesValuesPath} (mode 0600, zero plaintext secrets)`,
      `  Secrets script:   ${result.kubernetesSecretsScriptPath} (mode 0700)`,
    ];
    if (result.oidcCallbackUrl) {
      lines.push(`  OIDC Callback:    ${result.oidcCallbackUrl}`);
    }
    if (Array.isArray(result.oidcNotes) && result.oidcNotes.length > 0) {
      lines.push('', fmt.bold('  OIDC provider setup notes:'));
      for (const note of result.oidcNotes) {
        lines.push(`  - ${note}`);
      }
    }
    lines.push(
      '',
      fmt.bold('  Next steps:'),
      `  1. Create Kubernetes Secrets (never put plaintext secrets in YAML):`,
      `     sh ${result.kubernetesSecretsScriptPath}`,
      `  2. Deploy or upgrade with Helm:`,
      `     helm upgrade --install ${k8s.releaseName} ${CHART_OCI_REF} --namespace ${k8s.namespace} --values ${result.kubernetesValuesPath} --wait`,
      `  3. Bootstrap the first local admin safely via --password-stdin (never CLI argv):`,
      ...String(result.adminBootstrapCommand || '')
        .split('\n')
        .map((line) => `     ${line}`),
      fmt.bold('======================================================================'),
      ''
    );
    return lines.join('\n');
  }

  const lines = [
    '',
    fmt.bold('======================================================================'),
    fmt.bold('  Panoptes Post-Install Doctor Summary'),
    fmt.bold('======================================================================'),
    `  Mode:             ${result.mode}${result.demo ? ' (Interactive Demo Sandbox)' : ''}`,
    `  Install dir:      ${displayDir}`,
    `  Image channel:    ${result.channel}`,
    `  Console URL:      ${result.publicUrl}`,
    `  MCP endpoint:     ${result.mcpUrl}`,
    `  Access mode:      ${result.accessMode}${result.accessKept ? ' (kept from .env)' : ''}`,
    `  Scanner suite:    ${result.scannerEnabled ? `${fmt.pill('pass', 'enabled')} (${result.files['scanner.env'] === 'preserved' ? 'settings kept from scanner.env' : `10 engines; passive Nuclei: ${result.nucleiPassive ? 'on' : 'off'}`})` : `${fmt.pill('not_run', 'off')} (Standard Desk)`}`,
    `  AI model setup:   ${describeAiSetup(result)}`,
    `  Vault master key: ${fmt.pill('pass', '0400')} ${join(displayDir, 'secrets', 'model-key-encryption.private')} (never in .env)`,
  ];

  if (result.providersConfigured.length > 0) {
    lines.push(`  Providers:        ${result.providersConfigured.join(', ')} (worker.env 0600)`);
  } else {
    lines.push('  Providers:        None configured (add anytime in worker.env or /providers)');
  }

  lines.push(
    `  Compose check:    ${fmt.pill(result.doctor.composeConfig, result.doctor.composeConfig)}${result.doctor.composeConfigDetail ? ` (${result.doctor.composeConfigDetail})` : ''}`,
    `  Health (/healthz):${' '}${fmt.pill(result.doctor.health, result.doctor.health)}${result.doctor.healthDetail ? ` (${result.doctor.healthDetail})` : ''}`,
    `  Auto-updates:     ${result.autoupdate === 'manual' ? `${fmt.pill('not_run', 'manual')}` : `${fmt.pill(result.doctor.autoupdate, result.autoupdate)} (${result.autoupdateUnits.map(onHost).join(', ') || 'configured'})`}`,
    `  Daily backups:    ${result.dailyBackup ? `${fmt.pill(result.doctor.dailyBackup, 'daily 14d')} (${result.backupUnits.map(onHost).join(', ') || 'configured'})` : fmt.pill('not_run', 'off')}`
  );

  if (result.mcpQuickstartPath) {
    lines.push(`  MCP quickstart:   ${onHost(result.mcpQuickstartPath)} (redacted placeholder)`);
  }

  lines.push('', fmt.bold('  Next steps:'));
  if (result.mode === 'bare-metal') {
    lines.push(
      `  1. Create the PostgreSQL 17 database "${result.dbName}" and install dependencies:`,
      `     cd ${displayDir} && pnpm install --frozen-lockfile && pnpm build`,
      `  2. Run database migrations (initializes panoptes_app and panoptes_scanner roles):`,
      `     node --env-file=.env apps/api/dist/bin/migrate-main.js`,
      `  3. Start services using generated templates in ${join(displayDir, 'services')}:`,
      '     Review panoptes-api / panoptes-worker unit files and start them.',
      '  4. Bootstrap your first administrator account (password piped safely via --password-stdin, or one-time link):',
      ...String(result.adminBootstrapCommand || '')
        .split('\n')
        .map((line) => `     ${line}`),
      '     # Or one-time link valid 15 minutes:',
      '     pnpm admin:create --email owner@example.com --name "Desk owner" --out "$HOME/first.signin"'
    );
  } else {
    if (result.dryRun || result.noLaunch) {
      const profileFlag = result.scannerEnabled ? ' --profile scanner' : '';
      const composePrefix =
        result.composeBinary === 'podman-compose'
          ? 'podman-compose'
          : `${result.composeBinary || 'docker'} compose`;
      lines.push(
        displayDir === result.installDir
          ? `  1. Launch Panoptes when ready (${result.dryRun ? 'dry-run' : '--no-launch'} skipped pull and start):`
          : '  1. install.sh starts Panoptes next. To start it yourself later:',
        `     cd ${displayDir} && ${composePrefix}${profileFlag} up -d --wait`
      );
    }
    const composePrefixForLink =
      result.composeBinary === 'podman-compose'
        ? 'podman-compose'
        : `${result.composeBinary || 'docker'} compose`;
    const isExternalGateway =
      result.accessMode === 'cloudflare-access' ||
      result.accessMode === 'gateway-jwt' ||
      (result.accessMode === 'tailscale' && Boolean(result.trustedProxyPreset)) ||
      (result.accessMode === 'reverse-proxy' && Boolean(result.trustedProxyPreset));
    lines.push(
      `  - Open the console at ${result.publicUrl}`,
      '  - Bootstrap the first administrator inside the API container via --password-stdin (no host DB port or Node/pnpm required; never pass passwords on argv):',
      ...String(result.adminBootstrapCommand || '')
        .split('\n')
        .map((line) => `    ${line}`),
      ...(isExternalGateway
        ? [
            '  - External gateway mode is active: one-time sign-in links are disabled; after creating the admin account above, sign in through your configured gateway.',
          ]
        : [
            `  - Or issue a 15-minute one-time link inside the API container (${composePrefixForLink} exec -T api node /opt/desk/api/bin/admin-create.js --email owner@example.com --name "Desk owner" --out /tmp/first.signin), read it privately and remove /tmp/first.signin. Host pnpm admin:create requires compose.db-loopback.yaml.`,
          ]),
      '  - Run operator diagnostics anytime: sh install.sh --doctor --dir ' + displayDir,
      '  - Mint least-privilege MCP/CLI bearer tokens in the web console under /tokens.'
    );
  }

  if (result.adminBootstrap) {
    lines.push(
      '',
      fmt.bold('  Local admin bootstrap:'),
      `  - ${fmt.pill(result.adminBootstrap.ok ? 'pass' : 'fail', result.adminBootstrap.ok ? 'pass' : 'fail')} ${result.adminBootstrap.email}: ${result.adminBootstrap.detail}`
    );
  }

  if (result.oidcCallbackUrl) {
    lines.push(
      '',
      fmt.bold(`  OIDC SSO (${result.oidcPreset || 'generic'}):`),
      `  - Callback URL: ${result.oidcCallbackUrl}`,
      ...(Array.isArray(result.oidcNotes) ? result.oidcNotes.map((note) => `  - ${note}`) : [])
    );
  }

  if (result.demo) {
    lines.push(
      '',
      fmt.bold('  Interactive Demo Sandbox:'),
      '  - PANOPTES_DEMO_SEED=true is set with zero external credentials.',
      '  - Preview synthetic findings immediately with examples/checkout.issues.json or scripts/demo-seed.mjs when present.'
    );
  }

  if (result.reverseProxySnippet) {
    lines.push('', fmt.bold('  Reverse proxy configuration snippet:'), result.reverseProxySnippet);
  }
  if (result.proxyConfigPath) {
    lines.push(`  Proxy config file: ${onHost(result.proxyConfigPath)} (mode 0600)`);
  }
  if (result.tailscaleScriptPath) {
    lines.push(
      `  Tailscale helper:  ${onHost(result.tailscaleScriptPath)} (run: sh ${onHost(result.tailscaleScriptPath)} up)`
    );
  }
  if (result.trustedProxySecretPath) {
    lines.push(
      `  Proxy secret file: ${fmt.pill('pass', '0400')} ${onHost(result.trustedProxySecretPath)} (never in .env)`
    );
  }
  if (result.accessMode === 'vpn-lan') {
    lines.push(
      '',
      fmt.bold('  Private network / VPN / LAN security notice:'),
      '  - Restrict the Panoptes API bind address and port to your WireGuard/VPN/LAN interface via host firewall.',
      '  - Terminate TLS (e.g. via the optional Caddy/Nginx internal TLS template) before using browser sessions over shared networks.',
      '  - Keep PostgreSQL (127.0.0.1) bound strictly to loopback.'
    );
  }

  if (result.serviceCommands.length > 0) {
    lines.push('', fmt.bold('  Timer / LaunchAgent management:'));
    if (result.timerNote) lines.push(`    ${result.timerNote}`);
    for (const cmd of result.serviceCommands) {
      lines.push(`    ${cmd}`);
    }
  }

  lines.push(
    '',
    fmt.bold('  Backup, restore, and uninstall:'),
    `  - Manual backup:  node ${join(displayDir, 'scripts', 'backup.mjs')}`,
    `  - Restore:        node ${join(displayDir, 'scripts', 'restore.mjs')} <backup.desk.gz> <new_db>`,
    result.mode === 'bare-metal'
      ? `  - Uninstall:      Stop services and remove ${displayDir}`
      : `  - Uninstall:      cd ${displayDir} && ${result.composeBinary === 'podman-compose' ? 'podman-compose' : `${result.composeBinary || 'docker'} compose`} down -v && rm -rf ${displayDir}`,
    fmt.bold('======================================================================'),
    ''
  );
  return lines.join('\n');
}

function normalizeHostPlatform(raw) {
  const value = String(raw ?? '')
    .trim()
    .toLowerCase();
  if (value === 'darwin' || value === 'macos') return 'darwin';
  if (value === 'linux') return 'linux';
  return null;
}

function defaultTrustedProxyIpsForMode(mode) {
  if (mode === 'bare-metal') return '127.0.0.1,::1';
  if (mode === 'podman') return '127.0.0.1,::1,10.88.0.0/16,10.89.0.0/16';
  return '127.0.0.1,::1,172.16.0.0/12';
}

function composeSupportsWait(runtime, exec, cwd) {
  if (runtime.composeBinary === 'docker') return true;
  if (!runtime.composeBinary) return false;
  const probe = exec(runtime.composeBinary, [...runtime.composeArgs, 'up', '--help'], {
    cwd,
    timeoutMs: 10_000,
  });
  return probe.status === 0 && `${probe.stdout ?? ''}\n${probe.stderr ?? ''}`.includes('--wait');
}

export async function runWizard(rawOptions, deps = {}) {
  const options =
    rawOptions && typeof rawOptions === 'object' && 'explicitFlags' in rawOptions
      ? rawOptions
      : parseWizardArgs([], deps.env ?? process.env);

  const input = deps.input ?? process.stdin;
  const output = deps.output ?? process.stdout;
  const env = deps.env ?? process.env;
  const platform =
    deps.platform ?? normalizeHostPlatform(env.PANOPTES_HOST_PLATFORM) ?? process.platform;
  const homeDir = deps.homeDir ?? homedir();
  const exec = deps.exec ?? defaultExecSync;
  const nodePath = deps.nodePath ?? process.execPath;
  const fmt = createFormatter(output, env);

  if (options.help) {
    output.write(usageText() + '\n');
    return { exitCode: 0, help: true };
  }

  if (options.runDailyBackup) {
    const backupOutcome = runDailyBackup(
      { installDir: options.installDir, retainDays: options.retainDays },
      deps
    );
    if (options.json) {
      output.write(JSON.stringify({ ok: true, ...backupOutcome }) + '\n');
    } else {
      output.write(`Daily backup saved to ${backupOutcome.archivePath}\n`);
    }
    return { exitCode: 0, ...backupOutcome };
  }

  const interactive = !options.nonInteractive;
  const prompter = createPrompter(input, output);

  try {
    const detected = detectRuntime({ exec, platform, osReleaseText: deps.osReleaseText });

    if (!options.json) {
      output.write('\n' + fmt.bold('Panoptes Setup Wizard') + '\n');
      output.write(
        fmt.dim(
          'Self-hosted security operations desk. All scanners, providers, and AI start off unless enabled.'
        ) + '\n\n'
      );
      for (const diag of detected.diagnostics) {
        output.write(`  ${fmt.pill(diag.status, diag.status)} ${diag.detail}\n`);
      }
    }

    // --- Step 1: Deployment Profile, Runtime & Location ---
    let demo = options.demo;
    let mode = options.mode || detected.mode;
    let installDir = options.installDir;
    let port = options.port;
    let clientPort = options.clientPort;
    let dbPort = options.dbPort;
    let dbName = options.dbName;
    let projectName = options.projectName;
    let saved = null;
    let publicUrl =
      options.publicUrl ||
      (mode === 'kubernetes' ? 'https://panoptes.example.com' : `http://127.0.0.1:${port}`);

    let k8sNamespace = options.k8sNamespace;
    let k8sRelease = options.k8sRelease;
    let k8sDbMode = options.k8sDbMode;
    let k8sCnpgCluster = options.k8sCnpgCluster;
    let k8sCnpgNamespace = options.k8sCnpgNamespace || k8sNamespace;
    let k8sDbHost = options.k8sDbHost;
    let k8sDbCidrs = [...options.k8sDbCidrs];
    let k8sIngressClass = options.k8sIngressClass;
    let k8sIngressNs = options.k8sIngressNs;
    let k8sExternalTls = options.k8sExternalTls;
    let k8sEgressCidrs = [...options.k8sEgressCidrs];
    let k8sIpv6Egress = options.k8sIpv6Egress;
    let k8sStorageSize = options.k8sStorageSize;

    // Call once the directory and runtime are final. Flags win over .env here, and
    // assertMatchesSaved then stops the run if they contradict it.
    const loadSavedSettings = () => {
      saved = mode === 'kubernetes' ? null : readSavedSettings(installDir);
      if (!saved) return;
      const keep = (option) =>
        options.explicitFlags.has(option)
          ? options[option]
          : (saved.settings[option] ?? options[option]);
      port = keep('port');
      clientPort = keep('clientPort');
      dbPort = keep('dbPort');
      dbName = keep('dbName');
      projectName = keep('projectName');
      publicUrl = keep('publicUrl') || `http://127.0.0.1:${port}`;
      if (!options.json) {
        output.write(
          '  Found an existing .env. Setup keeps its settings and does not rewrite it.\n'
        );
      }
    };

    if (interactive) {
      output.write(fmt.bold('Step 1 of 6: Runtime and Location') + '\n');
      if (!options.explicitFlags.has('demo')) {
        output.write('  [1] Production / Self-Hosted (default)\n');
        output.write(
          '  [2] Interactive Demo Sandbox (synthetic data, skips API keys and providers)\n'
        );
        const profileChoice = await prompter.ask('  Installation profile [1-2]', demo ? '2' : '1');
        demo = profileChoice === '2';
      }

      output.write(`  Detected runtime: ${fmt.signal(detected.mode)}\n`);
      output.write('  [1] docker   [2] podman   [3] nerdctl   [4] bare-metal   [5] kubernetes\n');
      const modeIndexDefault = String(SUPPORTED_MODES.indexOf(mode) + 1 || 1);
      const chosenModeRaw = (
        await prompter.ask('  Runtime mode [1-5 or name]', modeIndexDefault)
      ).toLowerCase();
      if (['1', '2', '3', '4', '5'].includes(chosenModeRaw)) {
        mode = SUPPORTED_MODES[Number.parseInt(chosenModeRaw, 10) - 1] ?? mode;
      } else if (SUPPORTED_MODES.includes(chosenModeRaw)) {
        mode = chosenModeRaw;
      } else {
        throw new WizardError('invalid_argument', `Unsupported runtime "${chosenModeRaw}".`);
      }

      const dirInput = await prompter.ask('  Install / output directory', installDir);
      installDir = resolve(assertSingleLine(dirInput, 'Install directory'));
      loadSavedSettings();

      if (mode === 'kubernetes') {
        k8sNamespace = validateK8sName(
          await prompter.ask('  Kubernetes namespace', k8sNamespace),
          '--k8s-namespace'
        );
        k8sRelease = validateK8sName(
          await prompter.ask('  Helm release name', k8sRelease),
          '--k8s-release'
        );
        output.write('  Kubernetes PostgreSQL 17 backend:\n');
        output.write('    [1] Bundled PostgreSQL 17 StatefulSet (fastest single-cluster)\n');
        output.write(
          '    [2] External CloudNativePG (CNPG internal DNS <cluster>-rw.<ns>.svc.cluster.local:5432)\n'
        );
        output.write('    [3] External managed PostgreSQL (RDS / Cloud SQL)\n');
        const dbChoiceRaw = (
          await prompter.ask(
            '  PostgreSQL mode [1-3]',
            String(SUPPORTED_K8S_DB_MODES.indexOf(k8sDbMode) + 1 || 1)
          )
        )
          .trim()
          .toLowerCase();
        const dbIdx = Number.parseInt(dbChoiceRaw, 10) - 1;
        k8sDbMode =
          dbIdx >= 0 && dbIdx < SUPPORTED_K8S_DB_MODES.length
            ? SUPPORTED_K8S_DB_MODES[dbIdx]
            : dbChoiceRaw;
        if (!SUPPORTED_K8S_DB_MODES.includes(k8sDbMode)) {
          throw new WizardError(
            'invalid_argument',
            `Choose one of: ${SUPPORTED_K8S_DB_MODES.join(', ')}.`
          );
        }
        if (k8sDbMode === 'bundled') {
          k8sStorageSize = validateK8sStorageSize(
            await prompter.ask('  Bundled PostgreSQL PVC size', k8sStorageSize),
            '--k8s-storage-size'
          );
        } else if (k8sDbMode === 'cnpg') {
          k8sCnpgCluster = validateK8sName(
            await prompter.ask('  CloudNativePG cluster name', k8sCnpgCluster),
            '--k8s-cnpg-cluster'
          );
          k8sCnpgNamespace = validateK8sName(
            await prompter.ask('  CloudNativePG namespace', k8sNamespace),
            '--k8s-cnpg-namespace'
          );
        } else {
          k8sDbHost = assertSingleLine(
            await prompter.ask('  External PostgreSQL hostname', k8sDbHost),
            '--k8s-db-host'
          );
          const rawDbCidrs = (
            await prompter.ask(
              '  External PostgreSQL NetworkPolicy CIDRs (optional, comma-separated)',
              ''
            )
          ).trim();
          k8sDbCidrs = rawDbCidrs ? validateEgressCidrs(rawDbCidrs, '--k8s-db-cidr') : [];
        }
        publicUrl = validatePublicUrl(
          await prompter.ask('  Public URL', options.publicUrl || 'https://panoptes.example.com'),
          'PANOPTES_PUBLIC_URL'
        );
        const rawClass = (
          await prompter.ask(
            '  Ingress className (e.g. nginx, traefik; blank to skip)',
            k8sIngressClass || 'nginx'
          )
        ).trim();
        k8sIngressClass = rawClass ? validateK8sName(rawClass, '--k8s-ingress-class') : '';
        if (k8sIngressClass) {
          const defaultIngNs = k8sIngressClass === 'traefik' ? 'kube-system' : 'ingress-nginx';
          const rawIngNs = (
            await prompter.ask(
              '  Ingress controller namespace selector',
              k8sIngressNs || defaultIngNs
            )
          ).trim();
          k8sIngressNs = rawIngNs ? validateK8sName(rawIngNs, '--k8s-ingress-ns') : '';
          k8sExternalTls = await prompter.confirm(
            '  Does an external reverse proxy terminate TLS upstream (sets ingress.tls: [])?',
            k8sExternalTls
          );
        }
        const rawEgress = (
          await prompter.ask(
            '  Pin networkPolicy.externalHttpsEgressCidrs (optional comma-separated CIDRs, e.g. 203.0.113.20/32)',
            ''
          )
        ).trim();
        k8sEgressCidrs = rawEgress ? validateEgressCidrs(rawEgress, '--k8s-egress-cidrs') : [];
        k8sIpv6Egress = await prompter.confirm(
          '  Emit IPv6 public HTTPS egress rules (disable on IPv4-only CNIs)?',
          k8sIpv6Egress
        );
      } else {
        port = validatePort(
          await prompter.ask('  Browser console loopback port (127.0.0.1)', String(port)),
          'PANOPTES_PORT'
        );
        clientPort = validatePort(
          await prompter.ask('  Private MCP/CLI loopback port (127.0.0.1)', String(clientPort)),
          'PANOPTES_CLIENT_PORT'
        );
        dbPort = validatePort(
          await prompter.ask('  PostgreSQL loopback port (127.0.0.1)', String(dbPort)),
          'PANOPTES_DB_PORT'
        );
        if (!saved) publicUrl = `http://127.0.0.1:${port}`;
      }
    } else {
      loadSavedSettings();
    }
    const envPath = join(options.hostDir || installDir, '.env');
    if (saved) {
      assertMatchesSaved(
        saved,
        { port, clientPort, dbPort, dbName, projectName, publicUrl },
        envPath
      );
    }
    if (mode !== 'kubernetes') assertDistinctPorts({ port, clientPort, dbPort });

    const runtime = runtimeSpecForMode(mode, detected, { exec, platform });

    // --- Step 2: Scanner Suite + Access / SSO / Reverse Proxy ---
    const savedScanner = Boolean(saved?.profiles.includes('scanner'));
    let scannerEnabled = options.enableScanner || savedScanner;
    let nucleiPassive = options.enableNucleiPassive;
    let nucleiHosts = [...options.nucleiHosts];

    let accessMode = options.accessMode;
    let allowedHosts = options.allowedHosts;
    let bindAddress = options.bindAddress;
    let vpnTlsTemplate = options.vpnTlsTemplate;
    let tailscaleAuth = options.tailscaleAuth;
    let proxyType = options.proxyType;
    let proxyAuth = options.proxyAuth;
    let trustedProxyIps = options.trustedProxyIps;
    let trustedProxyEmails = options.trustedProxyEmails;
    let trustedProxyDomains = options.trustedProxyDomains;
    let trustedProxyRequiredGroup = options.trustedProxyRequiredGroup;
    let trustedProxyEmailHeader = options.trustedProxyEmailHeader;
    let trustedProxyNameHeader = options.trustedProxyNameHeader;
    let trustedProxyGroupsHeader = options.trustedProxyGroupsHeader;
    let cfTeam = options.cfTeam;
    let cfIssuer = '';
    let cfAud = options.cfAud;
    let cfEmails = options.cfEmails;
    let oidcPreset = options.oidcPreset;
    let oidcIssuer = options.oidcIssuer;
    let oidcClientId = options.oidcClientId;
    let oidcSecretValue = '';
    let oidcSecretSourceFile = options.oidcSecretFile;
    let oidcAllowedDomains = options.oidcAllowedDomains;
    let oidcAllowedEmails = options.oidcAllowedEmails;
    let oidcAdminGroups = options.oidcAdminGroups;
    let oidcScopes = options.oidcScopes;
    let oidcLabel = options.oidcLabel;
    let gatewayJwtProvider = options.gatewayJwtProvider;
    let gatewayJwtHeader = options.gatewayJwtHeader;
    let gatewayJwtJwksUrl = options.gatewayJwtJwksUrl;
    let gatewayJwtIssuer = options.gatewayJwtIssuer;
    let gatewayJwtAudience = options.gatewayJwtAudience;
    let gatewayJwtAwsRegion = options.gatewayJwtAwsRegion;
    let gatewayJwtAwsSigner = options.gatewayJwtAwsSigner;
    let gatewayJwtEmails = options.gatewayJwtEmails;
    let gatewayJwtDomains = options.gatewayJwtDomains;

    if (saved && options.explicitFlags.has('accessMode')) {
      assertAccessMatchesSaved(saved, { mode: accessMode, tailscaleAuth, proxyAuth }, envPath);
    }
    // Access settings live in .env, so asking for them again could not change anything.
    const accessKept = Boolean(saved) && (interactive || !options.explicitFlags.has('accessMode'));
    if (
      accessKept &&
      mode !== 'bare-metal' &&
      [TRUSTED_PROXY_KEY, ACCESS_MODE_KEYS.oidc, ACCESS_MODE_KEYS['gateway-jwt']].includes(
        saved.access.key
      ) &&
      !existsSync(join(installDir, 'compose.local.yaml'))
    ) {
      // A new overlay needs every access setting, and it would override the ones in .env.
      throw new WizardError(
        'saved_overlay_missing',
        `compose.local.yaml is missing next to ${envPath}, which is set up for ${saved.access.mode} access. Restore it from a backup, or run setup with --non-interactive and the --access-mode options you used first. No settings were changed.`
      );
    }
    if (accessKept) {
      accessMode = saved.access.mode;
      tailscaleAuth = saved.access.tailscaleAuth ?? tailscaleAuth;
      proxyAuth = saved.access.proxyAuth ?? proxyAuth;
      bindAddress = saved.env.PANOPTES_BIND_ADDRESS || bindAddress;
      oidcIssuer = saved.env.PANOPTES_OIDC_ISSUER || oidcIssuer;
      oidcClientId = saved.env.PANOPTES_OIDC_CLIENT_ID || oidcClientId;
      oidcLabel = saved.env.PANOPTES_OIDC_LABEL || oidcLabel;
    }

    if (interactive) {
      output.write('\n' + fmt.bold('Step 2 of 6: Scanner Suite and Access Mode') + '\n');
      output.write('  [1] Standard Desk (API + Worker + PostgreSQL 19, zero outbound scanners)\n');
      output.write(
        '  [2] Full 10-Engine Security Suite (OpenGrep, Gitleaks, Kingfisher, Trivy, Syft, OSV-Scanner, Zizmor, Actionlint, PQC, Cloud/K8s/Host CIS)\n'
      );
      const scannerChoice = await prompter.ask(
        '  Select scanner suite [1-2]',
        scannerEnabled ? '2' : '1'
      );
      scannerEnabled = scannerChoice === '2' || savedScanner;
      if (savedScanner && scannerChoice !== '2') {
        output.write('  The scanner stays on, because .env sets COMPOSE_PROFILES=scanner.\n');
      }

      if (scannerEnabled) {
        nucleiPassive = await prompter.confirm(
          '  Enable optional passive Nuclei checks (safe headers/TLS/DNS/misconfig templates only, non-intrusive)?',
          false
        );
        if (nucleiPassive) {
          const rawHosts = await prompter.ask(
            '  Owned public hostnames for passive Nuclei (comma-separated, e.g. app.example.com,*.example.com)'
          );
          nucleiHosts = validateNucleiHosts(rawHosts);
        } else {
          nucleiHosts = [];
        }
      } else {
        nucleiPassive = false;
        nucleiHosts = [];
      }

      if (accessKept) {
        output.write(`\n  Access mode: ${accessMode}, kept from .env.\n`);
      } else {
        output.write('\n  How will you access Panoptes?\n');
        output.write(
          `  [1] Localhost only (http://127.0.0.1:${port}, built-in sign-in; safest single-machine default)\n`
        );
        output.write(
          '  [2] Tailscale Serve / Funnel (private Tailnet HTTPS + optional Tailscale Identity auth)\n'
        );
        output.write(
          '  [3] Cloudflare Tunnel + Cloudflare Access (Zero Trust JWT + compose.access.yaml)\n'
        );
        output.write(
          '  [4] Reverse Proxy (Caddy, Nginx, Traefik, Pangolin, HAProxy + built-in or Authelia/Authentik/oauth2-proxy/Custom)\n'
        );
        output.write(
          '  [5] Standard OIDC SSO (Okta, Entra ID, Auth0, Keycloak, Authentik OIDC, Google, GitHub)\n'
        );
        output.write(
          '  [6] Zero-Trust / Cloud Gateway JWT (Pomerium, Google Cloud IAP, AWS ALB OIDC, Custom JWT)\n'
        );
        output.write(
          '  [7] Private Network / WireGuard / Corporate VPN / LAN (explicit bind + optional internal TLS)\n'
        );
      }
      const accessChoice = accessKept
        ? 'kept'
        : (await prompter.ask('  Access mode [1-7]', '1')).trim().toLowerCase();

      if (accessChoice === '2' || accessChoice === 'tailscale') {
        accessMode = 'tailscale';
        publicUrl = normalizeTailscaleOrigin(
          await prompter.ask(
            '  Tailscale HTTPS origin or MagicDNS hostname (e.g. https://panoptes.tail1234.ts.net)'
          )
        );
        output.write('  Tailscale authentication layer:\n');
        output.write('    [1] Tailscale Identity forward-auth (Tailscale-User-Login header)\n');
        output.write('    [2] Built-in Panoptes one-time sign-in links\n');
        const tsChoice = (await prompter.ask('  Tailscale auth [1-2]', '1')).trim();
        tailscaleAuth = tsChoice === '2' ? 'builtin' : 'tailscale-identity';
        if (tailscaleAuth === 'tailscale-identity') {
          trustedProxyEmails = validateEmailList(
            await prompter.ask(
              '  Approved Tailnet user emails (comma-separated, or leave blank to allow by domain)',
              ''
            ),
            'PANOPTES_TRUSTED_PROXY_EMAILS'
          );
          trustedProxyDomains = validateDomainList(
            await prompter.ask(
              '  Approved Tailnet email domains (comma-separated, e.g. example.com)',
              ''
            ),
            'PANOPTES_TRUSTED_PROXY_DOMAINS'
          );
          if (!trustedProxyEmails && !trustedProxyDomains) {
            throw new WizardError(
              'invalid_access',
              'Tailscale Identity mode requires at least one approved email or domain.'
            );
          }
          const defaultTsIps = options.explicitFlags.has('trustedProxyIps')
            ? trustedProxyIps
            : defaultTrustedProxyIpsForMode(mode);
          if (mode !== 'bare-metal') {
            output.write(
              `  Note: In ${mode} container mode, host-side Tailscale Serve reaches the container via the\n` +
                '  container bridge gateway IP (not 127.0.0.1). Include the bridge CIDR to avoid untrusted_peer.\n'
            );
          }
          trustedProxyIps = validateTrustedProxyCidrs(
            await prompter.ask(
              '  Trusted Tailscale proxy peer IPs/CIDRs (never 0.0.0.0/0)',
              defaultTsIps
            ),
            'PANOPTES_TRUSTED_PROXY_IPS'
          );
        }
        allowedHosts = validateAllowedHosts(
          await prompter.ask(
            '  Optional extra allowed Host headers (comma-separated, e.g. desk.example.com)',
            ''
          ),
          'PANOPTES_ALLOWED_HOSTS'
        );
      } else if (accessChoice === '3' || accessChoice === 'cloudflare-access') {
        accessMode = 'cloudflare-access';
        publicUrl = validateHttpsOrigin(
          await prompter.ask('  Public HTTPS origin (e.g. https://desk.example.com)'),
          'PANOPTES_ACCESS_ORIGIN'
        );
        cfTeam = assertSingleLine(
          await prompter.ask(
            '  Cloudflare Access team domain (e.g. acme-team.cloudflareaccess.com)'
          ),
          'Cloudflare Access team'
        );
        cfIssuer = normalizeCloudflareTeamIssuer(cfTeam);
        cfAud = assertSingleLine(
          await prompter.ask('  Cloudflare Access application AUD tag (64 lowercase hex chars)'),
          'PANOPTES_ACCESS_AUDIENCE'
        ).toLowerCase();
        if (!ACCESS_AUD_RE.test(cfAud)) {
          throw new WizardError(
            'invalid_access',
            'PANOPTES_ACCESS_AUDIENCE must be 64 lowercase hexadecimal characters.'
          );
        }
        cfEmails = assertSingleLine(
          await prompter.ask('  Approved administrator/member emails (comma-separated)'),
          'PANOPTES_ACCESS_EMAILS'
        );
        if (!cfEmails || cfEmails.split(',').some((e) => !EMAIL_RE.test(e.trim()))) {
          throw new WizardError('invalid_access', 'Enter one or more valid email addresses.');
        }
      } else if (accessChoice === '4' || accessChoice === 'reverse-proxy') {
        accessMode = 'reverse-proxy';
        publicUrl = validateHttpsOrigin(
          await prompter.ask('  Public HTTPS origin (e.g. https://desk.example.com)'),
          'PANOPTES_PUBLIC_URL'
        );
        output.write('  Reverse proxy server:\n');
        output.write(
          '    [1] Caddy      [2] Nginx      [3] Traefik      [4] Pangolin      [5] HAProxy\n'
        );
        const rawProxy = (await prompter.ask('  Reverse proxy [1-5]', '1')).trim().toLowerCase();
        const proxyIdx = Number.parseInt(rawProxy, 10) - 1;
        proxyType =
          proxyIdx >= 0 && proxyIdx < SUPPORTED_PROXY_TYPES.length
            ? SUPPORTED_PROXY_TYPES[proxyIdx]
            : rawProxy;
        if (!SUPPORTED_PROXY_TYPES.includes(proxyType)) {
          throw new WizardError(
            'invalid_argument',
            `Choose one of: ${SUPPORTED_PROXY_TYPES.join(', ')}.`
          );
        }
        output.write('  Authentication layer behind the reverse proxy:\n');
        output.write('    [1] Built-in Panoptes sign-in (one-time links)\n');
        output.write('    [2] Forward-Auth via Authelia\n');
        output.write('    [3] Forward-Auth via Authentik\n');
        output.write('    [4] Forward-Auth via oauth2-proxy\n');
        output.write('    [5] Forward-Auth via Pangolin\n');
        output.write('    [6] Forward-Auth via Custom identity header proxy\n');
        const rawAuth = (await prompter.ask('  Auth layer [1-6]', '1')).trim().toLowerCase();
        const authIdx = Number.parseInt(rawAuth, 10) - 1;
        proxyAuth =
          authIdx >= 0 && authIdx < SUPPORTED_PROXY_AUTH_MODES.length
            ? SUPPORTED_PROXY_AUTH_MODES[authIdx]
            : rawAuth;
        if (!SUPPORTED_PROXY_AUTH_MODES.includes(proxyAuth)) {
          throw new WizardError(
            'invalid_argument',
            `Choose one of: ${SUPPORTED_PROXY_AUTH_MODES.join(', ')}.`
          );
        }
        if (proxyAuth !== 'builtin') {
          if (proxyAuth === 'custom') {
            trustedProxyEmailHeader = validateProxyHeaderName(
              await prompter.ask('  Custom email header name (e.g. x-remote-email)'),
              'PANOPTES_TRUSTED_PROXY_EMAIL_HEADER'
            );
            const rawNameHdr = (
              await prompter.ask('  Optional custom display name header (blank to skip)', '')
            ).trim();
            trustedProxyNameHeader = rawNameHdr
              ? validateProxyHeaderName(rawNameHdr, 'PANOPTES_TRUSTED_PROXY_NAME_HEADER')
              : '';
            const rawGroupsHdr = (
              await prompter.ask('  Optional custom groups header (blank to skip)', '')
            ).trim();
            trustedProxyGroupsHeader = rawGroupsHdr
              ? validateProxyHeaderName(rawGroupsHdr, 'PANOPTES_TRUSTED_PROXY_GROUPS_HEADER')
              : '';
          }
          const defaultProxyIps = options.explicitFlags.has('trustedProxyIps')
            ? trustedProxyIps
            : defaultTrustedProxyIpsForMode(mode);
          if (mode !== 'bare-metal') {
            output.write(
              `  Note: In ${mode} container mode, a host-side reverse proxy reaches the container via the\n` +
                '  container bridge gateway IP (not 127.0.0.1). Include the bridge CIDR to avoid untrusted_peer.\n'
            );
          }
          trustedProxyIps = validateTrustedProxyCidrs(
            await prompter.ask(
              '  Trusted proxy peer IPs/CIDRs (e.g. 127.0.0.1,::1,172.16.0.0/12; never 0.0.0.0/0)',
              defaultProxyIps
            ),
            'PANOPTES_TRUSTED_PROXY_IPS'
          );
          trustedProxyEmails = validateEmailList(
            await prompter.ask('  Approved emails (comma-separated, optional)', ''),
            'PANOPTES_TRUSTED_PROXY_EMAILS'
          );
          trustedProxyDomains = validateDomainList(
            await prompter.ask('  Approved email domains (comma-separated, e.g. example.com)', ''),
            'PANOPTES_TRUSTED_PROXY_DOMAINS'
          );
          if (proxyAuth !== 'custom' || trustedProxyGroupsHeader) {
            trustedProxyRequiredGroup = assertSingleLine(
              await prompter.ask('  Optional exact required group name (blank to skip)', ''),
              'PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP'
            );
          }
          if (!trustedProxyEmails && !trustedProxyDomains && !trustedProxyRequiredGroup) {
            throw new WizardError(
              'invalid_access',
              'Forward-auth requires at least one approved email, domain, or required group.'
            );
          }
        }
        allowedHosts = validateAllowedHosts(
          await prompter.ask('  Optional extra allowed Host headers (blank to skip)', ''),
          'PANOPTES_ALLOWED_HOSTS'
        );
      } else if (accessChoice === '5' || accessChoice === 'oidc') {
        accessMode = 'oidc';
        if (mode !== 'kubernetes') {
          publicUrl = validateHttpsOrigin(
            await prompter.ask('  Public HTTPS origin (e.g. https://desk.example.com)'),
            'PANOPTES_PUBLIC_URL'
          );
        } else {
          publicUrl = validateHttpsOrigin(publicUrl, 'PANOPTES_PUBLIC_URL');
        }
        output.write('  OIDC identity provider preset:\n');
        output.write('    [1] Authentik         [2] Authelia      [3] Keycloak\n');
        output.write('    [4] Okta              [5] Google        [6] Microsoft Entra ID\n');
        output.write('    [7] Generic OIDC\n');
        const presetDefault = String(SUPPORTED_OIDC_PRESETS.indexOf(oidcPreset) + 1 || 7);
        const rawPreset = (
          await prompter.ask('  OIDC provider preset [1-7 or name]', presetDefault)
        )
          .trim()
          .toLowerCase();
        const presetIdx = Number.parseInt(rawPreset, 10) - 1;
        oidcPreset =
          presetIdx >= 0 && presetIdx < SUPPORTED_OIDC_PRESETS.length
            ? SUPPORTED_OIDC_PRESETS[presetIdx]
            : validateOidcPreset(rawPreset);
        const oidcMeta = OIDC_PROVIDER_PRESETS[oidcPreset];
        const oidcCallbackUrl = `${publicUrl.replace(/\/+$/, '')}/auth/oidc/callback`;
        output.write(`  Callback URL to register in ${oidcMeta.displayName}: ${oidcCallbackUrl}\n`);
        for (const note of oidcMeta.notes) {
          output.write(`  Note: ${note}\n`);
        }

        oidcIssuer = validateHttpsOriginOrPath(
          await prompter.ask(
            `  OIDC Issuer HTTPS URL (e.g. ${oidcMeta.issuerPlaceholder})`,
            oidcIssuer || ''
          ),
          'PANOPTES_OIDC_ISSUER'
        );
        oidcClientId = assertSingleLine(
          await prompter.ask('  OIDC Client ID', oidcClientId || ''),
          'PANOPTES_OIDC_CLIENT_ID'
        );
        if (!oidcClientId) {
          throw new WizardError('invalid_access', 'OIDC Client ID is required.');
        }
        if (mode !== 'kubernetes') {
          oidcSecretValue = await prompter.askSecret(
            '  OIDC Client Secret (stored in 0400 secrets/oidc-client-secret.private)'
          );
          if (!oidcSecretValue || !TOKEN_RE.test(oidcSecretValue)) {
            throw new WizardError('invalid_access', 'OIDC Client Secret is required.');
          }
        }
        oidcAllowedDomains = validateDomainList(
          await prompter.ask(
            '  Allowed email domains for OIDC sign-in (comma-separated, e.g. example.com; blank to restrict by email)',
            oidcAllowedDomains || ''
          ),
          'PANOPTES_OIDC_ALLOWED_DOMAINS'
        );
        oidcAllowedEmails = validateEmailList(
          await prompter.ask(
            '  Allowed individual email addresses for OIDC sign-in (comma-separated, optional if domains set)',
            oidcAllowedEmails || ''
          ),
          'PANOPTES_OIDC_ALLOWED_EMAILS'
        );
        if (!oidcAllowedDomains && !oidcAllowedEmails) {
          throw new WizardError(
            'invalid_access',
            'OIDC SSO requires at least one allowed email domain or allowed email address.'
          );
        }
        oidcAdminGroups = assertSingleLine(
          await prompter.ask(
            '  Optional OIDC admin groups claim values (comma-separated, blank to skip)',
            oidcAdminGroups || ''
          ),
          'PANOPTES_OIDC_ADMIN_GROUPS'
        );
        oidcLabel =
          assertSingleLine(
            await prompter.ask(
              '  OIDC sign-in button label',
              options.explicitFlags.has('oidcLabel') ? oidcLabel : oidcMeta.defaultLabel
            ),
            'PANOPTES_OIDC_LABEL'
          ) || oidcMeta.defaultLabel;
        allowedHosts = validateAllowedHosts(
          await prompter.ask('  Optional extra allowed Host headers (blank to skip)', ''),
          'PANOPTES_ALLOWED_HOSTS'
        );
      } else if (accessChoice === '6' || accessChoice === 'gateway-jwt') {
        accessMode = 'gateway-jwt';
        publicUrl = validateHttpsOrigin(
          await prompter.ask('  Public HTTPS origin (e.g. https://desk.example.com)'),
          'PANOPTES_PUBLIC_URL'
        );
        output.write('  Zero-Trust / Cloud Gateway JWT provider:\n');
        output.write('    [1] Pomerium (x-pomerium-jwt-assertion)\n');
        output.write('    [2] Google Cloud IAP (x-goog-iap-jwt-assertion)\n');
        output.write('    [3] AWS ALB OIDC (x-amzn-oidc-data)\n');
        output.write('    [4] Custom HTTPS JWKS JWT gateway\n');
        const rawProv = (await prompter.ask('  Gateway JWT provider [1-4]', '1'))
          .trim()
          .toLowerCase();
        const provIdx = Number.parseInt(rawProv, 10) - 1;
        gatewayJwtProvider =
          provIdx >= 0 && provIdx < SUPPORTED_GATEWAY_JWT_PROVIDERS.length
            ? SUPPORTED_GATEWAY_JWT_PROVIDERS[provIdx]
            : rawProv;
        if (!SUPPORTED_GATEWAY_JWT_PROVIDERS.includes(gatewayJwtProvider)) {
          throw new WizardError(
            'invalid_argument',
            `Choose one of: ${SUPPORTED_GATEWAY_JWT_PROVIDERS.join(', ')}.`
          );
        }
        if (gatewayJwtProvider === 'pomerium') {
          gatewayJwtIssuer = assertSingleLine(
            await prompter.ask('  Pomerium issuer (e.g. https://authenticate.example.com)'),
            'PANOPTES_GATEWAY_JWT_ISSUER'
          );
          gatewayJwtAudience = assertSingleLine(
            await prompter.ask('  Pomerium JWT audience (e.g. desk.example.com)'),
            'PANOPTES_GATEWAY_JWT_AUDIENCE'
          );
          gatewayJwtJwksUrl = assertSingleLine(
            await prompter.ask(
              '  Optional Pomerium JWKS URL (blank for <issuer>/.well-known/pomerium/jwks.json)',
              ''
            ),
            'PANOPTES_GATEWAY_JWT_JWKS_URL'
          );
          if (!gatewayJwtIssuer || !gatewayJwtAudience) {
            throw new WizardError('invalid_access', 'Pomerium requires issuer and audience.');
          }
        } else if (gatewayJwtProvider === 'google-iap') {
          gatewayJwtAudience = validateGoogleIapAudience(
            await prompter.ask(
              '  Google IAP audience (/projects/<num>/global/backendServices/<id> or /projects/<num>/apps/<id>)'
            )
          );
        } else if (gatewayJwtProvider === 'aws-alb') {
          gatewayJwtAwsRegion = validateGatewayAwsRegion(
            await prompter.ask('  AWS ALB region (e.g. us-east-1)')
          );
          const rawSigner = (
            await prompter.ask('  Optional AWS ALB ARN to pin signer header (blank to skip)', '')
          ).trim();
          if (rawSigner && !GATEWAY_AWS_SIGNER_RE.test(rawSigner)) {
            throw new WizardError('invalid_access', 'Invalid AWS ALB ARN format.');
          }
          gatewayJwtAwsSigner = rawSigner;
        } else {
          gatewayJwtHeader = validateProxyHeaderName(
            await prompter.ask('  JWT assertion header name (e.g. x-gateway-jwt)'),
            'PANOPTES_GATEWAY_JWT_HEADER'
          );
          gatewayJwtJwksUrl = validateHttpsOriginOrPath(
            await prompter.ask(
              '  HTTPS JWKS URL (e.g. https://auth.example.com/.well-known/jwks.json)'
            ),
            'PANOPTES_GATEWAY_JWT_JWKS_URL'
          );
          gatewayJwtIssuer = assertSingleLine(
            await prompter.ask('  Expected JWT issuer (iss)'),
            'PANOPTES_GATEWAY_JWT_ISSUER'
          );
          gatewayJwtAudience = assertSingleLine(
            await prompter.ask('  Expected JWT audience (aud)'),
            'PANOPTES_GATEWAY_JWT_AUDIENCE'
          );
          if (!gatewayJwtIssuer || !gatewayJwtAudience) {
            throw new WizardError('invalid_access', 'custom-jwt requires issuer and audience.');
          }
        }
        gatewayJwtEmails = validateEmailList(
          await prompter.ask('  Approved emails (comma-separated, optional)', ''),
          'PANOPTES_GATEWAY_JWT_EMAILS'
        );
        gatewayJwtDomains = validateDomainList(
          await prompter.ask('  Approved email domains (comma-separated, e.g. example.com)', ''),
          'PANOPTES_GATEWAY_JWT_DOMAINS'
        );
        if (!gatewayJwtEmails && !gatewayJwtDomains) {
          throw new WizardError(
            'invalid_access',
            'Gateway JWT requires at least one approved email or domain.'
          );
        }
        allowedHosts = validateAllowedHosts(
          await prompter.ask('  Optional extra allowed Host headers (blank to skip)', ''),
          'PANOPTES_ALLOWED_HOSTS'
        );
      } else if (accessChoice === '7' || accessChoice === 'vpn-lan') {
        accessMode = 'vpn-lan';
        output.write(
          '  Security notice: Keep PostgreSQL on 127.0.0.1, restrict the API bind address with a host\n' +
            '  firewall (WireGuard/VPN interface only), and terminate TLS before serving over shared LANs.\n'
        );
        bindAddress = validateBindAddress(
          await prompter.ask(
            '  Explicit bind IP address (e.g. 10.8.0.1 or 127.0.0.1)',
            '127.0.0.1'
          ),
          '--bind'
        );
        const defaultVpnUrl = `http://${isIP(bindAddress) === 6 ? `[${bindAddress}]` : bindAddress}:${port}`;
        publicUrl = validatePublicUrl(
          await prompter.ask(
            '  Public URL (e.g. https://panoptes.corp.internal or http://10.8.0.1:8080)',
            defaultVpnUrl
          ),
          'PANOPTES_PUBLIC_URL'
        );
        allowedHosts = validateAllowedHosts(
          await prompter.ask(
            '  Optional additional allowed Host headers (comma-separated, e.g. panoptes.corp.internal)',
            ''
          ),
          'PANOPTES_ALLOWED_HOSTS'
        );
        const tplChoice = (
          await prompter.ask('  Optional internal TLS proxy template (none/caddy/nginx)', 'none')
        )
          .trim()
          .toLowerCase();
        if (!SUPPORTED_VPN_TLS_TEMPLATES.includes(tplChoice)) {
          throw new WizardError('invalid_argument', 'Choose none, caddy, or nginx.');
        }
        vpnTlsTemplate = tplChoice;
      } else if (!accessKept) {
        accessMode = 'localhost';
        publicUrl = `http://127.0.0.1:${port}`;
      }
    } else if (!accessKept) {
      // Non-interactive access validation
      if (accessMode === 'cloudflare-access') {
        publicUrl = validateHttpsOrigin(publicUrl, 'PANOPTES_ACCESS_ORIGIN');
        cfIssuer = normalizeCloudflareTeamIssuer(cfTeam);
        if (!ACCESS_AUD_RE.test(cfAud)) {
          throw new WizardError(
            'invalid_access',
            '--cf-aud must be 64 lowercase hexadecimal characters for cloudflare-access mode.'
          );
        }
        if (!cfEmails || cfEmails.split(',').some((e) => !EMAIL_RE.test(e.trim()))) {
          throw new WizardError(
            'invalid_access',
            '--cf-emails must list one or more valid email addresses.'
          );
        }
      } else if (accessMode === 'tailscale') {
        publicUrl = normalizeTailscaleOrigin(publicUrl);
        if (tailscaleAuth === 'tailscale-identity') {
          if (mode !== 'bare-metal' && !options.explicitFlags.has('trustedProxyIps')) {
            trustedProxyIps = defaultTrustedProxyIpsForMode(mode);
          } else if (
            mode !== 'bare-metal' &&
            trustedProxyIps === '127.0.0.1,::1' &&
            !options.json
          ) {
            output.write(
              `  warn: ${mode} container traffic from host-side Tailscale Serve arrives from the container bridge gateway IP, not 127.0.0.1.\n`
            );
          }
          trustedProxyIps = validateTrustedProxyCidrs(
            trustedProxyIps,
            'PANOPTES_TRUSTED_PROXY_IPS'
          );
          if (!trustedProxyEmails && !trustedProxyDomains) {
            throw new WizardError(
              'invalid_access',
              'Tailscale identity mode requires --trusted-proxy-emails or --trusted-proxy-domains (or pass --tailscale-auth builtin).'
            );
          }
        }
      } else if (accessMode === 'oidc') {
        publicUrl = validateHttpsOrigin(publicUrl, 'PANOPTES_PUBLIC_URL');
        const oidcMeta = OIDC_PROVIDER_PRESETS[oidcPreset] ?? OIDC_PROVIDER_PRESETS.generic;
        if (!options.explicitFlags.has('oidcLabel')) {
          oidcLabel = oidcMeta.defaultLabel;
        }
        if (mode === 'kubernetes') {
          if (!oidcIssuer) oidcIssuer = oidcMeta.issuerPlaceholder;
          if (!oidcClientId) oidcClientId = 'panoptes';
        }
        if (!oidcIssuer || !oidcClientId) {
          throw new WizardError(
            'invalid_access',
            'OIDC mode requires --oidc-issuer and --oidc-client-id.'
          );
        }
        oidcIssuer = validateHttpsOriginOrPath(oidcIssuer, '--oidc-issuer');
        if (mode !== 'kubernetes') {
          const existingOidcSecret = existsSync(
            join(installDir, 'secrets', 'oidc-client-secret.private')
          );
          if (!oidcSecretSourceFile && !existingOidcSecret) {
            throw new WizardError(
              'invalid_access',
              'OIDC mode requires --oidc-secret-file pointing to a host file containing the client secret.'
            );
          }
        }
        oidcAllowedDomains = validateDomainList(oidcAllowedDomains, '--oidc-allowed-domains');
        oidcAllowedEmails = validateEmailList(oidcAllowedEmails, '--oidc-allowed-emails');
        if (!oidcAllowedDomains && !oidcAllowedEmails) {
          throw new WizardError(
            'invalid_access',
            'OIDC mode requires --oidc-allowed-domains or --oidc-allowed-emails.'
          );
        }
      } else if (accessMode === 'reverse-proxy') {
        publicUrl = validateHttpsOrigin(publicUrl, 'PANOPTES_PUBLIC_URL');
        if (proxyAuth !== 'builtin') {
          if (mode !== 'bare-metal' && !options.explicitFlags.has('trustedProxyIps')) {
            trustedProxyIps = defaultTrustedProxyIpsForMode(mode);
          } else if (
            mode !== 'bare-metal' &&
            trustedProxyIps === '127.0.0.1,::1' &&
            !options.json
          ) {
            output.write(
              `  warn: ${mode} container traffic from a host-side reverse proxy arrives from the container bridge gateway IP, not 127.0.0.1.\n`
            );
          }
          trustedProxyIps = validateTrustedProxyCidrs(
            trustedProxyIps,
            'PANOPTES_TRUSTED_PROXY_IPS'
          );
          if (proxyAuth === 'custom' && !trustedProxyEmailHeader) {
            throw new WizardError(
              'invalid_access',
              '--trusted-proxy-email-header is required when --proxy-auth custom is used.'
            );
          }
          if (trustedProxyRequiredGroup && proxyAuth === 'custom' && !trustedProxyGroupsHeader) {
            throw new WizardError(
              'invalid_access',
              '--trusted-proxy-required-group requires --trusted-proxy-groups-header in custom mode.'
            );
          }
          if (!trustedProxyEmails && !trustedProxyDomains && !trustedProxyRequiredGroup) {
            throw new WizardError(
              'invalid_access',
              'Forward-auth reverse-proxy mode requires --trusted-proxy-emails, --trusted-proxy-domains, or --trusted-proxy-required-group.'
            );
          }
        }
      } else if (accessMode === 'gateway-jwt') {
        publicUrl = validateHttpsOrigin(publicUrl, 'PANOPTES_PUBLIC_URL');
        if (gatewayJwtProvider === 'pomerium') {
          if (!gatewayJwtIssuer || !gatewayJwtAudience) {
            throw new WizardError(
              'invalid_access',
              'Pomerium gateway-jwt mode requires --gateway-jwt-issuer and --gateway-jwt-audience.'
            );
          }
          if (gatewayJwtJwksUrl) {
            gatewayJwtJwksUrl = validateHttpsOriginOrPath(
              gatewayJwtJwksUrl,
              '--gateway-jwt-jwks-url'
            );
          }
        } else if (gatewayJwtProvider === 'google-iap') {
          gatewayJwtAudience = validateGoogleIapAudience(gatewayJwtAudience);
        } else if (gatewayJwtProvider === 'aws-alb') {
          gatewayJwtAwsRegion = validateGatewayAwsRegion(gatewayJwtAwsRegion);
        } else if (gatewayJwtProvider === 'custom-jwt') {
          if (!gatewayJwtHeader || !gatewayJwtJwksUrl || !gatewayJwtIssuer || !gatewayJwtAudience) {
            throw new WizardError(
              'invalid_access',
              'custom-jwt requires --gateway-jwt-header, --gateway-jwt-jwks-url, --gateway-jwt-issuer, and --gateway-jwt-audience.'
            );
          }
          gatewayJwtJwksUrl = validateHttpsOriginOrPath(
            gatewayJwtJwksUrl,
            '--gateway-jwt-jwks-url'
          );
        }
        if (!gatewayJwtEmails && !gatewayJwtDomains) {
          throw new WizardError(
            'invalid_access',
            'gateway-jwt mode requires --gateway-jwt-emails or --gateway-jwt-domains.'
          );
        }
      } else if (accessMode === 'vpn-lan') {
        bindAddress = validateBindAddress(bindAddress, '--bind');
        if (!options.explicitFlags.has('publicUrl') && !saved?.settings.publicUrl) {
          const bindHost = isIP(bindAddress) === 6 ? `[${bindAddress}]` : bindAddress;
          publicUrl = `http://${bindHost}:${port}`;
        } else {
          publicUrl = validatePublicUrl(publicUrl, 'PANOPTES_PUBLIC_URL');
        }
      }
    }

    // --- Fast-path for --mode kubernetes (Helm values + secret creation snippet) ---
    if (mode === 'kubernetes') {
      mkdirSync(installDir, { recursive: true, mode: 0o700 });
      if (process.platform !== 'win32') chmodSync(installDir, 0o700);

      const valuesPath = options.k8sValuesOut || join(installDir, 'panoptes-values.yaml');
      const secretsScriptPath = join(dirname(valuesPath), 'k8s-create-secrets.sh');
      const k8sPlan = {
        mode: 'kubernetes',
        dbName: options.dbName,
        publicUrl,
        scanner: {
          enabled: scannerEnabled,
          nucleiPassive,
          nucleiHosts,
        },
        access: {
          mode: accessMode,
          allowedHosts,
          tailscaleAuth,
          proxyType,
          proxyAuth,
          trustedProxyIps,
          trustedProxyEmails,
          trustedProxyDomains,
          trustedProxyRequiredGroup,
          cfTeam,
          cfIssuer,
          cfAud,
          cfEmails,
          oidcPreset,
          oidcIssuer,
          oidcClientId,
          oidcAllowedDomains,
          oidcAllowedEmails,
          oidcAdminGroups,
          oidcScopes,
          oidcLabel,
          gatewayJwtProvider,
          gatewayJwtHeader,
          gatewayJwtJwksUrl,
          gatewayJwtIssuer,
          gatewayJwtAudience,
          gatewayJwtAwsRegion,
          gatewayJwtAwsSigner,
          gatewayJwtEmails,
          gatewayJwtDomains,
        },
        kubernetes: {
          namespace: k8sNamespace,
          releaseName: k8sRelease,
          dbMode: k8sDbMode,
          cnpgCluster: k8sCnpgCluster,
          cnpgNamespace: k8sCnpgNamespace || k8sNamespace,
          dbHost: k8sDbHost,
          dbCidrs: k8sDbCidrs,
          ingressClass: k8sIngressClass,
          ingressNs: k8sIngressNs,
          externalTls: k8sExternalTls,
          egressCidrs: k8sEgressCidrs,
          ipv6Egress: k8sIpv6Egress,
          storageSize: k8sStorageSize,
          valuesPath,
        },
      };

      const valuesYaml = renderKubernetesValuesYaml(k8sPlan);
      const secretsScript = renderKubernetesSecretsScript(k8sPlan);
      writeFileAtomic(valuesPath, valuesYaml, 0o600);
      writeFileAtomic(secretsScriptPath, secretsScript, 0o700);

      const oidcMeta =
        accessMode === 'oidc'
          ? renderOidcPresetTemplate({
              preset: oidcPreset,
              publicUrl,
              issuer: oidcIssuer,
              clientId: oidcClientId,
              allowedDomains: oidcAllowedDomains,
              allowedEmails: oidcAllowedEmails,
              adminGroups: oidcAdminGroups,
              scopes: oidcScopes,
              label: oidcLabel,
            })
          : null;

      const adminBootstrapCommand = renderAdminBootstrapCommand({
        mode: 'kubernetes',
        namespace: k8sNamespace,
        releaseName: k8sRelease,
        email: options.adminEmail || 'owner@example.com',
        name: options.adminName || 'Desk owner',
      });

      const k8sResult = {
        exitCode: 0,
        mode: 'kubernetes',
        demo: false,
        dryRun: options.dryRun,
        noLaunch: true,
        installDir,
        hostDir: options.hostDir || installDir,
        composeBinary: null,
        dbName: options.dbName,
        publicUrl,
        channel: options.channel,
        accessMode,
        scannerEnabled,
        oidcPreset: oidcMeta ? oidcMeta.preset : undefined,
        oidcCallbackUrl: oidcMeta ? oidcMeta.callbackUrl : undefined,
        oidcNotes: oidcMeta ? oidcMeta.notes : undefined,
        adminBootstrapCommand,
        kubernetesValuesPath: valuesPath,
        kubernetesSecretsScriptPath: secretsScriptPath,
        kubernetes: {
          namespace: k8sNamespace,
          releaseName: k8sRelease,
          dbMode: k8sDbMode,
          cnpgCluster: k8sCnpgCluster,
          cnpgNamespace: k8sCnpgNamespace || k8sNamespace,
          externalTls: k8sExternalTls,
          egressCidrs: k8sEgressCidrs,
          valuesYaml,
          secretsScript,
        },
        files: {
          [basename(valuesPath)]: 'created',
          'k8s-create-secrets.sh': 'created',
        },
      };

      if (options.json) {
        output.write(JSON.stringify(k8sResult, null, 2) + '\n');
      } else {
        output.write(renderSummaryCard(k8sResult, fmt));
      }
      return k8sResult;
    }

    // --- Step 3: Agent & AI Model Keys ---
    let aiProvider = demo ? 'none' : options.aiProvider;
    let aiKeyValue = '';
    let aiKeySourceFile = demo ? '' : options.aiKeyFile;
    let ollamaUrl = options.ollamaUrl;
    let llamacppUrl = options.llamacppUrl;
    let litellmUrl = options.litellmUrl;
    let litellmPrivateNetwork = options.litellmPrivateNetwork;
    let litellmInsecureHttp = options.litellmInsecureHttp;
    let dailyCapUsd = options.dailyCapUsd;
    let monthlyCapUsd = options.monthlyCapUsd;
    let zdr = options.zdr;

    const promptSpendCaps = async () => {
      const dailyRaw = await prompter.ask(
        '  Preferred daily spend cap in USD (0-100, enforced in Settings -> Models & budget)',
        String(dailyCapUsd)
      );
      const monthlyRaw = await prompter.ask(
        '  Preferred monthly spend cap in USD (0-100)',
        String(monthlyCapUsd)
      );
      dailyCapUsd = Number(dailyRaw);
      monthlyCapUsd = Number(monthlyRaw);
      if (
        !Number.isFinite(dailyCapUsd) ||
        !Number.isFinite(monthlyCapUsd) ||
        dailyCapUsd < 0 ||
        monthlyCapUsd < 0 ||
        monthlyCapUsd > 100 ||
        dailyCapUsd > monthlyCapUsd
      ) {
        throw new WizardError(
          'invalid_argument',
          'Spend caps must be between 0 and 100 USD, with daily cap <= monthly cap.'
        );
      }
    };

    if (interactive && !demo) {
      output.write('\n' + fmt.bold('Step 3 of 6: Agent and AI Model Keys (Optional)') + '\n');
      output.write(
        '  A 32-byte host vault key (secrets/model-key-encryption.private, mode 0400) is created\n' +
          '  automatically so administrators can store encrypted keys in Settings -> Models & budget.\n' +
          '  All AI features stay draft-only and off until an administrator enables them.\n'
      );
      output.write('  [1] Deterministic-only / configure later in UI (default)\n');
      output.write('  [2] OpenRouter (multi-model with ZDR routing)\n');
      output.write('  [3] Anthropic\n');
      output.write('  [4] OpenAI\n');
      output.write('  [5] Google Gemini\n');
      output.write('  [6] Local Ollama (loopback inference, zero external calls)\n');
      output.write(
        '  [7] Local llama.cpp (llama-server loopback inference, zero external calls)\n'
      );
      output.write('  [8] LiteLLM AI Gateway (self-hosted OpenAI/Anthropic proxy)\n');
      const aiChoice = await prompter.ask('  Choose AI model provider [1-8]', '1');
      const aiIdx = Number.parseInt(aiChoice, 10) - 1;
      if (aiIdx >= 0 && aiIdx < SUPPORTED_AI_PROVIDERS.length) {
        aiProvider = SUPPORTED_AI_PROVIDERS[aiIdx] ?? 'none';
      }

      if (aiProvider === 'ollama') {
        ollamaUrl = validatePublicUrl(
          await prompter.ask('  Local Ollama endpoint URL', DEFAULT_OLLAMA_URL),
          'PANOPTES_OLLAMA_BASE_URL'
        );
        const token = await prompter.askSecret(
          '  Optional Ollama bearer token (press Enter for local-no-auth)'
        );
        aiKeyValue = token || 'local-no-auth';
      } else if (aiProvider === 'llamacpp') {
        llamacppUrl = validatePublicUrl(
          await prompter.ask('  Local llama.cpp (llama-server) endpoint URL', DEFAULT_LLAMACPP_URL),
          'PANOPTES_LLAMACPP_BASE_URL'
        );
        const token = await prompter.askSecret(
          '  Optional llama-server --api-key bearer token (press Enter for local-no-auth)'
        );
        aiKeyValue = token || 'local-no-auth';
      } else if (aiProvider === 'litellm') {
        output.write(
          '  Disclosure: When enabled by an administrator, redacted case or audit evidence leaves\n' +
            '  this host to your gateway, and from there to the models it routes to, under your\n' +
            '  daily/monthly spend caps. The key is saved to secrets/litellm.key (mode 0400) and never\n' +
            '  written to .env.\n'
        );
        litellmUrl = validateGatewayUrl(
          await prompter.ask(
            '  LiteLLM gateway URL (a path such as /proxy/v1 is fine)',
            litellmUrl || 'https://gateway.example.com'
          ),
          'PANOPTES_LITELLM_BASE_URL'
        );
        litellmPrivateNetwork = await prompter.confirm(
          '  Does this gateway have a private address (LAN, VPN or cluster)?',
          litellmPrivateNetwork || isPrivateGatewayUrl(litellmUrl)
        );
        if (litellmUrl.startsWith('http://') && isPrivateGatewayUrl(litellmUrl)) {
          litellmInsecureHttp = await prompter.confirm(
            '  Plain HTTP sends the key and case evidence unencrypted. Allow it on this network?',
            litellmInsecureHttp
          );
        }
        const keyInput = await prompter.askSecret(
          '  LiteLLM virtual API key (press Enter for an OIDC broker, or to paste it in the console later)'
        );
        if (keyInput) {
          if (!validateProviderKey('litellm', keyInput)) {
            throw new WizardError('invalid_argument', 'Invalid LiteLLM API key format.');
          }
          aiKeyValue = keyInput;
        }
        await promptSpendCaps();
      } else if (aiProvider !== 'none') {
        output.write(
          `  Disclosure: When enabled by an administrator, redacted case or audit evidence leaves\n` +
            `  this host to ${aiProvider} under your daily/monthly spend caps. Key is saved to\n` +
            `  secrets/${aiProvider}.key (mode 0400) and never written to .env.\n`
        );
        const keyInput = await prompter.askSecret(`  ${aiProvider} API key`);
        if (keyInput) {
          if (!validateProviderKey(aiProvider, keyInput)) {
            throw new WizardError(
              'invalid_api_key',
              `The ${aiProvider} API key format did not match the expected provider pattern.`
            );
          }
          aiKeyValue = keyInput;
          await promptSpendCaps();
          zdr = await prompter.confirm('  Require Zero Data Retention (ZDR) endpoints?', true);
          output.write(
            `  ${fmt.pill('pass', 'pass')} ${aiProvider} key validated (${maskSecretValue(aiKeyValue, aiProvider)}).\n`
          );
        } else {
          aiProvider = 'none';
        }
      }
    } else if (aiKeySourceFile && aiProvider !== 'none') {
      const rawKey = readFileSync(aiKeySourceFile, 'utf8').trim();
      if (!validateProviderKey(aiProvider, rawKey)) {
        throw new WizardError(
          'invalid_api_key',
          `Key in ${aiKeySourceFile} did not match expected format for ${aiProvider}.`
        );
      }
      aiKeyValue = rawKey;
    }

    if (aiProvider === 'litellm') {
      // Only an administrator's attestation in the console turns this on for a gateway.
      zdr = false;
      if (litellmUrl && isPrivateGatewayUrl(litellmUrl)) {
        litellmPrivateNetwork = true;
        if (litellmUrl.startsWith('http://') && !litellmInsecureHttp) {
          throw new WizardError(
            'invalid_url',
            'Plain HTTP to a gateway on a private network needs --litellm-insecure-http. Use https:// if the gateway supports it.'
          );
        }
      }
    }

    // --- Step 4: Optional Cloud / SCM / Identity / Alert Providers ---
    let providers = {
      workerEnv: {},
      secretWrites: [],
      configured: [],
      hostedDriftHosts: [],
      hasWorkerEnv: false,
      githubTokenFile: false,
      awsCredsFile: false,
      gcpSaFile: false,
      azureCredsFile: false,
      googleWorkspaceSaFile: false,
    };

    if (interactive && !demo) {
      output.write(
        '\n' + fmt.bold('Step 4 of 6: Cloud, SCM, Identity, and Alert Integrations') + '\n'
      );
      providers = await promptProviderMenu(prompter, output, fmt, mode, scannerEnabled);
      // Resolve bare-metal SA path placeholders if selected.
      if (providers.workerEnv.PANOPTES_PROVIDER_GCP_SA_FILE === '__BARE_METAL_GCP_SA__') {
        providers.workerEnv.PANOPTES_PROVIDER_GCP_SA_FILE = join(
          installDir,
          'secrets',
          'gcp-sa.json'
        );
      }
      if (
        providers.workerEnv.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_SA_FILE === '__BARE_METAL_GWS_SA__'
      ) {
        providers.workerEnv.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_SA_FILE = join(
          installDir,
          'secrets',
          'google-workspace-sa.json'
        );
      }
    }

    // --- Step 5: Automatic Updates, Daily Backups & MCP Quick-Config ---
    let autoupdate = options.autoupdate || (interactive ? 'latest' : 'manual');
    let dailyBackup = options.dailyBackup ?? (interactive ? true : false);
    let mcpConfig = options.mcpConfig ?? (interactive ? true : false);
    let channel = options.channel;

    if (interactive) {
      output.write(
        '\n' + fmt.bold('Step 5 of 6: Automatic Updates, Backups, and MCP Config') + '\n'
      );
      if (mode !== 'bare-metal') {
        output.write(
          '  Automatic verified updates (15-minute check with pre-update backup and rollback):\n'
        );
        output.write('    [1] Stable (latest) -- reviewed tagged releases (default)\n');
        output.write('    [2] Main (main) -- continuous verified main builds\n');
        output.write(
          '    [3] Nightly (nightly) -- daily verified builds with latest upstream scanners\n'
        );
        output.write('    [4] Manual only (off)\n');
        const auChoice = await prompter.ask('  Update channel [1-4]', '1');
        if (auChoice === '2') {
          autoupdate = 'main';
          channel = 'main';
        } else if (auChoice === '3') {
          autoupdate = 'nightly';
          channel = 'nightly';
        } else if (auChoice === '4') {
          autoupdate = 'manual';
        } else {
          autoupdate = 'latest';
          channel = 'latest';
        }
      } else {
        autoupdate = 'manual';
      }

      dailyBackup = await prompter.confirm(
        `  Enable automated daily local backups (retains ${DEFAULT_BACKUP_RETAIN_DAYS} days in ${join(installDir, 'backups', 'daily')})?`,
        true
      );
      mcpConfig = await prompter.confirm(
        '  Generate ready-to-paste MCP configs for Claude Code, Codex, Cursor, and Antigravity?',
        true
      );
    } else if (autoupdate !== 'manual' && !options.explicitFlags.has('channel')) {
      channel = autoupdate;
    }

    // --- Step 6: Generate Hardened Configs & Launch ---
    if (!options.json) {
      output.write(
        '\n' + fmt.bold('Step 6 of 6: Generate Hardened Configuration and Verify') + '\n'
      );
    }

    mkdirSync(installDir, { recursive: true, mode: 0o700 });
    if (process.platform !== 'win32') chmodSync(installDir, 0o700);
    const secretsDir = join(installDir, 'secrets');
    mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
    if (process.platform !== 'win32') chmodSync(secretsDir, 0o700);
    mkdirSync(join(installDir, 'logs'), { recursive: true, mode: 0o700 });

    const filesReport = {};

    // 1. Always generate 32-byte host vault key (0400, idempotent!)
    const vaultKeyPath = join(secretsDir, 'model-key-encryption.private');
    filesReport['secrets/model-key-encryption.private'] = writeProtectedFileOnce(
      vaultKeyPath,
      `${generateVaultKeyHex()}\n`,
      0o400
    );

    // 2. Optional AI provider key file (0400, idempotent!)
    let hasAiKeyFile = false;
    if (aiProvider !== 'none' && aiKeyValue) {
      const keyRel = join('secrets', `${aiProvider}.key`);
      filesReport[keyRel] = writeProtectedFileOnce(
        join(installDir, keyRel),
        `${aiKeyValue}\n`,
        0o400
      );
      hasAiKeyFile = true;
    }

    // 3. Optional OIDC client secret file (0400, idempotent!)
    let hasOidcSecret = false;
    if (accessMode === 'oidc') {
      const oidcRel = join('secrets', 'oidc-client-secret.private');
      if (oidcSecretValue) {
        filesReport[oidcRel] = writeProtectedFileOnce(
          join(installDir, oidcRel),
          `${oidcSecretValue}\n`,
          0o400
        );
        hasOidcSecret = true;
      } else if (oidcSecretSourceFile) {
        filesReport[oidcRel] = copySecretFileOnce(oidcSecretSourceFile, join(installDir, oidcRel));
        hasOidcSecret = true;
      } else if (existsSync(join(installDir, oidcRel))) {
        filesReport[oidcRel] = 'preserved';
        hasOidcSecret = true;
      }
    }

    // 3b. Auto-generate 32-byte shared proxy secret (0400, idempotent!) for forward-auth reverse proxy
    let hasTrustedProxySecret = false;
    let trustedProxySecretPath = '';
    if (accessMode === 'reverse-proxy' && proxyAuth !== 'builtin') {
      const proxySecretRel = join('secrets', 'trusted_proxy_secret');
      trustedProxySecretPath = join(installDir, proxySecretRel);
      filesReport[proxySecretRel] = writeProtectedFileOnce(
        trustedProxySecretPath,
        `${generateUrlSafePassword(32)}\n`,
        0o400
      );
      hasTrustedProxySecret = true;
    }

    // 4. Optional provider secret files (0400, idempotent!)
    for (const item of providers.secretWrites) {
      const destPath = join(installDir, item.destRel);
      if (item.type === 'copy') {
        filesReport[item.destRel] = copySecretFileOnce(item.source, destPath);
      } else {
        filesReport[item.destRel] = writeProtectedFileOnce(destPath, item.content, 0o400);
      }
    }

    const plan = {
      mode,
      demo,
      installDir,
      hostDir: options.hostDir || installDir,
      projectName,
      dbName,
      port,
      clientPort,
      dbPort,
      publicUrl,
      channel,
      secrets: {
        postgresPassword: generateUrlSafePassword(24),
        appDbPassword: generateUrlSafePassword(24),
        scannerDbPassword: generateUrlSafePassword(24),
        usageSecret: randomBytes(32).toString('hex'),
      },
      scanner: {
        enabled: scannerEnabled,
        nucleiPassive,
        nucleiHosts,
      },
      access: {
        mode: accessMode,
        allowedHosts,
        bindAddress,
        vpnTlsTemplate,
        tailscaleAuth,
        proxyType,
        proxyAuth,
        trustedProxyIps,
        trustedProxyEmails,
        trustedProxyDomains,
        trustedProxyRequiredGroup,
        trustedProxyEmailHeader,
        trustedProxyNameHeader,
        trustedProxyGroupsHeader,
        hasTrustedProxySecret,
        cfTeam,
        cfIssuer,
        cfAud,
        cfEmails,
        oidcPreset,
        oidcIssuer,
        oidcClientId,
        oidcAllowedDomains,
        oidcAllowedEmails,
        oidcAdminGroups,
        oidcScopes,
        oidcLabel,
        hasOidcSecret,
        gatewayJwtProvider,
        gatewayJwtHeader,
        gatewayJwtJwksUrl,
        gatewayJwtIssuer,
        gatewayJwtAudience,
        gatewayJwtAwsRegion,
        gatewayJwtAwsSigner,
        gatewayJwtEmails,
        gatewayJwtDomains,
      },
      ai: {
        provider: aiProvider,
        hasKeyFile: hasAiKeyFile,
        ollamaUrl,
        llamacppUrl,
        litellmUrl,
        litellmPrivateNetwork,
        litellmInsecureHttp,
        dailyCapUsd,
        monthlyCapUsd,
        zdr,
      },
      providers,
    };

    // 5. Write .env (0600, idempotent!)
    filesReport['.env'] = writeProtectedFileOnce(
      join(installDir, '.env'),
      renderDotEnv(plan),
      0o600
    );

    // 6. Write worker.env (0600, idempotent!) when providers configured
    if (providers.hasWorkerEnv) {
      filesReport['worker.env'] = writeProtectedFileOnce(
        join(installDir, 'worker.env'),
        renderWorkerEnv(plan),
        0o600
      );
    }

    // 7. Write scanner.env (0600, idempotent!) when scanner enabled
    if (scannerEnabled) {
      filesReport['scanner.env'] = writeProtectedFileOnce(
        join(installDir, 'scanner.env'),
        renderScannerEnv(plan),
        0o600
      );
    }

    // 8. Write compose.local.yaml (0600, idempotent!) for container modes
    if (mode !== 'bare-metal') {
      filesReport['compose.local.yaml'] = writeProtectedFileOnce(
        join(installDir, 'compose.local.yaml'),
        renderComposeLocalYaml(plan),
        0o600
      );
    }

    // 8b. Write Tailscale Serve helper script (0700) when tailscale mode is selected
    let tailscaleScriptPath = '';
    if (accessMode === 'tailscale' && !accessKept) {
      tailscaleScriptPath = join(installDir, 'tailscale-serve.sh');
      writeFileAtomic(
        tailscaleScriptPath,
        renderTailscaleServeScript({ publicUrl, port, tailscaleAuth }),
        0o700
      );
      filesReport['tailscale-serve.sh'] = 'created';
    }

    // 8c. Write hardened reverse proxy / internal TLS config file under proxy/ (0600)
    let reverseProxySnippet = '';
    let proxyConfigPath = '';
    if (accessMode === 'reverse-proxy' && !accessKept) {
      reverseProxySnippet = renderReverseProxySnippet({
        proxyType,
        publicUrl,
        port,
        proxyAuth,
        trustedProxyIps,
        emailHeader: trustedProxyEmailHeader,
        nameHeader: trustedProxyNameHeader,
        groupsHeader: trustedProxyGroupsHeader,
        secretFileRel: 'secrets/trusted_proxy_secret',
      });
      const proxyDir = join(installDir, 'proxy');
      mkdirSync(proxyDir, { recursive: true, mode: 0o700 });
      if (process.platform !== 'win32') chmodSync(proxyDir, 0o700);
      const cfgName = proxyConfigFilename(proxyType);
      proxyConfigPath = join(proxyDir, cfgName);
      writeFileAtomic(proxyConfigPath, reverseProxySnippet, 0o600);
      filesReport[join('proxy', cfgName)] = 'created';
    } else if (accessMode === 'vpn-lan' && vpnTlsTemplate !== 'none') {
      reverseProxySnippet = renderReverseProxySnippet({
        proxyType: vpnTlsTemplate,
        publicUrl,
        port,
        proxyAuth: 'builtin',
        internalTls: true,
      });
      const proxyDir = join(installDir, 'proxy');
      mkdirSync(proxyDir, { recursive: true, mode: 0o700 });
      if (process.platform !== 'win32') chmodSync(proxyDir, 0o700);
      const cfgName = proxyConfigFilename(vpnTlsTemplate);
      proxyConfigPath = join(proxyDir, cfgName);
      writeFileAtomic(proxyConfigPath, reverseProxySnippet, 0o600);
      filesReport[join('proxy', cfgName)] = 'created';
    }

    // 9. MCP quickstart snippet (0600, redacted placeholder only)
    const mcpUrl =
      accessMode === 'cloudflare-access' || isNonCloudflareGatewayAccess(plan.access)
        ? `http://127.0.0.1:${clientPort}/mcp`
        : `http://127.0.0.1:${port}/mcp`;
    let mcpQuickstartPath = '';
    if (mcpConfig) {
      mcpQuickstartPath = join(installDir, 'mcp-quickstart.json');
      writeFileAtomic(mcpQuickstartPath, renderMcpQuickstartConfig({ mcpUrl }), 0o600);
      filesReport['mcp-quickstart.json'] = 'created';
    }

    // 10. Auto-update, Daily backup & Bare-metal service unit generation
    const autoupdateUnits = [];
    const backupUnits = [];
    const serviceCommands = [];
    // install.sh runs this wizard in a container only when the host has no Node.js 24. The timers
    // run on the host, so there they cannot work yet.
    const inContainer = plan.hostDir !== installDir;
    const timerDoctor = inContainer ? 'warn' : 'pass';
    let autoupdateDoctor = autoupdate === 'manual' ? 'not_run' : timerDoctor;
    let dailyBackupDoctor = dailyBackup ? timerDoctor : 'not_run';
    const onHost = (path) => pathOnHost(path, { installDir, hostDir: plan.hostDir });

    const canEnableServices = !options.dryRun && !options.noServiceEnable && !options.noLaunch;

    if (mode === 'bare-metal') {
      const svcDir = join(installDir, 'services');
      mkdirSync(svcDir, { recursive: true, mode: 0o700 });
      const templates = renderBareMetalServiceTemplates({
        installDir: plan.hostDir,
        platform,
        nodePath,
        includeScanner: scannerEnabled,
        bindAddress,
      });
      for (const [filename, content] of Object.entries(templates)) {
        const dest = join(svcDir, filename);
        writeFileAtomic(dest, content, 0o600);
        filesReport[join('services', filename)] = 'created';
      }
    }

    if (autoupdate !== 'manual' && mode !== 'bare-metal') {
      filesReport['autoupdate.env'] = writeProtectedFileOnce(
        join(installDir, 'autoupdate.env'),
        `${envLine('PANOPTES_AUTOUPDATE_CHANNEL', autoupdate)}\n`,
        0o600
      );
      if (platform === 'linux') {
        const systemdDir = join(homeDir, '.config', 'systemd', 'user');
        const targetDir = canEnableServices ? systemdDir : join(installDir, 'systemd');
        mkdirSync(targetDir, { recursive: true, mode: 0o700 });
        const units = renderLinuxAutoupdateUnits({
          installDir: plan.hostDir,
          channel: autoupdate,
          nodePath,
        });
        const svcFile = join(targetDir, 'panoptes-autoupdate.service');
        const tmrFile = join(targetDir, 'panoptes-autoupdate.timer');
        writeFileAtomic(svcFile, units.service, 0o644);
        writeFileAtomic(tmrFile, units.timer, 0o644);
        autoupdateUnits.push(svcFile, tmrFile);
        if (canEnableServices) {
          const reload = exec('systemctl', ['--user', 'daemon-reload']);
          const enable =
            reload.status === 0
              ? exec('systemctl', ['--user', 'enable', '--now', 'panoptes-autoupdate.timer'])
              : reload;
          if (enable.status !== 0) {
            autoupdateDoctor = 'warn';
            serviceCommands.push(
              'systemctl --user daemon-reload && systemctl --user enable --now panoptes-autoupdate.timer'
            );
          }
        } else {
          serviceCommands.push(
            `cp ${onHost(svcFile)} ${onHost(tmrFile)} ~/.config/systemd/user/ && systemctl --user daemon-reload && systemctl --user enable --now panoptes-autoupdate.timer`
          );
        }
      } else if (platform === 'darwin') {
        const launchDir = canEnableServices
          ? join(homeDir, 'Library', 'LaunchAgents')
          : join(installDir, 'launchd');
        mkdirSync(launchDir, { recursive: true, mode: 0o755 });
        const plistFile = join(launchDir, 'io.eventools.panoptes.autoupdate.plist');
        writeFileAtomic(
          plistFile,
          renderMacLaunchAgentAutoupdate({
            installDir: plan.hostDir,
            channel: autoupdate,
            nodePath,
          }),
          0o644
        );
        autoupdateUnits.push(plistFile);
        serviceCommands.push(`launchctl load -w ${onHost(plistFile)}`);
      }
    }

    if (dailyBackup) {
      if (platform === 'linux') {
        const targetDir = canEnableServices
          ? join(homeDir, '.config', 'systemd', 'user')
          : join(installDir, 'systemd');
        mkdirSync(targetDir, { recursive: true, mode: 0o700 });
        const units = renderLinuxBackupUnits({
          installDir: plan.hostDir,
          retainDays: options.retainDays,
          nodePath,
        });
        const svcFile = join(targetDir, 'panoptes-backup.service');
        const tmrFile = join(targetDir, 'panoptes-backup.timer');
        writeFileAtomic(svcFile, units.service, 0o644);
        writeFileAtomic(tmrFile, units.timer, 0o644);
        backupUnits.push(svcFile, tmrFile);
        if (canEnableServices) {
          const reload = exec('systemctl', ['--user', 'daemon-reload']);
          const enable =
            reload.status === 0
              ? exec('systemctl', ['--user', 'enable', '--now', 'panoptes-backup.timer'])
              : reload;
          if (enable.status !== 0) {
            dailyBackupDoctor = 'warn';
            serviceCommands.push(
              'systemctl --user daemon-reload && systemctl --user enable --now panoptes-backup.timer'
            );
          }
        } else {
          serviceCommands.push(
            `cp ${onHost(svcFile)} ${onHost(tmrFile)} ~/.config/systemd/user/ && systemctl --user daemon-reload && systemctl --user enable --now panoptes-backup.timer`
          );
        }
      } else if (platform === 'darwin') {
        const launchDir = canEnableServices
          ? join(homeDir, 'Library', 'LaunchAgents')
          : join(installDir, 'launchd');
        mkdirSync(launchDir, { recursive: true, mode: 0o755 });
        const plistFile = join(launchDir, 'io.eventools.panoptes.backup.plist');
        writeFileAtomic(
          plistFile,
          renderMacLaunchAgentBackup({
            installDir: plan.hostDir,
            retainDays: options.retainDays,
            nodePath,
          }),
          0o644
        );
        backupUnits.push(plistFile);
        serviceCommands.push(`launchctl load -w ${onHost(plistFile)}`);
      }
    }

    // 11. Compose config validation + pull/migrate/up + /healthz wait + optional admin bootstrap
    const doctor = {
      composeConfig: 'not_run',
      health: 'not_run',
      healthDetail: '',
      autoupdate: autoupdateDoctor,
      dailyBackup: dailyBackupDoctor,
    };
    let adminBootstrap = null;

    const savedFiles = saved?.composeFiles ?? [];
    const composeBaseFiles = savedFiles.length > 0 ? [...savedFiles] : ['docker-compose.yml'];
    if (accessMode === 'cloudflare-access' && !composeBaseFiles.includes('compose.access.yaml')) {
      composeBaseFiles.push('compose.access.yaml');
    }
    if (!composeBaseFiles.includes('compose.local.yaml')) {
      composeBaseFiles.push('compose.local.yaml');
    }
    const composeProfiles = new Set(saved?.profiles);
    if (scannerEnabled) composeProfiles.add('scanner');

    // A file that .env lists but the directory lacks must fail the Compose check, not skip it.
    const allComposeFilesPresent =
      mode !== 'bare-metal' &&
      composeBaseFiles.every(
        (file) => savedFiles.includes(file) || existsSync(resolve(installDir, file))
      );

    if (mode !== 'bare-metal' && allComposeFilesPresent && runtime.composeBinary) {
      const composeArgs = [
        ...runtime.composeArgs,
        ...composeBaseFiles.flatMap((file) => ['-f', file]),
        ...[...composeProfiles].flatMap((profile) => ['--profile', profile]),
      ];
      const checkRes = exec(runtime.composeBinary, [...composeArgs, 'config', '-q'], {
        cwd: installDir,
        timeoutMs: 20_000,
      });
      if (options.noLaunch && checkRes.error?.code === 'ENOENT') {
        // The desk image has no container runtime. install.sh validates on the host instead.
        doctor.composeConfigDetail = `${runtime.composeBinary} is not available here`;
      } else if (checkRes.status !== 0) {
        doctor.composeConfig = 'fail';
        throw new WizardError(
          'compose_invalid',
          `Compose configuration validation failed: ${(checkRes.stderr || checkRes.stdout).trim()}`
        );
      } else {
        doctor.composeConfig = 'pass';
      }

      if (!options.dryRun && !options.noLaunch) {
        if (!options.json) {
          output.write(`  Pulling Panoptes images (${channel})...\n`);
        }
        const pullRes = exec(runtime.composeBinary, [...composeArgs, 'pull'], {
          cwd: installDir,
          timeoutMs: 300_000,
          inheritStdio: !options.json,
        });
        if (pullRes.status !== 0) {
          throw new WizardError(
            'pull_failed',
            `Image pull failed: ${(pullRes.stderr || pullRes.stdout).trim()}`
          );
        }

        // An earlier installation's data needs moving before PostgreSQL 19 can start on it.
        // Loaded here because the Helm generator runs without the rest of the Compose bundle.
        const { UPGRADE_CHECK, UPGRADE_NEEDED } = await import('./db-upgrade.mjs');
        const dataRes = exec(
          runtime.composeBinary,
          [
            ...composeArgs,
            'run',
            '--rm',
            '--no-deps',
            '-T',
            '--entrypoint',
            'sh',
            'db',
            '-c',
            UPGRADE_CHECK,
          ],
          { cwd: installDir, timeoutMs: 60_000 }
        );
        if ((dataRes.stdout ?? '').includes(UPGRADE_NEEDED)) {
          throw new WizardError(
            'database_upgrade_required',
            'This installation still holds PostgreSQL 17 data. Nothing was restarted. In ' +
              plan.hostDir +
              ', run node scripts/db-upgrade.mjs, then docker compose up -d --wait.' +
              (existsSync(join(installDir, 'docker-compose.postgres17.yml'))
                ? ' To stay on PostgreSQL 17 instead, first copy docker-compose.postgres17.yml over docker-compose.yml.'
                : '')
          );
        }

        if (!options.json) {
          output.write('  Starting PostgreSQL, running migrations, and launching services...\n');
        }
        const upArgs = composeSupportsWait(runtime, exec, installDir)
          ? [...composeArgs, 'up', '-d', '--wait']
          : [...composeArgs, 'up', '-d'];
        const upRes = exec(runtime.composeBinary, upArgs, {
          cwd: installDir,
          timeoutMs: 300_000,
          inheritStdio: !options.json,
        });
        if (upRes.status !== 0) {
          throw new WizardError(
            'launch_failed',
            `Service startup failed: ${(upRes.stderr || upRes.stdout).trim()}`
          );
        }

        const healthUrl = `http://127.0.0.1:${port}/healthz`;
        const health = await waitForHealth(healthUrl, 60, deps);
        if (health.ok) {
          doctor.health = 'pass';
          doctor.healthDetail = `${health.migrations} migrations applied`;
        } else {
          doctor.health = 'fail';
          doctor.healthDetail = health.reason;
        }

        if (demo && health.ok) {
          const seedRes = exec(
            runtime.composeBinary,
            [
              ...composeArgs,
              'exec',
              '-T',
              '-e',
              'PANOPTES_DEMO_SEED=true',
              'api',
              'node',
              '/opt/desk/api/bin/demo-seed.js',
            ],
            {
              cwd: installDir,
              timeoutMs: 60_000,
              inheritStdio: !options.json,
            }
          );
          if (seedRes.status !== 0) {
            doctor.health = 'fail';
            doctor.healthDetail = `demo seed failed: ${(seedRes.stderr || seedRes.stdout || 'non-zero exit').trim()}`;
          }
        }

        // Optional local admin bootstrap via --password-stdin (never argv, never logged)
        if (health.ok && !demo) {
          if (
            options.bootstrapAdmin &&
            options.adminEmail &&
            options.adminName &&
            options.adminPasswordFile
          ) {
            const pwRaw = readFileSync(options.adminPasswordFile, 'utf8').replace(/\r?\n$/, '');
            adminBootstrap = bootstrapLocalAdmin(
              {
                mode,
                runtime,
                composeArgs,
                installDir,
                email: options.adminEmail,
                name: options.adminName,
                password: pwRaw,
              },
              { exec }
            );
          } else if (interactive) {
            const wantAdmin = await prompter.confirm(
              '  Create initial local administrator account now (password piped safely via --password-stdin)?',
              true
            );
            if (wantAdmin) {
              const admEmail = assertSingleLine(
                await prompter.ask('  Initial admin email', options.adminEmail || ''),
                'admin email'
              ).toLowerCase();
              const admName = assertSingleLine(
                await prompter.ask(
                  '  Initial admin display name',
                  options.adminName || 'Desk owner'
                ),
                'admin name'
              );
              const admPass = await prompter.askSecret(
                '  Initial admin password (12-128 chars, masked, sent via stdin)'
              );
              const admConfirm = await prompter.askSecret('  Confirm initial admin password');
              if (admPass !== admConfirm) {
                throw new WizardError('invalid_argument', 'Admin passwords did not match.');
              }
              adminBootstrap = bootstrapLocalAdmin(
                {
                  mode,
                  runtime,
                  composeArgs,
                  installDir,
                  email: admEmail,
                  name: admName,
                  password: admPass,
                },
                { exec }
              );
            }
          }
        }
      } else {
        doctor.healthDetail = options.dryRun ? 'dry-run skipped launch' : 'launch deferred to host';
      }
    } else if (mode === 'bare-metal') {
      doctor.healthDetail = 'build and start bare-metal services to verify';
    }

    const oidcMetaResult =
      accessMode === 'oidc'
        ? renderOidcPresetTemplate({
            preset: oidcPreset,
            publicUrl,
            issuer: oidcIssuer,
            clientId: oidcClientId,
            allowedDomains: oidcAllowedDomains,
            allowedEmails: oidcAllowedEmails,
            adminGroups: oidcAdminGroups,
            scopes: oidcScopes,
            label: oidcLabel,
          })
        : null;
    const adminBootstrapCommand = renderAdminBootstrapCommand({
      mode,
      composeBinary: runtime.composeBinary || 'docker',
      email: options.adminEmail || 'owner@example.com',
      name: options.adminName || 'Desk owner',
    });

    const result = {
      exitCode: doctor.health === 'fail' ? 1 : 0,
      mode,
      demo,
      dryRun: options.dryRun,
      noLaunch: options.noLaunch,
      installDir,
      hostDir: plan.hostDir,
      composeBinary: runtime.composeBinary,
      port,
      clientPort,
      dbPort,
      dbName,
      publicUrl,
      mcpUrl,
      channel,
      accessMode,
      accessKept,
      oidcPreset: oidcMetaResult ? oidcMetaResult.preset : undefined,
      oidcCallbackUrl: oidcMetaResult ? oidcMetaResult.callbackUrl : undefined,
      oidcNotes: oidcMetaResult ? oidcMetaResult.notes : undefined,
      adminBootstrapCommand,
      ...(adminBootstrap ? { adminBootstrap } : {}),
      scannerEnabled,
      nucleiPassive,
      nucleiHosts,
      aiProvider,
      hasAiKeyFile,
      ...(aiProvider === 'litellm' ? { litellmUrl } : {}),
      dailyCapUsd,
      monthlyCapUsd,
      zdr,
      providersConfigured: providers.configured,
      autoupdate,
      dailyBackup,
      autoupdateUnits,
      backupUnits,
      serviceCommands,
      ...(inContainer && serviceCommands.length > 0
        ? {
            timerNote: `These timers need Node.js 24 on this host. Install it, then run install.sh again with the same update and backup choices to enable them. The files below expect node at ${nodePath}.`,
          }
        : {}),
      mcpQuickstartPath,
      reverseProxySnippet,
      proxyConfigPath,
      tailscaleScriptPath,
      trustedProxySecretPath,
      files: filesReport,
      doctor,
    };

    if (options.json) {
      output.write(JSON.stringify(result, null, 2) + '\n');
    } else {
      output.write(renderSummaryCard(result, fmt));
    }
    return result;
  } finally {
    prompter.close();
  }
}

if (isCommand(import.meta)) {
  try {
    const parsed = parseWizardArgs(process.argv.slice(2), process.env);
    const outcome = await runWizard(parsed);
    process.exitCode = outcome.exitCode ?? 0;
  } catch (error) {
    process.stderr.write(
      `install-wizard: ${error instanceof Error ? error.message : 'Setup failed.'}\n`
    );
    process.exitCode = 1;
  }
}
