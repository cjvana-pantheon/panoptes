// Secret-safe startup and migration diagnostics for API and migrate entrypoints.
// Never echoes arbitrary error.message text, database URLs, passwords, tokens,
// hostnames, or SQL statements. Only allowlisted static application reasons,
// allowlisted Node/TLS codes, and validated 5-character PostgreSQL SQLSTATEs
// are emitted.

const SAFE_ERROR_NAME_RE = /^[A-Za-z][A-Za-z0-9]{0,60}$/;
const PG_SQLSTATE_RE = /^[0-9A-Z]{5}$/;

export const TRANSIENT_DB_CODES = new Set<string>([
  'ECONNREFUSED',
  'EAI_AGAIN',
  'ENOTFOUND',
  'ETIMEDOUT',
  'ECONNRESET',
  '57P03',
]);

const SAFE_CODE_HINTS: Readonly<Record<string, string>> = {
  ECONNREFUSED:
    'database connection refused; check host, port, service readiness, and NetworkPolicy',
  ENOTFOUND:
    'hostname could not be resolved; check DNS, CoreDNS NetworkPolicy (ports 53 and 5353), and database host',
  EAI_AGAIN:
    'temporary DNS lookup failure; check CoreDNS availability and NetworkPolicy (ports 53 and 5353)',
  ETIMEDOUT: 'connection timed out; check database reachability, firewall, and NetworkPolicy',
  ECONNRESET: 'connection reset by peer; check TLS/sslmode settings or proxy timeout',
  EPIPE: 'connection closed unexpectedly',
  EADDRINUSE: 'listen port is already in use',
  EACCES: 'permission denied binding port or reading mounted secret file',
  ENOENT: 'required file or directory not found; verify mounted secret files and site directory',
  DEPTH_ZERO_SELF_SIGNED_CERT:
    'self-signed TLS certificate; provide CA via NODE_EXTRA_CA_CERTS or adjust sslmode',
  SELF_SIGNED_CERT_IN_CHAIN:
    'self-signed TLS certificate in chain; provide CA via NODE_EXTRA_CA_CERTS or adjust sslmode',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE:
    'untrusted TLS certificate chain; provide CA via NODE_EXTRA_CA_CERTS',
  CERT_HAS_EXPIRED: 'TLS certificate has expired',
  ERR_TLS_CERT_ALTNAME_INVALID:
    'TLS certificate hostname mismatch; check database hostname and sslmode',
  ERR_INVALID_URL:
    'invalid URL format; ensure database passwords use URL-safe characters [a-zA-Z0-9._~-] (e.g. openssl rand -hex 24)',
  '28P01': 'PostgreSQL authentication failed; check username and password',
  '28000': 'PostgreSQL authorization failed; check pg_hba.conf, TLS/sslmode, and role permissions',
  '3D000': 'PostgreSQL database does not exist; create the target database first',
  '42501':
    'PostgreSQL insufficient privilege; owner DATABASE_URL requires CREATEROLE and extension privileges',
  '42P01': 'PostgreSQL relation does not exist; run database migrations before starting the API',
  '57P03': 'PostgreSQL is starting up or not yet accepting connections',
  '53300': 'PostgreSQL too many connections',
};

const EXACT_SAFE_REASONS: Readonly<Record<string, string>> = {
  'Missing database setup.': 'Missing DATABASE_URL or PANOPTES_APP_DB_PASSWORD',
  'Invalid PANOPTES_MIGRATE_WAIT_SECONDS value.':
    'Invalid PANOPTES_MIGRATE_WAIT_SECONDS value (expected integer 0 to 300)',
  'Expected a URL-safe application password of 16 to 128 characters.':
    'Expected a URL-safe application password of 16 to 128 characters -- use only [a-zA-Z0-9._~-], e.g. openssl rand -hex 24',
  'No database migrations found': 'No database migrations found in release package',
  'Installed migration order differs from this release':
    'Installed migration order differs from this release',
  'Expected a limited application role':
    'Expected a limited panoptes_app role (must not be superuser, database owner, or have CREATEROLE/CREATEDB)',
  'Expected a limited scanner role':
    'Expected a limited panoptes_scanner role (must not be superuser, database owner, or have CREATEROLE/CREATEDB)',
  'Application role initialization failed':
    'Application role initialization failed -- verify owner DATABASE_URL has CREATEROLE privileges',
  'Scanner role initialization failed':
    'Scanner role initialization failed -- verify owner DATABASE_URL has CREATEROLE privileges',
  'Unexpected verifier format': 'Unexpected password verifier format',
  'Set the application database URL.': 'Set PANOPTES_APP_DATABASE_URL',
  'Invalid API port.': 'Invalid PANOPTES_PORT (expected 1 to 65535)',
  'Expected an HTTP origin.':
    'Invalid HTTP/HTTPS origin in PANOPTES_PUBLIC_URL or PANOPTES_ALLOWED_ORIGINS',
  'Invalid PANOPTES_ALLOWED_HOSTS entry.': 'Invalid PANOPTES_ALLOWED_HOSTS entry',
  'Invalid client address header.': 'Invalid PANOPTES_CLIENT_ADDRESS_HEADER',
  'Choose either Cloudflare Access or OIDC SSO, not both.':
    'Choose either Cloudflare Access or OIDC SSO, not both',
  'Enable at most one access gateway mode per server.':
    'Enable at most one access gateway mode per server',
  'Use a non-default HTTP port for Access.': 'Use a non-default HTTP port (not 80) for Access',
  'Access requires a single public origin.':
    'Access requires a single public origin (unset PANOPTES_ALLOWED_ORIGINS)',
  'Use a distinct private client port with Access.':
    'PANOPTES_ACCESS_CLIENT_PORT requires an active access mode and a distinct port (not 80 or PANOPTES_PORT)',
  'Invalid private client bind address.': 'Invalid PANOPTES_ACCESS_CLIENT_BIND address',
  'The private client listener cannot serve a browser application.':
    'The private client listener cannot serve a browser application',
  'The private client listener must bind to a loopback address.':
    'The private client listener must bind to a loopback address',
  'The private client listener requires an Access installation.':
    'The private client listener requires an active access mode',
  'No HTTP port available.': 'No HTTP port available',
  'Check the Cloudflare Access settings and public HTTPS origin.':
    'Check Cloudflare Access settings and public HTTPS origin',
  'Check PANOPTES_PUBLIC_URL for OIDC SSO.': 'Check PANOPTES_PUBLIC_URL for OIDC SSO',
  'OIDC SSO requires an HTTPS PANOPTES_PUBLIC_URL for non-loopback hosts.':
    'OIDC SSO requires an HTTPS PANOPTES_PUBLIC_URL for non-loopback hosts',
  'Set PANOPTES_OIDC_ISSUER to enable OIDC SSO.': 'Set PANOPTES_OIDC_ISSUER to enable OIDC SSO',
  'PANOPTES_OIDC_ISSUER must not contain query parameters.':
    'PANOPTES_OIDC_ISSUER must not contain query parameters',
  'Set a valid PANOPTES_OIDC_CLIENT_ID to enable OIDC SSO.':
    'Set a valid PANOPTES_OIDC_CLIENT_ID to enable OIDC SSO',
  'Set PANOPTES_OIDC_CLIENT_SECRET_FILE to enable OIDC SSO.':
    'Set PANOPTES_OIDC_CLIENT_SECRET_FILE to enable OIDC SSO',
  'PANOPTES_OIDC_CLIENT_SECRET is not supported; use PANOPTES_OIDC_CLIENT_SECRET_FILE with mode 0400.':
    'PANOPTES_OIDC_CLIENT_SECRET is not supported; use PANOPTES_OIDC_CLIENT_SECRET_FILE with mode 0400 or 0440',
  'PANOPTES_OIDC_CLIENT_SECRET_FILE contains an invalid secret value.':
    'PANOPTES_OIDC_CLIENT_SECRET_FILE contains an invalid secret value',
  'PANOPTES_OIDC_LABEL must be 1 to 48 printable ASCII characters.':
    'PANOPTES_OIDC_LABEL must be 1 to 48 printable ASCII characters',
  'Set PANOPTES_OIDC_TRUST_MODE to one of: allowlist, existing_accounts, idp_groups, issuer.':
    'Set PANOPTES_OIDC_TRUST_MODE to one of: allowlist, existing_accounts, idp_groups, issuer',
  'PANOPTES_OIDC_ALLOWED_DOMAINS contains an invalid domain.':
    'PANOPTES_OIDC_ALLOWED_DOMAINS contains an invalid domain',
  'PANOPTES_OIDC_ALLOWED_EMAILS contains an invalid email address.':
    'PANOPTES_OIDC_ALLOWED_EMAILS contains an invalid email address',
  'Configure PANOPTES_OIDC_ALLOWED_DOMAINS or PANOPTES_OIDC_ALLOWED_EMAILS for OIDC SSO.':
    'Configure PANOPTES_OIDC_ALLOWED_DOMAINS or PANOPTES_OIDC_ALLOWED_EMAILS for OIDC SSO',
  'Configure PANOPTES_OIDC_ALLOWED_GROUPS or PANOPTES_OIDC_ADMIN_GROUPS when PANOPTES_OIDC_TRUST_MODE=idp_groups.':
    'Configure PANOPTES_OIDC_ALLOWED_GROUPS or PANOPTES_OIDC_ADMIN_GROUPS when PANOPTES_OIDC_TRUST_MODE=idp_groups',
  'PANOPTES_OIDC_ALLOWED_GROUPS contains an invalid group name.':
    'PANOPTES_OIDC_ALLOWED_GROUPS contains an invalid group name',
  'PANOPTES_OIDC_ALLOWED_GROUPS exceeds the maximum of 100 entries.':
    'PANOPTES_OIDC_ALLOWED_GROUPS exceeds the maximum of 100 entries',
  'PANOPTES_OIDC_ADMIN_GROUPS contains an invalid group name.':
    'PANOPTES_OIDC_ADMIN_GROUPS contains an invalid group name',
  'PANOPTES_OIDC_ADMIN_GROUPS exceeds the maximum of 100 entries.':
    'PANOPTES_OIDC_ADMIN_GROUPS exceeds the maximum of 100 entries',
  'PANOPTES_OIDC_SCOPES must include openid and valid scope tokens.':
    'PANOPTES_OIDC_SCOPES must include openid and valid scope tokens',
  'PANOPTES_TRUSTED_PROXY_SECRET is not supported; use PANOPTES_TRUSTED_PROXY_SECRET_FILE with mode 0400.':
    'PANOPTES_TRUSTED_PROXY_SECRET is not supported; use PANOPTES_TRUSTED_PROXY_SECRET_FILE with mode 0400 or 0440',
  'PANOPTES_TRUSTED_PROXY_SECRET_FILE contains an invalid secret value.':
    'PANOPTES_TRUSTED_PROXY_SECRET_FILE contains an invalid secret value',
  'PANOPTES_TRUSTED_PROXY_EMAIL_HEADER is required when PANOPTES_TRUSTED_PROXY_PRESET=custom.':
    'PANOPTES_TRUSTED_PROXY_EMAIL_HEADER is required when PANOPTES_TRUSTED_PROXY_PRESET=custom',
  'PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP contains an invalid group name.':
    'PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP contains an invalid group name',
  'PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP requires a groups header (configure PANOPTES_TRUSTED_PROXY_GROUPS_HEADER or use authelia/authentik/oauth2-proxy).':
    'PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP requires a groups header',
  'Configure at least one of PANOPTES_TRUSTED_PROXY_EMAILS, PANOPTES_TRUSTED_PROXY_DOMAINS, or PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP.':
    'Configure at least one of PANOPTES_TRUSTED_PROXY_EMAILS, PANOPTES_TRUSTED_PROXY_DOMAINS, or PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP',
  'Configure PANOPTES_GATEWAY_JWT_EMAILS or PANOPTES_GATEWAY_JWT_DOMAINS for Gateway JWT.':
    'Configure PANOPTES_GATEWAY_JWT_EMAILS or PANOPTES_GATEWAY_JWT_DOMAINS for Gateway JWT',
  'Pomerium Gateway JWT requires PANOPTES_GATEWAY_JWT_ISSUER and PANOPTES_GATEWAY_JWT_AUDIENCE.':
    'Pomerium Gateway JWT requires PANOPTES_GATEWAY_JWT_ISSUER and PANOPTES_GATEWAY_JWT_AUDIENCE',
  'Google Cloud IAP requires a valid PANOPTES_GATEWAY_JWT_AUDIENCE (/projects/<number>/global/backendServices/<id> or /projects/<number>/apps/<app-id>).':
    'Google Cloud IAP requires a valid PANOPTES_GATEWAY_JWT_AUDIENCE',
  'AWS ALB Gateway JWT requires PANOPTES_GATEWAY_JWT_AWS_REGION matching ^[a-z]{2}-[a-z]+-[0-9]$.':
    'AWS ALB Gateway JWT requires a valid PANOPTES_GATEWAY_JWT_AWS_REGION',
  'AWS ALB Gateway JWT requires PANOPTES_GATEWAY_JWT_AWS_SIGNER matching a valid AWS ALB ARN.':
    'AWS ALB Gateway JWT requires a valid PANOPTES_GATEWAY_JWT_AWS_SIGNER ARN',
  'custom-jwt requires PANOPTES_GATEWAY_JWT_HEADER, PANOPTES_GATEWAY_JWT_JWKS_URL, PANOPTES_GATEWAY_JWT_ISSUER, and PANOPTES_GATEWAY_JWT_AUDIENCE.':
    'custom-jwt requires PANOPTES_GATEWAY_JWT_HEADER, PANOPTES_GATEWAY_JWT_JWKS_URL, PANOPTES_GATEWAY_JWT_ISSUER, and PANOPTES_GATEWAY_JWT_AUDIENCE',
};

const SAFE_REASON_PATTERNS: readonly RegExp[] = [
  /^Failed to apply [0-9]{4}_[a-z0-9_]+\.sql$/,
  /^An installed migration changed: [0-9]{4}_[a-z0-9_]+\.sql$/,
  /^Enable at most one access gateway mode, not multiple \([A-Za-z0-9 ,-]+\)\.$/,
  /^PANOPTES_[A-Z0-9_]+_FILE (?:must be an absolute path|must be a non-empty regular file|must have restricted permissions \(0400 or 0440\)|could not be read)\.$/,
  /^PANOPTES_[A-Z0-9_]+ (?:contains an empty or wildcard entry|contains an invalid CIDR entry|refuses wildcard 0\.0\.0\.0\/0 CIDR|refuses unspecified 0\.0\.0\.0 address|refuses wildcard ::\/0 CIDR|refuses unspecified :: address|refuses IPv4-mapped IPv6 CIDR with prefix length < 96|refuses wildcard ::ffff:0:0\/96 CIDR|refuses unspecified ::ffff:0\.0\.0\.0 address|contains an invalid IP or CIDR address|must contain at least one valid IP or CIDR entry|contains an invalid CIDR prefix length|contains an out-of-range CIDR prefix length|must be a valid non-reserved HTTP header name|must be 1 to 48 printable ASCII characters without angle brackets|contains an invalid logout URL|must not be a protocol-relative URL|must be a relative path or an HTTPS URL without credentials|contains an invalid email address|contains an invalid domain)\.$/,
  /^(?:Set PANOPTES_TRUSTED_PROXY_PRESET to one of: [a-z0-9, -]+|Set PANOPTES_GATEWAY_JWT_PROVIDER to one of: [a-z0-9, -]+)\.$/,
  /^(?:Check PANOPTES_PUBLIC_URL for [A-Za-z0-9 -]+|[A-Za-z0-9 -]+ requires an HTTPS PANOPTES_PUBLIC_URL for non-loopback hosts)\.$/,
  /^(?:Invalid )?(?:OIDC|Gateway JWT) [a-z ]{1,32} (?:URL|host)\.$/,
  /^(?:OIDC|Gateway JWT) [a-z ]{1,32} URL (?:must not contain credentials or fragments|must use HTTP or HTTPS|requires HTTPS outside loopback tests|must not target a private address|must use HTTPS|must not use an IP literal|must use a public hostname)\.$/,
];

function walkErrorGraph(root: unknown): unknown[] {
  const result: unknown[] = [];
  const seen = new Set<unknown>();
  const queue: Array<{ value: unknown; depth: number }> = [{ value: root, depth: 0 }];

  while (queue.length > 0 && result.length < 16) {
    const current = queue.shift();
    if (!current || current.value === null || current.value === undefined) continue;
    if (typeof current.value !== 'object') continue;
    if (seen.has(current.value)) continue;
    seen.add(current.value);
    result.push(current.value);

    if (current.depth >= 5) continue;

    try {
      if ('cause' in current.value) {
        const cause = (current.value as { cause?: unknown }).cause;
        if (cause !== undefined) queue.push({ value: cause, depth: current.depth + 1 });
      }
    } catch {
      // Ignore throwing getters.
    }

    try {
      if ('errors' in current.value) {
        const errors = (current.value as { errors?: unknown }).errors;
        if (Array.isArray(errors)) {
          for (const nested of errors.slice(0, 8)) {
            queue.push({ value: nested, depth: current.depth + 1 });
          }
        }
      }
    } catch {
      // Ignore throwing getters.
    }
  }

  return result;
}

export function errorClassOf(error: unknown): string {
  try {
    if (error instanceof Error && SAFE_ERROR_NAME_RE.test(error.name)) return error.name;
  } catch {
    // A throwing name getter falls back to the fixed word.
  }
  return 'Unknown';
}

function readCodeProperty(value: unknown): string | null {
  try {
    if (typeof value !== 'object' || value === null || !('code' in value)) return null;
    const code = (value as { code?: unknown }).code;
    if (typeof code !== 'string') return null;
    if (Object.hasOwn(SAFE_CODE_HINTS, code)) return code;
    if (PG_SQLSTATE_RE.test(code)) return code;
    return null;
  } catch {
    return null;
  }
}

export function extractSafeCode(error: unknown): string | null {
  for (const node of walkErrorGraph(error)) {
    const code = readCodeProperty(node);
    if (code !== null) return code;
  }
  return null;
}

export function hintForCode(code: string): string | null {
  if (Object.hasOwn(SAFE_CODE_HINTS, code)) {
    return SAFE_CODE_HINTS[code] ?? null;
  }
  if (/^08[0-9A-Z]{3}$/.test(code)) {
    return 'PostgreSQL connection failure; check host, port, TLS/sslmode, and NetworkPolicy';
  }
  return null;
}

export function isTransientDbError(error: unknown): boolean {
  for (const node of walkErrorGraph(error)) {
    const code = readCodeProperty(node);
    if (code !== null && TRANSIENT_DB_CODES.has(code)) return true;
  }
  return false;
}

function readSafeReasonFromNode(value: unknown): string | null {
  try {
    if (!(value instanceof Error) || typeof value.message !== 'string') return null;
    const msg = value.message;
    if (Object.hasOwn(EXACT_SAFE_REASONS, msg)) {
      return EXACT_SAFE_REASONS[msg] ?? null;
    }
    for (const pattern of SAFE_REASON_PATTERNS) {
      if (pattern.test(msg)) {
        return msg.endsWith('.') ? msg.slice(0, -1) : msg;
      }
    }
    return null;
  } catch {
    return null;
  }
}

export function extractSafeReason(error: unknown): string | null {
  for (const node of walkErrorGraph(error)) {
    const reason = readSafeReasonFromNode(node);
    if (reason !== null) return reason;
  }
  return null;
}

export function formatDiagnostic(error: unknown): string {
  const reason = extractSafeReason(error);
  const code = extractSafeCode(error);
  const hint = code ? hintForCode(code) : null;
  const parts: string[] = [];

  if (reason) parts.push(`reason: ${reason}`);
  if (code) {
    parts.push(hint ? `code: ${code} -- ${hint}` : `code: ${code}`);
  }
  if (parts.length === 0) {
    parts.push(`error: ${errorClassOf(error)}`);
  }
  return parts.join('; ');
}
