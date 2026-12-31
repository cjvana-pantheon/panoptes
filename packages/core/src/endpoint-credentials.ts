// Endpoint plaintext credential-file hygiene contracts, safe path normalization,
// built-in class policies, and deterministic classification. Metadata only: never stores
// file contents or raw credential values.
import { createHash } from 'node:crypto';
import { z } from 'zod';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const ENDPOINT_CREDENTIAL_CLASSES = [
  'ssh_private_key',
  'cloud_sa_key',
  'aws_credentials',
  'kubeconfig',
  'docker_auth',
  'dotenv',
  'git_credentials',
  'netrc',
  'npmrc',
  'db_password_file',
  'cloud_user_creds',
  'cli_token',
] as const;
export type EndpointCredentialClass = (typeof ENDPOINT_CREDENTIAL_CLASSES)[number];

export const ENDPOINT_CREDENTIAL_POLICY_MODES = [
  'disabled',
  'report_only',
  'enforce_notify',
] as const;
export type EndpointCredentialPolicyMode = (typeof ENDPOINT_CREDENTIAL_POLICY_MODES)[number];

export const ENDPOINT_CREDENTIAL_CASE_STATUSES = [
  'open',
  'closed_deleted',
  'closed_manual',
] as const;
export type EndpointCredentialCaseStatus = (typeof ENDPOINT_CREDENTIAL_CASE_STATUSES)[number];

export const ENDPOINT_CREDENTIAL_EVENT_KINDS = ['created', 'modified', 'deleted'] as const;
export type EndpointCredentialEventKind = (typeof ENDPOINT_CREDENTIAL_EVENT_KINDS)[number];

export const ENDPOINT_OS_FAMILIES = ['macos', 'linux', 'windows', 'unknown'] as const;
export type EndpointOsFamily = (typeof ENDPOINT_OS_FAMILIES)[number];

export interface EndpointCredentialPolicyDefaults {
  readonly credential_class: EndpointCredentialClass;
  readonly mode: EndpointCredentialPolicyMode;
  readonly due_days: number;
  readonly reminder_days: number;
  readonly remediation_summary: string;
  readonly guide_url: string | null;
}

export const DEFAULT_ENDPOINT_CREDENTIAL_POLICIES: Readonly<
  Record<EndpointCredentialClass, EndpointCredentialPolicyDefaults>
> = Object.freeze({
  ssh_private_key: {
    credential_class: 'ssh_private_key',
    mode: 'enforce_notify',
    due_days: 21,
    reminder_days: 7,
    remediation_summary:
      'Move SSH authentication to a hardware security key or short-lived SSH certificate and remove the plaintext private key file.',
    guide_url: null,
  },
  cloud_sa_key: {
    credential_class: 'cloud_sa_key',
    mode: 'enforce_notify',
    due_days: 7,
    reminder_days: 2,
    remediation_summary:
      'Replace downloaded cloud service-account JSON keys with workload identity federation or short-lived impersonation, revoke the key, and delete the file.',
    guide_url: null,
  },
  aws_credentials: {
    credential_class: 'aws_credentials',
    mode: 'enforce_notify',
    due_days: 14,
    reminder_days: 5,
    remediation_summary:
      'Switch to SSO or STS short-lived sessions, revoke static IAM access keys, and delete the plaintext credentials file.',
    guide_url: null,
  },
  kubeconfig: {
    credential_class: 'kubeconfig',
    mode: 'report_only',
    due_days: 21,
    reminder_days: 7,
    remediation_summary:
      'Use an exec credential plugin for short-lived cluster tokens instead of static bearer tokens or embedded client keys.',
    guide_url: null,
  },
  docker_auth: {
    credential_class: 'docker_auth',
    mode: 'report_only',
    due_days: 21,
    reminder_days: 7,
    remediation_summary:
      'Configure an OS credential helper (credsStore) so registry tokens are not written in base64 to config.json.',
    guide_url: null,
  },
  dotenv: {
    credential_class: 'dotenv',
    mode: 'report_only',
    due_days: 21,
    reminder_days: 7,
    remediation_summary:
      'Inject runtime secrets from a password manager or secret vault at launch instead of keeping plaintext .env files on disk.',
    guide_url: null,
  },
  git_credentials: {
    credential_class: 'git_credentials',
    mode: 'enforce_notify',
    due_days: 14,
    reminder_days: 5,
    remediation_summary:
      'Use an OS keychain git credential helper and delete the plaintext .git-credentials file.',
    guide_url: null,
  },
  netrc: {
    credential_class: 'netrc',
    mode: 'report_only',
    due_days: 21,
    reminder_days: 7,
    remediation_summary:
      'Move API tokens out of plaintext .netrc files into an OS keychain or secret manager.',
    guide_url: null,
  },
  npmrc: {
    credential_class: 'npmrc',
    mode: 'report_only',
    due_days: 21,
    reminder_days: 7,
    remediation_summary:
      'Replace static _authToken values in .npmrc with short-lived OIDC or keychain-backed tokens.',
    guide_url: null,
  },
  db_password_file: {
    credential_class: 'db_password_file',
    mode: 'report_only',
    due_days: 21,
    reminder_days: 7,
    remediation_summary:
      'Use IAM database authentication or a secret manager instead of plaintext .pgpass or .my.cnf password files.',
    guide_url: null,
  },
  cloud_user_creds: {
    credential_class: 'cloud_user_creds',
    mode: 'report_only',
    due_days: 21,
    reminder_days: 7,
    remediation_summary:
      'Prefer short-lived OIDC sessions and clear stale local cloud CLI application default credentials.',
    guide_url: null,
  },
  cli_token: {
    credential_class: 'cli_token',
    mode: 'report_only',
    due_days: 21,
    reminder_days: 7,
    remediation_summary:
      'Store CLI machine tokens in the OS secret store rather than plaintext configuration files.',
    guide_url: null,
  },
});

function stripControlChars(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code >= 0x20 && code !== 0x7f) out += raw[i];
  }
  return out;
}

/** Resolves dot segments, repeated slashes and a drive prefix in a path that uses forward slashes. */
function resolveSegments(path: string): string {
  const clean = path.trim().replace(/\/{2,}/g, '/');
  if (clean === '') return '';

  const driveMatch = /^([a-zA-Z]:)(\/.*)?$/.exec(clean);
  const drivePrefix = driveMatch ? driveMatch[1]! : '';
  const body = driveMatch ? (driveMatch[2] ?? '') : clean;
  const isAbsolute = body.startsWith('/');

  const stack: string[] = [];
  for (const segment of body.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') {
      if (stack.length > 0 && stack[stack.length - 1] !== '..') {
        stack.pop();
      } else if (!isAbsolute && drivePrefix === '') {
        stack.push('..');
      }
    } else {
      stack.push(segment);
    }
  }

  const resolved = `${drivePrefix}${isAbsolute ? '/' : ''}${stack.join('/')}`;
  return resolved === '' && isAbsolute ? `${drivePrefix}/` : resolved;
}

/** Resolves an endpoint filesystem path in full, for classification and display. */
export function resolveEndpointPath(raw: string): string {
  return resolveSegments(stripControlChars(raw).toWellFormed().replaceAll('\\', '/'));
}

function escapeChars(text: string): string {
  return text.replace(/./gsu, (char) => `\\${char.charCodeAt(0).toString(16).padStart(4, '0')}`);
}

/**
 * The text that tells one file from another, for hashing. It is the resolved path, but a control
 * character, an unpaired surrogate, or a space at either end becomes an escape where
 * `resolveEndpointPath` drops or replaces it. A backslash is always a separator, also on linux, so
 * a resolved path holds none and cannot spell an escape.
 */
export function endpointPathKey(raw: string): string {
  const path = raw.trim();
  const start = raw.length - raw.trimStart().length;
  return resolveSegments(
    escapeChars(raw.slice(0, start)) +
      path.replaceAll('\\', '/').replace(/[\p{Cc}\p{Cs}]/gu, escapeChars) +
      escapeChars(raw.slice(start + path.length))
  );
}

/** The path as stored and shown: resolved, then cut to 500. Different long paths can share it. */
export function normalizeEndpointPath(raw: string): string {
  let normalized = resolveEndpointPath(raw);
  if (normalized.length > 500) {
    normalized = normalized.slice(0, 500);
    const last = normalized.charCodeAt(normalized.length - 1);
    if (last >= 0xd800 && last <= 0xdbff) normalized = normalized.slice(0, -1);
  }
  return normalized;
}

/** Hashes a key from `endpointPathKey`, never the stored path, which different files can share. */
export function hashNormalizedEndpointPath(
  pathKey: string,
  osFamily: EndpointOsFamily = 'unknown'
): string {
  // Linux filesystems are case-sensitive; macOS/Windows default to case-insensitive matching.
  const key = osFamily === 'linux' ? pathKey : pathKey.toLowerCase();
  return createHash('sha256').update(key, 'utf8').digest('hex');
}

/** Deterministic path-based classifier when an endpoint collector omits an explicit class. */
export function classifyEndpointCredentialPath(rawPath: string): EndpointCredentialClass | null {
  const p = resolveEndpointPath(rawPath).toLowerCase();
  if (p === '') return null;
  if (
    /(?:^|\/)\.ssh\/(?:id_(?:rsa|dsa|ecdsa|ed25519)|[^/]+\.(?:pem|key))$/.test(p) &&
    !p.endsWith('.pub')
  ) {
    return 'ssh_private_key';
  }
  if (/(?:^|\/)\.aws\/credentials$/.test(p)) return 'aws_credentials';
  if (/(?:^|\/)\.kube\/config$/.test(p)) return 'kubeconfig';
  if (/(?:^|\/)\.docker\/config\.json$|(?:^|\/)containers\/auth\.json$/.test(p)) {
    return 'docker_auth';
  }
  if (/(?:^|\/)\.git-credentials$/.test(p)) return 'git_credentials';
  if (/(?:^|\/)\.netrc$|(?:^|\/)_netrc$/.test(p)) return 'netrc';
  if (/(?:^|\/)\.npmrc$/.test(p)) return 'npmrc';
  if (/(?:^|\/)\.pgpass$|(?:^|\/)\.my\.cnf$/.test(p)) return 'db_password_file';
  if (
    /(?:^|\/)\.config\/gcloud\/(?:credentials\.db|application_default_credentials\.json)$/.test(p)
  ) {
    return 'cloud_user_creds';
  }
  if (
    /(?:^|\/)\.env(?:\.[a-z0-9._-]+)?$/.test(p) &&
    !p.endsWith('.example') &&
    !p.endsWith('.sample')
  ) {
    return 'dotenv';
  }
  if (/(?:^|\/)[^/]*service[-_]?account[^/]*\.json$/.test(p)) return 'cloud_sa_key';
  return null;
}

const uuid = z.guid();
const time = z.date();
const text = z.string();
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();

const endpointCredentialPolicyRow = z.object({
  credential_class: z.enum(ENDPOINT_CREDENTIAL_CLASSES),
  mode: z.enum(ENDPOINT_CREDENTIAL_POLICY_MODES),
  due_days: z.int().min(1).max(180),
  reminder_days: z.int().min(0).max(90),
  remediation_summary: text,
  guide_url: text.nullable(),
  updated_by: uuid.nullable(),
  updated_at: time,
});
export const endpointCredentialPolicySchema = endpointCredentialPolicyRow.extend({
  remediation_summary: outside,
  guide_url: optionalOutside,
});
export type EndpointCredentialPolicyRecord = z.output<typeof endpointCredentialPolicySchema>;
export function endpointCredentialPolicyFromRow(input: unknown): EndpointCredentialPolicyRecord {
  const row = endpointCredentialPolicyRow.parse(input);
  return endpointCredentialPolicySchema.parse({
    ...row,
    remediation_summary: untrusted(row.remediation_summary),
    guide_url: row.guide_url === null ? null : untrusted(row.guide_url),
  });
}

const endpointCredentialCaseRow = z.object({
  id: uuid,
  machine_key: text,
  owner_handle: text.nullable(),
  os_family: z.enum(ENDPOINT_OS_FAMILIES),
  credential_class: z.enum(ENDPOINT_CREDENTIAL_CLASSES),
  normalized_path: text,
  path_hash: text,
  exact_path_hash: text,
  process_name: text.nullable(),
  status: z.enum(ENDPOINT_CREDENTIAL_CASE_STATUSES),
  policy_mode: z.enum(ENDPOINT_CREDENTIAL_POLICY_MODES),
  first_seen_at: time,
  last_write_at: time,
  last_event_at: time,
  due_at: time.nullable(),
  closed_at: time.nullable(),
  closed_by: uuid.nullable(),
  close_reason: text.nullable(),
  created_at: time,
  updated_at: time,
});
export const endpointCredentialCaseSchema = endpointCredentialCaseRow.extend({
  machine_key: outside,
  owner_handle: optionalOutside,
  normalized_path: outside,
  process_name: optionalOutside,
  close_reason: optionalOutside,
});
export type EndpointCredentialCaseRecord = z.output<typeof endpointCredentialCaseSchema>;
export function endpointCredentialCaseFromRow(input: unknown): EndpointCredentialCaseRecord {
  const row = endpointCredentialCaseRow.parse(input);
  return endpointCredentialCaseSchema.parse({
    ...row,
    machine_key: untrusted(row.machine_key),
    owner_handle: row.owner_handle === null ? null : untrusted(row.owner_handle),
    normalized_path: untrusted(row.normalized_path),
    process_name: row.process_name === null ? null : untrusted(row.process_name),
    close_reason: row.close_reason === null ? null : untrusted(row.close_reason),
  });
}

const endpointCredentialEventRow = z.object({
  id: uuid,
  source: text,
  event_id: text,
  event_kind: z.enum(ENDPOINT_CREDENTIAL_EVENT_KINDS),
  machine_key: text,
  owner_handle: text.nullable(),
  os_family: z.enum(ENDPOINT_OS_FAMILIES),
  credential_class: z.enum(ENDPOINT_CREDENTIAL_CLASSES),
  normalized_path: text,
  path_hash: text,
  exact_path_hash: text,
  process_name: text.nullable(),
  case_id: uuid.nullable(),
  observed_at: time,
  ingested_at: time,
});
export const endpointCredentialEventSchema = endpointCredentialEventRow.extend({
  machine_key: outside,
  owner_handle: optionalOutside,
  normalized_path: outside,
  process_name: optionalOutside,
});
export type EndpointCredentialEventRecord = z.output<typeof endpointCredentialEventSchema>;
export function endpointCredentialEventFromRow(input: unknown): EndpointCredentialEventRecord {
  const row = endpointCredentialEventRow.parse(input);
  return endpointCredentialEventSchema.parse({
    ...row,
    machine_key: untrusted(row.machine_key),
    owner_handle: row.owner_handle === null ? null : untrusted(row.owner_handle),
    normalized_path: untrusted(row.normalized_path),
    process_name: row.process_name === null ? null : untrusted(row.process_name),
  });
}

export const endpointCredentialRecords = {
  endpoint_credential_policies: {
    row: endpointCredentialPolicyRow,
    schema: endpointCredentialPolicySchema,
    fromRow: endpointCredentialPolicyFromRow,
    untrusted: ['remediation_summary', 'guide_url'] as const,
  },
  endpoint_credential_cases: {
    row: endpointCredentialCaseRow,
    schema: endpointCredentialCaseSchema,
    fromRow: endpointCredentialCaseFromRow,
    untrusted: [
      'machine_key',
      'owner_handle',
      'normalized_path',
      'process_name',
      'close_reason',
    ] as const,
  },
  endpoint_credential_events: {
    row: endpointCredentialEventRow,
    schema: endpointCredentialEventSchema,
    fromRow: endpointCredentialEventFromRow,
    untrusted: ['machine_key', 'owner_handle', 'normalized_path', 'process_name'] as const,
  },
} as const;
