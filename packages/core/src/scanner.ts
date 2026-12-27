// Records of the optional repository scanner: watched repositories and what one branch declares.
// The scanner's queue rows use the job record in records.ts.
import { z } from 'zod';
import { SCANNER_ENGINES } from './parity-v2.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

/** Per-engine execution outcome recorded in `scan_engine_runs`. */
export const SCAN_ENGINE_RUN_OUTCOMES = ['ok', 'partial', 'failed', 'not_run'] as const;
export type ScanEngineRunOutcome = (typeof SCAN_ENGINE_RUN_OUTCOMES)[number];

/** Aggregate coverage status for a scan job, branch, or scanner engine. */
export const SCAN_COVERAGE_STATUSES = ['complete', 'degraded', 'failed', 'not_run'] as const;
export type ScanCoverageStatus = (typeof SCAN_COVERAGE_STATUSES)[number];

/** Maximum character length of a sanitized `scan_engine_runs.failure_reason`. */
export const ENGINE_FAILURE_REASON_MAX = 240;

const ANSI_ESCAPE_RE = new RegExp(`${String.fromCharCode(0x1b)}\\[[0-9;?]*[ -/]*[@-~]`, 'g');
/** Shapes that are a credential wherever they appear. Global, so test them with `search`. */
export const SECRET_TOKEN_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)/gi,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{16,}\b/g,
  /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g,
  /\bsk-(?:or-v1-|ant-|proj-|svcacct-|live-|test-)?[A-Za-z0-9_-]{12,}\b/g,
  /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{12,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\b(?:panoptes|pansl)_[A-Za-z0-9_-]{12,}\b/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
];
const SECRET_PATTERNS: readonly RegExp[] = [
  ...SECRET_TOKEN_PATTERNS,
  /\b(?:Authorization\s*:\s*)?(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi,
];
const URL_RE = /\b[a-z][a-z0-9+.-]{0,20}:\/\/[^\s"'`<>()[\]{}]+/gi;
const GIT_SCP_RE = /\b[A-Za-z0-9._-]+@[A-Za-z0-9.-]+:[^\s"'`<>()[\]{}]+/g;
const KV_SECRET_RE =
  /\b(?:token|access_token|refresh_token|password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?key|private[_-]?key|auth|sig|signature|cookie|credential)\s*[:=]\s*[^\s,;)'"`]+/gi;
const UNIX_ABS_PATH_RE =
  /(?:^|(?<=[\s"'`(=:,;[\]]))\/(?:Users|home|tmp|var|opt|etc|proc|app|work|private|srv|root|usr|mnt|Volumes|data|cache|scratch)\/[^\s"'`<>:,;)]*/gi;
const GENERIC_ABS_PATH_RE = /(?:^|(?<=[\s"'`(=:,;[\]]))\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+){2,}/g;
const WIN_ABS_PATH_RE = /\b[A-Za-z]:\\[^\s"'`<>:,;)]*/g;

function printableAscii(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += text[i];
    } else {
      out += ' ';
    }
  }
  return out;
}

/**
 * Strictly sanitizes an engine failure or degradation reason before storage or API exposure.
 * Strips ANSI escapes, URLs (including embedded credentials/query strings), secret/token patterns,
 * key=value credentials, local filesystem paths, and control/non-ASCII characters, bounding the
 * result to ENGINE_FAILURE_REASON_MAX (240) characters.
 */
export function sanitizeEngineFailureReason(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  let text = raw.toWellFormed().replace(ANSI_ESCAPE_RE, ' ');
  for (const pattern of SECRET_PATTERNS) {
    text = text.replace(pattern, '[redacted]');
  }
  text = text.replace(URL_RE, '[url]');
  text = text.replace(GIT_SCP_RE, '[url]');
  text = text.replace(KV_SECRET_RE, '[redacted]');
  text = text.replace(UNIX_ABS_PATH_RE, '[path]');
  text = text.replace(GENERIC_ABS_PATH_RE, '[path]');
  text = text.replace(WIN_ABS_PATH_RE, '[path]');
  text = printableAscii(text).replace(/\s+/g, ' ').trim();
  if (text.length === 0) return null;
  if (text.length > ENGINE_FAILURE_REASON_MAX) {
    text = text.slice(0, ENGINE_FAILURE_REASON_MAX).trim();
  }
  return text.length > 0 ? text : null;
}

/**
 * Bounds and sanitizes a display target label (repository name, domain, account key, or branch)
 * stored on `scan_engine_runs`. Never allows control chars, URLs, credentials, or overlong text.
 */
export function sanitizeEngineTargetLabel(raw: unknown, maxLen = 120): string | null {
  if (typeof raw !== 'string') return null;
  const cleaned = sanitizeEngineFailureReason(raw);
  if (cleaned === null) return null;
  const capped = cleaned.slice(0, Math.max(1, maxLen)).trim();
  return capped.length > 0 ? capped : null;
}

/** The package systems the inventory reads. `runtime` is a language runtime pinned by a file. */
export const INVENTORY_ECOSYSTEMS = [
  'npm',
  'cargo',
  'pypi',
  'github_actions',
  'docker',
  'deno',
  'jsr',
  'runtime',
] as const;
export type InventoryEcosystem = (typeof INVENTORY_ECOSYSTEMS)[number];

/** What an inventory row is: a resolved dependency, a forced version, a patch, a pin or a runtime. */
export const INVENTORY_KINDS = [
  'dependency',
  'override',
  'patch',
  'action',
  'image',
  'runtime',
] as const;
export type InventoryKind = (typeof INVENTORY_KINDS)[number];

/**
 * Whether a resolved dependency ships: reached through a production dependency of some importer
 * (prod), only through development dependencies (dev), or not told by its lockfile (unknown).
 */
export const DEPENDENCY_SCOPES = ['prod', 'dev', 'unknown'] as const;
export type DependencyScope = (typeof DEPENDENCY_SCOPES)[number];

/** Optional MCP tool entry persisted inside `repos.ai_state.<branch>.mcp_tools`. */
export const mcpToolEntrySchema = z.object({
  name: untrustedTextSchema,
  server: untrustedTextSchema.optional(),
  access: z.enum(['read', 'write', 'unknown']),
  path: untrustedTextSchema,
  line: z.int().min(1).optional(),
  has_additional_properties_false: z.boolean().optional(),
  has_confirmation_guard: z.boolean().optional(),
});
export type McpToolEntry = z.output<typeof mcpToolEntrySchema>;

/** Typed branch slice stored inside `repos.ai_state`, including optional `mcp_tools`. */
export const aiBranchStateSchema = z
  .object({
    commit: z.string().nullable().optional(),
    scanned_at: z.string().nullable().optional(),
    complete: z.boolean().nullable().optional(),
    projects: z.array(z.record(z.string(), z.unknown())).optional(),
    mcp_tools: z.array(mcpToolEntrySchema).optional(),
  })
  .loose();
export type AiBranchState = z.output<typeof aiBranchStateSchema>;

/** A watched repository's name: the repository name a report receipt carries. */
export const REPO_NAME_PATTERN = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;
export function isRepoName(value: string): boolean {
  return (
    value.length <= 100 &&
    REPO_NAME_PATTERN.test(value) &&
    value.split('/').every((segment) => segment !== '.' && segment !== '..')
  );
}

const state = z.record(z.string(), z.unknown());

// A repository an administrator added. The JSON state maps can carry repository-derived paths
// and AI inventory names (such as not_parsed_paths and ai_state.projects), so they leave the
// storage boundary wrapped as untrusted JSON text.
const repoRow = z.object({
  id: z.guid(),
  name: z.string().refine(isRepoName),
  url: z.string(),
  branches: z.array(z.string()),
  enabled: z.boolean(),
  sync_state: state,
  scan_state: state,
  not_shipped_roots: z.array(z.string()),
  match_state: state,
  history_state: state,
  graph_state: state,
  ai_state: state,
  created_at: z.date(),
  updated_at: z.date(),
});
export const repoSchema = repoRow.extend({
  sync_state: untrustedTextSchema,
  scan_state: untrustedTextSchema,
  match_state: untrustedTextSchema,
  history_state: untrustedTextSchema,
  graph_state: untrustedTextSchema,
  ai_state: untrustedTextSchema,
});
export type Repo = z.output<typeof repoSchema>;
export function repoFromRow(this: void, input: unknown): Repo {
  const row = repoRow.parse(input);
  return {
    ...row,
    sync_state: untrustedJson(row.sync_state),
    scan_state: untrustedJson(row.scan_state),
    match_state: untrustedJson(row.match_state),
    history_state: untrustedJson(row.history_state),
    graph_state: untrustedJson(row.graph_state),
    ai_state: untrustedJson(row.ai_state),
  };
}

const item = z.object({
  id: z.guid(),
  repo_id: z.guid(),
  branch: z.string(),
  commit_sha: z.string(),
  ecosystem: z.enum(INVENTORY_ECOSYSTEMS),
  kind: z.enum(INVENTORY_KINDS),
  package: z.string(),
  version: z.string(),
  source_path: z.string(),
  attrs: z.record(z.string(), z.unknown()),
  synced_at: z.date(),
  scope: z.enum(DEPENDENCY_SCOPES),
});
export const inventoryItemSchema = item.extend({
  package: untrustedTextSchema,
  version: untrustedTextSchema,
  source_path: untrustedTextSchema,
  attrs: untrustedTextSchema,
});
export type InventoryItem = z.output<typeof inventoryItemSchema>;
export function inventoryItemFromRow(this: void, input: unknown): InventoryItem {
  const row = item.parse(input);
  return {
    ...row,
    package: untrusted(row.package),
    version: untrusted(row.version),
    source_path: untrusted(row.source_path),
    attrs: untrustedJson(row.attrs),
  };
}

const scanEngineRunRow = z.object({
  id: z.guid(),
  job_id: z.guid().nullable(),
  job_kind: z.string(),
  repo_id: z.guid().nullable(),
  repo_name: z.string().nullable(),
  branch: z.string().nullable(),
  engine: z.enum(SCANNER_ENGINES),
  outcome: z.enum(SCAN_ENGINE_RUN_OUTCOMES),
  findings_count: z.int().min(0),
  failure_reason: z.string().nullable(),
  partial_coverage: z.boolean(),
  started_at: z.date(),
  finished_at: z.date(),
});
export const scanEngineRunSchema = scanEngineRunRow.extend({
  failure_reason: untrustedTextSchema.nullable(),
});
export type ScanEngineRun = z.output<typeof scanEngineRunSchema>;
export function scanEngineRunFromRow(this: void, input: unknown): ScanEngineRun {
  const row = scanEngineRunRow.parse(input);
  return {
    ...row,
    failure_reason: row.failure_reason === null ? null : untrusted(row.failure_reason),
  };
}

export const repoRetirementRunRow = z.object({
  id: z.guid(),
  repo_name: z.string().refine(isRepoName),
  include_pulls: z.boolean(),
  idempotency_key: z.string().nullable(),
  scope_digest: z.string().regex(/^[0-9a-f]{64}$/),
  reason: z.string(),
  actor_account_id: z.guid(),
  retired_count: z.int().min(0),
  skipped_already_closed: z.int().min(0),
  retired_finding_ids: z.array(z.guid()),
  created_at: z.date(),
});
export const repoRetirementRunSchema = repoRetirementRunRow.extend({
  reason: untrustedTextSchema,
});
export type RepoRetirementRun = z.output<typeof repoRetirementRunSchema>;
export function repoRetirementRunFromRow(this: void, input: unknown): RepoRetirementRun {
  const row = repoRetirementRunRow.parse(input);
  return {
    ...row,
    reason: untrusted(row.reason),
  };
}

export const scannerRecords = {
  repos: {
    row: repoRow,
    schema: repoSchema,
    untrusted: [
      'sync_state',
      'scan_state',
      'match_state',
      'history_state',
      'graph_state',
      'ai_state',
    ],
    fromRow: repoFromRow,
  },
  inventory_items: {
    row: item,
    schema: inventoryItemSchema,
    untrusted: ['package', 'version', 'source_path', 'attrs'],
    fromRow: inventoryItemFromRow,
  },
  scan_engine_runs: {
    row: scanEngineRunRow,
    schema: scanEngineRunSchema,
    untrusted: ['failure_reason'],
    fromRow: scanEngineRunFromRow,
  },
  repo_retirement_runs: {
    row: repoRetirementRunRow,
    schema: repoRetirementRunSchema,
    untrusted: ['reason'],
    fromRow: repoRetirementRunFromRow,
  },
} as const;
