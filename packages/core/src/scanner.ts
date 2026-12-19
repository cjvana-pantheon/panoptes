// Records of the optional repository scanner: watched repositories and what one branch declares.
// The scanner's queue rows use the job record in records.ts.
import { z } from 'zod';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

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
} as const;
