// Living Architecture Security Diff & Continuous Threat-Model Changelog contracts.
// Pure, browser-safe TypeScript with zero database, filesystem, or network side effects.
// All repository-derived fields (paths, domains, SQL table names, MCP tool names, env var names)
// are wrapped as UntrustedText before leaving storage or API/MCP capability boundaries.

import { z } from 'zod';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const ARCH_RISK_DELTAS = ['elevated', 'neutral', 'reduced'] as const;
export type ArchRiskDelta = (typeof ARCH_RISK_DELTAS)[number];
export const archRiskDeltaSchema = z.enum(ARCH_RISK_DELTAS);

export const ARCH_REPO_PATTERN = /^[A-Za-z0-9._-]+(\/[A-Za-z0-9._-]+)*$/;
export const ARCH_REPO_DOT_SEGMENT_PATTERN = /(^|\/)[.][.]?(\/|$)/;
export const ARCH_COMMIT_PATTERN = /^[0-9a-f]{40,64}$/;
export const ARCH_SNAPSHOT_HASH_PATTERN = /^[0-9a-f]{64}$/;

export const archRepoSchema = z
  .string()
  .min(1)
  .max(100)
  .refine(
    (value) => ARCH_REPO_PATTERN.test(value) && !ARCH_REPO_DOT_SEGMENT_PATTERN.test(value),
    'Repository name must be a valid slash-separated identifier without dot segments.'
  );

export const archBranchSchema = z
  .string()
  .min(1)
  .max(100)
  .refine(
    (value) => !value.includes(String.fromCharCode(0)) && value.isWellFormed(),
    'Branch name must not contain NUL bytes or unpaired surrogates.'
  );

export const archCommitSchema = z.string().regex(ARCH_COMMIT_PATTERN);
export const archSnapshotHashSchema = z.string().regex(ARCH_SNAPSHOT_HASH_PATTERN);

// ---------------------------------------------------------------------------
// 1. Canonical Surface Item Schemas (pure diff & scanner domain)
// ---------------------------------------------------------------------------

export const archRouteSchema = z.object({
  method: z.string().min(1).max(16),
  path: z.string().min(1).max(500),
  file: z.string().min(1).max(500),
  line: z.int().min(1),
  auth_guarded: z.boolean(),
});
export type ArchRoute = z.output<typeof archRouteSchema>;

export const archTableRlsSchema = z.object({
  table_name: z.string().min(1).max(200),
  file: z.string().min(1).max(500),
  rls_enabled: z.boolean(),
  policy_count: z.int().min(0),
});
export type ArchTableRls = z.output<typeof archTableRlsSchema>;

export const archOutboundDomainSchema = z.object({
  domain: z.string().min(1).max(255),
  file: z.string().min(1).max(500),
  line: z.int().min(1),
});
export type ArchOutboundDomain = z.output<typeof archOutboundDomainSchema>;

export const archMcpToolSchema = z.object({
  name: z.string().min(1).max(200),
  file: z.string().min(1).max(500),
  line: z.int().min(1),
  write_capable: z.boolean(),
});
export type ArchMcpTool = z.output<typeof archMcpToolSchema>;

export const archEnvSecretSchema = z.object({
  name: z.string().min(1).max(200),
  file: z.string().min(1).max(500),
  line: z.int().min(1),
});
export type ArchEnvSecret = z.output<typeof archEnvSecretSchema>;

export const archSnapshotSummarySchema = z.object({
  routes_total: z.int().min(0),
  routes_auth_guarded: z.int().min(0),
  routes_unauthenticated: z.int().min(0),
  tables_total: z.int().min(0),
  tables_rls_enabled: z.int().min(0),
  tables_without_rls: z.int().min(0),
  outbound_domains_total: z.int().min(0),
  mcp_tools_total: z.int().min(0),
  mcp_tools_write_capable: z.int().min(0),
  env_secrets_total: z.int().min(0),
  files_scanned: z.int().min(0).optional(),
  truncated: z.boolean().optional(),
});
export type ArchSnapshotSummary = z.output<typeof archSnapshotSummarySchema>;

export const archSnapshotDataSchema = z.object({
  routes: z.array(archRouteSchema),
  tables_rls: z.array(archTableRlsSchema),
  outbound_domains: z.array(archOutboundDomainSchema),
  mcp_tools: z.array(archMcpToolSchema),
  env_secrets: z.array(archEnvSecretSchema),
});
export type ArchSnapshotData = z.output<typeof archSnapshotDataSchema>;

export const EMPTY_ARCHITECTURE_SNAPSHOT: ArchSnapshotData = Object.freeze({
  routes: [],
  tables_rls: [],
  outbound_domains: [],
  mcp_tools: [],
  env_secrets: [],
});

export const archDiffSchema = z.object({
  added_routes: z.array(archRouteSchema),
  removed_routes: z.array(archRouteSchema),
  unauthenticated_routes_added: z.array(archRouteSchema),
  routes_auth_downgraded: z.array(archRouteSchema),
  routes_auth_added: z.array(archRouteSchema),
  tables_added: z.array(archTableRlsSchema),
  tables_removed: z.array(archTableRlsSchema),
  tables_added_without_rls: z.array(archTableRlsSchema),
  rls_disabled_on_existing_tables: z.array(archTableRlsSchema),
  rls_enabled_on_existing_tables: z.array(archTableRlsSchema),
  outbound_domains_added: z.array(archOutboundDomainSchema),
  outbound_domains_removed: z.array(archOutboundDomainSchema),
  mcp_tools_added: z.array(archMcpToolSchema),
  mcp_tools_removed: z.array(archMcpToolSchema),
  write_mcp_tools_added: z.array(archMcpToolSchema),
  mcp_tools_escalated_to_write: z.array(archMcpToolSchema),
  env_secrets_added: z.array(archEnvSecretSchema),
  env_secrets_removed: z.array(archEnvSecretSchema),
  risk_delta: archRiskDeltaSchema,
  headline: z.string(),
  audit_prompt_summary: z.string(),
});
export type ArchDiff = z.output<typeof archDiffSchema>;

// ---------------------------------------------------------------------------
// 2. Untrusted Wire Schemas (for REST, MCP, and UI rendering)
// ---------------------------------------------------------------------------

export const untrustedArchRouteSchema = z.object({
  method: z.string().min(1).max(16),
  path: untrustedTextSchema,
  file: untrustedTextSchema,
  line: z.int().min(1),
  auth_guarded: z.boolean(),
});
export type UntrustedArchRoute = z.output<typeof untrustedArchRouteSchema>;

export const untrustedArchTableRlsSchema = z.object({
  table_name: untrustedTextSchema,
  file: untrustedTextSchema,
  rls_enabled: z.boolean(),
  policy_count: z.int().min(0),
});
export type UntrustedArchTableRls = z.output<typeof untrustedArchTableRlsSchema>;

export const untrustedArchOutboundDomainSchema = z.object({
  domain: untrustedTextSchema,
  file: untrustedTextSchema,
  line: z.int().min(1),
});
export type UntrustedArchOutboundDomain = z.output<typeof untrustedArchOutboundDomainSchema>;

export const untrustedArchMcpToolSchema = z.object({
  name: untrustedTextSchema,
  file: untrustedTextSchema,
  line: z.int().min(1),
  write_capable: z.boolean(),
});
export type UntrustedArchMcpTool = z.output<typeof untrustedArchMcpToolSchema>;

export const untrustedArchEnvSecretSchema = z.object({
  name: untrustedTextSchema,
  file: untrustedTextSchema,
  line: z.int().min(1),
});
export type UntrustedArchEnvSecret = z.output<typeof untrustedArchEnvSecretSchema>;

export const untrustedArchSnapshotSchema = z.object({
  id: z.guid(),
  repo: archRepoSchema,
  branch: archBranchSchema,
  commit: archCommitSchema,
  snapshot_hash: archSnapshotHashSchema,
  routes: z.array(untrustedArchRouteSchema),
  tables_rls: z.array(untrustedArchTableRlsSchema),
  outbound_domains: z.array(untrustedArchOutboundDomainSchema),
  mcp_tools: z.array(untrustedArchMcpToolSchema),
  env_secrets: z.array(untrustedArchEnvSecretSchema),
  summary: archSnapshotSummarySchema,
  captured_at: z.date(),
});
export type UntrustedArchSnapshot = z.output<typeof untrustedArchSnapshotSchema>;

export const untrustedArchDiffSchema = z.object({
  added_routes: z.array(untrustedArchRouteSchema),
  removed_routes: z.array(untrustedArchRouteSchema),
  unauthenticated_routes_added: z.array(untrustedArchRouteSchema),
  routes_auth_downgraded: z.array(untrustedArchRouteSchema),
  routes_auth_added: z.array(untrustedArchRouteSchema),
  tables_added: z.array(untrustedArchTableRlsSchema),
  tables_removed: z.array(untrustedArchTableRlsSchema),
  tables_added_without_rls: z.array(untrustedArchTableRlsSchema),
  rls_disabled_on_existing_tables: z.array(untrustedArchTableRlsSchema),
  rls_enabled_on_existing_tables: z.array(untrustedArchTableRlsSchema),
  outbound_domains_added: z.array(untrustedArchOutboundDomainSchema),
  outbound_domains_removed: z.array(untrustedArchOutboundDomainSchema),
  mcp_tools_added: z.array(untrustedArchMcpToolSchema),
  mcp_tools_removed: z.array(untrustedArchMcpToolSchema),
  write_mcp_tools_added: z.array(untrustedArchMcpToolSchema),
  mcp_tools_escalated_to_write: z.array(untrustedArchMcpToolSchema),
  env_secrets_added: z.array(untrustedArchEnvSecretSchema),
  env_secrets_removed: z.array(untrustedArchEnvSecretSchema),
  risk_delta: archRiskDeltaSchema,
  headline: z.string(),
  audit_prompt_summary: untrustedTextSchema,
});
export type UntrustedArchDiff = z.output<typeof untrustedArchDiffSchema>;

// ---------------------------------------------------------------------------
// 3. Canonicalization, Summary, and Deterministic Diff Engine
// ---------------------------------------------------------------------------

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function normalizeRouteKeyPath(raw: string): string {
  let trimmed = raw.trim();
  if (!trimmed.startsWith('/')) trimmed = '/' + trimmed;
  trimmed = trimmed.replace(/\/{2,}/g, '/');
  if (trimmed.length > 1 && trimmed.endsWith('/')) trimmed = trimmed.slice(0, -1);
  return trimmed;
}

function routeKey(route: ArchRoute): string {
  return `${route.method.toUpperCase()} ${normalizeRouteKeyPath(route.path)}`;
}

function tableKey(table: ArchTableRls): string {
  return table.table_name.trim().toLowerCase();
}

function domainKey(entry: ArchOutboundDomain): string {
  return entry.domain.trim().toLowerCase();
}

function mcpToolKey(tool: ArchMcpTool): string {
  return tool.name.trim();
}

function envSecretKey(env: ArchEnvSecret): string {
  return env.name.trim();
}

/**
 * Sorts and deduplicates all surface arrays into a canonical, deterministic representation
 * so identical repository states produce identical snapshot hashes regardless of walk order.
 */
export function canonicalizeArchitectureSnapshot(data: ArchSnapshotData): ArchSnapshotData {
  const routesByKey = new Map<string, ArchRoute>();
  const sortedRoutes = [...data.routes]
    .map((r) => ({
      method: r.method.trim().toUpperCase(),
      path: normalizeRouteKeyPath(r.path),
      file: r.file.trim(),
      line: Math.max(1, Math.trunc(r.line)),
      auth_guarded: Boolean(r.auth_guarded),
    }))
    .sort((a, b) => cmp(routeKey(a), routeKey(b)) || cmp(a.file, b.file) || a.line - b.line);
  for (const r of sortedRoutes) {
    const key = routeKey(r);
    const existing = routesByKey.get(key);
    if (!existing) {
      routesByKey.set(key, r);
    } else if (!r.auth_guarded && existing.auth_guarded) {
      // Fail closed: if duplicate registrations exist and one lacks auth, surface the unguarded one.
      routesByKey.set(key, r);
    }
  }

  const tablesByKey = new Map<string, ArchTableRls>();
  const sortedTables = [...data.tables_rls]
    .map((t) => ({
      table_name: t.table_name.trim().toLowerCase(),
      file: t.file.trim(),
      rls_enabled: Boolean(t.rls_enabled),
      policy_count: Math.max(0, Math.trunc(t.policy_count)),
    }))
    .sort((a, b) => cmp(a.table_name, b.table_name) || cmp(a.file, b.file));
  for (const t of sortedTables) {
    tablesByKey.set(tableKey(t), t);
  }

  const domainsByKey = new Map<string, ArchOutboundDomain>();
  const sortedDomains = [...data.outbound_domains]
    .map((d) => ({
      domain: d.domain.trim().toLowerCase(),
      file: d.file.trim(),
      line: Math.max(1, Math.trunc(d.line)),
    }))
    .sort((a, b) => cmp(a.domain, b.domain) || cmp(a.file, b.file) || a.line - b.line);
  for (const d of sortedDomains) {
    const key = domainKey(d);
    if (!domainsByKey.has(key)) domainsByKey.set(key, d);
  }

  const toolsByKey = new Map<string, ArchMcpTool>();
  const sortedTools = [...data.mcp_tools]
    .map((t) => ({
      name: t.name.trim(),
      file: t.file.trim(),
      line: Math.max(1, Math.trunc(t.line)),
      write_capable: Boolean(t.write_capable),
    }))
    .sort((a, b) => cmp(a.name, b.name) || cmp(a.file, b.file) || a.line - b.line);
  for (const t of sortedTools) {
    const key = mcpToolKey(t);
    const existing = toolsByKey.get(key);
    if (!existing) {
      toolsByKey.set(key, t);
    } else if (t.write_capable && !existing.write_capable) {
      toolsByKey.set(key, { ...existing, write_capable: true });
    }
  }

  const envsByKey = new Map<string, ArchEnvSecret>();
  const sortedEnvs = [...data.env_secrets]
    .map((e) => ({
      name: e.name.trim(),
      file: e.file.trim(),
      line: Math.max(1, Math.trunc(e.line)),
    }))
    .sort((a, b) => cmp(a.name, b.name) || cmp(a.file, b.file) || a.line - b.line);
  for (const e of sortedEnvs) {
    const key = envSecretKey(e);
    if (!envsByKey.has(key)) envsByKey.set(key, e);
  }

  return {
    routes: [...routesByKey.values()],
    tables_rls: [...tablesByKey.values()],
    outbound_domains: [...domainsByKey.values()],
    mcp_tools: [...toolsByKey.values()],
    env_secrets: [...envsByKey.values()],
  };
}

/**
 * Produces canonical JSON for hashing the security surface of a snapshot.
 * Line numbers are excluded from the structural hash so formatting shifts do not cause churn.
 */
export function canonicalArchitectureSnapshotJson(data: ArchSnapshotData): string {
  const canonical = canonicalizeArchitectureSnapshot(data);
  return JSON.stringify({
    routes: canonical.routes.map((r) => ({
      method: r.method,
      path: r.path,
      file: r.file,
      auth_guarded: r.auth_guarded,
    })),
    tables_rls: canonical.tables_rls.map((t) => ({
      table_name: t.table_name,
      rls_enabled: t.rls_enabled,
      policy_count: t.policy_count,
    })),
    outbound_domains: canonical.outbound_domains.map((d) => ({ domain: d.domain })),
    mcp_tools: canonical.mcp_tools.map((t) => ({
      name: t.name,
      write_capable: t.write_capable,
    })),
    env_secrets: canonical.env_secrets.map((e) => ({ name: e.name })),
  });
}

export function summarizeArchitectureSnapshot(
  data: ArchSnapshotData,
  meta?: { files_scanned?: number; truncated?: boolean }
): ArchSnapshotSummary {
  const canonical = canonicalizeArchitectureSnapshot(data);
  const routesAuthGuarded = canonical.routes.filter((r) => r.auth_guarded).length;
  const tablesRlsEnabled = canonical.tables_rls.filter((t) => t.rls_enabled).length;
  const mcpWriteCapable = canonical.mcp_tools.filter((t) => t.write_capable).length;

  return {
    routes_total: canonical.routes.length,
    routes_auth_guarded: routesAuthGuarded,
    routes_unauthenticated: canonical.routes.length - routesAuthGuarded,
    tables_total: canonical.tables_rls.length,
    tables_rls_enabled: tablesRlsEnabled,
    tables_without_rls: canonical.tables_rls.length - tablesRlsEnabled,
    outbound_domains_total: canonical.outbound_domains.length,
    mcp_tools_total: canonical.mcp_tools.length,
    mcp_tools_write_capable: mcpWriteCapable,
    env_secrets_total: canonical.env_secrets.length,
    ...(meta?.files_scanned === undefined ? {} : { files_scanned: meta.files_scanned }),
    ...(meta?.truncated === undefined ? {} : { truncated: meta.truncated }),
  };
}

function plural(count: number, singular: string, pluralForm = singular + 's'): string {
  return `${count} ${count === 1 ? singular : pluralForm}`;
}

function buildHeadline(diff: Omit<ArchDiff, 'headline' | 'audit_prompt_summary'>): string {
  const elevatedParts: string[] = [];
  if (diff.unauthenticated_routes_added.length > 0) {
    elevatedParts.push(
      `+${plural(diff.unauthenticated_routes_added.length, 'unauthenticated route')}`
    );
  }
  if (diff.routes_auth_downgraded.length > 0) {
    elevatedParts.push(
      `auth guard removed on ${plural(diff.routes_auth_downgraded.length, 'route')}`
    );
  }
  if (diff.tables_added_without_rls.length > 0) {
    elevatedParts.push(`+${plural(diff.tables_added_without_rls.length, 'SQL table')} without RLS`);
  }
  if (diff.rls_disabled_on_existing_tables.length > 0) {
    elevatedParts.push(
      `RLS disabled on ${plural(diff.rls_disabled_on_existing_tables.length, 'existing SQL table')}`
    );
  }
  if (diff.outbound_domains_added.length > 0) {
    elevatedParts.push(`+${plural(diff.outbound_domains_added.length, 'outbound domain')}`);
  }
  if (diff.write_mcp_tools_added.length > 0) {
    elevatedParts.push(`+${plural(diff.write_mcp_tools_added.length, 'write-capable MCP tool')}`);
  }
  if (diff.mcp_tools_escalated_to_write.length > 0) {
    elevatedParts.push(
      `${plural(diff.mcp_tools_escalated_to_write.length, 'MCP tool')} escalated to write`
    );
  }
  if (diff.env_secrets_added.length > 0) {
    elevatedParts.push(`+${plural(diff.env_secrets_added.length, 'sensitive env var')}`);
  }

  if (diff.risk_delta === 'elevated') {
    return `Elevated surface: ${elevatedParts.join(', ')}.`;
  }

  const reducedParts: string[] = [];
  if (diff.rls_enabled_on_existing_tables.length > 0) {
    reducedParts.push(
      `RLS enabled on ${plural(diff.rls_enabled_on_existing_tables.length, 'existing SQL table')}`
    );
  }
  if (diff.routes_auth_added.length > 0) {
    reducedParts.push(`auth guard added on ${plural(diff.routes_auth_added.length, 'route')}`);
  }
  if (diff.removed_routes.length > 0) {
    reducedParts.push(`-${plural(diff.removed_routes.length, 'route')}`);
  }
  if (diff.outbound_domains_removed.length > 0) {
    reducedParts.push(`-${plural(diff.outbound_domains_removed.length, 'outbound domain')}`);
  }
  if (diff.mcp_tools_removed.length > 0) {
    reducedParts.push(`-${plural(diff.mcp_tools_removed.length, 'MCP tool')}`);
  }
  if (diff.env_secrets_removed.length > 0) {
    reducedParts.push(`-${plural(diff.env_secrets_removed.length, 'sensitive env var')}`);
  }
  if (diff.tables_removed.length > 0) {
    reducedParts.push(`-${plural(diff.tables_removed.length, 'SQL table')}`);
  }

  if (diff.risk_delta === 'reduced') {
    return `Reduced surface: ${reducedParts.join(', ')}.`;
  }

  const neutralParts: string[] = [];
  const guardedAdded = diff.added_routes.length - diff.unauthenticated_routes_added.length;
  const rlsTablesAdded = diff.tables_added.length - diff.tables_added_without_rls.length;
  const readToolsAdded = diff.mcp_tools_added.length - diff.write_mcp_tools_added.length;
  if (guardedAdded > 0) {
    neutralParts.push(`+${plural(guardedAdded, 'guarded route')}`);
  }
  if (rlsTablesAdded > 0) {
    neutralParts.push(`+${plural(rlsTablesAdded, 'RLS-protected SQL table')}`);
  }
  if (readToolsAdded > 0) {
    neutralParts.push(`+${plural(readToolsAdded, 'read-only MCP tool')}`);
  }
  if (neutralParts.length > 0) {
    return `Neutral surface change: ${neutralParts.join(', ')}.`;
  }
  return 'No security architecture surface changes.';
}

const PROMPT_LIST_CAP = 10;
const PROMPT_SUMMARY_MAX_CHARS = 2_000;

function formatPromptList(items: readonly string[]): string {
  const shown = items.slice(0, PROMPT_LIST_CAP);
  const remainder = items.length - shown.length;
  return remainder > 0 ? `${shown.join('; ')}; (+${remainder} more)` : shown.join('; ');
}

function buildAuditPromptSummary(diff: Omit<ArchDiff, 'audit_prompt_summary'>): string {
  const lines: string[] = [`Architecture delta [${diff.risk_delta}]: ${diff.headline}`];

  if (diff.unauthenticated_routes_added.length > 0) {
    lines.push(
      `- Unauthenticated routes added: ${formatPromptList(
        diff.unauthenticated_routes_added.map((r) => `${r.method} ${r.path} (${r.file}:${r.line})`)
      )}`
    );
  }
  if (diff.routes_auth_downgraded.length > 0) {
    lines.push(
      `- Auth guards removed on existing routes: ${formatPromptList(
        diff.routes_auth_downgraded.map((r) => `${r.method} ${r.path} (${r.file}:${r.line})`)
      )}`
    );
  }
  if (diff.tables_added_without_rls.length > 0) {
    lines.push(
      `- SQL tables added without RLS: ${formatPromptList(
        diff.tables_added_without_rls.map((t) => `${t.table_name} (${t.file})`)
      )}`
    );
  }
  if (diff.rls_disabled_on_existing_tables.length > 0) {
    lines.push(
      `- RLS disabled on existing SQL tables: ${formatPromptList(
        diff.rls_disabled_on_existing_tables.map((t) => `${t.table_name} (${t.file})`)
      )}`
    );
  }
  if (diff.outbound_domains_added.length > 0) {
    lines.push(
      `- Outbound domains added: ${formatPromptList(
        diff.outbound_domains_added.map((d) => `${d.domain} (${d.file}:${d.line})`)
      )}`
    );
  }
  if (diff.write_mcp_tools_added.length > 0) {
    lines.push(
      `- Write-capable MCP tools added: ${formatPromptList(
        diff.write_mcp_tools_added.map((t) => `${t.name} (${t.file}:${t.line})`)
      )}`
    );
  }
  if (diff.mcp_tools_escalated_to_write.length > 0) {
    lines.push(
      `- MCP tools escalated to write: ${formatPromptList(
        diff.mcp_tools_escalated_to_write.map((t) => `${t.name} (${t.file}:${t.line})`)
      )}`
    );
  }
  if (diff.env_secrets_added.length > 0) {
    lines.push(
      `- Sensitive env var names added: ${formatPromptList(
        diff.env_secrets_added.map((e) => `${e.name} (${e.file}:${e.line})`)
      )}`
    );
  }
  if (diff.rls_enabled_on_existing_tables.length > 0) {
    lines.push(
      `- RLS enabled on existing SQL tables: ${formatPromptList(
        diff.rls_enabled_on_existing_tables.map((t) => `${t.table_name} (${t.file})`)
      )}`
    );
  }
  if (diff.routes_auth_added.length > 0) {
    lines.push(
      `- Auth guards added on existing routes: ${formatPromptList(
        diff.routes_auth_added.map((r) => `${r.method} ${r.path} (${r.file}:${r.line})`)
      )}`
    );
  }
  if (diff.removed_routes.length > 0) {
    lines.push(
      `- Routes removed: ${formatPromptList(
        diff.removed_routes.map((r) => `${r.method} ${r.path}`)
      )}`
    );
  }
  if (diff.outbound_domains_removed.length > 0) {
    lines.push(
      `- Outbound domains removed: ${formatPromptList(
        diff.outbound_domains_removed.map((d) => d.domain)
      )}`
    );
  }
  if (diff.mcp_tools_removed.length > 0) {
    lines.push(
      `- MCP tools removed: ${formatPromptList(diff.mcp_tools_removed.map((t) => t.name))}`
    );
  }
  if (diff.env_secrets_removed.length > 0) {
    lines.push(
      `- Sensitive env var names removed: ${formatPromptList(
        diff.env_secrets_removed.map((e) => e.name)
      )}`
    );
  }

  const joined = lines.join('\n');
  if (joined.length <= PROMPT_SUMMARY_MAX_CHARS) return joined;
  return joined.slice(0, PROMPT_SUMMARY_MAX_CHARS - 3) + '...';
}

/**
 * Pure, deterministic diff between two architecture snapshots (`previous -> current`).
 * Passing `null` for `previous` diffs against an empty baseline snapshot.
 */
export function diffArchitectureSnapshots(
  previous: ArchSnapshotData | null,
  current: ArchSnapshotData
): ArchDiff {
  const prev = canonicalizeArchitectureSnapshot(previous ?? EMPTY_ARCHITECTURE_SNAPSHOT);
  const curr = canonicalizeArchitectureSnapshot(current);

  const prevRoutes = new Map(prev.routes.map((r) => [routeKey(r), r] as const));
  const currRoutes = new Map(curr.routes.map((r) => [routeKey(r), r] as const));

  const added_routes: ArchRoute[] = [];
  const removed_routes: ArchRoute[] = [];
  const unauthenticated_routes_added: ArchRoute[] = [];
  const routes_auth_downgraded: ArchRoute[] = [];
  const routes_auth_added: ArchRoute[] = [];

  for (const [key, r] of currRoutes) {
    const prior = prevRoutes.get(key);
    if (!prior) {
      added_routes.push(r);
      if (!r.auth_guarded) unauthenticated_routes_added.push(r);
    } else if (prior.auth_guarded && !r.auth_guarded) {
      routes_auth_downgraded.push(r);
    } else if (!prior.auth_guarded && r.auth_guarded) {
      routes_auth_added.push(r);
    }
  }
  for (const [key, r] of prevRoutes) {
    if (!currRoutes.has(key)) removed_routes.push(r);
  }

  const prevTables = new Map(prev.tables_rls.map((t) => [tableKey(t), t] as const));
  const currTables = new Map(curr.tables_rls.map((t) => [tableKey(t), t] as const));

  const tables_added: ArchTableRls[] = [];
  const tables_removed: ArchTableRls[] = [];
  const tables_added_without_rls: ArchTableRls[] = [];
  const rls_disabled_on_existing_tables: ArchTableRls[] = [];
  const rls_enabled_on_existing_tables: ArchTableRls[] = [];

  for (const [key, t] of currTables) {
    const prior = prevTables.get(key);
    if (!prior) {
      tables_added.push(t);
      if (!t.rls_enabled) tables_added_without_rls.push(t);
    } else if (prior.rls_enabled && !t.rls_enabled) {
      rls_disabled_on_existing_tables.push(t);
    } else if (!prior.rls_enabled && t.rls_enabled) {
      rls_enabled_on_existing_tables.push(t);
    }
  }
  for (const [key, t] of prevTables) {
    if (!currTables.has(key)) tables_removed.push(t);
  }

  const prevDomains = new Map(prev.outbound_domains.map((d) => [domainKey(d), d] as const));
  const currDomains = new Map(curr.outbound_domains.map((d) => [domainKey(d), d] as const));

  const outbound_domains_added: ArchOutboundDomain[] = [];
  const outbound_domains_removed: ArchOutboundDomain[] = [];
  for (const [key, d] of currDomains) {
    if (!prevDomains.has(key)) outbound_domains_added.push(d);
  }
  for (const [key, d] of prevDomains) {
    if (!currDomains.has(key)) outbound_domains_removed.push(d);
  }

  const prevTools = new Map(prev.mcp_tools.map((t) => [mcpToolKey(t), t] as const));
  const currTools = new Map(curr.mcp_tools.map((t) => [mcpToolKey(t), t] as const));

  const mcp_tools_added: ArchMcpTool[] = [];
  const mcp_tools_removed: ArchMcpTool[] = [];
  const write_mcp_tools_added: ArchMcpTool[] = [];
  const mcp_tools_escalated_to_write: ArchMcpTool[] = [];
  for (const [key, t] of currTools) {
    const prior = prevTools.get(key);
    if (!prior) {
      mcp_tools_added.push(t);
      if (t.write_capable) write_mcp_tools_added.push(t);
    } else if (!prior.write_capable && t.write_capable) {
      mcp_tools_escalated_to_write.push(t);
    }
  }
  for (const [key, t] of prevTools) {
    if (!currTools.has(key)) mcp_tools_removed.push(t);
  }

  const prevEnvs = new Map(prev.env_secrets.map((e) => [envSecretKey(e), e] as const));
  const currEnvs = new Map(curr.env_secrets.map((e) => [envSecretKey(e), e] as const));

  const env_secrets_added: ArchEnvSecret[] = [];
  const env_secrets_removed: ArchEnvSecret[] = [];
  for (const [key, e] of currEnvs) {
    if (!prevEnvs.has(key)) env_secrets_added.push(e);
  }
  for (const [key, e] of prevEnvs) {
    if (!currEnvs.has(key)) env_secrets_removed.push(e);
  }

  const hasElevation =
    unauthenticated_routes_added.length > 0 ||
    routes_auth_downgraded.length > 0 ||
    tables_added_without_rls.length > 0 ||
    rls_disabled_on_existing_tables.length > 0 ||
    outbound_domains_added.length > 0 ||
    write_mcp_tools_added.length > 0 ||
    mcp_tools_escalated_to_write.length > 0 ||
    env_secrets_added.length > 0;

  const hasReduction =
    removed_routes.length > 0 ||
    routes_auth_added.length > 0 ||
    rls_enabled_on_existing_tables.length > 0 ||
    outbound_domains_removed.length > 0 ||
    mcp_tools_removed.length > 0 ||
    env_secrets_removed.length > 0 ||
    tables_removed.length > 0;

  const risk_delta: ArchRiskDelta = hasElevation
    ? 'elevated'
    : hasReduction
      ? 'reduced'
      : 'neutral';

  const base = {
    added_routes,
    removed_routes,
    unauthenticated_routes_added,
    routes_auth_downgraded,
    routes_auth_added,
    tables_added,
    tables_removed,
    tables_added_without_rls,
    rls_disabled_on_existing_tables,
    rls_enabled_on_existing_tables,
    outbound_domains_added,
    outbound_domains_removed,
    mcp_tools_added,
    mcp_tools_removed,
    write_mcp_tools_added,
    mcp_tools_escalated_to_write,
    env_secrets_added,
    env_secrets_removed,
    risk_delta,
  };
  const headline = buildHeadline(base);
  const audit_prompt_summary = buildAuditPromptSummary({ ...base, headline });

  return {
    ...base,
    headline,
    audit_prompt_summary,
  };
}

// ---------------------------------------------------------------------------
// 4. Untrusted Wrapping Helpers
// ---------------------------------------------------------------------------

export function wrapArchRouteUntrusted(r: ArchRoute): UntrustedArchRoute {
  return {
    method: r.method,
    path: untrusted(r.path),
    file: untrusted(r.file),
    line: r.line,
    auth_guarded: r.auth_guarded,
  };
}

export function wrapArchTableRlsUntrusted(t: ArchTableRls): UntrustedArchTableRls {
  return {
    table_name: untrusted(t.table_name),
    file: untrusted(t.file),
    rls_enabled: t.rls_enabled,
    policy_count: t.policy_count,
  };
}

export function wrapArchOutboundDomainUntrusted(
  d: ArchOutboundDomain
): UntrustedArchOutboundDomain {
  return {
    domain: untrusted(d.domain),
    file: untrusted(d.file),
    line: d.line,
  };
}

export function wrapArchMcpToolUntrusted(t: ArchMcpTool): UntrustedArchMcpTool {
  return {
    name: untrusted(t.name),
    file: untrusted(t.file),
    line: t.line,
    write_capable: t.write_capable,
  };
}

export function wrapArchEnvSecretUntrusted(e: ArchEnvSecret): UntrustedArchEnvSecret {
  return {
    name: untrusted(e.name),
    file: untrusted(e.file),
    line: e.line,
  };
}

export function wrapArchDiffUntrusted(diff: ArchDiff): UntrustedArchDiff {
  return {
    added_routes: diff.added_routes.map(wrapArchRouteUntrusted),
    removed_routes: diff.removed_routes.map(wrapArchRouteUntrusted),
    unauthenticated_routes_added: diff.unauthenticated_routes_added.map(wrapArchRouteUntrusted),
    routes_auth_downgraded: diff.routes_auth_downgraded.map(wrapArchRouteUntrusted),
    routes_auth_added: diff.routes_auth_added.map(wrapArchRouteUntrusted),
    tables_added: diff.tables_added.map(wrapArchTableRlsUntrusted),
    tables_removed: diff.tables_removed.map(wrapArchTableRlsUntrusted),
    tables_added_without_rls: diff.tables_added_without_rls.map(wrapArchTableRlsUntrusted),
    rls_disabled_on_existing_tables:
      diff.rls_disabled_on_existing_tables.map(wrapArchTableRlsUntrusted),
    rls_enabled_on_existing_tables:
      diff.rls_enabled_on_existing_tables.map(wrapArchTableRlsUntrusted),
    outbound_domains_added: diff.outbound_domains_added.map(wrapArchOutboundDomainUntrusted),
    outbound_domains_removed: diff.outbound_domains_removed.map(wrapArchOutboundDomainUntrusted),
    mcp_tools_added: diff.mcp_tools_added.map(wrapArchMcpToolUntrusted),
    mcp_tools_removed: diff.mcp_tools_removed.map(wrapArchMcpToolUntrusted),
    write_mcp_tools_added: diff.write_mcp_tools_added.map(wrapArchMcpToolUntrusted),
    mcp_tools_escalated_to_write: diff.mcp_tools_escalated_to_write.map(wrapArchMcpToolUntrusted),
    env_secrets_added: diff.env_secrets_added.map(wrapArchEnvSecretUntrusted),
    env_secrets_removed: diff.env_secrets_removed.map(wrapArchEnvSecretUntrusted),
    risk_delta: diff.risk_delta,
    headline: diff.headline,
    audit_prompt_summary: untrusted(diff.audit_prompt_summary),
  };
}

// ---------------------------------------------------------------------------
// 5. Storage Table Record (`architecture_snapshots` in TABLE_RECORDS)
// ---------------------------------------------------------------------------

const uuid = z.guid();
const time = z.date();
const jsonArray = z.array(z.unknown());
const jsonObject = z.record(z.string(), z.unknown());

export const architectureSnapshotRow = z.object({
  id: uuid,
  repo: archRepoSchema,
  branch: archBranchSchema,
  commit: archCommitSchema,
  snapshot_hash: archSnapshotHashSchema,
  routes: jsonArray,
  tables_rls: jsonArray,
  outbound_domains: jsonArray,
  mcp_tools: jsonArray,
  env_secrets: jsonArray,
  summary: jsonObject,
  captured_at: time,
});

export const architectureSnapshotSchema = architectureSnapshotRow.extend({
  routes: untrustedTextSchema,
  tables_rls: untrustedTextSchema,
  outbound_domains: untrustedTextSchema,
  mcp_tools: untrustedTextSchema,
  env_secrets: untrustedTextSchema,
  summary: untrustedTextSchema,
});
export type ArchitectureSnapshotRecord = z.output<typeof architectureSnapshotSchema>;

export function architectureSnapshotFromRow(
  this: void,
  input: unknown
): ArchitectureSnapshotRecord {
  const row = architectureSnapshotRow.parse(input);
  return {
    ...row,
    routes: untrustedJson(row.routes),
    tables_rls: untrustedJson(row.tables_rls),
    outbound_domains: untrustedJson(row.outbound_domains),
    mcp_tools: untrustedJson(row.mcp_tools),
    env_secrets: untrustedJson(row.env_secrets),
    summary: untrustedJson(row.summary),
  };
}

export interface ParsedArchitectureSnapshotRow {
  id: string;
  repo: string;
  branch: string;
  commit: string;
  snapshot_hash: string;
  data: ArchSnapshotData;
  summary: ArchSnapshotSummary;
  captured_at: Date;
}

/**
 * Parses a raw database row from `architecture_snapshots` into strongly typed domain data
 * and normalized summary metrics for diff computation and untrusted API projection.
 */
export function parseArchitectureSnapshotRow(input: unknown): ParsedArchitectureSnapshotRow {
  const row = architectureSnapshotRow.parse(input);
  const data = canonicalizeArchitectureSnapshot({
    routes: z.array(archRouteSchema).parse(row.routes),
    tables_rls: z.array(archTableRlsSchema).parse(row.tables_rls),
    outbound_domains: z.array(archOutboundDomainSchema).parse(row.outbound_domains),
    mcp_tools: z.array(archMcpToolSchema).parse(row.mcp_tools),
    env_secrets: z.array(archEnvSecretSchema).parse(row.env_secrets),
  });
  const parsedSummary = archSnapshotSummarySchema.safeParse(row.summary);
  const summary = parsedSummary.success ? parsedSummary.data : summarizeArchitectureSnapshot(data);
  return {
    id: row.id,
    repo: row.repo,
    branch: row.branch,
    commit: row.commit,
    snapshot_hash: row.snapshot_hash,
    data,
    summary,
    captured_at: row.captured_at,
  };
}

export function wrapArchSnapshotUntrusted(
  parsed: ParsedArchitectureSnapshotRow
): UntrustedArchSnapshot {
  return {
    id: parsed.id,
    repo: parsed.repo,
    branch: parsed.branch,
    commit: parsed.commit,
    snapshot_hash: parsed.snapshot_hash,
    routes: parsed.data.routes.map(wrapArchRouteUntrusted),
    tables_rls: parsed.data.tables_rls.map(wrapArchTableRlsUntrusted),
    outbound_domains: parsed.data.outbound_domains.map(wrapArchOutboundDomainUntrusted),
    mcp_tools: parsed.data.mcp_tools.map(wrapArchMcpToolUntrusted),
    env_secrets: parsed.data.env_secrets.map(wrapArchEnvSecretUntrusted),
    summary: parsed.summary,
    captured_at: parsed.captured_at,
  };
}

export const architectureSnapshotRecords = {
  architecture_snapshots: {
    row: architectureSnapshotRow,
    schema: architectureSnapshotSchema,
    fromRow: architectureSnapshotFromRow,
    untrusted: ['routes', 'tables_rls', 'outbound_domains', 'mcp_tools', 'env_secrets', 'summary'],
  },
} as const;
