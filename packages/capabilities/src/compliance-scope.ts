// Shared compliance rule-prefix matching and service-specific scoping helpers.

import { PanoptesError, untrusted, untrustedTextSchema } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';

/**
 * Matches a canonical Panoptes finding/check rule_id against a compliance rule prefix.
 * Delimiter-aware so prefixes like `cspm:aws:iam`, `owasp_llm:llm01`, `host_cis:sshd_root`,
 * `osv:`, `CVE-`, and `github.dependabot` match cleanly without colliding across unrelated names.
 */
export function matchesRulePrefix(ruleId: string, prefix: string): boolean {
  const lowerRule = ruleId.toLowerCase();
  const lowerPrefix = prefix.toLowerCase();
  if (lowerPrefix.endsWith(':') || lowerPrefix.endsWith('-') || lowerPrefix.endsWith('_')) {
    return lowerRule.startsWith(lowerPrefix);
  }
  return (
    lowerRule === lowerPrefix ||
    lowerRule.startsWith(`${lowerPrefix}:`) ||
    lowerRule.startsWith(`${lowerPrefix}-`) ||
    lowerRule.startsWith(`${lowerPrefix}_`)
  );
}

export interface ServiceWorkspacePair {
  readonly repository: string;
  readonly workspace: string;
}

export interface ResolvedServiceScope {
  readonly mode: 'installation' | 'service';
  readonly serviceId: string | null;
  readonly serviceName: string | null;
  readonly archived: boolean;
  readonly workspaces: readonly ServiceWorkspacePair[];
  readonly repositories: readonly string[];
}

export const complianceCoverageScopeSchema = z.object({
  mode: z.enum(['installation', 'service']),
  service_id: z.guid().nullable(),
  service_name: untrustedTextSchema.nullable(),
  repositories: z.array(untrustedTextSchema),
  workspace_count: z.int().min(0),
  evaluated_controls: z.int().min(0),
  total_controls: z.int().min(0),
  not_run_controls: z.int().min(0),
  summary: z.string(),
});

export type ComplianceCoverageScope = z.output<typeof complianceCoverageScopeSchema>;

export async function resolveServiceScope(
  db: TransactionSql,
  serviceId?: string | null,
  options?: { requireActive?: boolean }
): Promise<ResolvedServiceScope> {
  if (!serviceId) {
    return {
      mode: 'installation',
      serviceId: null,
      serviceName: null,
      archived: false,
      workspaces: [],
      repositories: [],
    };
  }
  const [svc] = await db<{ id: string; name: string; archived_at: Date | null }[]>`
    select id, name, archived_at from services where id = ${serviceId}`;
  if (!svc) {
    throw new PanoptesError('not_found', 'Service not found.');
  }
  if (options?.requireActive && svc.archived_at !== null) {
    throw new PanoptesError('invalid_input', 'Choose an active (non-archived) service.');
  }
  const workspaces = await db<ServiceWorkspacePair[]>`
    select repository, workspace
    from service_workspaces
    where service_id = ${svc.id} and removed_at is null
    order by repository, workspace`;
  const repositories = [...new Set(workspaces.map((w) => w.repository))].sort();
  return {
    mode: 'service',
    serviceId: svc.id,
    serviceName: svc.name,
    archived: svc.archived_at !== null,
    workspaces,
    repositories,
  };
}

/**
 * Exact SQL predicate matching a finding alias `f` (joined with `assets a` and optional
 * `assets parent_a on parent_a.id = a.parent_id and parent_a.kind = 'repo'`) to a resolved
 * service's active workspaces and repositories without cross-repo prefix collisions.
 */
export function findingMatchesServiceScopeSql(db: TransactionSql, scope: ResolvedServiceScope) {
  if (scope.mode === 'installation') return db`true`;
  if (scope.workspaces.length === 0) return db`false`;

  const repos = scope.workspaces.map((w) => w.repository);
  const workspaces = scope.workspaces.map((w) => w.workspace);
  const wholeRepos = [
    ...new Set(scope.workspaces.filter((w) => w.workspace === '.').map((w) => w.repository)),
  ];

  return db`(
    exists (
      select 1
      from intake_entries ie
      join intake_reports ir on ir.id = ie.report_id
      join unnest(${repos}::text[], ${workspaces}::text[]) as sw(repository, workspace)
        on ir.repository = sw.repository and ir.workspace = sw.workspace
      where ie.finding_id = f.id
    )
    ${
      wholeRepos.length > 0
        ? db`or exists (
      select 1
      from unnest(${wholeRepos}::text[]) as wr(repository)
      where a.key = 'repo:' || wr.repository
         or parent_a.key = 'repo:' || wr.repository
         or (
           starts_with(a.key, 'pull:' || wr.repository || '#')
           and substring(a.key from length('pull:' || wr.repository || '#') + 1) ~ '^[0-9]+$'
         )
    )`
        : db``
    }
    or exists (
      select 1
      from unnest(${repos}::text[], ${workspaces}::text[]) as sw(repository, workspace)
      where sw.workspace <> '.'
        and (
          a.key = 'repo:' || sw.repository
          or parent_a.key = 'repo:' || sw.repository
          or (
            starts_with(a.key, 'pull:' || sw.repository || '#')
            and substring(a.key from length('pull:' || sw.repository || '#') + 1) ~ '^[0-9]+$'
          )
        )
        and (
          coalesce(f.location->>'path', f.location->>'file') = sw.workspace
          or starts_with(coalesce(f.location->>'path', f.location->>'file', ''), sw.workspace || '/')
        )
    )
  )`;
}

export function buildCoverageScope(
  scope: ResolvedServiceScope,
  totalControls: number,
  notRunControls: number
): ComplianceCoverageScope {
  const evaluated = Math.max(0, totalControls - notRunControls);
  const summary =
    scope.mode === 'service'
      ? `Service-scoped evaluation for "${scope.serviceName ?? 'Unknown'}" (${scope.workspaces.length} attached ${scope.workspaces.length === 1 ? 'workspace' : 'workspaces'} across ${scope.repositories.length} ${scope.repositories.length === 1 ? 'repository' : 'repositories'}): ${evaluated} of ${totalControls} controls evaluated (${notRunControls} not run).`
      : `Installation-wide evaluation across all monitored assets and evidence: ${evaluated} of ${totalControls} controls evaluated (${notRunControls} not run).`;
  return complianceCoverageScopeSchema.parse({
    mode: scope.mode,
    service_id: scope.serviceId,
    service_name: scope.serviceName === null ? null : untrusted(scope.serviceName),
    repositories: scope.repositories.map(untrusted),
    workspace_count: scope.workspaces.length,
    evaluated_controls: evaluated,
    total_controls: totalControls,
    not_run_controls: notRunControls,
    summary,
  });
}
