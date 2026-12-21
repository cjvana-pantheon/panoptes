// Living Architecture Security Diff & Continuous Threat-Model Changelog capabilities.
// Read-only, MCP-enabled capabilities (`architecture.snapshot_latest`, `architecture.changelog`)
// exposing per-commit security surfaces and deterministic commit-to-commit deltas with strict
// untrusted framing on all repository-derived paths, domains, table names, tool names, and env names.

import {
  archBranchSchema,
  archCommitSchema,
  archRepoSchema,
  archSnapshotHashSchema,
  archSnapshotSummarySchema,
  diffArchitectureSnapshots,
  parseArchitectureSnapshotRow,
  untrustedArchDiffSchema,
  untrustedArchSnapshotSchema,
  wrapArchDiffUntrusted,
  wrapArchSnapshotUntrusted,
} from '@panoptes/core';
import { z } from 'zod';
import { defineCapability } from './define.js';

export const architectureSnapshotLatestResultSchema = z.object({
  repo: archRepoSchema,
  branch: archBranchSchema.nullable(),
  snapshot: untrustedArchSnapshotSchema.nullable(),
});
export type ArchitectureSnapshotLatestResult = z.output<
  typeof architectureSnapshotLatestResultSchema
>;

export const architectureChangelogEntrySchema = z.object({
  id: z.guid(),
  commit: archCommitSchema,
  previous_commit: archCommitSchema.nullable(),
  captured_at: z.date(),
  snapshot_hash: archSnapshotHashSchema,
  summary: archSnapshotSummarySchema,
  diff: untrustedArchDiffSchema.nullable(),
});
export type ArchitectureChangelogEntry = z.output<typeof architectureChangelogEntrySchema>;

export const architectureChangelogResultSchema = z.object({
  repo: archRepoSchema,
  branch: archBranchSchema.nullable(),
  branches: z.array(archBranchSchema),
  snapshot_count: z.int().min(0),
  latest_snapshot: untrustedArchSnapshotSchema.nullable(),
  latest_diff: untrustedArchDiffSchema.nullable(),
  baseline_diff: untrustedArchDiffSchema.nullable(),
  history: z.array(architectureChangelogEntrySchema),
});
export type ArchitectureChangelogResult = z.output<typeof architectureChangelogResultSchema>;

export const architectureSnapshotLatest = defineCapability({
  name: 'architecture.snapshot_latest',
  title: 'Get latest architecture snapshot',
  scope: 'read',
  write: false,
  repeatableRead: true,
  description:
    'Returns the most recent static security architecture snapshot (HTTP routes and auth guards, SQL tables and RLS policy counts, outbound domains, MCP tools, and sensitive env var names) for a repository and optional branch. All repository-derived paths, domains, and names are wrapped as untrusted text.',
  input: z.strictObject({
    repo: archRepoSchema.describe('Watched repository name (for example demo/api-service).'),
    branch: archBranchSchema
      .optional()
      .describe('Optional branch name; when omitted, selects the most recently captured branch.'),
  }),
  output: architectureSnapshotLatestResultSchema,
  async handler(ctx, input) {
    const rows =
      input.branch !== undefined
        ? await ctx.db`
            select id, repo, branch, commit, snapshot_hash, routes, tables_rls,
                   outbound_domains, mcp_tools, env_secrets, summary, captured_at
            from architecture_snapshots
            where repo = ${input.repo} and branch = ${input.branch}
            order by captured_at desc, id desc
            limit 1`
        : await ctx.db`
            select id, repo, branch, commit, snapshot_hash, routes, tables_rls,
                   outbound_domains, mcp_tools, env_secrets, summary, captured_at
            from architecture_snapshots
            where repo = ${input.repo}
            order by captured_at desc, id desc
            limit 1`;

    const latest = rows[0];
    if (latest === undefined) {
      return {
        repo: input.repo,
        branch: input.branch ?? null,
        snapshot: null,
      };
    }

    const parsed = parseArchitectureSnapshotRow(latest);
    return {
      repo: parsed.repo,
      branch: parsed.branch,
      snapshot: wrapArchSnapshotUntrusted(parsed),
    };
  },
});

export const architectureChangelog = defineCapability({
  name: 'architecture.changelog',
  title: 'Get architecture security changelog',
  scope: 'read',
  write: false,
  repeatableRead: true,
  description:
    'Loads the latest N architecture snapshots for a repository and branch, computes consecutive commit-to-commit security surface diffs plus cumulative latest-vs-baseline delta, and flags newly unauthenticated routes, SQL tables missing RLS, RLS disablement, new outbound domains, write-capable MCP tools, and sensitive env var names.',
  input: z.strictObject({
    repo: archRepoSchema.describe('Watched repository name (for example demo/api-service).'),
    branch: archBranchSchema
      .optional()
      .describe('Optional branch name; when omitted, uses the most recently captured branch.'),
    limit: z
      .int()
      .min(1)
      .max(50)
      .default(10)
      .describe(
        'Maximum number of recent snapshots to load for changelog diffing (1-50, default 10).'
      ),
  }),
  output: architectureChangelogResultSchema,
  async handler(ctx, input) {
    const branchRows = await ctx.db<{ branch: string }[]>`
      select distinct branch
      from architecture_snapshots
      where repo = ${input.repo}
      order by branch asc`;
    const branches = branchRows.map((row) => row.branch);

    let resolvedBranch: string | null = input.branch ?? null;
    if (resolvedBranch === null) {
      const [latestBranchRow] = await ctx.db<{ branch: string }[]>`
        select branch
        from architecture_snapshots
        where repo = ${input.repo}
        order by captured_at desc, id desc
        limit 1`;
      resolvedBranch = latestBranchRow?.branch ?? null;
    }

    if (resolvedBranch === null) {
      return {
        repo: input.repo,
        branch: null,
        branches,
        snapshot_count: 0,
        latest_snapshot: null,
        latest_diff: null,
        baseline_diff: null,
        history: [],
      };
    }

    const [countRow] = await ctx.db<{ n: number }[]>`
      select count(*)::int as n
      from architecture_snapshots
      where repo = ${input.repo} and branch = ${resolvedBranch}`;
    const snapshotCount = countRow?.n ?? 0;

    const rows = await ctx.db`
      select id, repo, branch, commit, snapshot_hash, routes, tables_rls,
             outbound_domains, mcp_tools, env_secrets, summary, captured_at
      from architecture_snapshots
      where repo = ${input.repo} and branch = ${resolvedBranch}
      order by captured_at desc, id desc
      limit ${input.limit}`;

    if (rows.length === 0) {
      return {
        repo: input.repo,
        branch: resolvedBranch,
        branches,
        snapshot_count: 0,
        latest_snapshot: null,
        latest_diff: null,
        baseline_diff: null,
        history: [],
      };
    }

    const parsed = rows.map((row) => parseArchitectureSnapshotRow(row));
    const latest = parsed[0]!;
    const oldest = parsed[parsed.length - 1]!;

    const history: ArchitectureChangelogEntry[] = parsed.map((current, index) => {
      const previous = parsed[index + 1];
      return {
        id: current.id,
        commit: current.commit,
        previous_commit: previous?.commit ?? null,
        captured_at: current.captured_at,
        snapshot_hash: current.snapshot_hash,
        summary: current.summary,
        diff: previous
          ? wrapArchDiffUntrusted(diffArchitectureSnapshots(previous.data, current.data))
          : null,
      };
    });

    const latestDiff =
      parsed.length >= 2
        ? wrapArchDiffUntrusted(diffArchitectureSnapshots(parsed[1]!.data, latest.data))
        : null;

    const baselineDiff =
      parsed.length >= 2
        ? wrapArchDiffUntrusted(diffArchitectureSnapshots(oldest.data, latest.data))
        : null;

    return {
      repo: input.repo,
      branch: resolvedBranch,
      branches,
      snapshot_count: snapshotCount,
      latest_snapshot: wrapArchSnapshotUntrusted(latest),
      latest_diff: latestDiff,
      baseline_diff: baselineDiff,
      history,
    };
  },
});

export const architectureCapabilities = [
  architectureSnapshotLatest,
  architectureChangelog,
] as const;
