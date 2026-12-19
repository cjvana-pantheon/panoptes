// Builds and stores one branch's graph after its code scan, from the tree still on disk, the
// migration models the checks read, the branch's inventory and any checked domains; then computes
// its chains. A build counts as complete when the tree was not truncated and every migration file
// was read: only then are nodes and edges it did not see marked gone and chains broken.

import { recomputeChains, storeGraph } from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import type { MigrationModel } from '../code/checks/migrations.js';
import { type InventoryRow, extractGraph } from './extract.js';

export interface GraphBuildInput {
  repo: string;
  repoId: string;
  branch: string;
  commit: string;
  treeComplete: boolean;
  paths: readonly string[];
  read: (path: string) => Promise<string | undefined>;
  models: readonly MigrationModel[];
  at: Date;
}

export interface GraphBuildResult {
  graph_nodes: number;
  graph_edges: number;
  graph_complete: 0 | 1;
  chains_paths: number;
  chains_combinations: number;
  chains_opened: number;
  chains_reopened: number;
  chains_broken: number;
}

const inventoryRowSchema = z.object({
  ecosystem: z.string(),
  kind: z.string(),
  package: z.string(),
  version: z.string(),
  scope: z.string().nullable(),
  source_path: z.string(),
  attrs: z.record(z.string(), z.unknown()),
});

async function watchedDomains(db: Sql): Promise<string[]> {
  const [table] = await db<{ name: string | null }[]>`
    select to_regclass('public.domains')::text as name`;
  if (table?.name === null || table?.name === undefined) return [];
  const rows = await db<{ name: string }[]>`select name from domains order by name`;
  return rows.map((row) => row.name);
}

export async function buildGraph(db: Sql, input: GraphBuildInput): Promise<GraphBuildResult> {
  const inventory: InventoryRow[] = (
    await db`
      select ecosystem, kind, package, version, scope, source_path, attrs from inventory_items
      where repo_id = ${input.repoId} and branch = ${input.branch} and kind = 'dependency'`
  ).map((row) => inventoryRowSchema.parse(row));
  const domains = await watchedDomains(db);
  const graph = await extractGraph({
    paths: input.paths,
    read: input.read,
    models: input.models,
    inventory,
    domains,
  });
  const complete =
    input.treeComplete &&
    input.models.every((model) => model.unreadFiles.length === 0) &&
    (graph.counts.not_read.config_files ?? 0) === 0 &&
    (graph.counts.not_read.edge_function_entries ?? 0) === 0 &&
    (graph.counts.not_read.workflows ?? 0) === 0 &&
    (graph.counts.not_read.graph_capped ?? 0) === 0;
  return db.begin(async (tx) => {
    const stored = await storeGraph(tx, {
      repo: input.repo,
      branch: input.branch,
      commit: input.commit,
      complete,
      nodes: graph.nodes,
      edges: graph.edges,
      counts: graph.counts,
      at: input.at,
    });
    const chains = await recomputeChains(tx, input.repo, input.branch, input.at);
    return {
      graph_nodes: stored.nodes,
      graph_edges: stored.edges,
      graph_complete: complete ? 1 : 0,
      chains_paths: chains.paths,
      chains_combinations: chains.combinations,
      chains_opened: chains.opened,
      chains_reopened: chains.reopened,
      chains_broken: chains.broken,
    };
  });
}

/**
 * What a failed build or recompute is stored as in the job's result: the error's class and, for a
 * database error, its SQLSTATE code. Never its message, which can quote repository content.
 */
export function errorTag(error: unknown): string {
  const name = error instanceof Error && /^[A-Za-z]{1,40}$/.test(error.name) ? error.name : 'Error';
  const code =
    typeof error === 'object' && error !== null && 'code' in error ? String(error.code) : '';
  return /^[A-Z0-9_]{1,20}$/.test(code) ? `${name}:${code}` : name;
}

/** Recomputes the chains of every watched branch of `repo` that has a graph. */
export async function recomputeRepoChains(db: Sql, repo: string, at: Date): Promise<number> {
  const branches = await db<{ branch: string }[]>`
    select distinct branch from graph_nodes where repo = ${repo} order by branch`;
  let opened = 0;
  for (const { branch } of branches) {
    const result = await db.begin((tx) => recomputeChains(tx, repo, branch, at));
    opened += result.opened + result.reopened;
  }
  return opened;
}
