// Storing one repository and branch's graph, and recomputing its chains from what is stored.
//
// storeGraph upserts the nodes and edges a build read (keys `<repo>|<branch>|<natural>`) and, when
// the build read the whole tree, marks every node and edge of that branch it did not see as gone;
// nothing is deleted. recomputeChains reads the stored graph, the repository's findings on that
// branch and the admin's target marks, computes the paths and combinations (paths.ts), stores the
// edges the findings imply, and upserts the chains: a chain computed again stays as it was (an
// accepted one stays accepted, a broken one opens again); one no longer computed is broken (closed
// itself) when the graph it was read from is complete.

import { untrustedJson } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  type ChainFinding,
  type ChainRecord,
  type GraphCounts,
  type GraphEdgeInput,
  type GraphNodeInput,
  GRAPH_EDGE_KINDS,
  GRAPH_NODE_KINDS,
  type TargetValue,
} from './model.js';
import {
  type CatalogIndex,
  type CatalogSnapshot,
  catalogSnapshotSchema,
  indexCatalog,
  liveChain,
  refutes,
} from './live.js';
import { computeChains } from './paths.js';

const CHUNK = 1_000;

/** The edge kinds recomputeChains derives from the findings; a build never writes them. */
export const DERIVED_EDGE_KINDS: readonly string[] = [
  'finding_on',
  'may_replace',
  'can_read_value',
];

export interface StoreGraphInput {
  repo: string;
  branch: string;
  commit: string;
  /** Whether the build read the whole tree: only then is what it did not see marked gone. */
  complete: boolean;
  nodes: readonly GraphNodeInput[];
  edges: readonly GraphEdgeInput[];
  counts: GraphCounts;
  at: Date;
}

export interface StoredGraph {
  nodes: number;
  edges: number;
  edges_without_node: number;
  gone_nodes: number;
  gone_edges: number;
}

function scoped(repo: string, branch: string, natural: string): string {
  return `${repo}|${branch}|${natural}`;
}

async function upsertNodes(
  tx: TransactionSql,
  repo: string,
  branch: string,
  nodes: readonly GraphNodeInput[],
  at: Date
): Promise<void> {
  // One row per key: an upsert cannot touch the same row twice in one statement.
  const unique = [...new Map(nodes.map((node) => [node.natural, node])).values()];
  for (let start = 0; start < unique.length; start += CHUNK) {
    const rows = unique.slice(start, start + CHUNK).map((node) => ({
      kind: node.kind,
      key: scoped(repo, branch, node.natural),
      natural_key: `${repo}|${node.natural}`,
      label: node.label,
      attrs: node.target === undefined ? node.attrs : { ...node.attrs, target: node.target },
    }));
    await tx`
      insert into graph_nodes as n (kind, key, natural_key, label, attrs, source, repo, branch,
                                    first_seen_at, last_seen_at, updated_at, gone_at)
      select x.kind, x.key, x.natural_key, x.label, x.attrs, 'code', ${repo}, ${branch}, ${at}, ${at},
             ${at}, null
      from jsonb_to_recordset(${tx.json(rows)}::jsonb)
        as x(kind text, key text, natural_key text, label text, attrs jsonb)
      on conflict (key) do update set kind = excluded.kind, label = excluded.label,
        attrs = excluded.attrs, last_seen_at = excluded.last_seen_at,
        updated_at = excluded.updated_at, gone_at = null`;
  }
}

/** The ids of a branch's nodes, by scoped key. */
async function nodeIds(
  tx: TransactionSql,
  repo: string,
  branch: string
): Promise<Map<string, string>> {
  const rows = await tx<{ id: string; key: string }[]>`
    select id, key from graph_nodes where repo = ${repo} and branch = ${branch}`;
  return new Map(rows.map((row) => [row.key, row.id]));
}

async function upsertEdges(
  tx: TransactionSql,
  repo: string,
  branch: string,
  edges: readonly GraphEdgeInput[],
  ids: ReadonlyMap<string, string>,
  at: Date
): Promise<{ written: number; missing: number }> {
  let missing = 0;
  const rows: Record<string, unknown>[] = [];
  // One row per (kind, from, to): an upsert cannot touch the same row twice in one statement.
  const unique = [
    ...new Map(edges.map((edge) => [`${edge.kind}|${edge.from}|${edge.to}`, edge])).values(),
  ];
  for (const edge of unique) {
    const from = ids.get(scoped(repo, branch, edge.from));
    const to = ids.get(scoped(repo, branch, edge.to));
    if (from === undefined || to === undefined) {
      missing += 1;
      continue;
    }
    rows.push({
      kind: edge.kind,
      from_node: from,
      to_node: to,
      attrs: edge.mark === undefined ? edge.attrs : { ...edge.attrs, mark: edge.mark },
      evidence: edge.evidence,
      inferred: edge.inferred,
      strength: edge.strength,
    });
  }
  for (let start = 0; start < rows.length; start += CHUNK) {
    await tx`
      insert into graph_edges as e (kind, from_node, to_node, attrs, evidence, inferred, strength,
                                    source, repo, branch, last_seen_at, updated_at, gone_at)
      select x.kind, x.from_node, x.to_node, x.attrs, x.evidence, x.inferred, x.strength, 'code',
             ${repo}, ${branch}, ${at}, ${at}, null
      from jsonb_to_recordset(${tx.json(rows.slice(start, start + CHUNK))}::jsonb)
        as x(kind text, from_node uuid, to_node uuid, attrs jsonb, evidence jsonb, inferred boolean,
             strength numeric)
      on conflict (kind, from_node, to_node) do update set attrs = excluded.attrs,
        evidence = excluded.evidence, inferred = excluded.inferred, strength = excluded.strength,
        last_seen_at = excluded.last_seen_at, updated_at = excluded.updated_at, gone_at = null`;
  }
  return { written: rows.length, missing };
}

/** Stores one build's graph of a repository and branch, and what it read, in `tx`. */
export async function storeGraph(tx: TransactionSql, input: StoreGraphInput): Promise<StoredGraph> {
  const { repo, branch, at } = input;
  await upsertNodes(tx, repo, branch, input.nodes, at);
  const ids = await nodeIds(tx, repo, branch);
  const edges = await upsertEdges(tx, repo, branch, input.edges, ids, at);
  let goneNodes = 0;
  let goneEdges = 0;
  if (input.complete) {
    goneEdges = (
      await tx`
        update graph_edges set gone_at = ${at}
        where repo = ${repo} and branch = ${branch} and gone_at is null and last_seen_at < ${at}
          and not (kind = any(${[...DERIVED_EDGE_KINDS]}::text[]))`
    ).count;
    goneNodes = (
      await tx`
        update graph_nodes set gone_at = ${at}
        where repo = ${repo} and branch = ${branch} and gone_at is null and last_seen_at < ${at}
          and kind <> 'finding'`
    ).count;
  }
  const state = {
    commit: input.commit,
    built_at: at.toISOString(),
    complete: input.complete,
    nodes: input.counts.nodes,
    edges: input.counts.edges,
    not_read: { ...input.counts.not_read, edges_without_node: edges.missing },
    // Repository content (migration paths, object names), stored already as outside text, so
    // everything else in the state stays counts and the platform's own names.
    unresolved_dynamic: untrustedJson(input.counts.unresolved ?? []),
  };
  await tx`
    update repos set graph_state = graph_state || jsonb_build_object(${branch}::text, ${tx.json(state)}::jsonb)
    where name = ${repo}`;
  return {
    nodes: input.nodes.length,
    edges: edges.written,
    edges_without_node: edges.missing,
    gone_nodes: goneNodes,
    gone_edges: goneEdges,
  };
}

const nodeRowSchema = z.object({
  id: z.guid(),
  kind: z.enum(GRAPH_NODE_KINDS),
  key: z.string(),
  label: z.string(),
  attrs: z.record(z.string(), z.unknown()),
});

const edgeRowSchema = z.object({
  id: z.guid(),
  kind: z.enum(GRAPH_EDGE_KINDS),
  from_node: z.guid(),
  to_node: z.guid(),
  attrs: z.record(z.string(), z.unknown()),
  evidence: z.record(z.string(), z.unknown()),
  inferred: z.boolean(),
  strength: z.string(),
});

const targetSchema = z.object({ value: z.number(), reason: z.string() });

const findingRowSchema = z.object({
  id: z.guid(),
  source: z.string(),
  rule_id: z.string(),
  status: z.string(),
  severity: z.string(),
  title: z.string(),
  evidence: z.record(z.string(), z.unknown()).nullable(),
  location: z.record(z.string(), z.unknown()).nullable(),
});

const evidenceSchema = z
  .object({
    path: z.string().optional(),
    line: z.number().optional(),
    statement: z.string().optional(),
    note: z.string().optional(),
  })
  .catch({});

export interface RecomputedChains {
  complete: boolean;
  paths: number;
  combinations: number;
  paths_not_kept: number;
  opened: number;
  reopened: number;
  broken: number;
  /** Chains the live catalog refutes (status contradicted; accepted ones are left accepted). */
  contradicted: number;
}

export interface LiveCatalog {
  snapshot: CatalogSnapshot;
  index: CatalogIndex;
}

/** Recomputes the chains of one repository and branch from the stored graph, in `tx`. */
export async function recomputeChains(
  tx: TransactionSql,
  repo: string,
  branch: string,
  at: Date,
  catalogOverride?: LiveCatalog | null
): Promise<RecomputedChains> {
  await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:graph:${repo}:${branch}`}::text, 0))`;
  const stateRows = await tx<{ state: unknown }[]>`
    select graph_state -> ${branch}::text as state from repos where name = ${repo}`;
  const complete = z.object({ complete: z.literal(true) }).safeParse(stateRows[0]?.state).success;
  const prefix = `${repo}|${branch}|`;
  const naturalOf = (key: string): string => key.slice(prefix.length);

  const nodeRows = (
    await tx`
      select id, kind, key, label, attrs from graph_nodes
      where repo = ${repo} and branch = ${branch} and gone_at is null and kind <> 'finding'`
  ).map((row) => nodeRowSchema.parse(row));
  const naturalById = new Map(nodeRows.map((row) => [row.id, naturalOf(row.key)]));
  const nodes: GraphNodeInput[] = nodeRows.map((row) => {
    const { target, ...attrs } = row.attrs;
    const parsed = targetSchema.safeParse(target);
    const node: GraphNodeInput = {
      natural: naturalOf(row.key),
      kind: row.kind,
      label: row.label,
      attrs,
    };
    if (parsed.success) node.target = parsed.data satisfies TargetValue;
    return node;
  });
  const edgeRows = (
    await tx`
      select id, kind, from_node, to_node, attrs, evidence, inferred, strength from graph_edges
      where repo = ${repo} and branch = ${branch} and gone_at is null
        and not (kind = any(${[...DERIVED_EDGE_KINDS]}::text[]))`
  ).map((row) => edgeRowSchema.parse(row));
  const edges: (GraphEdgeInput & { id: string })[] = [];
  for (const row of edgeRows) {
    const from = naturalById.get(row.from_node);
    const to = naturalById.get(row.to_node);
    if (from === undefined || to === undefined) continue;
    const { mark, ...attrs } = row.attrs;
    edges.push({
      id: row.id,
      kind: row.kind,
      from,
      to,
      strength: Number(row.strength),
      inferred: row.inferred,
      evidence: evidenceSchema.parse(row.evidence),
      attrs,
      ...(typeof mark === 'string' ? { mark } : {}),
    });
  }
  const findings: ChainFinding[] = (
    await tx`
      select f.id, f.source, f.rule_id, f.status, f.severity, f.title, f.evidence, f.location
      from findings f join assets a on a.id = f.asset_id
      where a.key = ${`repo:${repo}`}
        and f.status in ('open', 'triaged', 'awaiting_promotion', 'accepted_risk')
        and (f.seen_on ? ${branch} or f.seen_on = '{}'::jsonb)`
  ).map((row) => {
    const parsed = findingRowSchema.parse(row);
    return { ...parsed, evidence: parsed.evidence ?? {} };
  });
  const marks = new Map<string, { target: boolean; reason: string }>();
  for (const row of await tx<{ natural_key: string; target: boolean; reason: string }[]>`
    select natural_key, target, reason from graph_target_marks
    where starts_with(natural_key, ${`${repo}|`})`) {
    marks.set(row.natural_key.slice(repo.length + 1), { target: row.target, reason: row.reason });
  }

  const computed = computeChains({ nodes, edges, findings, marks });

  // The finding nodes and the edges the findings imply: written now, and gone when not computed.
  await upsertNodes(tx, repo, branch, computed.derived.nodes, at);
  const ids = await nodeIds(tx, repo, branch);
  await upsertEdges(tx, repo, branch, computed.derived.edges, ids, at);
  await tx`
    update graph_edges set gone_at = ${at}
    where repo = ${repo} and branch = ${branch} and gone_at is null and last_seen_at < ${at}
      and kind = any(${[...DERIVED_EDGE_KINDS]}::text[])`;
  await tx`
    update graph_nodes set gone_at = ${at}
    where repo = ${repo} and branch = ${branch} and gone_at is null and last_seen_at < ${at}
      and kind = 'finding'`;
  const edgeIds = new Map<string, string>();
  for (const row of await tx<{ id: string; kind: string; from_key: string; to_key: string }[]>`
    select e.id, e.kind, f.key as from_key, t.key as to_key
    from graph_edges e join graph_nodes f on f.id = e.from_node join graph_nodes t on t.id = e.to_node
    where e.repo = ${repo} and e.branch = ${branch} and e.gone_at is null`) {
    edgeIds.set(`${row.kind}|${naturalOf(row.from_key)}|${naturalOf(row.to_key)}`, row.id);
  }

  const existing = new Map(
    (
      await tx<{ key: string; status: string }[]>`
        select key, status from chains where repo = ${repo} and branch = ${branch}`
    ).map((row) => [row.key, row.status])
  );
  // The live catalog of the source tied to this repository and branch, when there is one.
  const catalog =
    catalogOverride !== undefined ? catalogOverride : await liveCatalog(tx, repo, branch);
  let opened = 0;
  let reopened = 0;
  let contradicted = 0;
  const produced: string[] = [];
  for (const computedChain of computed.chains) {
    const judged = liveChain(computedChain, catalog?.index ?? null);
    const chain = { ...computedChain, steps: judged.steps };
    const refuted = refutes(judged.state);
    const stored = toStored(chain, ids, edgeIds, prefix);
    if (stored === undefined) continue;
    const key = `${prefix}${chain.key}`;
    produced.push(key);
    const before = existing.get(key);
    if (before === undefined) opened += 1;
    else if ((before === 'broken' || before === 'contradicted') && !refuted) reopened += 1;
    if (refuted && before !== 'accepted') contradicted += 1;
    // A refuted chain leaves the open count (contradicted) and opens again once a later snapshot
    // no longer refutes it; a person's verdict (accepted) is never overwritten.
    await tx`
      insert into chains as c (key, entry_node, target_node, path, weakest_edge, score, status,
                               computed_at, repo, branch, kind, rule, severity, title, steps,
                               lowered, first_seen_at, last_seen_at, closed_at, live_state,
                               live_reason, live_checked_at)
      values (${key}, ${stored.entry}, ${stored.target}, ${tx.json(stored.path)}, ${stored.weakest},
              ${chain.score}, ${refuted ? 'contradicted' : 'open'}, ${at}, ${repo}, ${branch},
              ${chain.kind}, ${chain.rule}, ${chain.severity}, ${chain.title},
              ${tx.json(stored.steps)}, ${chain.lowered}, ${at}, ${at}, ${refuted ? at : null},
              ${judged.state}, ${judged.reason}, ${catalog === null ? null : at})
      on conflict (key) do update set entry_node = excluded.entry_node,
        target_node = excluded.target_node, path = excluded.path,
        weakest_edge = excluded.weakest_edge, score = excluded.score,
        computed_at = excluded.computed_at, severity = excluded.severity, title = excluded.title,
        steps = excluded.steps, lowered = excluded.lowered, last_seen_at = excluded.last_seen_at,
        live_state = excluded.live_state, live_reason = excluded.live_reason,
        live_checked_at = excluded.live_checked_at,
        status = case
          when c.status = 'accepted' then c.status
          when ${refuted} then 'contradicted'
          when c.status in ('broken', 'contradicted') then 'open'
          else c.status end,
        closed_at = case
          when c.status = 'accepted' then c.closed_at
          when ${refuted} then coalesce(case when c.status = 'contradicted' then c.closed_at end, ${at}::timestamptz)
          when c.status in ('broken', 'contradicted') then null
          else c.closed_at end`;
  }
  let broken = 0;
  if (complete) {
    broken = (
      await tx`
        update chains set status = 'broken', closed_at = ${at}
        where repo = ${repo} and branch = ${branch} and status <> 'broken'
          and not (key = any(${produced}::text[]))`
    ).count;
  }
  return {
    complete,
    paths: computed.counts.paths,
    combinations: computed.counts.combinations,
    paths_not_kept: computed.counts.paths_not_kept,
    opened,
    reopened,
    broken,
    contradicted,
  };
}

/**
 * The last catalog snapshot read for the source tied to `repo` and `branch`, indexed, or null
 * when no source is tied to it (or the activity_sources table is not installed).
 */
export async function liveCatalog(
  tx: TransactionSql,
  repo: string,
  branch: string
): Promise<LiveCatalog | null> {
  const [table] = await tx<{ name: string | null }[]>`
    select to_regclass('public.activity_sources')::text as name`;
  if (table?.name === null || table?.name === undefined) return null;
  const rows = await tx<{ catalog: unknown }[]>`
    select catalog from activity_sources
    where configured and catalog_repo = ${repo} and catalog_branch = ${branch}
      and catalog_taken_at is not null
    order by catalog_taken_at desc limit 1`;
  if (rows[0] === undefined) return null;
  const parsed = catalogSnapshotSchema.safeParse(rows[0].catalog);
  if (!parsed.success) return null;
  return { snapshot: parsed.data, index: indexCatalog(parsed.data) };
}

/** A computed chain as stored: node and edge ids, the weakest edge, and steps with node ids. */
function toStored(
  chain: ChainRecord,
  ids: ReadonlyMap<string, string>,
  edgeIds: ReadonlyMap<string, string>,
  prefix: string
):
  | { entry: string; target: string; path: string[]; weakest: string | null; steps: unknown[] }
  | undefined {
  const entry = ids.get(`${prefix}${chain.entry}`);
  const target = ids.get(`${prefix}${chain.target}`);
  if (entry === undefined || target === undefined) return undefined;
  const path = chain.edges
    .map((key) => edgeIds.get(key))
    .filter((id): id is string => id !== undefined);
  let weakest: string | null = null;
  let weakestStrength = Number.POSITIVE_INFINITY;
  const steps = chain.steps.map((step) => {
    const edgeId =
      step.from === null ? null : (edgeIds.get(`${step.kind}|${step.from}|${step.to}`) ?? null);
    if (edgeId !== null && step.strength !== null && step.strength < weakestStrength) {
      weakest = edgeId;
      weakestStrength = step.strength;
    }
    return {
      ...step,
      edge_id: edgeId,
      to_id: ids.get(`${prefix}${step.to}`) ?? null,
      from_id: step.from === null ? null : (ids.get(`${prefix}${step.from}`) ?? null),
    };
  });
  return { entry, target, path, weakest, steps };
}
