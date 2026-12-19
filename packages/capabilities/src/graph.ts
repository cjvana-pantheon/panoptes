// The graph and its chains, read back: search nodes, read one node's edges with their evidence,
// list and read attack paths and toxic combinations, triage a chain, and mark a node as a target
// (or not). Everything named in a node, an edge or a chain came from a repository's tree and is
// returned as outside text. A target mark recomputes the chains of every branch of the repository
// that holds the node, in the same transaction.

import {
  CHAIN_KINDS,
  CHAIN_LIVE_STATES,
  CHAIN_STATUSES,
  PanoptesError,
  SEVERITIES,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  type HandlerCtx,
  cursorSchema,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { GRAPH_NODE_KINDS } from './graph/model.js';
import { recomputeChains } from './graph/store.js';
import { branchSchema, repoNameSchema } from './repos.js';

const targetSchema = z.object({ value: z.number(), reason: z.string() });

const nodeSummarySchema = z.object({
  id: z.guid(),
  kind: z.string(),
  natural_key: untrustedTextSchema,
  label: untrustedTextSchema,
  repo: z.string(),
  branch: z.string(),
  /** By rule (from the kind and name) or by an admin's mark; null when the node is no target. */
  target: z
    .object({ value: z.number(), reason: untrustedTextSchema, source: z.enum(['rule', 'mark']) })
    .nullable(),
  /** An admin's mark on the node's natural key, whichever way it goes. */
  mark: z.object({ target: z.boolean(), reason: untrustedTextSchema }).nullable(),
  gone_at: z.date().nullable(),
  last_seen_at: z.date(),
  edges_out: z.int(),
  edges_in: z.int(),
});

const nodeRowSchema = z.object({
  id: z.guid(),
  kind: z.string(),
  natural_key: z.string(),
  label: z.string(),
  repo: z.string(),
  branch: z.string(),
  target: z.unknown(),
  mark_target: z.boolean().nullable(),
  mark_reason: z.string().nullable(),
  gone_at: z.date().nullable(),
  last_seen_at: z.date(),
  edges_out: z.int(),
  edges_in: z.int(),
});

function nodeSummary(raw: unknown): z.infer<typeof nodeSummarySchema> {
  const row = nodeRowSchema.parse(raw);
  const rule = targetSchema.safeParse(row.target);
  const mark =
    row.mark_target === null
      ? null
      : { target: row.mark_target, reason: untrusted(row.mark_reason ?? '') };
  const target =
    mark !== null
      ? mark.target
        ? {
            value: rule.success ? rule.data.value : 8,
            reason: untrusted(`marked by an admin: ${row.mark_reason ?? ''}`),
            source: 'mark' as const,
          }
        : null
      : rule.success
        ? { value: rule.data.value, reason: untrusted(rule.data.reason), source: 'rule' as const }
        : null;
  return {
    id: row.id,
    kind: row.kind,
    natural_key: untrusted(row.natural_key),
    label: untrusted(row.label),
    repo: row.repo,
    branch: row.branch,
    target,
    mark,
    gone_at: row.gone_at,
    last_seen_at: row.last_seen_at,
    edges_out: row.edges_out,
    edges_in: row.edges_in,
  };
}

/** How many leading characters of a node label graph.search orders by (and its cursor holds). */
const GRAPH_SORT_PREFIX = 40;
const searchCursorSchema = cursorSchema(
  z.tuple([storedTextSchema(0, GRAPH_SORT_PREFIX * 2), cursorUuidPart])
);

export const graphSearch = defineCapability({
  name: 'graph.search',
  title: 'Search the graph',
  description:
    'Lists nodes of the graph read from each watched branch (entry points, roles, tables, views, ' +
    'functions, edge functions, buckets, workflows, secrets by name, packages, apps, domains, ' +
    'findings), by name. Filters by repository, branch, kind, a text found in the name, targets ' +
    'only, and whether to include nodes gone from the tree. Names are repository content.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
    branch: branchSchema.optional(),
    kind: z.enum(GRAPH_NODE_KINDS).optional(),
    q: storedTextSchema(1, 200).optional(),
    targets_only: z.boolean().optional(),
    include_gone: z.boolean().optional(),
    limit: pageLimitSchema,
    cursor: searchCursorSchema.optional(),
  }),
  output: pageSchema(nodeSummarySchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const [afterLabel, afterId] = input.cursor ?? [null, null];
    const rows = await db`
      select n.id, n.kind, n.natural_key, n.label, n.repo, n.branch, n.attrs -> 'target' as target,
             m.target as mark_target, m.reason as mark_reason, n.gone_at, n.last_seen_at,
             left(n.label, ${GRAPH_SORT_PREFIX}) as sort_key,
             (select count(*) from graph_edges e where e.from_node = n.id and e.gone_at is null)::int as edges_out,
             (select count(*) from graph_edges e where e.to_node = n.id and e.gone_at is null)::int as edges_in
      from graph_nodes n left join graph_target_marks m on m.natural_key = n.natural_key
      where true
        ${input.repo === undefined ? db`` : db`and n.repo = ${input.repo}`}
        ${input.branch === undefined ? db`` : db`and n.branch = ${input.branch}`}
        ${input.kind === undefined ? db`` : db`and n.kind = ${input.kind}`}
        ${input.q === undefined ? db`` : db`and strpos(lower(n.label), lower(${input.q})) > 0`}
        ${input.include_gone === true ? db`` : db`and n.gone_at is null`}
        ${
          input.targets_only === true
            ? db`and (m.target is true or (m.target is null and n.attrs ? 'target'))`
            : db``
        }
        ${
          afterLabel === null
            ? db``
            : db`and (left(n.label, ${GRAPH_SORT_PREFIX}) collate "C", n.id)
                     > (${afterLabel}::text collate "C", ${afterId}::uuid)`
        }
      order by left(n.label, ${GRAPH_SORT_PREFIX}) collate "C", n.id
      limit ${input.limit + 1}`;
    return pageFrom(
      rows,
      input.limit,
      (row) => nodeSummary(row),
      (row) => {
        const parsed = z.object({ sort_key: z.string(), id: z.guid() }).parse(row);
        return [parsed.sort_key, parsed.id];
      }
    );
  },
});

const edgeSchema = z.object({
  id: z.guid(),
  kind: z.string(),
  direction: z.enum(['out', 'in']),
  node: z.object({ id: z.guid(), kind: z.string(), label: untrustedTextSchema }),
  evidence: untrustedTextSchema,
  inferred: z.boolean(),
  strength: z.number(),
  /** A reviewed mark in the code on the evidence line: its reason. */
  mark: untrustedTextSchema.nullable(),
  gone_at: z.date().nullable(),
});

const chainSummarySchema = z.object({
  id: z.guid(),
  kind: z.enum(CHAIN_KINDS),
  rule: z.string(),
  title: untrustedTextSchema,
  severity: z.enum(SEVERITIES),
  score: z.number(),
  status: z.enum(CHAIN_STATUSES),
  repo: z.string(),
  branch: z.string(),
  entry: z.object({ id: z.guid(), label: untrustedTextSchema }),
  target: z.object({ id: z.guid(), label: untrustedTextSchema }),
  lowered: untrustedTextSchema.nullable(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
  closed_at: z.date().nullable(),
  /** What the live catalog of the branch's source says of the chain: its worst step's state. */
  live_state: z.enum(CHAIN_LIVE_STATES),
  /** The step and why (names come from the live database), or why it was not checked. */
  live_reason: untrustedTextSchema.nullable(),
  live_checked_at: z.date().nullable(),
});

const NEIGHBOR_EDGES_MAX = 500;
const NODE_CHAINS_MAX = 50;

const chainRowSchema = z.object({
  id: z.guid(),
  kind: z.enum(CHAIN_KINDS),
  rule: z.string(),
  title: z.string(),
  severity: z.enum(SEVERITIES),
  score: z.string(),
  status: z.enum(CHAIN_STATUSES),
  repo: z.string(),
  branch: z.string(),
  entry_id: z.guid(),
  entry_label: z.string(),
  target_id: z.guid(),
  target_label: z.string(),
  lowered: z.string().nullable(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
  closed_at: z.date().nullable(),
  live_state: z.enum(CHAIN_LIVE_STATES),
  live_reason: z.string().nullable(),
  live_checked_at: z.date().nullable(),
});

function chainSummary(raw: unknown): z.infer<typeof chainSummarySchema> {
  const row = chainRowSchema.parse(raw);
  return {
    id: row.id,
    kind: row.kind,
    rule: row.rule,
    title: untrusted(row.title),
    severity: row.severity,
    score: Number(row.score),
    status: row.status,
    repo: row.repo,
    branch: row.branch,
    entry: { id: row.entry_id, label: untrusted(row.entry_label) },
    target: { id: row.target_id, label: untrusted(row.target_label) },
    lowered: row.lowered === null ? null : untrusted(row.lowered),
    first_seen_at: row.first_seen_at,
    last_seen_at: row.last_seen_at,
    closed_at: row.closed_at,
    live_state: row.live_state,
    live_reason: row.live_reason === null ? null : untrusted(row.live_reason),
    live_checked_at: row.live_checked_at,
  };
}

export const graphNeighbors = defineCapability({
  name: 'graph.neighbors',
  title: 'Read a node and its edges',
  description:
    'Reads one node of the graph with its attributes, every edge into and out of it (up to 500) ' +
    'with the evidence that proves it (file, line, the statement as read), whether it was ' +
    'inferred, how strong a step it is and any reviewed mark on it, and the open chains through ' +
    'it. Names, paths and statements are repository content.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({ id: z.guid() }),
  output: z.object({
    node: nodeSummarySchema.extend({ attrs: untrustedTextSchema }),
    edges: z.array(edgeSchema),
    edges_truncated: z.boolean(),
    chains: z.array(chainSummarySchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const found = await db`
      select n.id, n.kind, n.natural_key, n.label, n.repo, n.branch, n.attrs -> 'target' as target,
             m.target as mark_target, m.reason as mark_reason, n.gone_at, n.last_seen_at,
             (select count(*) from graph_edges e where e.from_node = n.id and e.gone_at is null)::int as edges_out,
             (select count(*) from graph_edges e where e.to_node = n.id and e.gone_at is null)::int as edges_in,
             n.attrs
      from graph_nodes n left join graph_target_marks m on m.natural_key = n.natural_key
      where n.id = ${input.id}`;
    if (found[0] === undefined) throw new PanoptesError('not_found', 'no node has this id');
    const attrs = z.object({ attrs: z.record(z.string(), z.unknown()) }).parse(found[0]).attrs;
    const shown = Object.fromEntries(Object.entries(attrs).filter(([key]) => key !== 'target'));
    const edgeRows = await db`
      select e.id, e.kind, 'out' as direction, o.id as node_id, o.kind as node_kind,
             o.label as node_label, e.evidence, e.inferred, e.strength::text as strength,
             e.attrs ->> 'mark' as mark, e.gone_at
      from graph_edges e join graph_nodes o on o.id = e.to_node
      where e.from_node = ${input.id}
      union all
      select e.id, e.kind, 'in' as direction, o.id, o.kind, o.label, e.evidence, e.inferred,
             e.strength::text, e.attrs ->> 'mark', e.gone_at
      from graph_edges e join graph_nodes o on o.id = e.from_node
      where e.to_node = ${input.id}
      order by 2, 6
      limit ${NEIGHBOR_EDGES_MAX + 1}`;
    const edgeRow = z.object({
      id: z.guid(),
      kind: z.string(),
      direction: z.enum(['out', 'in']),
      node_id: z.guid(),
      node_kind: z.string(),
      node_label: z.string(),
      evidence: z.record(z.string(), z.unknown()),
      inferred: z.boolean(),
      strength: z.string(),
      mark: z.string().nullable(),
      gone_at: z.date().nullable(),
    });
    const edges = edgeRows.slice(0, NEIGHBOR_EDGES_MAX).map((raw) => {
      const row = edgeRow.parse(raw);
      return {
        id: row.id,
        kind: row.kind,
        direction: row.direction,
        node: { id: row.node_id, kind: row.node_kind, label: untrusted(row.node_label) },
        evidence: untrustedJson(row.evidence),
        inferred: row.inferred,
        strength: Number(row.strength),
        mark: row.mark === null ? null : untrusted(row.mark),
        gone_at: row.gone_at,
      };
    });
    const chainRows = await db`
      select c.id, c.kind, c.rule, c.title, c.severity, c.score::text as score, c.status, c.repo,
             c.branch, c.entry_node as entry_id, en.label as entry_label,
             c.target_node as target_id, tn.label as target_label, c.lowered, c.first_seen_at,
             c.last_seen_at, c.closed_at, c.live_state, c.live_reason, c.live_checked_at
      from chains c
      join graph_nodes en on en.id = c.entry_node
      join graph_nodes tn on tn.id = c.target_node
      where c.status = 'open'
        and (c.entry_node = ${input.id} or c.target_node = ${input.id}
             or c.steps @> jsonb_build_array(jsonb_build_object('to_id', ${input.id}::text)))
      order by c.score desc, c.id
      limit ${NODE_CHAINS_MAX}`;
    return {
      node: { ...nodeSummary(found[0]), attrs: untrustedJson(shown) },
      edges,
      edges_truncated: edgeRows.length > NEIGHBOR_EDGES_MAX,
      chains: chainRows.map((row) => chainSummary(row)),
    };
  },
});

const chainsCursorSchema = cursorSchema(
  z.tuple([z.string().regex(/^[0-9]+(\.[0-9]+)?$/), cursorUuidPart])
);

export const chainsList = defineCapability({
  name: 'chains.list',
  title: 'List attack paths and combinations',
  description:
    'Lists attack paths (an entry point to a target, scored by the weakest step times the ' +
    "target's value) and toxic combinations (named rules over the graph), highest score first. " +
    'Filters by repository, branch, status (open by default; a chain the live database refutes is ' +
    'contradicted), kind, severity and live state (what the live catalog of the branch says). ' +
    'Titles and names are repository content.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
    branch: branchSchema.optional(),
    status: z.enum(CHAIN_STATUSES).optional(),
    kind: z.enum(CHAIN_KINDS).optional(),
    severity: z.enum(SEVERITIES).optional(),
    live_state: z.enum(CHAIN_LIVE_STATES).optional(),
    limit: pageLimitSchema,
    cursor: chainsCursorSchema.optional(),
  }),
  output: pageSchema(chainSummarySchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const [afterScore, afterId] = input.cursor ?? [null, null];
    const rows = await db`
      select c.id, c.kind, c.rule, c.title, c.severity, c.score::text as score, c.status, c.repo,
             c.branch, c.entry_node as entry_id, en.label as entry_label,
             c.target_node as target_id, tn.label as target_label, c.lowered, c.first_seen_at,
             c.last_seen_at, c.closed_at, c.live_state, c.live_reason, c.live_checked_at
      from chains c
      join graph_nodes en on en.id = c.entry_node
      join graph_nodes tn on tn.id = c.target_node
      where c.status = ${input.status ?? 'open'}
        ${input.repo === undefined ? db`` : db`and c.repo = ${input.repo}`}
        ${input.branch === undefined ? db`` : db`and c.branch = ${input.branch}`}
        ${input.kind === undefined ? db`` : db`and c.kind = ${input.kind}`}
        ${input.severity === undefined ? db`` : db`and c.severity = ${input.severity}`}
        ${input.live_state === undefined ? db`` : db`and c.live_state = ${input.live_state}`}
        ${
          afterScore === null
            ? db``
            : db`and (c.score < ${afterScore}::numeric or (c.score = ${afterScore}::numeric and c.id > ${afterId}::uuid))`
        }
      order by c.score desc, c.id
      limit ${input.limit + 1}`;
    return pageFrom(
      rows,
      input.limit,
      (row) => chainSummary(row),
      (row) => {
        const parsed = chainRowSchema.parse(row);
        return [parsed.score, parsed.id];
      }
    );
  },
});

const chainDetailSchema = chainSummarySchema.extend({
  /** The steps, as JSON: text, kind, the evidence, the strength, a mark's reason, finding ids. */
  steps: untrustedTextSchema,
  triage_reason: untrustedTextSchema.nullable(),
  triaged_by_kind: z.string().nullable(),
  triaged_at: z.date().nullable(),
  findings: z.array(
    z.object({
      id: z.guid(),
      rule_id: z.string(),
      title: untrustedTextSchema,
      severity: z.enum(SEVERITIES),
      status: z.string(),
    })
  ),
});

async function chainDetail(
  db: TransactionSql,
  id: string
): Promise<z.infer<typeof chainDetailSchema>> {
  const rows = await db`
    select c.id, c.kind, c.rule, c.title, c.severity, c.score::text as score, c.status, c.repo,
           c.branch, c.entry_node as entry_id, en.label as entry_label,
           c.target_node as target_id, tn.label as target_label, c.lowered, c.first_seen_at,
           c.last_seen_at, c.closed_at, c.live_state, c.live_reason, c.live_checked_at,
           c.steps, c.triage_reason, c.triaged_by_kind, c.triaged_at
    from chains c
    join graph_nodes en on en.id = c.entry_node
    join graph_nodes tn on tn.id = c.target_node
    where c.id = ${id}`;
  if (rows[0] === undefined) throw new PanoptesError('not_found', 'no chain has this id');
  const extra = z
    .object({
      steps: z.array(z.unknown()),
      triage_reason: z.string().nullable(),
      triaged_by_kind: z.string().nullable(),
      triaged_at: z.date().nullable(),
    })
    .parse(rows[0]);
  const findingIds = new Set<string>();
  for (const step of extra.steps) {
    const ids = z.object({ finding_ids: z.array(z.guid()) }).safeParse(step);
    if (ids.success) for (const found of ids.data.finding_ids) findingIds.add(found);
  }
  const findings =
    findingIds.size === 0
      ? []
      : await db<
          { id: string; rule_id: string; title: string; severity: string; status: string }[]
        >`
          select id, rule_id, title, severity, status from findings
          where id = any(${[...findingIds]}::uuid[]) order by id`;
  return {
    ...chainSummary(rows[0]),
    steps: untrustedJson(extra.steps),
    triage_reason: extra.triage_reason === null ? null : untrusted(extra.triage_reason),
    triaged_by_kind: extra.triaged_by_kind,
    triaged_at: extra.triaged_at,
    findings: findings.map((row) => ({
      id: row.id,
      rule_id: row.rule_id,
      title: untrusted(row.title),
      severity: z.enum(SEVERITIES).parse(row.severity),
      status: row.status,
    })),
  };
}

export const chainsGet = defineCapability({
  name: 'chains.get',
  title: 'Read a chain',
  description:
    'Reads one attack path or combination: its steps as a person reads them, each with the ' +
    'evidence that proves it, how strong a step it is, any reviewed mark that lowered it and what ' +
    'the live catalog says of it (live: confirmed, absent, contradicted or not checked, with the ' +
    'reason), the findings on its nodes, and how it was triaged. Text is repository content and ' +
    'the live database.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({ id: z.guid() }),
  output: chainDetailSchema,
  async handler(ctx, input) {
    return chainDetail(ctx.db, input.id);
  },
});

export const chainsTriage = defineCapability({
  name: 'chains.triage',
  title: 'Triage a chain',
  description:
    'Accepts an open chain (the risk is known and taken, with the reason), or opens an accepted ' +
    'one again. A broken chain closed itself when a step it needs disappeared and cannot be ' +
    'triaged. Requires a signed-in account. Returns the chain.',
  scope: 'triage',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    id: z.guid(),
    status: z.enum(['open', 'accepted']),
    reason: storedTextSchema(1, 2000).refine((v) => v.trim().length > 0),
  }),
  output: chainDetailSchema,
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db<{ status: string }[]>`
      select status from chains where id = ${input.id} for update`;
    if (rows[0] === undefined) throw new PanoptesError('not_found', 'no chain has this id');
    if (rows[0].status === 'broken') {
      throw new PanoptesError('conflict', 'a broken chain closed itself and cannot be triaged');
    }
    await db`
      update chains set status = ${input.status}, triage_reason = ${input.reason.trim()},
        triaged_by_kind = ${ctx.actor.kind},
        triaged_by_id = ${ctx.actor.kind === 'system' ? null : ctx.actor.id},
        triaged_at = ${ctx.now()}
      where id = ${input.id}`;
    return chainDetail(db, input.id);
  },
});

async function requireActiveAdmin(ctx: HandlerCtx): Promise<void> {
  if (ctx.actor.kind !== 'account' || !ctx.actor.scopes.includes('admin')) {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  const [account] = await ctx.db<{ id: string; role: string }[]>`
    select id, role from accounts where id = ${ctx.actor.id} and disabled_at is null for share`;
  if (!account || account.role !== 'admin') {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
}

export const graphMarkTarget = defineCapability({
  name: 'graph.mark_target',
  title: 'Mark a node as a target',
  description:
    'Marks a node of the graph as a target (something valuable a path may lead to) or as not a ' +
    'target, with a reason, overriding the rule; target null removes the mark. The mark holds for ' +
    'that name on every branch of the repository, and their chains are computed again at once. ' +
    'Requires a signed-in administrator.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    id: z.guid(),
    target: z.boolean().nullable(),
    reason: storedTextSchema(1, 500)
      .refine((v) => v.trim().length > 0)
      .optional(),
  }),
  output: z.object({
    natural_key: untrustedTextSchema,
    target: z.boolean().nullable(),
    reason: untrustedTextSchema.nullable(),
    recomputed: z.array(
      z.object({ branch: z.string(), opened: z.int(), reopened: z.int(), broken: z.int() })
    ),
  }),
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const { db } = ctx;
    const now = ctx.now();
    const found = await db<{ natural_key: string; repo: string }[]>`
      select natural_key, repo from graph_nodes where id = ${input.id}`;
    const node = found[0];
    if (node === undefined) throw new PanoptesError('not_found', 'no node has this id');
    if (input.target === null) {
      await db`delete from graph_target_marks where natural_key = ${node.natural_key}`;
    } else {
      if (input.reason === undefined) {
        throw new PanoptesError('invalid_input', 'a mark needs a reason');
      }
      await db`
        insert into graph_target_marks (natural_key, target, reason, marked_by_kind, marked_by_id,
                                        marked_at)
        values (${node.natural_key}, ${input.target}, ${input.reason.trim()}, ${ctx.actor.kind},
                ${ctx.actor.kind === 'system' ? null : ctx.actor.id}, ${now})
        on conflict (natural_key) do update set target = excluded.target,
          reason = excluded.reason, marked_by_kind = excluded.marked_by_kind,
          marked_by_id = excluded.marked_by_id, marked_at = excluded.marked_at`;
    }
    const branches = await db<{ branch: string }[]>`
      select distinct branch from graph_nodes where natural_key = ${node.natural_key}
      order by branch`;
    const recomputed: { branch: string; opened: number; reopened: number; broken: number }[] = [];
    for (const { branch } of branches) {
      const result = await recomputeChains(db, node.repo, branch, now);
      recomputed.push({
        branch,
        opened: result.opened,
        reopened: result.reopened,
        broken: result.broken,
      });
    }
    return {
      natural_key: untrusted(node.natural_key),
      target: input.target,
      reason:
        input.target === null || input.reason === undefined ? null : untrusted(input.reason.trim()),
      recomputed,
    };
  },
});

export const graphCapabilities = [
  graphSearch,
  graphNeighbors,
  chainsList,
  chainsGet,
  chainsTriage,
  graphMarkTarget,
] as const;
