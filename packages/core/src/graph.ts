// Records of the attack path graph: nodes, edges, chains and admin target marks.
// Everything read from a repository or a live database leaves as untrusted text.

import { z } from 'zod';
import { ACTOR_KINDS, SEVERITIES } from './enums.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

/**
 * A chain is open, accepted by someone who triaged it (with a reason), broken (a step it needs is
 * gone from the graph, so it closed itself), or contradicted: the live catalog of its branch's
 * source refutes a database step (the object is absent, or it does not allow what the step
 * claims). A contradicted chain opens again when a later snapshot confirms the step.
 */
export const CHAIN_STATUSES = ['open', 'accepted', 'broken', 'contradicted'] as const;
export type ChainStatus = (typeof CHAIN_STATUSES)[number];

/**
 * What the live catalog says of a chain's database step: confirmed (the object exists and the role
 * holds what the step claims), absent (no such object live), contradicted (it exists and does not
 * allow it, or a restrictive policy narrows it), or not checked (no source tied to the branch, or
 * a step the catalog cannot answer: buckets, edge functions, workflows, function bodies). A chain's
 * state is its worst step's: absent, then contradicted, then confirmed, then not checked.
 */
export const CHAIN_LIVE_STATES = ['confirmed', 'absent', 'contradicted', 'not_checked'] as const;
export type ChainLiveState = (typeof CHAIN_LIVE_STATES)[number];

/** A chain is an attack path (entry point to target) or a toxic combination (a named rule). */
export const CHAIN_KINDS = ['path', 'combination'] as const;
export type ChainKind = (typeof CHAIN_KINDS)[number];

const uuid = z.guid();
const text = z.string();
const time = z.date();
const jsonObject = z.record(text, z.unknown());
const jsonArray = z.array(z.unknown());
const untrustedOrNull = untrustedTextSchema.nullable();
const textOrNull = (value: string | null) => (value === null ? null : untrusted(value));

const graphNodeRow = z.object({
  id: uuid,
  kind: text,
  key: text,
  label: text,
  attrs: jsonObject,
  source: text,
  updated_at: time,
  natural_key: text,
  repo: text,
  branch: text,
  first_seen_at: time,
  last_seen_at: time,
  gone_at: time.nullable(),
});
export const graphNodeSchema = graphNodeRow.extend({
  key: untrustedTextSchema,
  label: untrustedTextSchema,
  attrs: untrustedTextSchema,
  natural_key: untrustedTextSchema,
});
export type GraphNode = z.output<typeof graphNodeSchema>;
export function graphNodeFromRow(this: void, input: unknown): GraphNode {
  const row = graphNodeRow.parse(input);
  return {
    ...row,
    key: untrusted(row.key),
    label: untrusted(row.label),
    attrs: untrustedJson(row.attrs),
    natural_key: untrusted(row.natural_key),
  };
}

const graphEdgeRow = z.object({
  id: uuid,
  kind: text,
  from_node: uuid,
  to_node: uuid,
  attrs: jsonObject,
  source: text,
  updated_at: time,
  repo: text,
  branch: text,
  evidence: jsonObject,
  inferred: z.boolean(),
  strength: text,
  last_seen_at: time,
  gone_at: time.nullable(),
});
export const graphEdgeSchema = graphEdgeRow.extend({
  attrs: untrustedTextSchema,
  evidence: untrustedTextSchema,
});
export type GraphEdge = z.output<typeof graphEdgeSchema>;
export function graphEdgeFromRow(this: void, input: unknown): GraphEdge {
  const row = graphEdgeRow.parse(input);
  return {
    ...row,
    attrs: untrustedJson(row.attrs),
    evidence: untrustedJson(row.evidence),
  };
}

const chainRow = z.object({
  id: uuid,
  key: text,
  entry_node: uuid,
  target_node: uuid,
  path: jsonArray,
  weakest_edge: uuid.nullable(),
  score: text,
  status: z.enum(CHAIN_STATUSES),
  computed_at: time,
  repo: text,
  branch: text,
  kind: z.enum(CHAIN_KINDS),
  rule: text,
  severity: z.enum(SEVERITIES),
  title: text,
  steps: jsonArray,
  lowered: text.nullable(),
  first_seen_at: time,
  last_seen_at: time,
  closed_at: time.nullable(),
  triage_reason: text.nullable(),
  triaged_by_kind: z.enum(ACTOR_KINDS).nullable(),
  triaged_by_id: uuid.nullable(),
  triaged_at: time.nullable(),
  live_state: z.enum(CHAIN_LIVE_STATES),
  live_reason: text.nullable(),
  live_checked_at: time.nullable(),
});
export const chainSchema = chainRow.extend({
  key: untrustedTextSchema,
  title: untrustedTextSchema,
  steps: untrustedTextSchema,
  lowered: untrustedOrNull,
  triage_reason: untrustedOrNull,
  live_reason: untrustedOrNull,
});
export type Chain = z.output<typeof chainSchema>;
export function chainFromRow(this: void, input: unknown): Chain {
  const row = chainRow.parse(input);
  return {
    ...row,
    key: untrusted(row.key),
    title: untrusted(row.title),
    steps: untrustedJson(row.steps),
    lowered: textOrNull(row.lowered),
    triage_reason: textOrNull(row.triage_reason),
    live_reason: textOrNull(row.live_reason),
  };
}

const graphTargetMarkRow = z.object({
  natural_key: text,
  target: z.boolean(),
  reason: text,
  marked_by_kind: z.enum(ACTOR_KINDS),
  marked_by_id: uuid.nullable(),
  marked_at: time,
});
export const graphTargetMarkSchema = graphTargetMarkRow.extend({
  natural_key: untrustedTextSchema,
  reason: untrustedTextSchema,
});
export type GraphTargetMark = z.output<typeof graphTargetMarkSchema>;
export function graphTargetMarkFromRow(this: void, input: unknown): GraphTargetMark {
  const row = graphTargetMarkRow.parse(input);
  return {
    ...row,
    natural_key: untrusted(row.natural_key),
    reason: untrusted(row.reason),
  };
}

export const graphRecords = {
  graph_nodes: {
    row: graphNodeRow,
    schema: graphNodeSchema,
    untrusted: ['key', 'label', 'attrs', 'natural_key'],
    fromRow: graphNodeFromRow,
  },
  graph_edges: {
    row: graphEdgeRow,
    schema: graphEdgeSchema,
    untrusted: ['attrs', 'evidence'],
    fromRow: graphEdgeFromRow,
  },
  chains: {
    row: chainRow,
    schema: chainSchema,
    untrusted: ['key', 'title', 'steps', 'lowered', 'triage_reason', 'live_reason'],
    fromRow: chainFromRow,
  },
  graph_target_marks: {
    row: graphTargetMarkRow,
    schema: graphTargetMarkSchema,
    untrusted: ['natural_key', 'reason'],
    fromRow: graphTargetMarkFromRow,
  },
} as const;
