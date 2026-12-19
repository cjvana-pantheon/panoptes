// The graph's shape, shared by the worker that builds it from a repository and the capabilities
// that store it, compute its paths and read it back.
//
// A node is one thing read from one branch of one repository, keyed by its kind and name (its
// natural key, `table:public.billing_accounts`); stored, its key is `<repo>|<branch>|<natural>`,
// and the natural key without the branch (`<repo>|<natural>`) is what an admin's target mark and
// the live half of the graph attach to. An edge says what one node may do to another, with the
// evidence that proves it and how strong a step it is (STRENGTH). Everything named in a node or an
// edge (names, paths, statements) is repository content.

/** What a node is. */
export const GRAPH_NODE_KINDS = [
  'entry',
  'role',
  'table',
  'view',
  'db_function',
  'edge_function',
  'bucket',
  'workflow',
  'secret',
  'deploy',
  'package',
  'app',
  'domain',
  'finding',
] as const;
export type GraphNodeKind = (typeof GRAPH_NODE_KINDS)[number];

/** What an edge says. */
export const GRAPH_EDGE_KINDS = [
  'acts_as',
  'may_call',
  'may_execute',
  'may_read',
  'may_write',
  'calls',
  'can_trigger',
  'holds',
  'deploys',
  'used_by',
  'can_visit',
  'may_replace',
  'can_read_value',
  'finding_on',
] as const;
export type GraphEdgeKind = (typeof GRAPH_EDGE_KINDS)[number];

/** The entry points every graph has: where an attacker starts. */
export const ENTRY_POINTS = {
  anonymous: 'An anonymous visitor',
  signed_in: 'A signed-in user',
  share_link: 'A share-link holder',
  pull_request: "A contributor's pull request",
  compromised_dependency: 'A compromised dependency',
  repository_reader: 'Anyone who can read the repository',
} as const;
export type EntryPoint = keyof typeof ENTRY_POINTS;
export const ENTRY_POINT_KEYS: readonly EntryPoint[] = [
  'anonymous',
  'signed_in',
  'share_link',
  'pull_request',
  'compromised_dependency',
  'repository_reader',
];

/**
 * How strong a step is, from 0 to 1. A path's score is its weakest required step times its target's
 * value; a step below FOLLOW_MIN is not followed by the path search (the platform reads it as
 * guarded), and a step a reviewed mark covers is lowered to MARKED after the search.
 */
export const STRENGTH = {
  /** A statement or setting says it outright (a GRANT, a trigger, verify_jwt = false). */
  stated: 1,
  /** A default the platform documents (Supabase's and Postgres's default privileges). */
  default: 0.8,
  /** Read from code or a function body: best effort. */
  inferred: 0.7,
  /** Guarded: a conditional policy, a caller check, a function running as its caller. */
  guarded: 0.3,
  /** Covered by a reviewed mark in the code. */
  marked: 0.2,
} as const;

/** Steps weaker than this are not followed by the path search. */
export const FOLLOW_MIN = 0.5;

/** A node's value as a target, and why: by rule from its kind and name, or an admin's mark. */
export interface TargetValue {
  value: number;
  reason: string;
}

/** Where an edge was read: a file and line, the statement or line as read, and a note. */
export interface EdgeEvidence {
  path?: string | undefined;
  line?: number | undefined;
  statement?: string | undefined;
  note?: string | undefined;
}

/** A node as the worker reads it from a tree. */
export interface GraphNodeInput {
  /** `<kind>:<name>`, unique within one repository and branch. */
  natural: string;
  kind: GraphNodeKind;
  label: string;
  attrs: Record<string, unknown>;
  /** Set by rule: the node is valuable. An admin's mark overrides it. */
  target?: TargetValue;
}

/** An edge as the worker reads it from a tree, between two natural keys. */
export interface GraphEdgeInput {
  kind: GraphEdgeKind;
  from: string;
  to: string;
  strength: number;
  inferred: boolean;
  evidence: EdgeEvidence;
  attrs: Record<string, unknown>;
  /** The reason of a reviewed mark in the code on the evidence line, or undefined. */
  mark?: string;
}

/** A finding of the repository and branch, as the chains read it. */
export interface ChainFinding {
  id: string;
  source: string;
  rule_id: string;
  status: string;
  severity: string;
  title: string;
  evidence: Record<string, unknown>;
  location: Record<string, unknown> | null;
}

/** The toxic combinations: named rules over the graph. */
export const COMBINATION_RULES = {
  'anon-definer-writes-target':
    'An anonymous caller may execute a function that runs with its owner rights and writes a target',
  'jwt-off-service-role-target':
    'An edge function with the JWT check off reaches a target through the service role',
  'target-table-exposed':
    'A target table has row-level security off, or a policy that is always true, for a client role',
  'contributor-workflow-secret':
    "A workflow a contributor's pull request can trigger holds a deploy or provider secret",
  'exploited-dependency-sensitive-app':
    'A shipped dependency with an exploited or malicious advisory is used by an app that handles sign-in or payment',
  'tree-secret-is-workflow-secret':
    'A secret value still in the tree has the name of a workflow secret',
} as const;
export type CombinationRule = keyof typeof COMBINATION_RULES;

/** The graph a chain computation reads: one repository and branch, with its findings and marks. */
export interface ChainGraphInput {
  nodes: readonly GraphNodeInput[];
  edges: readonly (GraphEdgeInput & { id?: string })[];
  findings: readonly ChainFinding[];
  /** Admin target marks, by natural key. */
  marks?: ReadonlyMap<string, { target: boolean; reason: string }>;
}

/** One readable step of a chain. */
export interface ChainStep {
  text: string;
  kind: GraphEdgeKind | 'target';
  from: string | null;
  to: string;
  evidence: EdgeEvidence | null;
  edge_id: string | null;
  strength: number | null;
  /** The reason of a reviewed mark that lowered this step. */
  lowered: string | null;
  /** Findings that sit on the node this step reaches. */
  finding_ids: string[];
  /** How a role's row-level security step was read (no_rls, policy_always_true, ...), or absent. */
  via?: string;
  /** What the live catalog says of the step (graph/live.ts), once a snapshot judged it. */
  live?: { state: 'confirmed' | 'absent' | 'contradicted' | 'not_checked'; reason: string };
}

export type ChainSeverity = 'critical' | 'high' | 'medium' | 'low';

/** A path or a combination, as computed. */
export interface ChainRecord {
  /** Stable within a repository and branch: the kind, rule and the natural keys it passes. */
  key: string;
  kind: 'path' | 'combination';
  rule: string;
  entry: string;
  target: string;
  /** The natural keys of the nodes, in order. */
  nodes: string[];
  /** The edges, as `<kind>|<from>|<to>`, in order. */
  edges: string[];
  steps: ChainStep[];
  score: number;
  severity: ChainSeverity;
  title: string;
  /** Why the chain was lowered (a reviewed mark on a step), or null. */
  lowered: string | null;
}

/** What a chain computation returns: the chains, and the edges it derived from the findings. */
export interface ComputedChains {
  chains: ChainRecord[];
  derived: { nodes: GraphNodeInput[]; edges: GraphEdgeInput[] };
  counts: { paths: number; combinations: number; paths_not_kept: number };
}

/** What one build read and could not read, kept beside the graph. */
export interface GraphCounts {
  nodes: Record<string, number>;
  edges: Record<string, number>;
  /** What was not read: migration files, function bodies, workflows, config files, and so on. */
  not_read: Record<string, number>;
  /**
   * Each DO block the migration reader could not follow (up to 100): its migration and line, why,
   * the statement kinds it did not apply and the nodes it may have changed. Repository content.
   */
  unresolved?: UnresolvedBlock[];
}

export interface UnresolvedBlock {
  path: string;
  line: number;
  reason: string;
  kinds: string[];
  touches: string[];
}
