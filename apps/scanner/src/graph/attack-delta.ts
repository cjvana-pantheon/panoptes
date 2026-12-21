/**
 * Novel Scanner #4: Pre-Merge Attack-Path Delta Scanner & Graph-Diff PR Gate (`attack-delta`).
 *
 * Deterministic, zero external runtime dependencies (Node.js built-ins only), SARIF 2.1.0 native,
 * cycle-safe bounded K-shortest simple-path enumeration, multi-layer toxic combination detection,
 * blast-radius diffing, Markdown PR comment generation, and Panoptes graph interoperability.
 */

import { createHash } from 'node:crypto';
import type { GraphEdgeInput, GraphNodeInput } from '@panoptes/capabilities';
import { extractGraphPatchFromDiff } from './attack-delta-diff.js';
import {
  BARRIER_WEIGHTS,
  SEVERITY_RANK,
  TOXIC_COMBINATION_CATALOG,
  type AttackDeltaOptions,
  type AttackDeltaSarifDocument,
  type AttackDeltaSeverity,
  type AttackDeltaVerdict,
  type AttackEdgeKind,
  type AttackEdgeRemoval,
  type AttackGraphEdge,
  type AttackGraphNode,
  type AttackNodeAttributes,
  type AttackNodeKind,
  type AttackPath,
  type AttackPathDeltaReport,
  type AttackPathEnumerationResult,
  type AttackPathStep,
  type AttackSecurityGraph,
  type BarrierTier,
  type BlastRadiusDelta,
  type DiffOrPatchInput,
  type ElevatedAttackPath,
  type EnumerationBounds,
  type ExtractedGraphPatch,
  type GraphPatch,
  type HardenedAttackPath,
  type PrivilegeLevel,
  type SarifAttackDeltaOptions,
  type SensitivityLevel,
  type ShortenedAttackPath,
  type SourceLocation,
  type ToxicCombinationFinding,
  type ToxicCombinationId,
} from './attack-delta-types.js';

export * from './attack-delta-types.js';
export { extractGraphPatchFromDiff, parseUnifiedDiff } from './attack-delta-diff.js';

const DEFAULT_MAX_DEPTH = 8;
const HARD_MAX_DEPTH = 16;
const DEFAULT_MAX_PATHS = 250;
const HARD_MAX_PATHS = 1_000;
const DEFAULT_MAX_PATHS_PER_PAIR = 5;
const HARD_MAX_PATHS_PER_PAIR = 20;
const DEFAULT_MAX_VISITED_STATES = 25_000;
const HARD_MAX_VISITED_STATES = 100_000;
const DEFAULT_MIN_ELEVATION_DELTA = 5;
const DEFAULT_MIN_HARDENING_DELTA = 5;

const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
const SARIF_INFO_URI = 'https://github.com/eventools-io/panoptes';

const PRIVILEGED_LEVELS = new Set<PrivilegeLevel>([
  'write',
  'elevated',
  'admin',
  'cluster_admin',
  'root',
]);

const HIGH_PRIVILEGE_LEVELS = new Set<PrivilegeLevel>(['admin', 'cluster_admin', 'root']);

const ESCALATION_EDGE_KINDS = new Set<AttackEdgeKind>([
  'assumes_role',
  'can_exec',
  'cross_account_trust',
]);

const WORKLOAD_LOCAL_EDGE_KINDS = new Set<AttackEdgeKind>([
  'depends_on',
  'authenticates_as',
  'assumes_role',
  'runs_on',
]);

const UNTRUSTED_CI_TRIGGERS = new Set(['pull_request_target', 'workflow_run', 'issue_comment']);

const SARIF_LEVEL: Readonly<Record<AttackDeltaSeverity, 'error' | 'warning' | 'note'>> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  info: 'note',
};

const SARIF_SECURITY_SCORE: Readonly<Record<AttackDeltaSeverity, string>> = {
  critical: '9.5',
  high: '8.0',
  medium: '5.5',
  low: '2.5',
  info: '0.0',
};

interface ResolvedEdge {
  id: string;
  from: string;
  to: string;
  kind: AttackEdgeKind;
  barrier: BarrierTier;
  barrierWeight: number;
  attrs: NonNullable<AttackGraphEdge['attrs']>;
  source?: SourceLocation;
}

interface HeapItem {
  totalBarrier: number;
  hopCount: number;
  canonicalKey: string;
  currentNodeId: string;
  nodeIds: string[];
  edgeIds: string[];
  steps: AttackPathStep[];
}

function sha256Hex(payload: string): string {
  return createHash('sha256').update(payload, 'utf8').digest('hex');
}

function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.min(max, Math.max(min, value));
}

function normalizePosixUri(rawPath?: string, rootDir = ''): string {
  if (!rawPath || !rawPath.trim()) return 'repository';
  let p = rawPath.trim().replaceAll('\\', '/');
  const cleanRoot = rootDir ? rootDir.replaceAll('\\', '/').replace(/\/+$/, '') : '';
  if (cleanRoot && p.startsWith(`${cleanRoot}/`)) {
    p = p.slice(cleanRoot.length + 1);
  }
  p = p.replace(/^\/+/, '').replace(/^\.\//, '');
  const segments = p
    .split('/')
    .map((seg) => seg.trim().replace(/[<>%?#:\\]/g, '_'))
    .filter((seg) => seg !== '' && seg !== '.' && seg !== '..');
  return segments.length > 0 ? segments.join('/').slice(0, 700) : 'repository';
}

function canonicalEdgeId(edge: AttackGraphEdge): string {
  return edge.id && edge.id.trim().length > 0
    ? edge.id.trim()
    : `${edge.from}|${edge.kind}|${edge.to}`;
}

function tierForBarrierWeight(weight: number): BarrierTier {
  if (weight <= 0) return 'unauthenticated';
  if (weight === 1) return 'missing_mfa';
  if (weight === 2) return 'authenticated';
  return 'least_privilege_mfa';
}

/**
 * Determine the effective defensive barrier tier and numeric weight (0..3) for a directed edge.
 */
export function resolveEdgeBarrier(
  edge: AttackGraphEdge,
  fromNode?: AttackGraphNode,
  toNode?: AttackGraphNode
): { barrier: BarrierTier; barrierWeight: number } {
  if (typeof edge.barrierWeight === 'number' && Number.isFinite(edge.barrierWeight)) {
    const w = Math.round(clamp(edge.barrierWeight, 0, 3));
    return { barrier: edge.barrier ?? tierForBarrierWeight(w), barrierWeight: w };
  }
  if (edge.barrier !== undefined) {
    return { barrier: edge.barrier, barrierWeight: BARRIER_WEIGHTS[edge.barrier] };
  }
  if (edge.attrs?.wildcardPrincipal === true || edge.attrs?.principal === '*') {
    return { barrier: 'unauthenticated', barrierWeight: 0 };
  }
  if (toNode) {
    if (toNode.attrs.authRequired === true) {
      if (toNode.attrs.mfaRequired === true) {
        const leastPriv =
          toNode.attrs.privilegeLevel !== undefined &&
          !HIGH_PRIVILEGE_LEVELS.has(toNode.attrs.privilegeLevel);
        return leastPriv
          ? { barrier: 'least_privilege_mfa', barrierWeight: 3 }
          : { barrier: 'authenticated', barrierWeight: 2 };
      }
      if (
        toNode.attrs.mfaRequired === false &&
        toNode.attrs.privilegeLevel &&
        HIGH_PRIVILEGE_LEVELS.has(toNode.attrs.privilegeLevel)
      ) {
        return { barrier: 'missing_mfa', barrierWeight: 1 };
      }
      return { barrier: 'authenticated', barrierWeight: 2 };
    }
    if (toNode.attrs.authRequired === false || toNode.attrs.publicAccess === true) {
      return { barrier: 'unauthenticated', barrierWeight: 0 };
    }
  }
  if (fromNode && fromNode.attrs.internetExposed === true && toNode?.attrs.authRequired !== true) {
    return { barrier: 'unauthenticated', barrierWeight: 0 };
  }
  return { barrier: 'unauthenticated', barrierWeight: 0 };
}

/** Whether a node acts as an untrusted entrypoint for attack-path enumeration. */
export function isUntrustedEntrypoint(node: AttackGraphNode): boolean {
  return (
    node.kind === 'entrypoint' ||
    node.attrs.internetExposed === true ||
    node.attrs.ciUntrustedTrigger === true ||
    (typeof node.attrs.trigger === 'string' && UNTRUSTED_CI_TRIGGERS.has(node.attrs.trigger))
  );
}

/** Whether a node qualifies as a crown jewel target for blast-radius scoring. */
export function isCrownJewelNode(node: AttackGraphNode): boolean {
  if (node.kind === 'crown_jewel' || node.attrs.crownJewel === true) return true;
  if (node.kind === 'secret' || node.kind === 'datastore' || node.kind === 'bucket') {
    return node.attrs.sensitivity === 'high' || node.attrs.sensitivity === 'critical';
  }
  return false;
}

/**
 * Map a numeric path risk score (0..100) to a severity tier.
 */
export function severityForRiskScore(score: number): AttackDeltaSeverity {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 40) return 'medium';
  if (score >= 20) return 'low';
  return 'info';
}

/**
 * Format a single graph node as a concise ASCII bracket segment for PR comments and SARIF messages.
 */
export function formatNodeBadge(node: AttackGraphNode, isFirst: boolean, isLast: boolean): string {
  if (isFirst && node.kind === 'entrypoint' && node.label.toLowerCase() === 'internet') {
    return 'Internet';
  }
  const qualifiers: string[] = [];
  if (node.attrs.authRequired === false && (node.kind === 'route' || node.kind === 'service')) {
    qualifiers.push('no auth');
  } else if (node.attrs.authRequired === true && node.attrs.mfaRequired === true) {
    qualifiers.push('auth+mfa');
  } else if (node.attrs.authRequired === true && node.attrs.mfaRequired === false) {
    qualifiers.push('no mfa');
  }
  if (node.attrs.publicAccess === true && (node.kind === 'bucket' || node.kind === 'datastore')) {
    qualifiers.push('public');
  }
  if (node.attrs.privileged === true) qualifiers.push('privileged');
  if (node.attrs.hostNetwork === true) qualifiers.push('hostNetwork');
  if (node.attrs.kev === true) {
    qualifiers.push('KEV');
  } else if (
    typeof node.attrs.reachableCveEpss === 'number' &&
    node.attrs.reachableCveEpss >= 0.5
  ) {
    qualifiers.push(`EPSS ${node.attrs.reachableCveEpss.toFixed(2)}`);
  }
  if (node.attrs.corsWildcard === true && node.attrs.corsAllowCredentials === true) {
    qualifiers.push('CORS *+creds');
  }

  let prefix = '';
  if (isLast && isCrownJewelNode(node) && !node.label.toLowerCase().startsWith('crown jewel')) {
    prefix = 'Crown Jewel: ';
  } else if (
    node.kind === 'role' &&
    !node.label.toLowerCase().startsWith('iam') &&
    !node.label.toLowerCase().startsWith('role') &&
    !node.label.toLowerCase().startsWith('k8s')
  ) {
    prefix = 'IAM: ';
  }

  const qualStr = qualifiers.length > 0 ? ` (${qualifiers.join(', ')})` : '';
  return `[${prefix}${node.label}${qualStr}]`;
}

/** Render an ordered sequence of nodes as a readable ASCII attack chain. */
export function renderAsciiChain(nodes: readonly AttackGraphNode[]): string {
  return nodes
    .map((node, index) => formatNodeBadge(node, index === 0, index === nodes.length - 1))
    .join(' -> ');
}

/**
 * Deterministic 0..100 risk score for a concrete simple attack path.
 */
export function scoreAttackPath(
  pathNodes: readonly AttackGraphNode[],
  steps: readonly AttackPathStep[]
): number {
  const entry = pathNodes[0];
  const target = pathNodes[pathNodes.length - 1];
  if (!entry || !target) return 0;

  let score = 0;

  // 1. Entrypoint exposure (0..22)
  const exposed =
    entry.attrs.internetExposed === true ||
    entry.attrs.publicAccess === true ||
    entry.kind === 'entrypoint' ||
    entry.attrs.ciUntrustedTrigger === true;
  if (exposed) {
    if (entry.attrs.authRequired === true && entry.attrs.mfaRequired === true) {
      score += 6;
    } else if (entry.attrs.authRequired === true) {
      score += 12;
    } else {
      score += 22;
    }
  } else {
    score += 4;
  }

  // 2. Defensive barrier deficit (0..25)
  const totalBarrier = steps.reduce((acc, s) => acc + s.barrierWeight, 0);
  score += Math.max(0, 25 - totalBarrier * 5);

  // 3. Crown jewel sensitivity + storage posture (0..26)
  if (target.attrs.sensitivity === 'critical' || target.kind === 'crown_jewel') {
    score += 22;
  } else if (
    target.attrs.sensitivity === 'high' ||
    target.kind === 'secret' ||
    target.attrs.crownJewel === true
  ) {
    score += 16;
  } else if (target.attrs.sensitivity === 'medium') {
    score += 10;
  } else {
    score += 4;
  }
  if (target.attrs.encryptionAtRest === false || target.attrs.publicAccess === true) {
    score += 4;
  }

  // 4. Hop proximity (0..10)
  const hops = steps.length;
  score += Math.max(0, 10 - Math.max(0, hops - 1) * 2);

  // 5. Privilege escalation edges & privileged identities along path (0..12)
  let escalationFactors = 0;
  for (const step of steps) {
    if (ESCALATION_EDGE_KINDS.has(step.edgeKind)) {
      escalationFactors += 1;
    }
  }
  for (const node of pathNodes) {
    if (
      (node.attrs.privilegeLevel && HIGH_PRIVILEGE_LEVELS.has(node.attrs.privilegeLevel)) ||
      node.attrs.clusterAdmin === true ||
      node.attrs.privileged === true ||
      node.attrs.wildcardActions === true ||
      node.attrs.wildcardResource === true ||
      node.attrs.ciHeadCheckout === true ||
      node.attrs.securityDefinerUnpinnedSearchPath === true ||
      node.attrs.permissiveWritePolicy === true
    ) {
      escalationFactors += 1;
    }
  }
  score += Math.min(12, escalationFactors * 4);

  // 6. Reachable EPSS / KEV CVEs along path (0..15)
  let maxEpss = 0;
  let hasKev = false;
  for (const node of pathNodes) {
    if (node.attrs.kev === true) hasKev = true;
    if (
      typeof node.attrs.reachableCveEpss === 'number' &&
      Number.isFinite(node.attrs.reachableCveEpss)
    ) {
      if (node.attrs.reachableCveEpss > maxEpss) maxEpss = node.attrs.reachableCveEpss;
    }
  }
  if (hasKev || maxEpss >= 0.7) {
    score += 15;
  } else if (maxEpss >= 0.3) {
    score += 10;
  } else if (maxEpss >= 0.1) {
    score += 5;
  } else if (maxEpss > 0) {
    score += 2;
  }

  // 7. Egress, network-policy, sensitive-port & PQC posture modifiers (0..8)
  if (pathNodes.some((n) => n.attrs.egressRestricted === false)) {
    score += 2;
  }
  if (pathNodes.some((n) => n.attrs.networkPolicyRemoved === true)) {
    score += 4;
  }
  if (pathNodes.some((n) => n.attrs.unpinnedAction === true)) {
    score += 3;
  }
  if (
    pathNodes.some(
      (n) =>
        typeof n.attrs.exposedSensitivePort === 'number' &&
        n.attrs.exposedSensitivePort !== 80 &&
        n.attrs.exposedSensitivePort !== 443
    )
  ) {
    score += 4;
  }
  if (
    (target.attrs.sensitivity === 'critical' || target.attrs.sensitivity === 'high') &&
    pathNodes.some((n) => n.attrs.pqcReady === false)
  ) {
    score += 2;
  }

  return Math.round(clamp(score, 0, 100));
}

function primarySourceOfPath(
  pathNodes: readonly AttackGraphNode[],
  steps: readonly AttackPathStep[]
): SourceLocation | undefined {
  for (const step of steps) {
    if (step.source) return step.source;
  }
  for (const node of pathNodes) {
    if (node.source) return node.source;
  }
  return undefined;
}

/**
 * Minimal deterministic binary min-heap keyed by `(totalBarrier, hopCount, canonicalKey)`.
 */
class DeterministicMinHeap {
  private readonly items: HeapItem[] = [];

  get size(): number {
    return this.items.length;
  }

  private compare(a: HeapItem, b: HeapItem): number {
    if (a.totalBarrier !== b.totalBarrier) return a.totalBarrier - b.totalBarrier;
    if (a.hopCount !== b.hopCount) return a.hopCount - b.hopCount;
    return a.canonicalKey < b.canonicalKey ? -1 : a.canonicalKey > b.canonicalKey ? 1 : 0;
  }

  push(item: HeapItem): void {
    this.items.push(item);
    let idx = this.items.length - 1;
    while (idx > 0) {
      const parent = (idx - 1) >> 1;
      const pItem = this.items[parent];
      const cItem = this.items[idx];
      if (!pItem || !cItem || this.compare(cItem, pItem) >= 0) break;
      this.items[parent] = cItem;
      this.items[idx] = pItem;
      idx = parent;
    }
  }

  pop(): HeapItem | undefined {
    if (this.items.length === 0) return undefined;
    const top = this.items[0];
    const last = this.items.pop();
    if (this.items.length > 0 && last) {
      this.items[0] = last;
      let idx = 0;
      const len = this.items.length;
      while (true) {
        const left = idx * 2 + 1;
        const right = idx * 2 + 2;
        let smallest = idx;
        const sItem = this.items[smallest];
        const lItem = left < len ? this.items[left] : undefined;
        const rItem = right < len ? this.items[right] : undefined;
        if (lItem && sItem && this.compare(lItem, sItem) < 0) {
          smallest = left;
        }
        const curSmall = this.items[smallest];
        if (rItem && curSmall && this.compare(rItem, curSmall) < 0) {
          smallest = right;
        }
        if (smallest === idx) break;
        const tmp = this.items[idx];
        const swapTarget = this.items[smallest];
        if (!tmp || !swapTarget) break;
        this.items[idx] = swapTarget;
        this.items[smallest] = tmp;
        idx = smallest;
      }
    }
    return top;
  }
}

function buildGraphIndex(graph: AttackSecurityGraph): {
  nodeMap: Map<string, AttackGraphNode>;
  sortedNodes: AttackGraphNode[];
  outgoing: Map<string, ResolvedEdge[]>;
  incoming: Map<string, ResolvedEdge[]>;
  resolvedEdges: ResolvedEdge[];
} {
  const nodeMap = new Map<string, AttackGraphNode>();
  for (const node of graph.nodes) {
    nodeMap.set(node.id, node);
  }
  const sortedNodes = [...nodeMap.values()].sort((a, b) => a.id.localeCompare(b.id));

  const outgoing = new Map<string, ResolvedEdge[]>();
  const incoming = new Map<string, ResolvedEdge[]>();
  const dedupEdges = new Map<string, ResolvedEdge>();

  for (const edge of graph.edges) {
    const fromNode = nodeMap.get(edge.from);
    const toNode = nodeMap.get(edge.to);
    if (!fromNode || !toNode) continue;
    const id = canonicalEdgeId(edge);
    const { barrier, barrierWeight } = resolveEdgeBarrier(edge, fromNode, toNode);
    const resolved: ResolvedEdge = {
      id,
      from: edge.from,
      to: edge.to,
      kind: edge.kind,
      barrier,
      barrierWeight,
      attrs: edge.attrs ?? {},
      ...(edge.source ? { source: edge.source } : {}),
    };
    dedupEdges.set(`${id}|${edge.from}|${edge.kind}|${edge.to}`, resolved);
  }

  const resolvedEdges = [...dedupEdges.values()].sort((a, b) => {
    if (a.barrierWeight !== b.barrierWeight) return a.barrierWeight - b.barrierWeight;
    if (a.from !== b.from) return a.from.localeCompare(b.from);
    if (a.kind !== b.kind) return a.kind.localeCompare(b.kind);
    if (a.to !== b.to) return a.to.localeCompare(b.to);
    return a.id.localeCompare(b.id);
  });

  for (const edge of resolvedEdges) {
    const outList = outgoing.get(edge.from);
    if (outList) outList.push(edge);
    else outgoing.set(edge.from, [edge]);

    const inList = incoming.get(edge.to);
    if (inList) inList.push(edge);
    else incoming.set(edge.to, [edge]);
  }

  return { nodeMap, sortedNodes, outgoing, incoming, resolvedEdges };
}

const SENSITIVITY_RANK: Readonly<Record<SensitivityLevel, number>> = Object.freeze({
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
});

function normalizeCanonicalToken(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._/-]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

/**
 * Resolve diff-generated node and edge IDs (e.g. `entrypoint:internet`, `route:supabase-fn:<name>`,
 * `datastore:sql:<table>`, `service:gha:<stem>`, `secret:gha:<lower>`) against an existing
 * baseline graph (such as one produced by `fromPanoptesGraph`) without affecting standalone
 * synthetic graphs whose IDs already match verbatim or have no baseline counterpart.
 */
export function resolveGraphPatchForBaseline(
  baseline: AttackSecurityGraph,
  patch: GraphPatch
): { patch: GraphPatch; remappedNodeIds: ReadonlySet<string> } {
  if (baseline.nodes.length === 0) {
    return { patch, remappedNodeIds: new Set<string>() };
  }

  const baselineById = new Map<string, AttackGraphNode>();
  const sortedBaseline = [...baseline.nodes].sort((a, b) => a.id.localeCompare(b.id));
  for (const node of sortedBaseline) {
    baselineById.set(node.id, node);
  }

  const uniqueKey = new Map<string, string | null>();
  const registerKey = (key: string, nodeId: string): void => {
    const existing = uniqueKey.get(key);
    if (existing === undefined) {
      uniqueKey.set(key, nodeId);
    } else if (existing !== nodeId) {
      uniqueKey.set(key, null);
    }
  };

  // Register tables before views so unqualified table names prefer real tables over views
  const tableFirstBaseline = [...sortedBaseline].sort((a, b) => {
    const aIsView = a.id.startsWith('view:') ? 1 : 0;
    const bIsView = b.id.startsWith('view:') ? 1 : 0;
    if (aIsView !== bIsView) return aIsView - bIsView;
    return a.id.localeCompare(b.id);
  });

  const preferredBareTable = new Map<string, string | null>();
  const registerBareTable = (key: string, nodeId: string, isTable: boolean): void => {
    const existing = preferredBareTable.get(key);
    if (existing === undefined) {
      preferredBareTable.set(key, nodeId);
    } else if (existing !== nodeId) {
      if (isTable && existing !== null && existing.startsWith('view:')) {
        preferredBareTable.set(key, nodeId);
      } else if (!isTable && existing !== null && existing.startsWith('table:')) {
        // Keep table over view
      } else {
        preferredBareTable.set(key, null);
      }
    }
  };

  for (const node of tableFirstBaseline) {
    const idLower = node.id.toLowerCase();
    registerKey(`id:${idLower}`, node.id);

    if (node.id === 'entry:anonymous' || node.id === 'entrypoint:internet') {
      registerKey('entry:internet', node.id);
    }
    if (node.id === 'entry:signed_in' || node.id === 'entrypoint:authenticated') {
      registerKey('entry:authenticated', node.id);
    }
    if (node.id === 'entry:pull_request' || node.id.startsWith('entrypoint:pr:')) {
      registerKey('entry:pr', node.id);
    }

    if (node.id.startsWith('edge_function:')) {
      const fnName = node.id.slice('edge_function:'.length);
      registerKey(`edge_function:${fnName.toLowerCase()}`, node.id);
      registerKey(`edge_function:${normalizeCanonicalToken(fnName)}`, node.id);
    } else if (node.id.startsWith('route:supabase-fn:')) {
      const fnName = node.id.slice('route:supabase-fn:'.length);
      registerKey(`edge_function:${fnName.toLowerCase()}`, node.id);
      registerKey(`edge_function:${normalizeCanonicalToken(fnName)}`, node.id);
    }

    if (node.id.startsWith('table:') || node.id.startsWith('view:')) {
      const isTable = node.id.startsWith('table:');
      const rawName = node.id.slice(node.id.indexOf(':') + 1).toLowerCase();
      registerKey(`sql_table:${rawName}`, node.id);
      const dotIdx = rawName.indexOf('.');
      const bare = dotIdx >= 0 ? rawName.slice(dotIdx + 1) : rawName;
      registerBareTable(bare, node.id, isTable);
      registerBareTable(normalizeCanonicalToken(bare), node.id, isTable);
    } else if (node.id.startsWith('datastore:sql:')) {
      const rawName = node.id.slice('datastore:sql:'.length).toLowerCase();
      registerKey(`sql_table:${rawName}`, node.id);
      registerBareTable(rawName, node.id, true);
    }

    if (node.id.startsWith('workflow:')) {
      const wfPath = node.id.slice('workflow:'.length).toLowerCase();
      registerKey(`gha_path:${wfPath}`, node.id);
      const slash = wfPath.lastIndexOf('/');
      const base = slash >= 0 ? wfPath.slice(slash + 1) : wfPath;
      registerKey(`gha_base:${base}`, node.id);
      const dot = base.lastIndexOf('.');
      const stem = dot > 0 ? base.slice(0, dot) : base;
      registerKey(`gha_stem:${stem}`, node.id);
      registerKey(`gha_stem:${normalizeCanonicalToken(stem)}`, node.id);
    } else if (node.id.startsWith('service:gha:')) {
      const stem = node.id.slice('service:gha:'.length).toLowerCase();
      registerKey(`gha_stem:${stem}`, node.id);
    }

    if (node.id.startsWith('secret:gha:')) {
      const sec = node.id.slice('secret:gha:'.length).toLowerCase();
      registerKey(`secret:${sec}`, node.id);
      registerKey(`secret:${normalizeCanonicalToken(sec)}`, node.id);
    } else if (node.id.startsWith('secret:')) {
      const sec = node.id.slice('secret:'.length).toLowerCase();
      registerKey(`secret:${sec}`, node.id);
      registerKey(`secret:${normalizeCanonicalToken(sec)}`, node.id);
    }

    if (node.id.startsWith('role:')) {
      const roleName = node.id.slice('role:'.length).toLowerCase();
      registerKey(`role:${roleName}`, node.id);
      registerKey(`role:${normalizeCanonicalToken(roleName)}`, node.id);
    }

    if (node.id.startsWith('bucket:')) {
      const bucketName = node.id.slice('bucket:'.length).toLowerCase();
      registerKey(`bucket:${bucketName}`, node.id);
      registerKey(`bucket:${normalizeCanonicalToken(bucketName)}`, node.id);
    }

    if (
      node.id.startsWith('service:') &&
      !node.id.startsWith('service:gha:') &&
      !node.id.startsWith('service:k8s:') &&
      !node.id.startsWith('service:tf:') &&
      !node.id.startsWith('service:compose:')
    ) {
      const svc = node.id.slice('service:'.length).toLowerCase();
      registerKey(`service:${svc}`, node.id);
      registerKey(`service:${normalizeCanonicalToken(svc)}`, node.id);
    }
  }

  const lookupUnique = (key: string): string | undefined => {
    const found = uniqueKey.get(key);
    return typeof found === 'string' ? found : undefined;
  };

  const resolvedMemo = new Map<string, string>();
  const remappedNodeIds = new Set<string>();

  const resolveId = (rawId: string, source?: SourceLocation): string => {
    if (baselineById.has(rawId)) return rawId;
    const memo = resolvedMemo.get(rawId);
    if (memo !== undefined && source === undefined) return memo;

    let match: string | undefined = lookupUnique(`id:${rawId.toLowerCase()}`);

    if (!match) {
      if (rawId === 'entrypoint:internet') {
        match = lookupUnique('entry:internet');
      } else if (rawId === 'entrypoint:authenticated') {
        match = lookupUnique('entry:authenticated');
      } else if (rawId.startsWith('entrypoint:pr:')) {
        match = lookupUnique('entry:pr');
      } else if (rawId.startsWith('route:supabase-fn:')) {
        const fnName = rawId.slice('route:supabase-fn:'.length).toLowerCase();
        match =
          lookupUnique(`edge_function:${fnName}`) ??
          lookupUnique(`edge_function:${normalizeCanonicalToken(fnName)}`);
      } else if (rawId.startsWith('datastore:sql:')) {
        const rawTable = rawId.slice('datastore:sql:'.length).toLowerCase();
        const bareLookup = (name: string): string | undefined => {
          const v = preferredBareTable.get(name);
          return typeof v === 'string' ? v : undefined;
        };
        match =
          lookupUnique(`sql_table:${rawTable}`) ??
          lookupUnique(`sql_table:public.${rawTable}`) ??
          bareLookup(rawTable) ??
          bareLookup(normalizeCanonicalToken(rawTable));
      } else if (rawId.startsWith('service:gha:')) {
        if (source?.path) {
          match = lookupUnique(`gha_path:${source.path.toLowerCase()}`);
        }
        if (!match) {
          const stem = rawId.slice('service:gha:'.length).toLowerCase();
          match =
            lookupUnique(`gha_stem:${stem}`) ??
            lookupUnique(`gha_stem:${normalizeCanonicalToken(stem)}`);
        }
      } else if (rawId.startsWith('secret:gha:')) {
        const sec = rawId.slice('secret:gha:'.length).toLowerCase();
        match =
          lookupUnique(`secret:${sec}`) ?? lookupUnique(`secret:${normalizeCanonicalToken(sec)}`);
      } else if (
        rawId.startsWith('role:tf:') ||
        rawId.startsWith('role:iam:') ||
        rawId.startsWith('role:supabase:')
      ) {
        const secondColon = rawId.indexOf(':', 5);
        const roleName = secondColon >= 0 ? rawId.slice(secondColon + 1).toLowerCase() : '';
        if (roleName) {
          match =
            lookupUnique(`role:${roleName}`) ??
            lookupUnique(`role:${normalizeCanonicalToken(roleName)}`);
        }
      } else if (rawId.startsWith('bucket:')) {
        const b = rawId.slice('bucket:'.length).toLowerCase();
        match = lookupUnique(`bucket:${b}`) ?? lookupUnique(`bucket:${normalizeCanonicalToken(b)}`);
      } else if (
        rawId.startsWith('service:k8s:') ||
        rawId.startsWith('service:tf:') ||
        rawId.startsWith('service:compose:')
      ) {
        const secondColon = rawId.indexOf(':', 8);
        const svc = secondColon >= 0 ? rawId.slice(secondColon + 1).toLowerCase() : '';
        if (svc) {
          match =
            lookupUnique(`service:${svc}`) ??
            lookupUnique(`service:${normalizeCanonicalToken(svc)}`);
        }
      }
    }

    const finalId = match ?? rawId;
    resolvedMemo.set(rawId, finalId);
    if (finalId !== rawId) {
      remappedNodeIds.add(finalId);
    }
    return finalId;
  };

  // Resolve node operations first so source-path hints populate resolvedMemo
  const addNodes = patch.addNodes?.map((node) => {
    const id = resolveId(node.id, node.source);
    return id === node.id ? node : { ...node, id };
  });
  const updateNodes = patch.updateNodes?.map((upd) => {
    const id = resolveId(upd.id, upd.source);
    return id === upd.id ? upd : { ...upd, id };
  });
  const removeNodes = patch.removeNodes?.map((id) => resolveId(id));

  const hasRoleAnon = baselineById.has('role:anon');
  const hasRoleAuth = baselineById.has('role:authenticated');
  const baselineEdgeTriples = new Set(baseline.edges.map((e) => `${e.from}|${e.kind}|${e.to}`));

  const addEdges: AttackGraphEdge[] | undefined = patch.addEdges
    ? patch.addEdges.flatMap((edge) => {
        const rawFrom = edge.from;
        const rawTo = edge.to;
        let from = resolveId(rawFrom, edge.source);
        const to = resolveId(rawTo, edge.source);
        let barrier = edge.barrier;

        // If a Supabase SQL diff targets a baseline table/view on a Panoptes graph that routes
        // clients through `role:anon` / `role:authenticated`, attach directly to the client role.
        const targetsPanoptesRelation =
          rawTo.startsWith('datastore:sql:') && (to.startsWith('table:') || to.startsWith('view:'));
        if (targetsPanoptesRelation) {
          if (
            rawFrom === 'entrypoint:internet' &&
            hasRoleAnon &&
            baselineById.has('entry:anonymous')
          ) {
            from = 'role:anon';
          } else if (
            rawFrom === 'entrypoint:authenticated' &&
            hasRoleAuth &&
            baselineById.has('entry:signed_in')
          ) {
            from = 'role:authenticated';
            // `entry:signed_in -> role:authenticated` already carries the `authenticated` barrier.
            barrier = 'unauthenticated';
          }
        }

        // For `verify_jwt = true` hardening updates, only upgrade an edge that actually existed
        // in baseline so explicitly declaring `verify_jwt = true` on an already-authenticated
        // function does not invent a brand-new path from `entry:anonymous`.
        if (
          edge.attrs?.note === 'verify_jwt = true' &&
          barrier === 'authenticated' &&
          !baselineEdgeTriples.has(`${from}|${edge.kind}|${to}`)
        ) {
          return [];
        }

        const remapped = from !== rawFrom || to !== rawTo || barrier !== edge.barrier;
        const id = remapped ? `${from}|${edge.kind}|${to}` : edge.id;
        return [
          {
            ...edge,
            ...(id !== undefined ? { id } : {}),
            from,
            to,
            ...(barrier !== undefined ? { barrier } : {}),
          },
        ];
      })
    : undefined;

  const removeEdges: AttackEdgeRemoval[] | undefined = patch.removeEdges
    ? patch.removeEdges.flatMap((rem) => {
        const rawFrom = rem.from;
        const rawTo = rem.to;
        const from = rawFrom !== undefined ? resolveId(rawFrom) : undefined;
        const to = rawTo !== undefined ? resolveId(rawTo) : undefined;
        const remapped = from !== rawFrom || to !== rawTo;
        const baseRem: AttackEdgeRemoval = {
          ...(rem.id !== undefined && !remapped ? { id: rem.id } : {}),
          ...(from !== undefined ? { from } : {}),
          ...(to !== undefined ? { to } : {}),
          ...(rem.kind !== undefined ? { kind: rem.kind } : {}),
        };
        const out: AttackEdgeRemoval[] = [baseRem];
        // For Supabase SQL hardening on Panoptes graphs, also remove the client-role edge(s)
        if (
          rawTo !== undefined &&
          rawTo.startsWith('datastore:sql:') &&
          to !== undefined &&
          (to.startsWith('table:') || to.startsWith('view:'))
        ) {
          if (rawFrom === 'entrypoint:internet' && hasRoleAnon) {
            out.push({
              from: 'role:anon',
              to,
              ...(rem.kind !== undefined ? { kind: rem.kind } : {}),
            });
          } else if (rawFrom === 'entrypoint:authenticated' && hasRoleAuth) {
            out.push({
              from: 'role:authenticated',
              to,
              ...(rem.kind !== undefined ? { kind: rem.kind } : {}),
            });
          }
        }
        return out;
      })
    : undefined;

  return {
    patch: {
      ...(addNodes !== undefined ? { addNodes } : {}),
      ...(removeNodes !== undefined ? { removeNodes } : {}),
      ...(updateNodes !== undefined ? { updateNodes } : {}),
      ...(addEdges !== undefined ? { addEdges } : {}),
      ...(removeEdges !== undefined ? { removeEdges } : {}),
    },
    remappedNodeIds,
  };
}

/**
 * Apply a `GraphPatch` non-destructively to `baseline`, producing a clean `candidateGraph`.
 * Neither input object is mutated.
 */
export function applyGraphPatch(
  baseline: AttackSecurityGraph,
  rawPatch: GraphPatch
): AttackSecurityGraph {
  const { patch, remappedNodeIds } = resolveGraphPatchForBaseline(baseline, rawPatch);
  const nodeMap = new Map<string, AttackGraphNode>();
  for (const node of baseline.nodes) {
    nodeMap.set(node.id, {
      ...node,
      attrs: { ...node.attrs },
      ...(node.source ? { source: { ...node.source } } : {}),
    });
  }

  const removedNodeIds = new Set(patch.removeNodes ?? []);
  for (const id of removedNodeIds) {
    nodeMap.delete(id);
  }

  if (patch.addNodes) {
    for (const node of patch.addNodes) {
      const existing = nodeMap.get(node.id);
      if (existing) {
        const mergedAttrs: AttackNodeAttributes = { ...existing.attrs, ...node.attrs };
        // Preserve higher sensitivity and crown-jewel designation when merging onto baseline nodes
        if (
          existing.attrs.sensitivity !== undefined &&
          (node.attrs.sensitivity === undefined ||
            SENSITIVITY_RANK[existing.attrs.sensitivity] > SENSITIVITY_RANK[node.attrs.sensitivity])
        ) {
          mergedAttrs.sensitivity = existing.attrs.sensitivity;
        }
        if (existing.attrs.crownJewel === true && node.attrs.crownJewel === undefined) {
          mergedAttrs.crownJewel = true;
        }
        const keepExistingKind = existing.kind === 'crown_jewel' || remappedNodeIds.has(node.id);
        const keepExistingLabel = remappedNodeIds.has(node.id) && existing.label.length > 0;
        nodeMap.set(node.id, {
          ...existing,
          kind: keepExistingKind ? existing.kind : node.kind,
          label: keepExistingLabel ? existing.label : node.label || existing.label,
          attrs: mergedAttrs,
          ...(node.source
            ? { source: { ...node.source } }
            : existing.source
              ? { source: existing.source }
              : {}),
        });
      } else {
        nodeMap.set(node.id, {
          ...node,
          attrs: { ...node.attrs },
          ...(node.source ? { source: { ...node.source } } : {}),
        });
      }
    }
  }

  if (patch.updateNodes) {
    for (const upd of patch.updateNodes) {
      const existing = nodeMap.get(upd.id);
      if (!existing) continue;
      nodeMap.set(upd.id, {
        ...existing,
        ...(upd.label !== undefined ? { label: upd.label } : {}),
        ...(upd.kind !== undefined ? { kind: upd.kind } : {}),
        attrs: upd.attrs ? { ...existing.attrs, ...upd.attrs } : existing.attrs,
        ...(upd.source
          ? { source: { ...upd.source } }
          : existing.source
            ? { source: existing.source }
            : {}),
      });
    }
  }

  const edgeRemovals = patch.removeEdges ?? [];
  const matchesRemoval = (edge: AttackGraphEdge): boolean => {
    const id = canonicalEdgeId(edge);
    for (const rem of edgeRemovals) {
      const hasStructuralCriteria =
        rem.from !== undefined || rem.to !== undefined || rem.kind !== undefined;
      if (rem.id === undefined && !hasStructuralCriteria) continue;
      if (rem.id !== undefined && rem.id === id) return true;
      if (hasStructuralCriteria) {
        const fromOk = rem.from === undefined || rem.from === edge.from;
        const toOk = rem.to === undefined || rem.to === edge.to;
        const kindOk = rem.kind === undefined || rem.kind === edge.kind;
        if (fromOk && toOk && kindOk) return true;
      }
    }
    return false;
  };

  const edgeMap = new Map<string, AttackGraphEdge>();
  const edgeIdByTriple = new Map<string, string>();
  for (const edge of baseline.edges) {
    if (removedNodeIds.has(edge.from) || removedNodeIds.has(edge.to)) continue;
    if (matchesRemoval(edge)) continue;
    const id = canonicalEdgeId(edge);
    const triple = `${edge.from}|${edge.kind}|${edge.to}`;
    edgeMap.set(id, {
      ...edge,
      id,
      ...(edge.attrs ? { attrs: { ...edge.attrs } } : {}),
      ...(edge.source ? { source: { ...edge.source } } : {}),
    });
    if (!edgeIdByTriple.has(triple)) {
      edgeIdByTriple.set(triple, id);
    }
  }

  if (patch.addEdges) {
    for (const edge of patch.addEdges) {
      if (!nodeMap.has(edge.from) || !nodeMap.has(edge.to)) continue;
      const incomingId = canonicalEdgeId(edge);
      const triple = `${edge.from}|${edge.kind}|${edge.to}`;
      // Replace an existing edge for the same (from, kind, to) relation to avoid duplicate
      // parallel edges while preserving the baseline edge ID for hardened/shortened matching.
      const existingTripleId = edgeIdByTriple.get(triple);
      const targetId =
        edgeMap.has(incomingId) || existingTripleId === undefined ? incomingId : existingTripleId;
      edgeMap.set(targetId, {
        ...edge,
        id: targetId,
        ...(edge.attrs ? { attrs: { ...edge.attrs } } : {}),
        ...(edge.source ? { source: { ...edge.source } } : {}),
      });
      edgeIdByTriple.set(triple, targetId);
    }
  }

  const nodes = [...nodeMap.values()].sort((a, b) => a.id.localeCompare(b.id));
  const edges = [...edgeMap.values()].sort((a, b) => {
    const aKey = `${a.from}|${a.kind}|${a.to}|${a.id ?? ''}`;
    const bKey = `${b.from}|${b.kind}|${b.to}|${b.id ?? ''}`;
    return aKey.localeCompare(bKey);
  });

  return { nodes, edges };
}

function computeUntrustedSccs(
  nodeIds: readonly string[],
  outgoing: ReadonlyMap<string, ResolvedEdge[]>,
  allowedSet: ReadonlySet<string>
): Map<string, number> {
  let nextIndex = 0;
  let nextScc = 0;
  const indices = new Map<string, number>();
  const lowlink = new Map<string, number>();
  const onStack = new Set<string>();
  const stack: string[] = [];
  const sccOf = new Map<string, number>();

  for (const startId of nodeIds) {
    if (indices.has(startId)) continue;
    const frames: Array<{ v: string; edgeIdx: number; neighbors: string[] }> = [];
    const visit = (v: string): void => {
      indices.set(v, nextIndex);
      lowlink.set(v, nextIndex);
      nextIndex += 1;
      stack.push(v);
      onStack.add(v);
      const neighbors = (outgoing.get(v) ?? []).map((e) => e.to).filter((to) => allowedSet.has(to));
      frames.push({ v, edgeIdx: 0, neighbors });
    };

    visit(startId);
    while (frames.length > 0) {
      const frame = frames[frames.length - 1];
      if (!frame) break;
      if (frame.edgeIdx < frame.neighbors.length) {
        const w = frame.neighbors[frame.edgeIdx];
        frame.edgeIdx += 1;
        if (w === undefined) continue;
        if (!indices.has(w)) {
          visit(w);
        } else if (onStack.has(w)) {
          const curLow = lowlink.get(frame.v) ?? 0;
          const wIdx = indices.get(w) ?? 0;
          if (wIdx < curLow) lowlink.set(frame.v, wIdx);
        }
      } else {
        frames.pop();
        if (lowlink.get(frame.v) === indices.get(frame.v)) {
          while (stack.length > 0) {
            const w = stack.pop();
            if (w === undefined) break;
            onStack.delete(w);
            sccOf.set(w, nextScc);
            if (w === frame.v) break;
          }
          nextScc += 1;
        }
        const parent = frames[frames.length - 1];
        if (parent) {
          const pLow = lowlink.get(parent.v) ?? 0;
          const vLow = lowlink.get(frame.v) ?? 0;
          if (vLow < pLow) lowlink.set(parent.v, vLow);
        }
      }
    }
  }

  return sccOf;
}

function reverseMinHops(
  targetIds: readonly string[],
  incoming: ReadonlyMap<string, ResolvedEdge[]>,
  maxDepth: number
): Map<string, number> {
  const dist = new Map<string, number>();
  const queue: string[] = [];
  for (const id of targetIds) {
    if (!dist.has(id)) {
      dist.set(id, 0);
      queue.push(id);
    }
  }
  let head = 0;
  while (head < queue.length) {
    const cur = queue[head];
    head += 1;
    if (cur === undefined) break;
    const d = dist.get(cur) ?? 0;
    if (d >= maxDepth) continue;
    for (const edge of incoming.get(cur) ?? []) {
      if (!dist.has(edge.from)) {
        dist.set(edge.from, d + 1);
        queue.push(edge.from);
      }
    }
  }
  return dist;
}

/**
 * Deterministically enumerate bounded K-shortest simple attack paths from untrusted entrypoints
 * to crown jewels using reverse-reachability pruning and multi-pair Yen's K-shortest loopless
 * path search with depth-bounded Dijkstra. Immune to barrier-0 clique starvation, 3-cycle
 * entrypoint drops, and stepping-stone crown-jewel truncation.
 */
export function enumerateAttackPaths(
  graph: AttackSecurityGraph,
  bounds: EnumerationBounds = {}
): AttackPathEnumerationResult {
  const maxDepth = Math.round(clamp(bounds.maxDepth ?? DEFAULT_MAX_DEPTH, 1, HARD_MAX_DEPTH));
  const maxPaths = Math.round(clamp(bounds.maxPaths ?? DEFAULT_MAX_PATHS, 1, HARD_MAX_PATHS));
  const maxPathsPerPair = Math.round(
    clamp(bounds.maxPathsPerPair ?? DEFAULT_MAX_PATHS_PER_PAIR, 1, HARD_MAX_PATHS_PER_PAIR)
  );
  const maxVisitedStates = Math.round(
    clamp(bounds.maxVisitedStates ?? DEFAULT_MAX_VISITED_STATES, 100, HARD_MAX_VISITED_STATES)
  );

  const { nodeMap, sortedNodes, outgoing, incoming } = buildGraphIndex(graph);
  const allUntrustedNodes = sortedNodes.filter(isUntrustedEntrypoint);
  const untrustedIds = allUntrustedNodes.map((n) => n.id);
  const untrustedSet = new Set(untrustedIds);
  const sccOf = computeUntrustedSccs(untrustedIds, outgoing, untrustedSet);

  // Avoid emitting duplicate suffix paths starting mid-chain at a route/service that is
  // already exposed by a strictly-upstream untrusted entrypoint at <= exposure barrier,
  // while keeping source SCCs (including 3-cycles) and directly unauthenticated exposed nodes.
  const entrypoints = allUntrustedNodes.filter((node) => {
    if (node.kind === 'entrypoint') return true;
    const myScc = sccOf.get(node.id);
    const inEdges = incoming.get(node.id) ?? [];
    const directlyUnauthExposed =
      node.attrs.internetExposed === true && node.attrs.authRequired !== true;
    const hasSuppressingUpstream = inEdges.some((e) => {
      if (e.from === node.id || !untrustedSet.has(e.from)) return false;
      const upstream = nodeMap.get(e.from);
      if (!upstream) return false;
      const upstreamScc = sccOf.get(e.from);
      if (upstream.kind !== 'entrypoint' && upstreamScc === myScc) return false;
      if (directlyUnauthExposed) {
        return upstream.attrs.authRequired !== true && e.barrierWeight === 0;
      }
      return true;
    });
    return !hasSuppressingUpstream;
  });

  const crownJewels = sortedNodes.filter(isCrownJewelNode);
  const crownJewelSet = new Set(crownJewels.map((n) => n.id));
  const entrypointSet = new Set(entrypoints.map((n) => n.id));

  const paths: AttackPath[] = [];
  const seenPathIds = new Set<string>();
  let truncated = false;
  let statesExpanded = 0;

  const recordPath = (nodeIds: string[], edgeIds: string[], steps: AttackPathStep[]): void => {
    const firstId = nodeIds[0];
    const lastId = nodeIds[nodeIds.length - 1];
    if (!firstId || !lastId) return;
    const pathId = sha256Hex(JSON.stringify({ nodes: nodeIds, edges: edgeIds }));
    if (seenPathIds.has(pathId)) return;
    seenPathIds.add(pathId);

    const pathNodes = nodeIds
      .map((id) => nodeMap.get(id))
      .filter((n): n is AttackGraphNode => n !== undefined);
    const totalBarrier = steps.reduce((acc, s) => acc + s.barrierWeight, 0);
    const pathRiskScore = scoreAttackPath(pathNodes, steps);
    const severity = severityForRiskScore(pathRiskScore);
    const asciiChain = renderAsciiChain(pathNodes);
    const primarySource = primarySourceOfPath(pathNodes, steps);

    paths.push({
      pathId,
      entrypointId: firstId,
      crownJewelId: lastId,
      nodeIds: [...nodeIds],
      edgeIds: [...edgeIds],
      steps: [...steps],
      hopCount: steps.length,
      totalBarrier,
      pathRiskScore,
      severity,
      asciiChain,
      ...(primarySource ? { primarySource } : {}),
    });
  };

  // Direct 0-hop exposure for standalone public/internet-exposed crown jewels with no distinct entrypoint edge
  for (const jewel of crownJewels) {
    if (jewel.attrs.internetExposed === true || jewel.attrs.publicAccess === true) {
      const hasEntrypointEdge = (incoming.get(jewel.id) ?? []).some(
        (e) => e.from !== jewel.id && entrypointSet.has(e.from)
      );
      if (!hasEntrypointEdge) {
        if (paths.length < maxPaths) {
          recordPath([jewel.id], [], []);
        } else {
          truncated = true;
        }
      }
    }
  }

  // Reverse-reachability pruning: only nodes within `maxDepth` hops of at least one crown jewel matter.
  const minHopsToAnyJewel = reverseMinHops(
    crownJewels.map((j) => j.id),
    incoming,
    maxDepth
  );

  // Global candidate min-heap for multi-pair Yen's K-shortest loopless paths
  const candidateHeap = new DeterministicMinHeap();
  const seenCandidateKeys = new Set<string>();
  const acceptedByPair = new Map<string, HeapItem[]>();

  const pushCandidate = (item: HeapItem): void => {
    if (seenCandidateKeys.has(item.canonicalKey)) return;
    seenCandidateKeys.add(item.canonicalKey);
    candidateHeap.push(item);
  };

  // Phase 1: Single-source multi-target depth-bounded Dijkstra per entrypoint.
  // Finds the optimal 1st shortest path P_1(entry, jewel) for every reachable crown jewel
  // (including chained crown jewels past stepping-stone jewels) without clique starvation.
  for (const entry of entrypoints) {
    if (!minHopsToAnyJewel.has(entry.id)) continue;
    if (statesExpanded >= maxVisitedStates) {
      truncated = true;
      break;
    }

    const localHeap = new DeterministicMinHeap();
    const minHopsExpanded = new Map<string, number>();
    const foundJewels = new Set<string>();

    localHeap.push({
      totalBarrier: 0,
      hopCount: 0,
      canonicalKey: entry.id,
      currentNodeId: entry.id,
      nodeIds: [entry.id],
      edgeIds: [],
      steps: [],
    });

    while (localHeap.size > 0) {
      if (statesExpanded >= maxVisitedStates) {
        truncated = true;
        break;
      }
      const state = localHeap.pop();
      if (!state) break;

      const prevMinHops = minHopsExpanded.get(state.currentNodeId);
      if (prevMinHops !== undefined && state.hopCount >= prevMinHops) continue;
      minHopsExpanded.set(state.currentNodeId, state.hopCount);
      statesExpanded += 1;

      if (
        state.hopCount > 0 &&
        crownJewelSet.has(state.currentNodeId) &&
        !foundJewels.has(state.currentNodeId)
      ) {
        foundJewels.add(state.currentNodeId);
        pushCandidate(state);
        // Continue expanding past stepping-stone crown jewels up to `maxDepth` to discover chained jewels.
      }

      if (state.hopCount >= maxDepth) continue;
      const edges = outgoing.get(state.currentNodeId);
      if (!edges || edges.length === 0) continue;

      for (const edge of edges) {
        const remMin = minHopsToAnyJewel.get(edge.to);
        if (remMin === undefined || state.hopCount + 1 + remMin > maxDepth) continue;
        if (state.nodeIds.includes(edge.to)) continue;
        const prevToHops = minHopsExpanded.get(edge.to);
        if (prevToHops !== undefined && state.hopCount + 1 >= prevToHops) continue;

        const nextStep: AttackPathStep = {
          from: edge.from,
          to: edge.to,
          edgeId: edge.id,
          edgeKind: edge.kind,
          barrier: edge.barrier,
          barrierWeight: edge.barrierWeight,
          ...(edge.source ? { source: edge.source } : {}),
        };
        localHeap.push({
          totalBarrier: state.totalBarrier + edge.barrierWeight,
          hopCount: state.hopCount + 1,
          canonicalKey: `${state.canonicalKey}>${edge.id}>${edge.to}`,
          currentNodeId: edge.to,
          nodeIds: [...state.nodeIds, edge.to],
          edgeIds: [...state.edgeIds, edge.id],
          steps: [...state.steps, nextStep],
        });
      }
    }
  }

  // Lazy per-target reverse hop distance cache for Yen's spur searches
  const minHopsByTarget = new Map<string, Map<string, number>>();
  const getMinHopsToTarget = (targetId: string): Map<string, number> => {
    let cached = minHopsByTarget.get(targetId);
    if (!cached) {
      cached = reverseMinHops([targetId], incoming, maxDepth);
      minHopsByTarget.set(targetId, cached);
    }
    return cached;
  };

  const findShortestSpur = (
    spurNode: string,
    targetId: string,
    remainingDepth: number,
    bannedNodes: ReadonlySet<string>,
    bannedEdges: ReadonlySet<string>
  ): HeapItem | null => {
    if (remainingDepth <= 0 || bannedNodes.has(spurNode)) return null;
    const minToTarget = getMinHopsToTarget(targetId);
    const minFromSpur = minToTarget.get(spurNode);
    if (minFromSpur === undefined || minFromSpur > remainingDepth) return null;

    const spurHeap = new DeterministicMinHeap();
    const minHopsExpanded = new Map<string, number>();
    spurHeap.push({
      totalBarrier: 0,
      hopCount: 0,
      canonicalKey: spurNode,
      currentNodeId: spurNode,
      nodeIds: [spurNode],
      edgeIds: [],
      steps: [],
    });

    while (spurHeap.size > 0) {
      if (statesExpanded >= maxVisitedStates) {
        truncated = true;
        return null;
      }
      const state = spurHeap.pop();
      if (!state) break;

      const prevMinHops = minHopsExpanded.get(state.currentNodeId);
      if (prevMinHops !== undefined && state.hopCount >= prevMinHops) continue;
      minHopsExpanded.set(state.currentNodeId, state.hopCount);
      statesExpanded += 1;

      if (state.hopCount > 0 && state.currentNodeId === targetId) {
        return state;
      }
      if (state.hopCount >= remainingDepth) continue;

      const edges = outgoing.get(state.currentNodeId);
      if (!edges || edges.length === 0) continue;

      for (const edge of edges) {
        if (bannedNodes.has(edge.to)) continue;
        if (state.hopCount === 0 && bannedEdges.has(edge.id)) continue;
        const remMin = minToTarget.get(edge.to);
        if (remMin === undefined || state.hopCount + 1 + remMin > remainingDepth) continue;
        if (state.nodeIds.includes(edge.to)) continue;
        const prevToHops = minHopsExpanded.get(edge.to);
        if (prevToHops !== undefined && state.hopCount + 1 >= prevToHops) continue;

        const nextStep: AttackPathStep = {
          from: edge.from,
          to: edge.to,
          edgeId: edge.id,
          edgeKind: edge.kind,
          barrier: edge.barrier,
          barrierWeight: edge.barrierWeight,
          ...(edge.source ? { source: edge.source } : {}),
        };
        spurHeap.push({
          totalBarrier: state.totalBarrier + edge.barrierWeight,
          hopCount: state.hopCount + 1,
          canonicalKey: `${state.canonicalKey}>${edge.id}>${edge.to}`,
          currentNodeId: edge.to,
          nodeIds: [...state.nodeIds, edge.to],
          edgeIds: [...state.edgeIds, edge.id],
          steps: [...state.steps, nextStep],
        });
      }
    }

    return null;
  };

  // Phase 2: Multi-pair Yen's K-shortest loopless path acceptance & spur generation
  while (candidateHeap.size > 0) {
    const cand = candidateHeap.pop();
    if (!cand) break;
    const startId = cand.nodeIds[0];
    const targetId = cand.currentNodeId;
    if (!startId) continue;

    const pairKey = `${startId}->${targetId}`;
    const accepted = acceptedByPair.get(pairKey) ?? [];
    if (accepted.length >= maxPathsPerPair) continue;

    if (paths.length >= maxPaths) {
      truncated = true;
      break;
    }

    accepted.push(cand);
    acceptedByPair.set(pairKey, accepted);
    recordPath(cand.nodeIds, cand.edgeIds, cand.steps);

    // Only generate spurs if this pair still needs additional K-shortest paths
    if (accepted.length >= maxPathsPerPair) continue;

    for (let i = 0; i < cand.nodeIds.length - 1; i += 1) {
      if (statesExpanded >= maxVisitedStates) {
        truncated = true;
        break;
      }
      const spurNode = cand.nodeIds[i];
      if (!spurNode) continue;

      const rootNodes = cand.nodeIds.slice(0, i + 1);
      const rootEdges = cand.edgeIds.slice(0, i);
      const rootSteps = cand.steps.slice(0, i);
      const bannedNodes = new Set<string>(rootNodes.slice(0, i));
      const bannedEdges = new Set<string>();

      for (const prev of accepted) {
        if (prev.nodeIds.length <= i + 1) continue;
        let samePrefix = true;
        for (let j = 0; j <= i; j += 1) {
          if (prev.nodeIds[j] !== rootNodes[j]) {
            samePrefix = false;
            break;
          }
          if (j < i && prev.edgeIds[j] !== rootEdges[j]) {
            samePrefix = false;
            break;
          }
        }
        if (samePrefix) {
          const prevEdge = prev.edgeIds[i];
          if (prevEdge !== undefined) bannedEdges.add(prevEdge);
        }
      }

      const spur = findShortestSpur(spurNode, targetId, maxDepth - i, bannedNodes, bannedEdges);
      if (!spur) continue;

      const combinedNodes = [...rootNodes.slice(0, -1), ...spur.nodeIds];
      const combinedEdges = [...rootEdges, ...spur.edgeIds];
      const combinedSteps = [...rootSteps, ...spur.steps];
      const combinedBarrier = combinedSteps.reduce((acc, s) => acc + s.barrierWeight, 0);
      let canonicalKey = combinedNodes[0] ?? spurNode;
      for (let k = 0; k < combinedEdges.length; k += 1) {
        canonicalKey += `>${combinedEdges[k] ?? ''}>${combinedNodes[k + 1] ?? ''}`;
      }

      pushCandidate({
        totalBarrier: combinedBarrier,
        hopCount: combinedSteps.length,
        canonicalKey,
        currentNodeId: targetId,
        nodeIds: combinedNodes,
        edgeIds: combinedEdges,
        steps: combinedSteps,
      });
    }
  }

  paths.sort((a, b) => {
    if (b.pathRiskScore !== a.pathRiskScore) return b.pathRiskScore - a.pathRiskScore;
    if (a.totalBarrier !== b.totalBarrier) return a.totalBarrier - b.totalBarrier;
    if (a.hopCount !== b.hopCount) return a.hopCount - b.hopCount;
    return a.pathId.localeCompare(b.pathId);
  });

  return {
    paths,
    truncated,
    statesExpanded,
    entrypointIds: entrypoints.map((n) => n.id),
    crownJewelIds: crownJewels.map((n) => n.id),
  };
}

/**
 * Helper: bounded BFS returning shortest path of node IDs from `startIds` to every reachable node.
 */
function shortestBfsPaths(
  startIds: readonly string[],
  outgoing: ReadonlyMap<string, ResolvedEdge[]>,
  maxDepth: number,
  edgeFilter?: (edge: ResolvedEdge) => boolean
): Map<string, string[]> {
  const reached = new Map<string, string[]>();
  const queue: Array<{ id: string; path: string[] }> = [];

  for (const id of startIds) {
    if (!reached.has(id)) {
      const initial = [id];
      reached.set(id, initial);
      queue.push({ id, path: initial });
    }
  }

  let head = 0;
  while (head < queue.length) {
    const current = queue[head];
    head += 1;
    if (!current) break;
    if (current.path.length - 1 >= maxDepth) continue;
    const edges = outgoing.get(current.id) ?? [];
    for (const edge of edges) {
      if (edgeFilter && !edgeFilter(edge)) continue;
      if (reached.has(edge.to)) continue;
      const nextPath = [...current.path, edge.to];
      reached.set(edge.to, nextPath);
      queue.push({ id: edge.to, path: nextPath });
    }
  }

  return reached;
}

function makeToxicFinding(
  ruleId: ToxicCombinationId,
  nodeIds: string[],
  asciiChain: string,
  nodeMap: ReadonlyMap<string, AttackGraphNode>,
  explicitSource?: SourceLocation,
  severityOverride?: AttackDeltaSeverity
): ToxicCombinationFinding {
  const def = TOXIC_COMBINATION_CATALOG[ruleId];
  const uniqueNodeIds = [...new Set(nodeIds)];
  const stableSorted = [...uniqueNodeIds].sort((a, b) => a.localeCompare(b));
  const findingId = sha256Hex(JSON.stringify([ruleId, ...stableSorted]));
  let source = explicitSource;
  if (!source) {
    for (const id of uniqueNodeIds) {
      const nodeSource = nodeMap.get(id)?.source;
      if (nodeSource) {
        source = nodeSource;
        break;
      }
    }
  }
  return {
    findingId,
    ruleId,
    severity: severityOverride ?? def.defaultSeverity,
    title: def.title,
    summary: def.summary,
    remediation: def.remediation,
    cwe: def.cwe,
    nodeIds: uniqueNodeIds,
    asciiChain,
    ...(source ? { source } : {}),
  };
}

/**
 * Deterministically detect all 7 classic multi-layer toxic combinations over a security graph.
 */
export function detectToxicCombinations(
  graph: AttackSecurityGraph,
  enumeration?: AttackPathEnumerationResult
): ToxicCombinationFinding[] {
  const { nodeMap, sortedNodes, outgoing, incoming, resolvedEdges } = buildGraphIndex(graph);
  const paths = enumeration ? enumeration.paths : enumerateAttackPaths(graph).paths;
  const findings = new Map<string, ToxicCombinationFinding>();

  const add = (finding: ToxicCombinationFinding): void => {
    const existing = findings.get(finding.findingId);
    if (!existing || SEVERITY_RANK[finding.severity] > SEVERITY_RANK[existing.severity]) {
      findings.set(finding.findingId, finding);
    }
  };

  // 1. public-unauth-to-crown-jewel
  // Internet-exposed + No Auth -> reaches Secret / Critical or High DataStore / Crown Jewel
  for (const path of paths) {
    const entry = nodeMap.get(path.entrypointId);
    const target = nodeMap.get(path.crownJewelId);
    if (!entry || !target) continue;
    const isInternet =
      entry.attrs.internetExposed === true ||
      (entry.kind === 'entrypoint' &&
        entry.attrs.internetExposed !== false &&
        entry.attrs.ciUntrustedTrigger !== true);
    const hasNoAuth = entry.attrs.authRequired !== true && path.totalBarrier === 0;
    const targetIsJewel =
      target.kind === 'crown_jewel' ||
      target.kind === 'secret' ||
      (target.kind !== 'bucket' && target.attrs.crownJewel === true) ||
      (target.kind === 'datastore' &&
        (target.attrs.sensitivity === 'high' || target.attrs.sensitivity === 'critical'));
    if (isInternet && hasNoAuth && targetIsJewel) {
      add(
        makeToxicFinding(
          'public-unauth-to-crown-jewel',
          [path.entrypointId, path.crownJewelId],
          path.asciiChain,
          nodeMap,
          path.primarySource
        )
      );
    }
  }

  // 2. exposed-kev-with-privileged-identity
  // Internet-exposed + Reachable High-EPSS/KEV package + Admin/Write IAM or ClusterAdmin role
  const internetStartIds = sortedNodes
    .filter(
      (n) =>
        n.attrs.internetExposed === true ||
        (n.kind === 'entrypoint' &&
          n.attrs.internetExposed !== false &&
          n.attrs.ciUntrustedTrigger !== true)
    )
    .map((n) => n.id);
  const internetReach = shortestBfsPaths(internetStartIds, outgoing, DEFAULT_MAX_DEPTH);

  const isKevOrHighEpss = (n: AttackGraphNode): boolean =>
    n.attrs.kev === true ||
    (typeof n.attrs.reachableCveEpss === 'number' && n.attrs.reachableCveEpss >= 0.7);
  const isPrivilegedIdentity = (n: AttackGraphNode): boolean =>
    n.attrs.clusterAdmin === true ||
    n.attrs.wildcardActions === true ||
    ((n.kind === 'role' || n.kind === 'identity') &&
      n.attrs.privilegeLevel !== undefined &&
      PRIVILEGED_LEVELS.has(n.attrs.privilegeLevel)) ||
    (n.attrs.privilegeLevel !== undefined && HIGH_PRIVILEGE_LEVELS.has(n.attrs.privilegeLevel));

  const workloadLocalEdgeFilter = (e: ResolvedEdge): boolean =>
    WORKLOAD_LOCAL_EDGE_KINDS.has(e.kind);

  for (const [workloadId, ingressPath] of internetReach.entries()) {
    const workload = nodeMap.get(workloadId);
    // Never anchor Rule 2 on an abstract entrypoint node (which fans out to unrelated services).
    if (!workload || workload.kind === 'entrypoint') continue;
    // Only traverse workload-local dependency/identity/role edges so unrelated sibling services
    // behind a shared ingress or gateway are never glued together.
    const localReach = shortestBfsPaths([workloadId], outgoing, 4, workloadLocalEdgeFilter);
    const kevNodes: AttackGraphNode[] = [];
    const privNodes: AttackGraphNode[] = [];
    for (const reachedId of localReach.keys()) {
      const candidate = nodeMap.get(reachedId);
      if (!candidate) continue;
      if (isKevOrHighEpss(candidate)) kevNodes.push(candidate);
      if (isPrivilegedIdentity(candidate)) privNodes.push(candidate);
    }
    if (kevNodes.length === 0 || privNodes.length === 0) continue;

    kevNodes.sort((a, b) => a.id.localeCompare(b.id));
    privNodes.sort((a, b) => a.id.localeCompare(b.id));

    const childLocalSets = (outgoing.get(workloadId) ?? [])
      .filter((e) => e.to !== workloadId && WORKLOAD_LOCAL_EDGE_KINDS.has(e.kind))
      .map((e) => {
        const targetNode = nodeMap.get(e.to);
        if (!targetNode || targetNode.kind === 'entrypoint') return null;
        return shortestBfsPaths([e.to], outgoing, 3, workloadLocalEdgeFilter);
      })
      .filter((m): m is Map<string, string[]> => m !== null);

    const chainNodes = ingressPath
      .map((id) => nodeMap.get(id))
      .filter((n): n is AttackGraphNode => n !== undefined);
    const baseChain = renderAsciiChain(chainNodes);

    for (const kevNode of kevNodes) {
      for (const privNode of privNodes) {
        // Avoid duplicating the same (kev, priv) pair across a parent workload when a more specific
        // child workload already owns both.
        const childOwnsPair = childLocalSets.some(
          (sub) => sub.has(kevNode.id) && sub.has(privNode.id)
        );
        if (childOwnsPair) continue;

        const kevBadge = formatNodeBadge(kevNode, false, false);
        const privBadge = formatNodeBadge(privNode, false, true);
        const asciiChain =
          kevNode.id === workload.id && privNode.id === workload.id
            ? baseChain
            : `${baseChain} -> ${kevBadge} + ${privBadge}`;

        add(
          makeToxicFinding(
            'exposed-kev-with-privileged-identity',
            [workload.id, kevNode.id, privNode.id],
            asciiChain,
            nodeMap,
            kevNode.source ?? privNode.source ?? workload.source
          )
        );
      }
    }
  }

  // 3. public-storage-sensitive-data
  // Public bucket/datastore + high/critical sensitivity data
  for (const node of sortedNodes) {
    if (node.kind !== 'bucket' && node.kind !== 'datastore') continue;
    const isSensitive = node.attrs.sensitivity === 'high' || node.attrs.sensitivity === 'critical';
    if (!isSensitive) continue;
    const hasUnauthPublicEdge = (incoming.get(node.id) ?? []).some((edge) => {
      const from = nodeMap.get(edge.from);
      return (
        edge.barrierWeight === 0 &&
        from !== undefined &&
        (from.attrs.internetExposed === true ||
          (from.kind === 'entrypoint' && from.attrs.internetExposed !== false))
      );
    });
    if (
      node.attrs.publicAccess === true ||
      node.attrs.internetExposed === true ||
      hasUnauthPublicEdge
    ) {
      const asciiChain = hasUnauthPublicEdge
        ? `Internet -> ${formatNodeBadge(node, false, true)}`
        : `${formatNodeBadge(node, true, true)} (public ${node.attrs.sensitivity} data)`;
      add(
        makeToxicFinding(
          'public-storage-sensitive-data',
          [node.id],
          asciiChain,
          nodeMap,
          node.source
        )
      );
    }
  }

  // 4. ci-untrusted-trigger-to-prod-secret
  // pull_request_target / untrusted CI trigger -> prod deploy role / secret
  const ciUntrustedNodes = sortedNodes.filter(
    (n) =>
      n.attrs.ciUntrustedTrigger === true ||
      (typeof n.attrs.trigger === 'string' && UNTRUSTED_CI_TRIGGERS.has(n.attrs.trigger))
  );
  for (const triggerNode of ciUntrustedNodes) {
    // Only start from root trigger entrypoints if an upstream trigger points into this workflow
    const hasUpstreamCiTrigger = (incoming.get(triggerNode.id) ?? []).some((e) => {
      const prev = nodeMap.get(e.from);
      return (
        prev !== undefined &&
        (prev.attrs.ciUntrustedTrigger === true ||
          (typeof prev.attrs.trigger === 'string' && UNTRUSTED_CI_TRIGGERS.has(prev.attrs.trigger)))
      );
    });
    if (hasUpstreamCiTrigger) continue;

    const reached = shortestBfsPaths([triggerNode.id], outgoing, 6);
    for (const [targetId, nodePath] of reached.entries()) {
      if (targetId === triggerNode.id) continue;
      const target = nodeMap.get(targetId);
      if (!target) continue;
      const isProdRole =
        (target.kind === 'role' || target.kind === 'identity') &&
        (target.attrs.environment === 'production' ||
          (target.attrs.privilegeLevel !== undefined &&
            PRIVILEGED_LEVELS.has(target.attrs.privilegeLevel)) ||
          /prod|deploy|release|admin/i.test(target.label));
      const isProdSecret =
        (target.kind === 'secret' || target.kind === 'crown_jewel') &&
        (target.attrs.sensitivity === 'high' ||
          target.attrs.sensitivity === 'critical' ||
          target.attrs.environment === 'production' ||
          /prod|deploy|signing|aws|token|key/i.test(target.label));
      if (isProdRole || isProdSecret) {
        const chainNodes = nodePath
          .map((id) => nodeMap.get(id))
          .filter((n): n is AttackGraphNode => n !== undefined);
        add(
          makeToxicFinding(
            'ci-untrusted-trigger-to-prod-secret',
            [triggerNode.id, target.id],
            renderAsciiChain(chainNodes),
            nodeMap,
            triggerNode.source ?? target.source
          )
        );
      }
    }
  }

  // 5. cross-tenant-wildcard-trust
  // Wildcard principal/origin + credentials/role assumption
  for (const edge of resolvedEdges) {
    const fromNode = nodeMap.get(edge.from);
    const toNode = nodeMap.get(edge.to);
    if (!fromNode || !toNode) continue;
    const isWildcardTrustEdge =
      (edge.kind === 'cross_account_trust' ||
        edge.kind === 'assumes_role' ||
        edge.kind === 'authenticates_as') &&
      (edge.attrs.wildcardPrincipal === true ||
        edge.attrs.principal === '*' ||
        fromNode.attrs.wildcardPrincipal === true ||
        toNode.attrs.wildcardPrincipal === true);
    if (isWildcardTrustEdge) {
      add(
        makeToxicFinding(
          'cross-tenant-wildcard-trust',
          [fromNode.id, toNode.id],
          renderAsciiChain([fromNode, toNode]),
          nodeMap,
          edge.source ?? toNode.source ?? fromNode.source
        )
      );
    }
  }
  for (const node of sortedNodes) {
    if (node.attrs.wildcardPrincipal !== true) continue;
    const isTrustTarget =
      node.kind === 'role' ||
      node.kind === 'identity' ||
      node.kind === 'secret' ||
      node.kind === 'crown_jewel';
    if (!isTrustTarget) continue;
    const alreadyCovered = [...findings.values()].some(
      (f) => f.ruleId === 'cross-tenant-wildcard-trust' && f.nodeIds.includes(node.id)
    );
    if (!alreadyCovered) {
      add(
        makeToxicFinding(
          'cross-tenant-wildcard-trust',
          [node.id],
          `Wildcard Principal (*) -> ${formatNodeBadge(node, false, true)}`,
          nodeMap,
          node.source
        )
      );
    }
  }

  // 6. lateral-container-escape-to-host-secrets
  // Privileged / hostNetwork container -> host credentials / cluster secrets
  const escapeContainers = sortedNodes.filter(
    (n) =>
      n.attrs.privileged === true ||
      n.attrs.hostNetwork === true ||
      n.attrs.hostPid === true ||
      n.attrs.dockerSocketMounted === true
  );
  for (const container of escapeContainers) {
    const reached = shortestBfsPaths([container.id], outgoing, 5);
    let emittedSecretEscape = false;
    for (const [targetId, nodePath] of reached.entries()) {
      if (targetId === container.id) continue;
      const target = nodeMap.get(targetId);
      if (!target) continue;
      if (target.kind === 'secret' || target.kind === 'crown_jewel') {
        const passesHostOrCluster = nodePath.some((id) => {
          const n = nodeMap.get(id);
          return n?.kind === 'host' || n?.kind === 'cluster';
        });
        const labelHintsHostOrCluster = /host|node|kube|cluster|docker|root/i.test(target.label);
        if (passesHostOrCluster || labelHintsHostOrCluster) {
          emittedSecretEscape = true;
          const chainNodes = nodePath
            .map((id) => nodeMap.get(id))
            .filter((n): n is AttackGraphNode => n !== undefined);
          add(
            makeToxicFinding(
              'lateral-container-escape-to-host-secrets',
              [container.id, target.id],
              renderAsciiChain(chainNodes),
              nodeMap,
              container.source ?? target.source
            )
          );
        }
      }
    }
    if (!emittedSecretEscape) {
      for (const [targetId, nodePath] of reached.entries()) {
        if (targetId === container.id) continue;
        const target = nodeMap.get(targetId);
        if (
          target &&
          (target.kind === 'host' || target.kind === 'cluster') &&
          (target.attrs.privilegeLevel === 'root' || target.attrs.clusterAdmin === true)
        ) {
          const chainNodes = nodePath
            .map((id) => nodeMap.get(id))
            .filter((n): n is AttackGraphNode => n !== undefined);
          add(
            makeToxicFinding(
              'lateral-container-escape-to-host-secrets',
              [container.id, target.id],
              renderAsciiChain(chainNodes),
              nodeMap,
              container.source ?? target.source
            )
          );
        }
      }
    }
  }

  // 7. cors-wildcard-with-credentials-on-auth-route
  // Wildcard CORS + credentials on authenticated route
  for (const node of sortedNodes) {
    if (node.attrs.corsWildcard !== true || node.attrs.corsAllowCredentials !== true) continue;
    const reachesAuthOrSensitive = (outgoing.get(node.id) ?? []).some((e) => {
      const dst = nodeMap.get(e.to);
      if (!dst) return false;
      return (
        e.kind === 'authenticates_as' ||
        e.kind === 'reads_secret' ||
        e.kind === 'reads_data' ||
        e.kind === 'writes_data' ||
        dst.attrs.authRequired === true ||
        dst.attrs.sensitivity === 'high' ||
        dst.attrs.sensitivity === 'critical'
      );
    });
    const isAuthRoute =
      node.attrs.authRequired === true ||
      node.attrs.usesCredentials === true ||
      reachesAuthOrSensitive;
    if (isAuthRoute) {
      add(
        makeToxicFinding(
          'cors-wildcard-with-credentials-on-auth-route',
          [node.id],
          `Untrusted Origin (*) -> ${formatNodeBadge(node, false, true)}`,
          nodeMap,
          node.source
        )
      );
    }
  }

  return [...findings.values()].sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sevDiff !== 0) return sevDiff;
    if (a.ruleId !== b.ruleId) return a.ruleId.localeCompare(b.ruleId);
    return a.findingId.localeCompare(b.findingId);
  });
}

function bestPathByPair(paths: readonly AttackPath[]): Map<string, AttackPath> {
  const best = new Map<string, AttackPath>();
  for (const path of paths) {
    const key = `${path.entrypointId}->${path.crownJewelId}`;
    const existing = best.get(key);
    if (
      !existing ||
      path.totalBarrier < existing.totalBarrier ||
      (path.totalBarrier === existing.totalBarrier && path.hopCount < existing.hopCount) ||
      (path.totalBarrier === existing.totalBarrier &&
        path.hopCount === existing.hopCount &&
        path.pathRiskScore > existing.pathRiskScore)
    ) {
      best.set(key, path);
    }
  }
  return best;
}

/**
 * Render a human-readable, pure-ASCII Markdown PR comment / `$GITHUB_STEP_SUMMARY` report
 * with verdict, blast-radius delta table, ASCII attack chains, toxic combinations, and
 * positive security credit.
 */
export function formatAttackDeltaMarkdown(
  report: Omit<AttackPathDeltaReport, 'markdownSummary'>,
  meta?: Pick<AttackDeltaOptions, 'repository' | 'pullRequest' | 'baseRef' | 'headRef'>
): string {
  const d = report.blastRadiusDelta;
  const verdictLabel: Record<AttackDeltaVerdict, string> = {
    block: 'BLOCK',
    warn: 'WARN',
    pass: 'PASS',
    improved: 'IMPROVED',
  };
  const signed = (n: number): string => (n > 0 ? `+${n}` : `${n}`);

  const lines: string[] = [
    '## Panoptes Pre-Merge Attack-Path Delta',
    '',
    `- **Verdict:** \`${verdictLabel[report.verdict]}\``,
  ];
  if (meta?.repository) lines.push(`- **Repository:** \`${meta.repository}\``);
  if (meta?.pullRequest) lines.push(`- **Pull Request:** ${meta.pullRequest}`);
  if (meta?.baseRef || meta?.headRef) {
    lines.push(`- **Diff:** \`${meta.baseRef ?? 'base'}...${meta.headRef ?? 'head'}\``);
  }

  lines.push(
    '',
    '| Metric | Baseline | Candidate | Delta |',
    '| ------ | -------- | --------- | ----- |',
    `| Reachable crown jewels | ${d.baselineReachableCrownJewels} | ${d.candidateReachableCrownJewels} | ${signed(d.netCrownJewelDelta)} |`,
    `| Max attack-path risk (0-100) | ${d.baselineMaxPathRisk} | ${d.candidateMaxPathRisk} | ${signed(d.candidateMaxPathRisk - d.baselineMaxPathRisk)} |`,
    `| Total attack-path risk | ${d.baselineTotalRiskScore} | ${d.candidateTotalRiskScore} | ${signed(d.netRiskDelta)} |`,
    `| New attack paths | - | ${d.newPathCount} | ${signed(d.newPathCount)} |`,
    `| Shortened / weakened paths | - | ${d.shortenedPathCount} | ${signed(d.shortenedPathCount)} |`,
    `| Elevated-risk paths | - | ${d.elevatedPathCount} | ${signed(d.elevatedPathCount)} |`,
    `| New toxic combinations | - | ${d.newToxicCombinationCount} | ${signed(d.newToxicCombinationCount)} |`,
    `| Removed / hardened paths | - | ${d.removedPathCount + d.hardenedPathCount} | ${d.removedPathCount + d.hardenedPathCount > 0 ? `-${d.removedPathCount + d.hardenedPathCount}` : '0'} |`
  );

  if (report.newPaths.length > 0) {
    lines.push('', '### Newly Introduced Attack Paths', '');
    for (const p of report.newPaths.slice(0, 15)) {
      const loc = p.primarySource ? ` (${p.primarySource.path}:${p.primarySource.line})` : '';
      lines.push(
        `- **[${p.severity.toUpperCase()} | risk ${p.pathRiskScore}/100 | hops ${p.hopCount} | barrier ${p.totalBarrier}]**${loc}`
      );
      lines.push(`  \`${p.asciiChain}\``);
    }
    if (report.newPaths.length > 15) {
      lines.push(`- _...and ${report.newPaths.length - 15} additional new attack path(s)._`);
    }
  }

  if (report.shortenedPaths.length > 0) {
    lines.push('', '### Shortened or Weakened Attack Paths', '');
    for (const s of report.shortenedPaths.slice(0, 10)) {
      lines.push(
        `- **[${s.candidatePath.severity.toUpperCase()} | risk ${s.baselineRiskScore} -> ${s.candidateRiskScore}]** ${s.reason}`
      );
      lines.push(`  \`${s.candidatePath.asciiChain}\``);
    }
  }

  if (report.elevatedPaths.length > 0) {
    lines.push('', '### Elevated-Risk Attack Paths', '');
    for (const e of report.elevatedPaths.slice(0, 10)) {
      lines.push(
        `- **[${e.candidatePath.severity.toUpperCase()} | risk ${e.baselineRiskScore} -> ${e.candidateRiskScore} (+${e.riskDelta})]** ${e.reason}`
      );
      lines.push(`  \`${e.candidatePath.asciiChain}\``);
    }
  }

  if (report.newToxicCombinations.length > 0) {
    lines.push(
      '',
      '### New Multi-Layer Toxic Combinations',
      '',
      '| Rule | Severity | Chain | Remediation |',
      '| ---- | -------- | ----- | ----------- |'
    );
    for (const tc of report.newToxicCombinations) {
      const chainEscaped = tc.asciiChain.replaceAll('|', '\\|');
      const remEscaped = tc.remediation.replaceAll('|', '\\|');
      lines.push(
        `| \`${tc.ruleId}\` | **${tc.severity.toUpperCase()}** | \`${chainEscaped}\` | ${remEscaped} |`
      );
    }
  }

  if (
    report.removedPaths.length > 0 ||
    report.hardenedPaths.length > 0 ||
    report.resolvedToxicCombinations.length > 0
  ) {
    lines.push('', '### Positive Security Credit (Removed or Hardened)', '');
    for (const r of report.removedPaths.slice(0, 10)) {
      lines.push(
        `- **Removed path (risk ${r.pathRiskScore}/100 eliminated):** \`${r.asciiChain}\``
      );
    }
    for (const h of report.hardenedPaths.slice(0, 10)) {
      lines.push(
        `- **Hardened path (risk ${h.baselineRiskScore} -> ${h.candidateRiskScore}):** ${h.reason} -- \`${h.candidatePath.asciiChain}\``
      );
    }
    for (const rt of report.resolvedToxicCombinations) {
      lines.push(`- **Resolved toxic combination (\`${rt.ruleId}\`):** \`${rt.asciiChain}\``);
    }
  }

  if (
    report.verdict === 'pass' &&
    report.newPaths.length === 0 &&
    report.shortenedPaths.length === 0 &&
    report.elevatedPaths.length === 0 &&
    report.newToxicCombinations.length === 0
  ) {
    lines.push(
      '',
      'No new attack paths, barrier regressions, risk elevations, or toxic combinations were introduced by this change.'
    );
  }

  if (report.baselineStats.truncated || report.candidateStats.truncated) {
    lines.push(
      '',
      '> Note: Path enumeration reached configured complexity bounds (`truncated = true`); review high-fanout nodes.'
    );
  }

  return `${lines.join('\n')}\n`;
}

/**
 * Diff `baselineGraph` against `candidateGraph`, computing newly introduced, shortened,
 * elevated, removed, and hardened attack paths, newly introduced / resolved toxic combinations,
 * exact blast-radius delta, PR gate verdict, and Markdown PR summary.
 */
export function computeAttackPathDelta(
  baselineGraph: AttackSecurityGraph,
  candidateGraph: AttackSecurityGraph,
  options: AttackDeltaOptions = {}
): AttackPathDeltaReport {
  const minElevationDelta = options.minElevationDelta ?? DEFAULT_MIN_ELEVATION_DELTA;
  const minHardeningDelta = options.minHardeningDelta ?? DEFAULT_MIN_HARDENING_DELTA;

  const baselineEnum = enumerateAttackPaths(baselineGraph, options);
  const candidateEnum = enumerateAttackPaths(candidateGraph, options);

  const baselineById = new Map<string, AttackPath>(baselineEnum.paths.map((p) => [p.pathId, p]));
  const candidateById = new Map<string, AttackPath>(candidateEnum.paths.map((p) => [p.pathId, p]));
  const baselineBestPair = bestPathByPair(baselineEnum.paths);
  const candidateBestPair = bestPathByPair(candidateEnum.paths);

  const newPaths: AttackPath[] = [];
  const shortenedPaths: ShortenedAttackPath[] = [];
  const elevatedPaths: ElevatedAttackPath[] = [];
  const removedPaths: AttackPath[] = [];
  const hardenedPaths: HardenedAttackPath[] = [];

  const shortenedPairKeys = new Set<string>();

  for (const cand of candidateEnum.paths) {
    const baseExact = baselineById.get(cand.pathId);
    const pairKey = `${cand.entrypointId}->${cand.crownJewelId}`;
    const basePairBest = baselineBestPair.get(pairKey);

    if (baseExact) {
      // Exact same structural path exists in baseline
      if (cand.totalBarrier < baseExact.totalBarrier) {
        shortenedPairKeys.add(pairKey);
        shortenedPaths.push({
          pathId: cand.pathId,
          baselinePathId: baseExact.pathId,
          entrypointId: cand.entrypointId,
          crownJewelId: cand.crownJewelId,
          baselineHops: baseExact.hopCount,
          candidateHops: cand.hopCount,
          baselineBarrier: baseExact.totalBarrier,
          candidateBarrier: cand.totalBarrier,
          baselineRiskScore: baseExact.pathRiskScore,
          candidateRiskScore: cand.pathRiskScore,
          riskDelta: cand.pathRiskScore - baseExact.pathRiskScore,
          reason: `Defensive barrier weakened from ${baseExact.totalBarrier} to ${cand.totalBarrier}`,
          candidatePath: cand,
        });
      } else if (cand.pathRiskScore - baseExact.pathRiskScore >= minElevationDelta) {
        const delta = cand.pathRiskScore - baseExact.pathRiskScore;
        elevatedPaths.push({
          pathId: cand.pathId,
          entrypointId: cand.entrypointId,
          crownJewelId: cand.crownJewelId,
          baselineRiskScore: baseExact.pathRiskScore,
          candidateRiskScore: cand.pathRiskScore,
          riskDelta: delta,
          reason: `Path risk score increased by +${delta} (${baseExact.pathRiskScore} -> ${cand.pathRiskScore})`,
          candidatePath: cand,
        });
      } else if (
        cand.totalBarrier > baseExact.totalBarrier ||
        baseExact.pathRiskScore - cand.pathRiskScore >= minHardeningDelta
      ) {
        const delta = cand.pathRiskScore - baseExact.pathRiskScore;
        const reason =
          cand.totalBarrier > baseExact.totalBarrier
            ? `Defensive barrier strengthened from ${baseExact.totalBarrier} to ${cand.totalBarrier}`
            : `Path risk score reduced by ${delta} (${baseExact.pathRiskScore} -> ${cand.pathRiskScore})`;
        hardenedPaths.push({
          pathId: cand.pathId,
          entrypointId: cand.entrypointId,
          crownJewelId: cand.crownJewelId,
          baselineBarrier: baseExact.totalBarrier,
          candidateBarrier: cand.totalBarrier,
          baselineRiskScore: baseExact.pathRiskScore,
          candidateRiskScore: cand.pathRiskScore,
          riskDelta: delta,
          reason,
          candidatePath: cand,
        });
      }
      continue;
    }

    // Structural path did not exist in baseline
    if (basePairBest) {
      const fewerHops = cand.hopCount < basePairBest.hopCount;
      const weakerBarrier = cand.totalBarrier < basePairBest.totalBarrier;
      if (fewerHops || weakerBarrier) {
        shortenedPairKeys.add(pairKey);
        const reasons: string[] = [];
        if (fewerHops) {
          reasons.push(`hop count reduced from ${basePairBest.hopCount} to ${cand.hopCount}`);
        }
        if (weakerBarrier) {
          reasons.push(
            `defensive barrier weakened from ${basePairBest.totalBarrier} to ${cand.totalBarrier}`
          );
        }
        shortenedPaths.push({
          pathId: cand.pathId,
          baselinePathId: basePairBest.pathId,
          entrypointId: cand.entrypointId,
          crownJewelId: cand.crownJewelId,
          baselineHops: basePairBest.hopCount,
          candidateHops: cand.hopCount,
          baselineBarrier: basePairBest.totalBarrier,
          candidateBarrier: cand.totalBarrier,
          baselineRiskScore: basePairBest.pathRiskScore,
          candidateRiskScore: cand.pathRiskScore,
          riskDelta: cand.pathRiskScore - basePairBest.pathRiskScore,
          reason: reasons.join(' and '),
          candidatePath: cand,
        });
        continue;
      }
    }

    newPaths.push(cand);
  }

  // Never emit false `removedPaths` when candidate enumeration was truncated: missing paths
  // may merely have fallen beyond the search bound rather than being genuinely eliminated.
  if (!candidateEnum.truncated) {
    for (const base of baselineEnum.paths) {
      if (candidateById.has(base.pathId)) continue;
      const pairKey = `${base.entrypointId}->${base.crownJewelId}`;
      // Do not award removal credit if the pair was replaced by a shorter or weaker shortcut
      if (shortenedPairKeys.has(pairKey)) continue;
      const candPairBest = candidateBestPair.get(pairKey);
      if (
        candPairBest &&
        (candPairBest.hopCount < base.hopCount || candPairBest.totalBarrier < base.totalBarrier)
      ) {
        continue;
      }
      removedPaths.push(base);
    }
  }

  // Toxic combinations diff
  const baselineToxics = detectToxicCombinations(baselineGraph, baselineEnum);
  const candidateToxics = detectToxicCombinations(candidateGraph, candidateEnum);
  const baseToxicIds = new Set(baselineToxics.map((t) => t.findingId));
  const candToxicIds = new Set(candidateToxics.map((t) => t.findingId));

  const newToxicCombinations = candidateToxics.filter((t) => !baseToxicIds.has(t.findingId));
  const resolvedToxicCombinations = baselineToxics.filter((t) => {
    if (candToxicIds.has(t.findingId)) return false;
    // Rule 1 depends on enumerated paths; suppress false resolution when candidate search truncated.
    if (candidateEnum.truncated && t.ruleId === 'public-unauth-to-crown-jewel') return false;
    return true;
  });
  const existingToxicCombinationsCount = candidateToxics.length - newToxicCombinations.length;

  // Blast-radius metrics
  const baselineJewels = new Set(baselineEnum.paths.map((p) => p.crownJewelId));
  const candidateJewels = new Set(candidateEnum.paths.map((p) => p.crownJewelId));
  const newlyReachableCrownJewels = [...candidateJewels]
    .filter((id) => !baselineJewels.has(id))
    .sort((a, b) => a.localeCompare(b));
  const newlyProtectedCrownJewels = candidateEnum.truncated
    ? []
    : [...baselineJewels]
        .filter((id) => !candidateJewels.has(id))
        .sort((a, b) => a.localeCompare(b));

  const baselineMaxPathRisk = baselineEnum.paths.reduce((m, p) => Math.max(m, p.pathRiskScore), 0);
  const candidateMaxPathRisk = candidateEnum.paths.reduce(
    (m, p) => Math.max(m, p.pathRiskScore),
    0
  );
  const baselineTotalRiskScore = baselineEnum.paths.reduce((acc, p) => acc + p.pathRiskScore, 0);
  const candidateTotalRiskScore = candidateEnum.paths.reduce((acc, p) => acc + p.pathRiskScore, 0);
  const netRiskDelta = candidateTotalRiskScore - baselineTotalRiskScore;

  const blastRadiusDelta: BlastRadiusDelta = {
    baselineReachableCrownJewels: baselineJewels.size,
    candidateReachableCrownJewels: candidateJewels.size,
    newlyReachableCrownJewels,
    newlyProtectedCrownJewels,
    newlyReachableCrownJewelCount: newlyReachableCrownJewels.length,
    netCrownJewelDelta: candidateJewels.size - baselineJewels.size,
    baselineMaxPathRisk,
    candidateMaxPathRisk,
    baselineTotalRiskScore,
    candidateTotalRiskScore,
    netRiskDelta,
    newPathCount: newPaths.length,
    shortenedPathCount: shortenedPaths.length,
    elevatedPathCount: elevatedPaths.length,
    removedPathCount: removedPaths.length,
    hardenedPathCount: hardenedPaths.length,
    newToxicCombinationCount: newToxicCombinations.length,
    resolvedToxicCombinationCount: resolvedToxicCombinations.length,
  };

  // Verdict logic (monotonic: a net-new or weakened critical/high shortened path never
  // downgrades below a longer/equal critical/high new path)
  const hasBlockingNewPath =
    newlyReachableCrownJewels.length > 0 ||
    newPaths.some((p) => p.severity === 'critical' || p.severity === 'high');
  const hasBlockingToxic = newToxicCombinations.some(
    (t) => t.severity === 'critical' || t.severity === 'high'
  );
  const hasBlockingShortened = shortenedPaths.some(
    (s) =>
      (s.candidateBarrier === 0 || s.candidateBarrier < s.baselineBarrier) &&
      (s.candidatePath.severity === 'critical' || s.candidatePath.severity === 'high')
  );

  let verdict: AttackDeltaVerdict;
  if (hasBlockingNewPath || hasBlockingToxic || hasBlockingShortened) {
    verdict = 'block';
  } else if (
    newPaths.length > 0 ||
    shortenedPaths.length > 0 ||
    elevatedPaths.length > 0 ||
    newToxicCombinations.length > 0
  ) {
    verdict = 'warn';
  } else if (
    !candidateEnum.truncated &&
    (removedPaths.length > 0 || hardenedPaths.length > 0 || resolvedToxicCombinations.length > 0)
  ) {
    verdict = 'improved';
  } else {
    verdict = 'pass';
  }

  const coreReport: Omit<AttackPathDeltaReport, 'markdownSummary'> = {
    schemaVersion: '1.0.0',
    verdict,
    blastRadiusDelta,
    newPaths,
    shortenedPaths,
    elevatedPaths,
    removedPaths,
    hardenedPaths,
    newToxicCombinations,
    resolvedToxicCombinations,
    existingToxicCombinationsCount,
    baselineStats: {
      nodeCount: baselineGraph.nodes.length,
      edgeCount: baselineGraph.edges.length,
      pathCount: baselineEnum.paths.length,
      truncated: baselineEnum.truncated,
      statesExpanded: baselineEnum.statesExpanded,
    },
    candidateStats: {
      nodeCount: candidateGraph.nodes.length,
      edgeCount: candidateGraph.edges.length,
      pathCount: candidateEnum.paths.length,
      truncated: candidateEnum.truncated,
      statesExpanded: candidateEnum.statesExpanded,
    },
  };

  return {
    ...coreReport,
    markdownSummary: formatAttackDeltaMarkdown(coreReport, options),
  };
}

/**
 * Convenience pipeline: extract a `GraphPatch` from an IaC/code diff or explicit patch,
 * apply it non-destructively to `baselineGraph`, and compute the full Attack-Path Delta report.
 */
export function computeAttackPathDeltaFromDiff(
  baselineGraph: AttackSecurityGraph,
  diffOrPatch: DiffOrPatchInput,
  options: AttackDeltaOptions = {}
): {
  extracted: ExtractedGraphPatch;
  candidateGraph: AttackSecurityGraph;
  report: AttackPathDeltaReport;
} {
  const extracted = extractGraphPatchFromDiff(diffOrPatch);
  const candidateGraph = applyGraphPatch(baselineGraph, extracted.patch);
  const report = computeAttackPathDelta(baselineGraph, candidateGraph, options);
  return { extracted, candidateGraph, report };
}

/**
 * Emit a SARIF 2.1.0 document from an `AttackPathDeltaReport`, natively compatible with
 * GitHub Code Scanning and Panoptes's `inspectDocument` SARIF intake parser.
 */
export function attackDeltaToSarif(
  report: AttackPathDeltaReport,
  options: SarifAttackDeltaOptions = {}
): AttackDeltaSarifDocument {
  const toolName = options.toolName ?? 'Panoptes Attack-Path Delta';
  const toolVersion = options.toolVersion ?? '1.0.0';
  const rootDir = options.rootDir ?? '';

  interface RawSarifItem {
    ruleId: string;
    ruleTitle: string;
    ruleDescription: string;
    remediation: string;
    category: 'new-path' | 'shortened-path' | 'elevated-path' | 'toxic-combination';
    severity: AttackDeltaSeverity;
    message: string;
    uri: string;
    startLine: number;
    fingerprintSeed: string;
    asciiChain: string;
    pathId?: string;
    toxicRuleId?: ToxicCombinationId;
    riskScore?: number;
    riskDelta?: number;
    hopCount?: number;
    totalBarrier?: number;
    steps?: readonly AttackPathStep[];
  }

  const items: RawSarifItem[] = [];

  for (const p of report.newPaths) {
    items.push({
      ruleId: 'panoptes-attack-delta:new-attack-path',
      ruleTitle: 'New attack path to crown jewel introduced by pull request',
      ruleDescription:
        'A code or infrastructure change connected previously isolated graph nodes, creating a new reachable attack path from an untrusted entrypoint to a crown jewel.',
      remediation:
        'Break the newly introduced edge or add authentication, least-privilege IAM scoping, and network segmentation before merging.',
      category: 'new-path',
      severity: p.severity,
      message: `New attack path (risk ${p.pathRiskScore}/100, hops ${p.hopCount}, barrier ${p.totalBarrier}): ${p.asciiChain}`,
      uri: normalizePosixUri(p.primarySource?.path, rootDir),
      startLine: Math.max(1, p.primarySource?.line ?? 1),
      fingerprintSeed: `new-path:${p.pathId}`,
      asciiChain: p.asciiChain,
      pathId: p.pathId,
      riskScore: p.pathRiskScore,
      hopCount: p.hopCount,
      totalBarrier: p.totalBarrier,
      steps: p.steps,
    });
  }

  for (const s of report.shortenedPaths) {
    items.push({
      ruleId: 'panoptes-attack-delta:shortened-attack-path',
      ruleTitle: 'Existing attack path shortened or defensive barrier weakened',
      ruleDescription:
        'A change reduced the hop count or weakened authentication/MFA barriers along an existing reachable attack path.',
      remediation:
        'Restore removed authentication/MFA middleware or eliminate the newly added shortcut trust edge.',
      category: 'shortened-path',
      severity: s.candidatePath.severity,
      message: `Shortened attack path (${s.reason}; risk ${s.baselineRiskScore} -> ${s.candidateRiskScore}): ${s.candidatePath.asciiChain}`,
      uri: normalizePosixUri(s.candidatePath.primarySource?.path, rootDir),
      startLine: Math.max(1, s.candidatePath.primarySource?.line ?? 1),
      fingerprintSeed: `shortened-path:${s.pathId}:${s.candidateBarrier}:${s.candidateHops}`,
      asciiChain: s.candidatePath.asciiChain,
      pathId: s.pathId,
      riskScore: s.candidateRiskScore,
      riskDelta: s.riskDelta,
      hopCount: s.candidateHops,
      totalBarrier: s.candidateBarrier,
      steps: s.candidatePath.steps,
    });
  }

  for (const e of report.elevatedPaths) {
    items.push({
      ruleId: 'panoptes-attack-delta:elevated-attack-path',
      ruleTitle: 'Existing attack path risk score elevated',
      ruleDescription:
        'A change increased the exploitability or impact along an existing reachable attack path (for example, introducing a high-EPSS CVE or elevating role privileges).',
      remediation:
        'Patch vulnerable dependencies or reduce privileges on nodes participating in this reachable chain.',
      category: 'elevated-path',
      severity: e.candidatePath.severity,
      message: `Elevated attack path (${e.reason}): ${e.candidatePath.asciiChain}`,
      uri: normalizePosixUri(e.candidatePath.primarySource?.path, rootDir),
      startLine: Math.max(1, e.candidatePath.primarySource?.line ?? 1),
      fingerprintSeed: `elevated-path:${e.pathId}:${e.candidateRiskScore}`,
      asciiChain: e.candidatePath.asciiChain,
      pathId: e.pathId,
      riskScore: e.candidateRiskScore,
      riskDelta: e.riskDelta,
      hopCount: e.candidatePath.hopCount,
      totalBarrier: e.candidatePath.totalBarrier,
      steps: e.candidatePath.steps,
    });
  }

  for (const tc of report.newToxicCombinations) {
    items.push({
      ruleId: `panoptes-attack-delta:toxic:${tc.ruleId}`,
      ruleTitle: tc.title,
      ruleDescription: tc.summary,
      remediation: tc.remediation,
      category: 'toxic-combination',
      severity: tc.severity,
      message: `Toxic combination (${tc.ruleId}, ${tc.cwe}): ${tc.title} -- ${tc.asciiChain}. Remediation: ${tc.remediation}`,
      uri: normalizePosixUri(tc.source?.path, rootDir),
      startLine: Math.max(1, tc.source?.line ?? 1),
      fingerprintSeed: `toxic:${tc.findingId}`,
      asciiChain: tc.asciiChain,
      toxicRuleId: tc.ruleId,
    });
  }

  const rulesById = new Map<string, RawSarifItem>();
  for (const item of items) {
    const existing = rulesById.get(item.ruleId);
    if (!existing || SEVERITY_RANK[item.severity] > SEVERITY_RANK[existing.severity]) {
      rulesById.set(item.ruleId, item);
    }
  }

  const ruleIds = [...rulesById.keys()].sort((a, b) => a.localeCompare(b));
  const ruleIndexById = new Map(ruleIds.map((id, idx) => [id, idx]));

  const rules = ruleIds.map((id) => {
    const sample = rulesById.get(id)!;
    return {
      id,
      name: id,
      shortDescription: { text: sample.ruleTitle },
      fullDescription: { text: sample.ruleDescription },
      help: { text: sample.remediation },
      defaultConfiguration: { level: SARIF_LEVEL[sample.severity] },
      properties: {
        'security-severity': SARIF_SECURITY_SCORE[sample.severity],
        tags: ['security', 'panoptes', 'attack-delta', sample.category],
      },
    };
  });

  const results = items.map((item) => {
    const ruleIndex = ruleIndexById.get(item.ruleId) ?? 0;
    const fingerprint = sha256Hex(item.fingerprintSeed);
    const codeFlows =
      item.steps && item.steps.length > 0
        ? [
            {
              threadFlows: [
                {
                  locations: item.steps.map((step, idx) => ({
                    location: {
                      message: {
                        text: `Hop ${idx + 1}: ${step.from} --[${step.edgeKind}, barrier=${step.barrier}]--> ${step.to}`,
                      },
                      physicalLocation: {
                        artifactLocation: {
                          uri: normalizePosixUri(step.source?.path ?? item.uri, rootDir),
                        },
                        region: {
                          startLine: Math.max(1, step.source?.line ?? item.startLine),
                        },
                      },
                    },
                  })),
                },
              ],
            },
          ]
        : undefined;

    return {
      ruleId: item.ruleId,
      ruleIndex,
      level: SARIF_LEVEL[item.severity],
      message: { text: item.message },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: item.uri },
            region: { startLine: item.startLine },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: fingerprint,
      },
      ...(codeFlows ? { codeFlows } : {}),
      properties: {
        engine: 'attack-delta' as const,
        category: item.category,
        severity: item.severity,
        'security-severity': SARIF_SECURITY_SCORE[item.severity],
        asciiChain: item.asciiChain,
        ...(item.pathId !== undefined ? { pathId: item.pathId } : {}),
        ...(item.toxicRuleId !== undefined ? { toxicRuleId: item.toxicRuleId } : {}),
        ...(item.riskScore !== undefined ? { riskScore: item.riskScore } : {}),
        ...(item.riskDelta !== undefined ? { riskDelta: item.riskDelta } : {}),
        ...(item.hopCount !== undefined ? { hopCount: item.hopCount } : {}),
        ...(item.totalBarrier !== undefined ? { totalBarrier: item.totalBarrier } : {}),
      },
    };
  });

  return {
    $schema: SARIF_SCHEMA_URI,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: toolName,
            version: toolVersion,
            informationUri: SARIF_INFO_URI,
            rules,
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              verdict: report.verdict,
              newPathCount: report.blastRadiusDelta.newPathCount,
              shortenedPathCount: report.blastRadiusDelta.shortenedPathCount,
              elevatedPathCount: report.blastRadiusDelta.elevatedPathCount,
              removedPathCount: report.blastRadiusDelta.removedPathCount,
              hardenedPathCount: report.blastRadiusDelta.hardenedPathCount,
              newToxicCombinationCount: report.blastRadiusDelta.newToxicCombinationCount,
              newlyReachableCrownJewelCount: report.blastRadiusDelta.newlyReachableCrownJewelCount,
              netRiskDelta: report.blastRadiusDelta.netRiskDelta,
            },
          },
        ],
        results,
      },
    ],
  };
}

/**
 * Bridge Panoptes's stored repository graph (`GraphNodeInput[]`, `GraphEdgeInput[]` from
 * `apps/scanner/src/graph/extract.ts`) directly into an `AttackSecurityGraph` so existing
 * branch snapshots can be diffed pre-merge via `computeAttackPathDelta`.
 */
export function fromPanoptesGraph(
  nodes: readonly GraphNodeInput[],
  edges: readonly GraphEdgeInput[]
): AttackSecurityGraph {
  const rawNodeById = new Map<string, GraphNodeInput>();
  for (const node of nodes) {
    rawNodeById.set(node.natural, node);
  }

  const compromisedPackages = new Set<string>();
  for (const edge of edges) {
    if (edge.kind === 'may_replace') {
      compromisedPackages.add(edge.to);
    }
  }

  const mapKind = (node: GraphNodeInput): AttackNodeKind => {
    switch (node.kind) {
      case 'entry':
      case 'domain':
        return 'entrypoint';
      case 'table':
      case 'view':
        return 'datastore';
      case 'db_function':
      case 'edge_function':
        return (node.target?.value ?? 0) >= 8 ? 'crown_jewel' : 'route';
      case 'bucket':
        return 'bucket';
      case 'secret':
        return 'secret';
      case 'deploy':
        return 'crown_jewel';
      case 'package':
        return 'package';
      case 'role':
        return (node.target?.value ?? 0) >= 8 || node.natural === 'role:service_role'
          ? 'crown_jewel'
          : 'role';
      case 'workflow':
      case 'app':
      default:
        return (node.target?.value ?? 0) >= 8 ? 'crown_jewel' : 'service';
    }
  };

  const mapSensitivity = (value?: number): SensitivityLevel | undefined => {
    if (value === undefined) return undefined;
    if (value >= 9) return 'critical';
    if (value >= 7) return 'high';
    if (value >= 4) return 'medium';
    return 'low';
  };

  const mappedNodes: AttackGraphNode[] = [];
  for (const node of nodes) {
    if (node.kind === 'finding') continue;
    const kind = mapKind(node);
    const sensitivity = mapSensitivity(node.target?.value);
    const isTargetCrownJewel =
      (node.target?.value ?? 0) >= 8 ||
      node.kind === 'deploy' ||
      node.natural === 'role:service_role';
    const isAnonEntry = node.natural === 'entry:anonymous' || node.natural === 'entry:share_link';
    const isSignedInEntry = node.natural === 'entry:signed_in';
    const isPrEntry = node.natural === 'entry:pull_request';
    const isNonInternetEntry =
      node.natural === 'entry:compromised_dependency' || node.natural === 'entry:repository_reader';
    const triggers = Array.isArray(node.attrs.triggers)
      ? node.attrs.triggers.filter((t): t is string => typeof t === 'string')
      : [];
    const untrustedTrigger = triggers.find((t) => UNTRUSTED_CI_TRIGGERS.has(t));
    const hasUntrustedTrigger = untrustedTrigger !== undefined;
    const bucketIsPublic =
      node.kind === 'bucket' && typeof node.attrs.public === 'boolean'
        ? node.attrs.public
        : undefined;

    mappedNodes.push({
      id: node.natural,
      kind,
      label: node.label,
      attrs: {
        ...(isAnonEntry || node.kind === 'domain'
          ? { internetExposed: true, authRequired: false }
          : {}),
        ...(isSignedInEntry ? { internetExposed: true, authRequired: true } : {}),
        ...(isNonInternetEntry ? { internetExposed: false } : {}),
        ...(isPrEntry || hasUntrustedTrigger
          ? {
              internetExposed: true,
              authRequired: false,
              ciUntrustedTrigger: true,
              ...(untrustedTrigger
                ? { trigger: untrustedTrigger }
                : triggers[0]
                  ? { trigger: triggers[0] }
                  : {}),
            }
          : {}),
        ...(node.attrs.verify_jwt === false
          ? { internetExposed: true, authRequired: false }
          : node.attrs.verify_jwt === true
            ? { authRequired: true }
            : {}),
        ...(node.natural === 'role:authenticated' ? { authRequired: true } : {}),
        ...(bucketIsPublic !== undefined
          ? {
              publicAccess: bucketIsPublic,
              internetExposed: bucketIsPublic,
              ...(bucketIsPublic ? { authRequired: false } : {}),
            }
          : {}),
        ...(sensitivity ? { sensitivity } : {}),
        ...(isTargetCrownJewel ? { crownJewel: true } : {}),
        ...(node.natural === 'role:service_role'
          ? { privilegeLevel: 'admin' as const, sensitivity: sensitivity ?? 'critical' }
          : {}),
        ...(node.kind === 'package' && compromisedPackages.has(node.natural)
          ? { kev: true, reachableCveEpss: 0.9 }
          : {}),
      },
    });
  }

  const mapEdgeKind = (kind: GraphEdgeInput['kind']): AttackEdgeKind | null => {
    switch (kind) {
      case 'acts_as':
        return 'authenticates_as';
      case 'may_call':
      case 'can_visit':
      case 'can_trigger':
        return 'exposes';
      case 'may_execute':
      case 'may_replace':
        return 'can_exec';
      case 'may_read':
        return 'reads_data';
      case 'may_write':
        return 'writes_data';
      case 'calls':
        return 'routes_to';
      case 'holds':
      case 'can_read_value':
        return 'reads_secret';
      case 'deploys':
        return 'assumes_role';
      case 'used_by':
        return 'depends_on';
      default:
        return null;
    }
  };

  const mappedEdges: AttackGraphEdge[] = [];
  for (const edge of edges) {
    const kind = mapEdgeKind(edge.kind);
    if (!kind) continue;

    // Reverse `used_by` (`package -> app`) into `depends_on` (`app -> package`) so outgoing
    // workload BFS from an app reaches its shipped dependencies.
    const mappedFrom = edge.kind === 'used_by' ? edge.to : edge.from;
    const mappedTo = edge.kind === 'used_by' ? edge.from : edge.to;

    const effectiveStrength =
      typeof edge.mark === 'string' && edge.mark.length > 0
        ? Math.min(edge.strength, 0.2)
        : edge.strength;

    const rawToNode = rawNodeById.get(edge.to);
    const isAuthenticatedStep =
      edge.from === 'entry:signed_in' ||
      edge.attrs.verify_jwt === true ||
      (rawToNode?.kind === 'edge_function' && rawToNode.attrs.verify_jwt === true);

    const barrier: BarrierTier =
      isAuthenticatedStep || effectiveStrength < 0.4
        ? 'authenticated'
        : effectiveStrength >= 0.7
          ? 'unauthenticated'
          : 'missing_mfa';

    const source: SourceLocation | undefined =
      typeof edge.evidence.path === 'string' && edge.evidence.path.length > 0
        ? {
            path: edge.evidence.path,
            line: Math.max(1, edge.evidence.line ?? 1),
          }
        : undefined;
    mappedEdges.push({
      id: `${mappedFrom}|${kind}|${mappedTo}`,
      from: mappedFrom,
      to: mappedTo,
      kind,
      barrier,
      ...(source ? { source } : {}),
    });
  }

  return { nodes: mappedNodes, edges: mappedEdges };
}
