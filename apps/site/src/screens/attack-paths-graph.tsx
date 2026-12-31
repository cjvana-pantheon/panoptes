// Interactive SVG visual graph for Attack paths (/attack-paths):
// Supports zoom/pan (buttons, drag, Ctrl/Cmd+wheel, keyboard +/-/0), severity & choke-point
// filters, keyboard/click node inspection with inline detail panel & deep links, and strictly
// sanitized client-side SVG and JSON exports with zero external requests.
import {
  ArrowDown,
  ArrowLeft,
  ArrowRight,
  ArrowSquareOut,
  ArrowUp,
  DownloadSimple,
  Graph,
  Minus,
  Plus,
  X,
} from '@phosphor-icons/react';
import {
  type KeyboardEvent as ReactKeyboardEvent,
  type PointerEvent as ReactPointerEvent,
  type ReactNode,
  type WheelEvent as ReactWheelEvent,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { Button, Link, Mark } from '../ui.js';
import {
  type PathStep,
  StatusPill,
  downloadTextFile,
  edgeVerb,
  nodeKindLabel,
} from './parity-ui.js';

export type AttackGraphFilter = 'all' | 'critical' | 'high' | 'choke_points';

export interface AttackGraphFindingRef {
  id: string;
  rule_id: string;
  title: string;
  severity: string;
  status: string;
}

export interface AttackGraphChainRef {
  id: string;
  title: string;
  severity: string;
  status: string;
  score: number;
  live_state: string;
  repo: string;
  branch: string;
}

export interface AttackGraphNode {
  id: string;
  graphNodeId: string | null;
  naturalKey: string;
  label: string;
  kind: string;
  role: 'entry' | 'hop' | 'target';
  severity: string;
  inDegree: number;
  outDegree: number;
  chainCount: number;
  isChokePoint: boolean;
  targetValue: number | null;
  repo: string;
  branch: string;
  linkedChains: AttackGraphChainRef[];
  linkedFindings: AttackGraphFindingRef[];
  linkedControls: string[];
}

export interface AttackGraphEdge {
  id: string;
  from: string;
  to: string;
  verb: string;
  severity: string;
  liveState: string;
  chainId: string | null;
}

export interface AttackGraphData {
  nodes: AttackGraphNode[];
  edges: AttackGraphEdge[];
}

export interface ChainGraphSummaryInput {
  id: string;
  kind: string;
  rule: string;
  title: { text: string };
  severity: string;
  score: number;
  status: string;
  repo: string;
  branch: string;
  entry: { id: string; label: { text: string } };
  target: { id: string; label: { text: string } };
  live_state: string;
}

export interface ChainGraphDetailInput extends ChainGraphSummaryInput {
  findings: readonly {
    id: string;
    rule_id: string;
    title: { text: string };
    severity: string;
    status: string;
  }[];
}

export interface NeighborGraphInput {
  node: {
    id: string;
    kind: string;
    natural_key: { text: string };
    label: { text: string };
    repo: string;
    branch: string;
    target: { value: number } | null;
    edges_in: number;
    edges_out: number;
  };
  edges: readonly {
    id: string;
    kind: string;
    direction: 'in' | 'out';
    node: { id: string; kind: string; label: { text: string } };
  }[];
  chains: readonly ChainGraphSummaryInput[];
}

export interface PositionedGraphNode {
  node: AttackGraphNode;
  col: number;
  row: number;
  x: number;
  y: number;
  width: number;
  height: number;
}

export interface PositionedGraphEdge {
  edge: AttackGraphEdge;
  path: string;
  labelX: number;
  labelY: number;
}

export interface AttackGraphLayout {
  nodes: PositionedGraphNode[];
  edges: PositionedGraphEdge[];
  width: number;
  height: number;
}

const SEVERITY_RANK: Record<string, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const NODE_W = 196;
const NODE_H = 74;
const COL_GAP = 96;
const ROW_GAP = 24;
const PAD_X = 28;
const PAD_Y = 28;
const ZOOM_MIN = 0.5;
const ZOOM_MAX = 2.0;
const ZOOM_STEP = 0.25;
const PAN_STEP = 60;

function pickHigherSeverity(current: string, candidate: string): string {
  return (SEVERITY_RANK[candidate] ?? 0) > (SEVERITY_RANK[current] ?? 0) ? candidate : current;
}

/** Derives concise defensive control labels from linked finding rule IDs and chain rules. */
export function deriveControlHints(
  findings: readonly AttackGraphFindingRef[],
  rules: readonly string[]
): string[] {
  const hints = new Set<string>();
  const combined = [...findings.map((f) => f.rule_id), ...rules].join(' ').toLowerCase();
  if (/jwt|auth|oauth|oidc|session|token/.test(combined)) hints.add('Auth & JWT verification');
  if (/rls|sql|table|db|postgres|ledger|billing/.test(combined)) hints.add('Database access & RLS');
  if (/secret|key|gitleaks|kingfisher|credential/.test(combined)) hints.add('Secrets hygiene');
  if (/workflow|action|ci|deploy|supply/.test(combined)) hints.add('CI/CD least privilege');
  if (/pqc|tls|rsa|crypto|cert/.test(combined)) hints.add('Cryptography & TLS');
  if (/cspm|kspm|bucket|s3|cloud|k8s|iam/.test(combined)) hints.add('Cloud & K8s posture');
  if (hints.size === 0 && rules.length > 0) {
    for (const rule of rules.slice(0, 2)) {
      if (rule.trim()) hints.add(`Rule: ${rule.trim()}`);
    }
  }
  return Array.from(hints);
}

/** Builds a deduplicated multi-chain attack graph with choke-point detection and finding links. */
export function buildChainVisualGraph(
  chains: readonly ChainGraphSummaryInput[],
  activeDetail: ChainGraphDetailInput | null,
  activeSteps: readonly PathStep[],
  stepNodeIds?: ReadonlyMap<string, string>
): AttackGraphData {
  const nodeMap = new Map<string, AttackGraphNode>();
  const ruleHintsByNode = new Map<string, Set<string>>();
  const edgeMap = new Map<string, AttackGraphEdge>();

  const ensureNode = (input: {
    id: string;
    graphNodeId: string | null;
    naturalKey: string;
    label: string;
    kind: string;
    role: 'entry' | 'hop' | 'target';
    severity: string;
    repo: string;
    branch: string;
    chainRef: AttackGraphChainRef;
    rule: string;
  }): AttackGraphNode => {
    const existing = nodeMap.get(input.id);
    if (existing) {
      existing.severity = pickHigherSeverity(existing.severity, input.severity);
      if (existing.role !== 'target' && input.role === 'target') existing.role = 'target';
      else if (existing.role === 'entry' && input.role === 'hop') existing.role = 'hop';
      if (!existing.linkedChains.some((c) => c.id === input.chainRef.id)) {
        existing.linkedChains.push(input.chainRef);
        existing.chainCount = existing.linkedChains.length;
      }
      const ruleSet = ruleHintsByNode.get(input.id) ?? new Set<string>();
      ruleSet.add(input.rule);
      ruleHintsByNode.set(input.id, ruleSet);
      return existing;
    }

    const created: AttackGraphNode = {
      id: input.id,
      graphNodeId: input.graphNodeId,
      naturalKey: input.naturalKey,
      label: input.label,
      kind: input.kind,
      role: input.role,
      severity: input.severity,
      inDegree: 0,
      outDegree: 0,
      chainCount: 1,
      isChokePoint: false,
      targetValue: input.role === 'target' ? Math.round(input.chainRef.score * 10) / 10 : null,
      repo: input.repo,
      branch: input.branch,
      linkedChains: [input.chainRef],
      linkedFindings: [],
      linkedControls: [],
    };
    nodeMap.set(input.id, created);
    ruleHintsByNode.set(input.id, new Set([input.rule]));
    return created;
  };

  const ensureEdge = (
    from: string,
    to: string,
    verb: string,
    severity: string,
    liveState: string,
    chainId: string
  ): void => {
    if (from === to) return;
    const key = `${from}=>${to}:${verb}`;
    const existing = edgeMap.get(key);
    if (existing) {
      existing.severity = pickHigherSeverity(existing.severity, severity);
      if (liveState === 'confirmed') existing.liveState = 'confirmed';
      return;
    }
    edgeMap.set(key, {
      id: key,
      from,
      to,
      verb: verb || 'reaches',
      severity,
      liveState,
      chainId,
    });
  };

  const detailFindings: AttackGraphFindingRef[] = (activeDetail?.findings ?? []).map((f) => ({
    id: f.id,
    rule_id: f.rule_id,
    title: f.title.text,
    severity: f.severity,
    status: f.status,
  }));

  for (const chain of chains) {
    const chainRef: AttackGraphChainRef = {
      id: chain.id,
      title: chain.title.text,
      severity: chain.severity,
      status: chain.status,
      score: chain.score,
      live_state: chain.live_state,
      repo: chain.repo,
      branch: chain.branch,
    };

    const isActive =
      activeDetail !== null && activeDetail.id === chain.id && activeSteps.length >= 2;
    if (isActive) {
      let prevId: string | null = null;
      const participatingNodeIds: string[] = [];

      activeSteps.forEach((step, idx) => {
        const isFirst = idx === 0;
        const isLast = idx === activeSteps.length - 1;
        const role: 'entry' | 'hop' | 'target' =
          step.role ?? (isFirst ? 'entry' : isLast ? 'target' : 'hop');
        const qualifiedLookup = `${step.kind}:${step.label.text}`.toLowerCase();
        const graphNodeId = isFirst
          ? chain.entry.id
          : role === 'target'
            ? chain.target.id
            : (stepNodeIds?.get(qualifiedLookup) ??
              stepNodeIds?.get(step.label.text.toLowerCase()) ??
              null);
        const id = graphNodeId ?? `hop:${chain.repo}:${step.kind}:${step.label.text.toLowerCase()}`;
        const naturalKey = `${chain.repo}|${step.kind}:${step.label.text}`;

        ensureNode({
          id,
          graphNodeId,
          naturalKey,
          label: step.label.text,
          kind: step.kind,
          role,
          severity: chain.severity,
          repo: chain.repo,
          branch: chain.branch,
          chainRef,
          rule: chain.rule,
        });
        participatingNodeIds.push(id);

        if (prevId !== null) {
          ensureEdge(
            prevId,
            id,
            edgeVerb(step.via) || edgeVerb(chain.kind) || 'reaches',
            chain.severity,
            chain.live_state,
            chain.id
          );
        }
        prevId = id;
      });

      for (const nodeId of participatingNodeIds) {
        const node = nodeMap.get(nodeId);
        if (!node) continue;
        for (const finding of detailFindings) {
          if (!node.linkedFindings.some((f) => f.id === finding.id)) {
            node.linkedFindings.push(finding);
          }
        }
      }
    } else {
      const entryNode = ensureNode({
        id: chain.entry.id,
        graphNodeId: chain.entry.id,
        naturalKey: `${chain.repo}|entry:${chain.entry.label.text}`,
        label: chain.entry.label.text,
        kind: 'entry',
        role: 'entry',
        severity: chain.severity,
        repo: chain.repo,
        branch: chain.branch,
        chainRef,
        rule: chain.rule,
      });
      const targetNode = ensureNode({
        id: chain.target.id,
        graphNodeId: chain.target.id,
        naturalKey: `${chain.repo}|target:${chain.target.label.text}`,
        label: chain.target.label.text,
        kind: 'target',
        role: 'target',
        severity: chain.severity,
        repo: chain.repo,
        branch: chain.branch,
        chainRef,
        rule: chain.rule,
      });
      ensureEdge(
        entryNode.id,
        targetNode.id,
        edgeVerb(chain.kind) || 'reaches',
        chain.severity,
        chain.live_state,
        chain.id
      );
    }
  }

  const edges = Array.from(edgeMap.values());
  const nodes = Array.from(nodeMap.values());

  for (const edge of edges) {
    const src = nodeMap.get(edge.from);
    const dst = nodeMap.get(edge.to);
    if (src) src.outDegree += 1;
    if (dst) dst.inDegree += 1;
  }

  for (const node of nodes) {
    node.isChokePoint =
      node.chainCount >= 2 ||
      (node.inDegree >= 1 && node.outDegree >= 1) ||
      node.inDegree >= 2 ||
      node.outDegree >= 2;
    const rules = Array.from(ruleHintsByNode.get(node.id) ?? []);
    node.linkedControls = deriveControlHints(node.linkedFindings, rules);
  }

  return { nodes, edges };
}

/** Builds an interactive ego-graph centered on a Graph Explorer node and its neighbors. */
export function buildNeighborhoodVisualGraph(neighborhood: NeighborGraphInput): AttackGraphData {
  const centerChains: AttackGraphChainRef[] = neighborhood.chains.map((c) => ({
    id: c.id,
    title: c.title.text,
    severity: c.severity,
    status: c.status,
    score: c.score,
    live_state: c.live_state,
    repo: c.repo,
    branch: c.branch,
  }));
  const topSeverity = centerChains.reduce(
    (best, c) => pickHigherSeverity(best, c.severity),
    neighborhood.node.target ? 'high' : 'medium'
  );

  const nodeMap = new Map<string, AttackGraphNode>();
  const center: AttackGraphNode = {
    id: neighborhood.node.id,
    graphNodeId: neighborhood.node.id,
    naturalKey: neighborhood.node.natural_key.text,
    label: neighborhood.node.label.text,
    kind: neighborhood.node.kind,
    role: neighborhood.node.target
      ? 'target'
      : neighborhood.node.kind === 'entry'
        ? 'entry'
        : 'hop',
    severity: topSeverity,
    inDegree: neighborhood.node.edges_in,
    outDegree: neighborhood.node.edges_out,
    chainCount: centerChains.length,
    isChokePoint:
      centerChains.length >= 2 ||
      (neighborhood.node.edges_in >= 1 && neighborhood.node.edges_out >= 1) ||
      neighborhood.node.edges_in >= 2 ||
      neighborhood.node.edges_out >= 2,
    targetValue: neighborhood.node.target?.value ?? null,
    repo: neighborhood.node.repo,
    branch: neighborhood.node.branch,
    linkedChains: centerChains,
    linkedFindings: [],
    linkedControls: deriveControlHints(
      [],
      neighborhood.chains.map((c) => c.rule)
    ),
  };
  nodeMap.set(center.id, center);

  const edges: AttackGraphEdge[] = [];
  for (const edge of neighborhood.edges.slice(0, 24)) {
    const neighborId = edge.node.id;
    if (!nodeMap.has(neighborId)) {
      nodeMap.set(neighborId, {
        id: neighborId,
        graphNodeId: neighborId,
        naturalKey: `${neighborhood.node.repo}|${edge.node.kind}:${edge.node.label.text}`,
        label: edge.node.label.text,
        kind: edge.node.kind,
        role: edge.direction === 'in' ? 'entry' : 'target',
        severity: topSeverity,
        inDegree: edge.direction === 'out' ? 1 : 0,
        outDegree: edge.direction === 'in' ? 1 : 0,
        chainCount: centerChains.length > 0 ? 1 : 0,
        isChokePoint: false,
        targetValue: null,
        repo: neighborhood.node.repo,
        branch: neighborhood.node.branch,
        linkedChains: [],
        linkedFindings: [],
        linkedControls: [],
      });
    }
    const from = edge.direction === 'in' ? neighborId : center.id;
    const to = edge.direction === 'in' ? center.id : neighborId;
    edges.push({
      id: `${edge.id}:${edge.direction}`,
      from,
      to,
      verb: edgeVerb(edge.kind) || 'reaches',
      severity: topSeverity,
      liveState: 'not_checked',
      chainId: centerChains[0]?.id ?? null,
    });
  }

  return { nodes: Array.from(nodeMap.values()), edges };
}

/** Filters graph nodes by severity or choke-point status and retains valid visible edges. */
export function filterAttackGraph(
  graph: AttackGraphData,
  filter: AttackGraphFilter
): AttackGraphData {
  if (filter === 'all') return graph;
  const nodes = graph.nodes.filter((node) => {
    if (filter === 'critical') return node.severity === 'critical';
    if (filter === 'high') return node.severity === 'high';
    if (filter === 'choke_points') return node.isChokePoint;
    return true;
  });
  const allowed = new Set(nodes.map((n) => n.id));
  const edges = graph.edges.filter((e) => allowed.has(e.from) && allowed.has(e.to));
  return { nodes, edges };
}

/** Computes a deterministic left-to-right layered DAG layout for the visual attack graph. */
export function layoutAttackGraph(graph: AttackGraphData): AttackGraphLayout {
  if (graph.nodes.length === 0) {
    return { nodes: [], edges: [], width: 760, height: 240 };
  }

  const colById = new Map<string, number>();
  for (const node of graph.nodes) {
    colById.set(node.id, node.role === 'entry' ? 0 : node.role === 'target' ? 2 : 1);
  }

  // Relax intermediate columns along directed edges while guarding against cycles.
  const maxIterations = Math.min(graph.nodes.length, 8);
  for (let iter = 0; iter < maxIterations; iter += 1) {
    let changed = false;
    for (const edge of graph.edges) {
      const fromCol = colById.get(edge.from);
      const toCol = colById.get(edge.to);
      if (fromCol === undefined || toCol === undefined) continue;
      if (toCol <= fromCol && fromCol < 5) {
        colById.set(edge.to, fromCol + 1);
        changed = true;
      }
    }
    if (!changed) break;
  }

  // Normalize column indices to contiguous 0..maxCol while pushing target nodes to rightmost col.
  const usedCols = Array.from(new Set(colById.values())).sort((a, b) => a - b);
  const colIndexMap = new Map(usedCols.map((c, idx) => [c, idx] as const));
  let maxCol = Math.max(0, usedCols.length - 1);
  for (const node of graph.nodes) {
    const normalized = colIndexMap.get(colById.get(node.id) ?? 0) ?? 0;
    colById.set(node.id, normalized);
  }
  if (maxCol > 0) {
    for (const node of graph.nodes) {
      if (node.role === 'target') colById.set(node.id, maxCol);
    }
  }

  const columns = new Map<number, AttackGraphNode[]>();
  for (const node of graph.nodes) {
    const col = colById.get(node.id) ?? 0;
    const bucket = columns.get(col) ?? [];
    bucket.push(node);
    columns.set(col, bucket);
  }

  // Sort nodes inside each column stably by severity descending, then label ascending.
  let maxRows = 1;
  for (const bucket of columns.values()) {
    bucket.sort(
      (a, b) =>
        (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0) ||
        a.label.localeCompare(b.label)
    );
    if (bucket.length > maxRows) maxRows = bucket.length;
  }

  const totalHeight = Math.max(
    240,
    PAD_Y * 2 + maxRows * NODE_H + Math.max(0, maxRows - 1) * ROW_GAP
  );
  maxCol = Math.max(0, ...Array.from(columns.keys()));
  const totalWidth = Math.max(760, PAD_X * 2 + (maxCol + 1) * NODE_W + maxCol * COL_GAP);

  const positionedNodes: PositionedGraphNode[] = [];
  const posById = new Map<string, PositionedGraphNode>();

  for (const [col, bucket] of Array.from(columns.entries()).sort((a, b) => a[0] - b[0])) {
    const colHeight = bucket.length * NODE_H + Math.max(0, bucket.length - 1) * ROW_GAP;
    const startY = Math.max(PAD_Y, Math.round((totalHeight - colHeight) / 2));
    bucket.forEach((node, row) => {
      const positioned: PositionedGraphNode = {
        node,
        col,
        row,
        x: PAD_X + col * (NODE_W + COL_GAP),
        y: startY + row * (NODE_H + ROW_GAP),
        width: NODE_W,
        height: NODE_H,
      };
      positionedNodes.push(positioned);
      posById.set(node.id, positioned);
    });
  }

  const positionedEdges: PositionedGraphEdge[] = [];
  for (const edge of graph.edges) {
    const from = posById.get(edge.from);
    const to = posById.get(edge.to);
    if (!from || !to) continue;
    const forward = to.x >= from.x;
    const startX = forward ? from.x + from.width : from.x;
    const startY = from.y + from.height / 2;
    const endX = forward ? to.x : to.x + to.width;
    const endY = to.y + to.height / 2;
    const curve = Math.max(36, Math.abs(endX - startX) * 0.45);
    const c1x = forward ? startX + curve : startX - curve;
    const c2x = forward ? endX - curve : endX + curve;
    const path = `M ${startX} ${startY} C ${c1x} ${startY}, ${c2x} ${endY}, ${endX} ${endY}`;
    positionedEdges.push({
      edge,
      path,
      labelX: Math.round((startX + endX) / 2),
      labelY: Math.round((startY + endY) / 2 - 8),
    });
  }

  return { nodes: positionedNodes, edges: positionedEdges, width: totalWidth, height: totalHeight };
}

/** Escapes XML special characters and strips ASCII control chars for sanitized SVG exports. */
export function escapeXml(raw: string): string {
  let out = '';
  for (let i = 0; i < raw.length; i += 1) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) continue;
    const ch = raw[i];
    if (ch === '&') out += '&amp;';
    else if (ch === '<') out += '&lt;';
    else if (ch === '>') out += '&gt;';
    else if (ch === '"') out += '&quot;';
    else if (ch === "'") out += '&#39;';
    else out += ch;
  }
  return out;
}

function truncateLabel(text: string, maxLen: number): string {
  const clean = text.replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  return clean.slice(0, Math.max(1, maxLen - 3)) + '...';
}

function exportAccentColor(node: AttackGraphNode): string {
  if (node.role === 'target' || node.severity === 'critical') return '#ff4d5e';
  if (node.isChokePoint || node.role === 'hop') return '#ff6b35';
  if (node.role === 'entry' || node.severity === 'high') return '#ffd166';
  return '#8b8a85';
}

/** Builds a strictly sanitized, self-contained standalone SVG document with zero external URLs. */
export function buildSanitizedAttackGraphSvg(
  graph: AttackGraphData,
  options: { title?: string; filter?: AttackGraphFilter; generatedAt?: string } = {}
): string {
  const layout = layoutAttackGraph(graph);
  const title = options.title ?? 'Panoptes Attack Path Graph';
  const filterLabel = options.filter ?? 'all';
  const generatedAt = options.generatedAt ?? new Date().toISOString();
  const headerH = 44;
  const svgW = layout.width;
  const svgH = layout.height + headerH;

  const edgeMarkup = layout.edges
    .map(({ edge, path, labelX, labelY }) => {
      const stroke =
        edge.severity === 'critical' ? '#ff4d5e' : edge.severity === 'high' ? '#ffd166' : '#8b8a85';
      const verb = escapeXml(truncateLabel(edge.verb, 20));
      return [
        `<path d="${path}" fill="none" stroke="${stroke}" stroke-width="1.75" marker-end="url(#apg-export-arrow)"/>`,
        `<text x="${labelX}" y="${labelY}" text-anchor="middle" font-family="ui-monospace, Menlo, Consolas, monospace" font-size="10" fill="#a7a6a1">${verb}</text>`,
      ].join('');
    })
    .join('\n    ');

  const nodeMarkup = layout.nodes
    .map(({ node, x, y, width, height }) => {
      const accent = exportAccentColor(node);
      const kindTag = escapeXml(
        `${nodeKindLabel(node.kind).toUpperCase()}${node.isChokePoint ? ' | CHOKE' : ''}`
      );
      const labelText = escapeXml(truncateLabel(node.label, 24));
      const metaText = escapeXml(
        `${node.severity.toUpperCase()} | ${node.inDegree} in / ${node.outDegree} out`
      );
      return [
        `<g transform="translate(${x} ${y})">`,
        `<rect width="${width}" height="${height}" rx="8" fill="#111113" stroke="#3d3d43" stroke-width="1.25"/>`,
        `<rect x="0" y="0" width="4" height="${height}" rx="2" fill="${accent}"/>`,
        `<text x="14" y="21" font-family="ui-monospace, Menlo, Consolas, monospace" font-size="10" fill="#a7a6a1">${kindTag}</text>`,
        `<text x="14" y="42" font-family="system-ui, -apple-system, sans-serif" font-size="13" font-weight="600" fill="#f5f4f0">${labelText}</text>`,
        `<text x="14" y="60" font-family="ui-monospace, Menlo, Consolas, monospace" font-size="10" fill="#a7a6a1">${metaText}</text>`,
        `</g>`,
      ].join('');
    })
    .join('\n    ');

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${svgW} ${svgH}" width="${svgW}" height="${svgH}" role="img" aria-label="${escapeXml(title)}">`,
    `  <title>${escapeXml(title)}</title>`,
    `  <desc>${escapeXml(`Panoptes sanitized attack graph export (${graph.nodes.length} nodes, ${graph.edges.length} edges, filter: ${filterLabel})`)}</desc>`,
    '  <defs>',
    '    <marker id="apg-export-arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">',
    '      <path d="M 0 1 L 10 5 L 0 9 z" fill="#a7a6a1"/>',
    '    </marker>',
    '  </defs>',
    `  <rect width="${svgW}" height="${svgH}" fill="#0a0a0b"/>`,
    `  <text x="${PAD_X}" y="27" font-family="system-ui, -apple-system, sans-serif" font-size="14" font-weight="600" fill="#f5f4f0">${escapeXml(title)}</text>`,
    `  <text x="${svgW - PAD_X}" y="27" text-anchor="end" font-family="ui-monospace, Menlo, Consolas, monospace" font-size="11" fill="#a7a6a1">${escapeXml(`Filter: ${filterLabel} | ${graph.nodes.length} nodes | ${graph.edges.length} edges | ${generatedAt.slice(0, 16).replace('T', ' ')} UTC`)}</text>`,
    `  <line x1="${PAD_X}" y1="${headerH}" x2="${svgW - PAD_X}" y2="${headerH}" stroke="#2a2a2e" stroke-width="1"/>`,
    `  <g transform="translate(0 ${headerH})">`,
    `    ${edgeMarkup}`,
    `    ${nodeMarkup}`,
    '  </g>',
    '</svg>',
  ].join('\n');
}

/** Builds a clean, strictly sanitized JSON snapshot of the active attack graph. */
export function buildAttackGraphExportJson(
  graph: AttackGraphData,
  options: { filter: AttackGraphFilter; mode: 'chains' | 'graph'; generatedAt?: string }
): string {
  return JSON.stringify(
    {
      schema: 'panoptes-attack-graph-v1',
      generatedBy: 'Panoptes',
      generatedAt: options.generatedAt ?? new Date().toISOString(),
      mode: options.mode,
      filter: options.filter,
      summary: {
        nodes: graph.nodes.length,
        edges: graph.edges.length,
        choke_points: graph.nodes.filter((n) => n.isChokePoint).length,
      },
      nodes: graph.nodes.map((n) => ({
        id: n.id,
        natural_key: n.naturalKey,
        label: n.label,
        kind: n.kind,
        role: n.role,
        severity: n.severity,
        edges_in: n.inDegree,
        edges_out: n.outDegree,
        chain_count: n.chainCount,
        choke_point: n.isChokePoint,
        repo: n.repo,
        branch: n.branch,
        linked_controls: n.linkedControls,
        linked_finding_ids: n.linkedFindings.map((f) => f.id),
      })),
      edges: graph.edges.map((e) => ({
        id: e.id,
        from: e.from,
        to: e.to,
        verb: e.verb,
        severity: e.severity,
        live_state: e.liveState,
      })),
    },
    null,
    2
  );
}

const FILTER_OPTIONS: readonly { id: AttackGraphFilter; label: string }[] = [
  { id: 'all', label: 'All' },
  { id: 'critical', label: 'Critical' },
  { id: 'high', label: 'High' },
  { id: 'choke_points', label: 'Choke points' },
];

export function AttackPathsVisualGraph({
  graph,
  loaded = true,
  mode,
  onSelectChain,
  onInspectInGraph,
}: {
  graph: AttackGraphData;
  /** False while the read behind the graph is loading or after it failed: no data, not no nodes. */
  loaded?: boolean;
  mode: 'chains' | 'graph';
  onSelectChain?: (chainId: string) => void;
  onInspectInGraph?: (nodeId: string, nodeLabel: string) => void;
}): ReactNode {
  const [filter, setFilter] = useState<AttackGraphFilter>('all');
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState('');
  const [dragging, setDragging] = useState(false);

  const dragStart = useRef<{ x: number; y: number; panX: number; panY: number } | null>(null);
  const detailRef = useRef<HTMLDivElement>(null);

  const filtered = useMemo(() => filterAttackGraph(graph, filter), [graph, filter]);
  const layout = useMemo(() => layoutAttackGraph(filtered), [filtered]);

  const selectedNode = useMemo(
    () => filtered.nodes.find((n) => n.id === selectedNodeId) ?? null,
    [filtered.nodes, selectedNodeId]
  );

  useEffect(() => {
    if (selectedNodeId && !filtered.nodes.some((n) => n.id === selectedNodeId)) {
      setSelectedNodeId(null);
    }
  }, [filtered.nodes, selectedNodeId]);

  const clampZoom = (next: number) =>
    Math.round(Math.min(ZOOM_MAX, Math.max(ZOOM_MIN, next)) * 100) / 100;

  function zoomIn(): void {
    setZoom((z) => clampZoom(z + ZOOM_STEP));
  }

  function zoomOut(): void {
    setZoom((z) => clampZoom(z - ZOOM_STEP));
  }

  function resetView(): void {
    setZoom(1);
    setPan({ x: 0, y: 0 });
    setStatusMessage('Reset attack graph zoom and pan to 100%.');
  }

  function panBy(dx: number, dy: number): void {
    setPan((prev) => ({ x: prev.x + dx, y: prev.y + dy }));
  }

  function handleCanvasKeyDown(event: ReactKeyboardEvent<HTMLDivElement>): void {
    if (event.target instanceof HTMLElement) {
      const tag = event.target.tagName.toUpperCase();
      if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return;
    }
    if (event.key === '+' || event.key === '=') {
      event.preventDefault();
      zoomIn();
    } else if (event.key === '-' || event.key === '_') {
      event.preventDefault();
      zoomOut();
    } else if (event.key === '0') {
      event.preventDefault();
      resetView();
    } else if (event.key === 'Escape' && selectedNode) {
      event.preventDefault();
      setSelectedNodeId(null);
    }
  }

  function handleWheel(event: ReactWheelEvent<HTMLDivElement>): void {
    if (!event.ctrlKey && !event.metaKey) return;
    event.preventDefault();
    if (event.deltaY < 0) zoomIn();
    else if (event.deltaY > 0) zoomOut();
  }

  function handlePointerDown(event: ReactPointerEvent<SVGSVGElement>): void {
    if (event.button !== 0) return;
    if (event.target instanceof Element && event.target.closest('[role="button"]')) return;
    dragStart.current = { x: event.clientX, y: event.clientY, panX: pan.x, panY: pan.y };
    setDragging(true);
    if (typeof event.currentTarget.setPointerCapture === 'function') {
      try {
        event.currentTarget.setPointerCapture(event.pointerId);
      } catch {
        // Ignore capture failure in synthetic pointer events.
      }
    }
  }

  function handlePointerMove(event: ReactPointerEvent<SVGSVGElement>): void {
    if (!dragStart.current) return;
    const dx = event.clientX - dragStart.current.x;
    const dy = event.clientY - dragStart.current.y;
    setPan({
      x: Math.round(dragStart.current.panX + dx),
      y: Math.round(dragStart.current.panY + dy),
    });
  }

  function handlePointerUp(): void {
    dragStart.current = null;
    setDragging(false);
  }

  function handleExportSvg(): void {
    const day = new Date().toISOString().slice(0, 10);
    const svg = buildSanitizedAttackGraphSvg(filtered, {
      title: mode === 'chains' ? 'Panoptes Attack Path Graph' : 'Panoptes Node Neighborhood Graph',
      filter,
    });
    downloadTextFile(`panoptes-attack-graph-${day}.svg`, svg, 'image/svg+xml');
    setStatusMessage(`Exported sanitized SVG attack graph (${filtered.nodes.length} nodes).`);
  }

  function handleExportJson(): void {
    const day = new Date().toISOString().slice(0, 10);
    const json = buildAttackGraphExportJson(filtered, { filter, mode });
    downloadTextFile(`panoptes-attack-graph-${day}.json`, json, 'application/json');
    setStatusMessage(`Exported attack graph JSON (${filtered.nodes.length} nodes).`);
  }

  const incomingNeighbors = useMemo(() => {
    if (!selectedNode) return [];
    const byId = new Map(filtered.nodes.map((n) => [n.id, n] as const));
    return filtered.edges
      .filter((e) => e.to === selectedNode.id)
      .map((e) => ({ edge: e, node: byId.get(e.from) }))
      .filter((entry): entry is { edge: AttackGraphEdge; node: AttackGraphNode } => !!entry.node);
  }, [filtered, selectedNode]);

  const outgoingNeighbors = useMemo(() => {
    if (!selectedNode) return [];
    const byId = new Map(filtered.nodes.map((n) => [n.id, n] as const));
    return filtered.edges
      .filter((e) => e.from === selectedNode.id)
      .map((e) => ({ edge: e, node: byId.get(e.to) }))
      .filter((entry): entry is { edge: AttackGraphEdge; node: AttackGraphNode } => !!entry.node);
  }, [filtered, selectedNode]);

  const chokePointCount = graph.nodes.filter((n) => n.isChokePoint).length;

  return (
    <section
      className="parity-panel apg-shell"
      aria-label="Interactive attack path visual graph"
      onKeyDown={handleCanvasKeyDown}
    >
      <div className="parity-panel-head">
        <div className="min-w-0">
          <h2 className="inline-flex items-center gap-2">
            <Graph size={16} aria-hidden="true" />
            Interactive attack graph
          </h2>
          <p className="apg-meta">
            {loaded ? (
              <>
                {filtered.nodes.length} {filtered.nodes.length === 1 ? 'node' : 'nodes'} &middot;{' '}
                {filtered.edges.length} {filtered.edges.length === 1 ? 'edge' : 'edges'} &middot;{' '}
                {chokePointCount} {chokePointCount === 1 ? 'choke point' : 'choke points'} &middot;
                Click or press Enter on any node to inspect
              </>
            ) : (
              'Not loaded'
            )}
          </p>
        </div>
        <div className="apg-export-group">
          <Button onClick={handleExportSvg} disabled={filtered.nodes.length === 0}>
            <DownloadSimple size={15} aria-hidden="true" />
            Export SVG
          </Button>
          <Button onClick={handleExportJson} disabled={filtered.nodes.length === 0}>
            <DownloadSimple size={15} aria-hidden="true" />
            Export JSON
          </Button>
        </div>
      </div>

      <div className="apg-toolbar">
        <div className="parity-segments" role="group" aria-label="Filter attack graph">
          {FILTER_OPTIONS.map((opt) => (
            <button
              key={opt.id}
              type="button"
              aria-pressed={filter === opt.id}
              onClick={() => setFilter(opt.id)}
            >
              {opt.label}
            </button>
          ))}
        </div>

        <div className="apg-controls" role="group" aria-label="Graph zoom and pan controls">
          <Button
            aria-label="Zoom out"
            title="Zoom out (-)"
            onClick={zoomOut}
            disabled={zoom <= ZOOM_MIN}
          >
            <Minus size={14} aria-hidden="true" />
          </Button>
          <span className="apg-zoom-readout" aria-live="polite" data-apg-zoom={zoom.toFixed(2)}>
            {Math.round(zoom * 100)}%
          </span>
          <Button
            aria-label="Zoom in"
            title="Zoom in (+)"
            onClick={zoomIn}
            disabled={zoom >= ZOOM_MAX}
          >
            <Plus size={14} aria-hidden="true" />
          </Button>
          <Button title="Reset zoom and pan (0)" onClick={resetView}>
            0<span className="sr-only"> Reset zoom</span>
          </Button>
          <span className="apg-sep" aria-hidden="true" />
          <Button aria-label="Pan left" title="Pan graph left" onClick={() => panBy(PAN_STEP, 0)}>
            <ArrowLeft size={14} aria-hidden="true" />
          </Button>
          <Button aria-label="Pan up" title="Pan graph up" onClick={() => panBy(0, PAN_STEP)}>
            <ArrowUp size={14} aria-hidden="true" />
          </Button>
          <Button aria-label="Pan down" title="Pan graph down" onClick={() => panBy(0, -PAN_STEP)}>
            <ArrowDown size={14} aria-hidden="true" />
          </Button>
          <Button
            aria-label="Pan right"
            title="Pan graph right"
            onClick={() => panBy(-PAN_STEP, 0)}
          >
            <ArrowRight size={14} aria-hidden="true" />
          </Button>
        </div>
      </div>

      {statusMessage ? (
        <p role="status" className="text-xs text-muted">
          {statusMessage}
        </p>
      ) : null}

      <div
        className="apg-viewport ph-no-capture"
        data-dragging={dragging ? 'true' : undefined}
        onWheel={handleWheel}
      >
        {filtered.nodes.length === 0 ? (
          <div className="apg-empty">
            <p className="text-sm text-muted">
              {!loaded
                ? 'The attack graph has not been loaded.'
                : graph.nodes.length === 0
                  ? 'No attack path nodes available yet. Run a code scan on a watched repository to populate the visual graph.'
                  : 'No graph nodes match this filter. Switch back to All to inspect the full attack graph.'}
            </p>
            {filter !== 'all' ? (
              <Button onClick={() => setFilter('all')}>Show all nodes</Button>
            ) : null}
          </div>
        ) : (
          <svg
            className="apg-svg"
            role="group"
            aria-label="Attack path graph diagram"
            viewBox={`0 0 ${layout.width} ${layout.height}`}
            onPointerDown={handlePointerDown}
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerUp}
            onPointerCancel={handlePointerUp}
          >
            <defs>
              <marker
                id="apg-arrow"
                viewBox="0 0 10 10"
                refX="9"
                refY="5"
                markerWidth="6"
                markerHeight="6"
                orient="auto-start-reverse"
              >
                <path d="M 0 1 L 10 5 L 0 9 z" className="apg-arrow-fill" />
              </marker>
            </defs>
            <g
              data-apg-stage="true"
              data-zoom={zoom.toFixed(2)}
              data-pan={`${pan.x},${pan.y}`}
              transform={`translate(${pan.x} ${pan.y}) scale(${zoom})`}
            >
              {layout.edges.map(({ edge, path, labelX, labelY }) => {
                const connected =
                  selectedNode !== null &&
                  (edge.from === selectedNode.id || edge.to === selectedNode.id);
                return (
                  <g
                    key={edge.id}
                    className="apg-edge"
                    data-severity={edge.severity}
                    data-active={connected ? 'true' : undefined}
                  >
                    <path d={path} className="apg-edge-line" markerEnd="url(#apg-arrow)" />
                    <text x={labelX} y={labelY} textAnchor="middle" className="apg-edge-label">
                      {truncateLabel(edge.verb, 18)}
                    </text>
                  </g>
                );
              })}

              {layout.nodes.map(({ node, x, y, width, height }) => {
                const isSelected = selectedNode?.id === node.id;
                const descId = `apg-desc-${node.id.replace(/[^a-zA-Z0-9_-]/g, '-')}`;
                return (
                  <g
                    key={node.id}
                    role="button"
                    tabIndex={0}
                    aria-pressed={isSelected}
                    aria-describedby={descId}
                    className="apg-node"
                    data-role={node.role}
                    data-severity={node.severity}
                    data-choke={node.isChokePoint ? 'true' : undefined}
                    data-selected={isSelected ? 'true' : undefined}
                    transform={`translate(${x} ${y})`}
                    onClick={() => setSelectedNodeId(node.id)}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter' || event.key === ' ') {
                        event.preventDefault();
                        setSelectedNodeId(node.id);
                      }
                    }}
                  >
                    <desc id={descId}>
                      {node.label}, {node.severity} severity, {node.inDegree} incoming,{' '}
                      {node.outDegree} outgoing
                    </desc>
                    <rect className="apg-node-box" width={width} height={height} rx={8} />
                    <rect
                      className="apg-node-stripe"
                      x={0}
                      y={0}
                      width={4}
                      height={height}
                      rx={2}
                    />
                    <text x={14} y={21} className="apg-node-kind">
                      {nodeKindLabel(node.kind)}
                      {node.isChokePoint ? ' - Choke point' : ''}
                    </text>
                    <text x={14} y={42} className="apg-node-title">
                      {truncateLabel(node.label, 23)}
                    </text>
                    <text x={14} y={60} className="apg-node-stats">
                      {node.inDegree} in / {node.outDegree} out
                      {node.chainCount > 0
                        ? ` - ${node.chainCount} path${node.chainCount === 1 ? '' : 's'}`
                        : ''}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>
        )}
      </div>

      {selectedNode ? (
        <div
          ref={detailRef}
          role="region"
          aria-label="Selected graph node details"
          className="apg-detail ph-no-capture"
        >
          <div className="apg-detail-head">
            <div className="flex flex-wrap items-center gap-2">
              <StatusPill>{nodeKindLabel(selectedNode.kind)}</StatusPill>
              <StatusPill
                tone={
                  selectedNode.role === 'target'
                    ? 'stop'
                    : selectedNode.role === 'entry'
                      ? 'warn'
                      : 'signal'
                }
              >
                {selectedNode.role === 'entry'
                  ? 'Entry point'
                  : selectedNode.role === 'target'
                    ? 'Target'
                    : 'Pivot hop'}
              </StatusPill>
              {selectedNode.isChokePoint ? (
                <StatusPill tone="signal" dot>
                  Choke point
                </StatusPill>
              ) : null}
              <Mark value={selectedNode.severity} />
            </div>
            <Button aria-label="Close node details" onClick={() => setSelectedNodeId(null)}>
              <X size={15} aria-hidden="true" />
            </Button>
          </div>

          <h3 className="text-base font-medium text-ink [overflow-wrap:anywhere]">
            {selectedNode.label}
          </h3>

          <dl className="apg-detail-facts">
            <div>
              <dt>Asset key</dt>
              <dd className="font-mono text-xs">{selectedNode.naturalKey}</dd>
            </div>
            <div>
              <dt>Node kind</dt>
              <dd>{nodeKindLabel(selectedNode.kind)}</dd>
            </div>
            <div>
              <dt>Connected edges</dt>
              <dd className="font-mono text-xs">
                {selectedNode.inDegree} incoming / {selectedNode.outDegree} outgoing
              </dd>
            </div>
            {selectedNode.repo ? (
              <div>
                <dt>Scope</dt>
                <dd className="font-mono text-xs">
                  {selectedNode.repo}@{selectedNode.branch}
                </dd>
              </div>
            ) : null}
          </dl>

          {incomingNeighbors.length > 0 || outgoingNeighbors.length > 0 ? (
            <div className="apg-detail-links">
              <p className="tag-type text-muted">Adjacent nodes</p>
              <div className="flex flex-wrap gap-1.5">
                {incomingNeighbors.map(({ edge, node }) => (
                  <Button key={'in-' + edge.id} onClick={() => setSelectedNodeId(node.id)}>
                    IN ({edge.verb}): {truncateLabel(node.label, 24)}
                  </Button>
                ))}
                {outgoingNeighbors.map(({ edge, node }) => (
                  <Button key={'out-' + edge.id} onClick={() => setSelectedNodeId(node.id)}>
                    OUT ({edge.verb}): {truncateLabel(node.label, 24)}
                  </Button>
                ))}
              </div>
            </div>
          ) : null}

          {selectedNode.linkedFindings.length > 0 ? (
            <div className="apg-detail-links">
              <p className="tag-type text-muted">
                Linked findings ({selectedNode.linkedFindings.length})
              </p>
              <ul className="flex flex-col gap-1.5 text-sm">
                {selectedNode.linkedFindings.map((finding) => (
                  <li
                    key={finding.id}
                    className="flex flex-wrap items-center justify-between gap-2"
                  >
                    <Link
                      to={'/findings/' + finding.id}
                      className="inline-flex items-center gap-1 text-accent hover:underline"
                    >
                      {finding.title}
                      <ArrowSquareOut size={13} aria-hidden="true" />
                    </Link>
                    <Mark value={finding.severity} />
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {selectedNode.linkedControls.length > 0 ? (
            <div className="apg-detail-links">
              <p className="tag-type text-muted">Linked defensive controls</p>
              <div className="flex flex-wrap items-center gap-2">
                {selectedNode.linkedControls.map((ctrl) => (
                  <StatusPill key={ctrl}>{ctrl}</StatusPill>
                ))}
                <Link
                  to="/controls"
                  className="inline-flex items-center gap-1 text-xs font-medium text-accent hover:underline"
                >
                  Open control evidence
                  <ArrowSquareOut size={13} aria-hidden="true" />
                </Link>
              </div>
            </div>
          ) : null}

          <div className="apg-detail-actions">
            {selectedNode.graphNodeId && onInspectInGraph ? (
              <Button
                variant="primary"
                onClick={() => onInspectInGraph(selectedNode.graphNodeId!, selectedNode.label)}
              >
                <Graph size={15} aria-hidden="true" />
                Inspect in Graph Explorer
              </Button>
            ) : null}
            {selectedNode.linkedChains.slice(0, 3).map((chain) =>
              onSelectChain ? (
                <Button key={chain.id} onClick={() => onSelectChain(chain.id)}>
                  Focus path: {truncateLabel(chain.title, 28)}
                </Button>
              ) : null
            )}
            <Link
              to="/threat-model"
              className="press inline-flex items-center gap-1.5"
              data-variant="secondary"
            >
              MITRE &amp; CTEM hub
              <ArrowSquareOut size={14} aria-hidden="true" />
            </Link>
          </div>
        </div>
      ) : null}
    </section>
  );
}
