// Attack paths & Graph Explorer (chains.list/get/triage, graph.search/neighbors/mark_target).
// Inspect scored entry-to-target attack paths and toxic combinations with live-catalog checks,
// triage open/accepted chains, and walk nodes and edges interactively in the Graph Explorer.
import {
  ArrowClockwise,
  ArrowRight,
  ArrowSquareOut,
  CheckCircle,
  Graph,
  Target,
} from '@phosphor-icons/react';
import { type FormEvent, type ReactNode, useEffect, useId, useMemo, useState } from 'react';
import { z } from 'zod';
import { pageOf } from '../api.js';
import { SEVERITIES, label } from '../enums.js';

const CHAIN_KINDS = ['path', 'combination'] as const;
const CHAIN_STATUSES = ['open', 'accepted', 'broken', 'contradicted'] as const;
const CHAIN_LIVE_STATES = ['confirmed', 'absent', 'contradicted', 'not_checked'] as const;
import { formatTime } from '../format.js';
import { useLoad } from '../load.js';
import { useHistoryState } from '../navigation.js';
import {
  Button,
  DataCell,
  ErrorNotice,
  Field,
  INPUT,
  Link,
  Mark,
  Pager,
  PrintBriefingHeader,
  ScreenHeader,
  TD,
  TH,
  TableFrame,
  TableState,
  Text,
  useApp,
} from '../ui.js';
import { outside, useAction } from './workflow-ui.js';
import {
  KpiStrip,
  type PathStep,
  StatusPill,
  SteppedAttackPath,
  type Tone,
  edgeVerb,
  kpi,
  nodeKindLabel,
  onSelectableRowKeyDown,
  safeJsonParse,
} from './parity-ui.js';
import {
  PARITY_V2_CAPABILITIES,
  type CtemPriorityItem,
  ctemPrioritiesListSchema,
} from './parity-v2-api.js';
import {
  AttackPathsVisualGraph,
  buildChainVisualGraph,
  buildNeighborhoodVisualGraph,
} from './attack-paths-graph.js';
import { ChokepointsPanel } from './chokepoints-panel.js';
import './parity.css';
import './parity-v2.css';

const NODE_KINDS = [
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

const chainSummarySchema = z.object({
  id: z.guid(),
  kind: z.enum(CHAIN_KINDS),
  rule: z.string(),
  title: outside,
  severity: z.enum(SEVERITIES),
  score: z.number(),
  status: z.enum(CHAIN_STATUSES),
  repo: z.string(),
  branch: z.string(),
  entry: z.object({ id: z.guid(), label: outside }),
  target: z.object({ id: z.guid(), label: outside }),
  lowered: outside.nullable(),
  first_seen_at: z.string(),
  last_seen_at: z.string(),
  closed_at: z.string().nullable(),
  live_state: z.enum(CHAIN_LIVE_STATES),
  live_reason: outside.nullable(),
  live_checked_at: z.string().nullable(),
});

const chainDetailSchema = chainSummarySchema.extend({
  steps: outside,
  triage_reason: outside.nullable(),
  triaged_by_kind: z.string().nullable(),
  triaged_at: z.string().nullable(),
  findings: z.array(
    z.object({
      id: z.guid(),
      rule_id: z.string(),
      title: outside,
      severity: z.enum(SEVERITIES),
      status: z.string(),
    })
  ),
});

const nodeSummarySchema = z.object({
  id: z.guid(),
  kind: z.string(),
  natural_key: outside,
  label: outside,
  repo: z.string(),
  branch: z.string(),
  target: z
    .object({ value: z.number(), reason: outside, source: z.enum(['rule', 'mark']) })
    .nullable(),
  mark: z.object({ target: z.boolean(), reason: outside }).nullable(),
  gone_at: z.string().nullable(),
  last_seen_at: z.string(),
  edges_out: z.int(),
  edges_in: z.int(),
});

const neighborsSchema = z.object({
  node: nodeSummarySchema.extend({ attrs: outside }),
  edges: z.array(
    z.object({
      id: z.guid(),
      kind: z.string(),
      direction: z.enum(['out', 'in']),
      node: z.object({ id: z.guid(), kind: z.string(), label: outside }),
      evidence: outside,
      inferred: z.boolean(),
      strength: z.number(),
      mark: outside.nullable(),
      gone_at: z.string().nullable(),
    })
  ),
  edges_truncated: z.boolean(),
  chains: z.array(chainSummarySchema),
});

const markResultSchema = z.object({
  natural_key: outside,
  target: z.boolean().nullable(),
  reason: outside.nullable(),
  recomputed: z.array(
    z.object({ branch: z.string(), opened: z.int(), reopened: z.int(), broken: z.int() })
  ),
});

type ChainDetail = z.infer<typeof chainDetailSchema>;

export const crownJewelsSummarySchema = z.object({
  counts: z.object({
    scored_open_findings: z.int(),
    findings_reaching_crown_jewels: z.int(),
    sla_breached_findings: z.int(),
  }),
});
type ScoreCounts = z.infer<typeof crownJewelsSummarySchema>['counts'];

/**
 * A count of scored findings. Scores exist only after an administrator recomputes them on MITRE &
 * threat model, so with none stored the count is unknown, not zero.
 */
export function scoredKpi(
  counts: ScoreCounts | undefined,
  field: 'findings_reaching_crown_jewels' | 'sla_breached_findings'
): { value: ReactNode; tone: Tone } {
  if (counts?.scored_open_findings === 0) return { value: 'Not scored', tone: 'neutral' };
  const count = counts?.[field] ?? 0;
  return kpi(counts !== undefined, count, count > 0 ? 'stop' : 'neutral');
}

function parseQualifiedNode(raw: string): { kind: string; text: string } {
  const colon = raw.indexOf(':');
  if (colon > 0) return { kind: raw.slice(0, colon), text: raw.slice(colon + 1) };
  return { kind: 'node', text: raw };
}

export function parseChainSteps(
  detail: Pick<ChainDetail, 'steps' | 'entry' | 'target' | 'kind'>
): PathStep[] {
  const parsed = safeJsonParse(detail.steps.text);
  const rawSteps = Array.isArray(parsed) ? parsed : [];
  const edgeSteps = rawSteps
    .map((entry) =>
      z
        .object({
          kind: z.string().optional(),
          from: z.string().nullable().optional(),
          to: z.string().optional(),
          text: z.string().optional(),
        })
        .safeParse(entry)
    )
    .filter((r) => r.success && r.data.kind !== 'target')
    .map((r) => r.data);

  // Identify converging combination steps (such as workflow --holds--> secret when the primary
  // step already reached that secret) so we render the combining workflow node instead of
  // duplicating the secret hop.
  const converging = new Set<number>();
  let lastForwardIndex = -1;
  let prevTo: string | null = null;
  for (let i = 0; i < edgeSteps.length; i += 1) {
    const s = edgeSteps[i];
    if (!s) continue;
    if (s.to && prevTo !== null && s.to === prevTo && s.from) {
      converging.add(i);
    } else {
      lastForwardIndex = i;
      if (s.to) prevTo = s.to;
    }
  }

  const steps: PathStep[] = [
    { kind: 'entry', label: detail.entry.label, via: null, role: 'entry' },
  ];
  for (let i = 0; i < edgeSteps.length; i += 1) {
    const s = edgeSteps[i];
    if (!s) continue;
    if (converging.has(i) && s.from) {
      const fromNode = parseQualifiedNode(s.from);
      steps.push({
        kind: fromNode.kind,
        label: { untrusted: true, text: fromNode.text || s.from },
        via: s.kind === 'holds' ? 'held_by' : 'combination',
        note: s.text ? { untrusted: true, text: s.text } : null,
        role: 'hop',
      });
      continue;
    }
    const isTarget = i === lastForwardIndex;
    const toNode = parseQualifiedNode(s.to ?? '');
    steps.push({
      kind: toNode.kind,
      label: isTarget
        ? detail.target.label
        : { untrusted: true, text: toNode.text || detail.target.label.text },
      via: s.kind ?? null,
      note: s.text ? { untrusted: true, text: s.text } : null,
      role: isTarget ? 'target' : 'hop',
    });
  }
  if (steps.length === 1) {
    steps.push({ kind: 'target', label: detail.target.label, via: detail.kind, role: 'target' });
  }
  return steps;
}

export function extractStepNodeIds(stepsJsonText: string): Map<string, string> {
  const parsed = safeJsonParse(stepsJsonText);
  const map = new Map<string, string>();
  if (!Array.isArray(parsed)) return map;
  for (const entry of parsed) {
    const res = z
      .object({
        from: z.string().nullable().optional(),
        to: z.string().optional(),
        from_id: z.guid().optional(),
        to_id: z.guid().optional(),
      })
      .safeParse(entry);
    if (!res.success) continue;
    if (res.data.from && res.data.from_id) {
      map.set(res.data.from.toLowerCase(), res.data.from_id);
      const q = parseQualifiedNode(res.data.from);
      if (q.text) map.set(q.text.toLowerCase(), res.data.from_id);
    }
    if (res.data.to && res.data.to_id) {
      map.set(res.data.to.toLowerCase(), res.data.to_id);
      const q = parseQualifiedNode(res.data.to);
      if (q.text) map.set(q.text.toLowerCase(), res.data.to_id);
    }
  }
  return map;
}

function liveTone(state: string): 'go' | 'warn' | 'stop' | 'neutral' {
  if (state === 'confirmed') return 'stop';
  if (state === 'contradicted') return 'go';
  if (state === 'absent') return 'warn';
  return 'neutral';
}

export function AttackPathsScreen(): ReactNode {
  const { api, account, analytics } = useApp();
  const isAdmin = account.role === 'admin';
  const historyState = useHistoryState();
  const initialChain = z.object({ chain: z.guid() }).safeParse(JSON.parse(historyState))
    .data?.chain;

  const [mode, setMode] = useState<'chains' | 'graph'>('chains');
  const [status, setStatus] = useState<(typeof CHAIN_STATUSES)[number]>('open');
  const [kind, setKind] = useState('');
  const [severity, setSeverity] = useState('');
  const [liveState, setLiveState] = useState('');
  const [chainCursors, setChainCursors] = useState<string[]>([]);
  const [selectedChainId, setSelectedChainId] = useState<string | null>(initialChain ?? null);
  const [triageReason, setTriageReason] = useState('');

  // Graph Explorer state
  const [nodeQuery, setNodeQuery] = useState('');
  const [appliedNodeQuery, setAppliedNodeQuery] = useState('');
  const [nodeKind, setNodeKind] = useState('');
  const [targetsOnly, setTargetsOnly] = useState(false);
  const [graphCursors, setGraphCursors] = useState<string[]>([]);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [trail, setTrail] = useState<{ id: string; label: string }[]>([]);
  const [showAllEdges, setShowAllEdges] = useState(false);
  const [markReason, setMarkReason] = useState('');

  const statusId = useId();
  const kindId = useId();
  const sevId = useId();
  const liveId = useId();
  const triageReasonId = useId();
  const nodeSearchId = useId();
  const nodeKindId = useId();
  const markReasonId = useId();

  const triageAction = useAction();
  const markAction = useAction();
  const resetTriage = triageAction.reset;

  useEffect(() => {
    setSelectedChainId(initialChain ?? null);
    if (initialChain) setMode('chains');
    resetTriage();
  }, [initialChain, resetTriage]);

  const chainCursor = chainCursors.at(-1);
  const chainsQuery = {
    status,
    ...(kind ? { kind } : {}),
    ...(severity ? { severity } : {}),
    ...(liveState ? { live_state: liveState } : {}),
    ...(chainCursor ? { cursor: chainCursor } : {}),
    limit: 25,
  };
  const chains = useLoad(
    () => api.call('chains.list', chainsQuery, pageOf(chainSummarySchema)),
    JSON.stringify(chainsQuery)
  );
  const ctemLoad = useLoad(
    () =>
      api.call(PARITY_V2_CAPABILITIES.ctemPrioritiesList, { limit: 100 }, ctemPrioritiesListSchema),
    account.id
  );
  const crownJewels = useLoad(
    () =>
      api.call(
        PARITY_V2_CAPABILITIES.ctemCrownJewelsSummary,
        { top_findings_limit: 1 },
        crownJewelsSummarySchema
      ),
    account.id
  );
  const ctemByFinding = new Map(
    (ctemLoad.data?.items ?? []).map((item) => [item.finding_id, item])
  );
  const chainItems = chains.data?.items ?? [];
  const activeChainId = selectedChainId ?? chainItems[0]?.id ?? null;

  const chainDetail = useLoad(
    () =>
      activeChainId
        ? api.call('chains.get', { id: activeChainId }, chainDetailSchema)
        : Promise.resolve(null),
    activeChainId ?? '',
    { enabled: mode === 'chains' && activeChainId !== null }
  );

  const graphCursor = graphCursors.at(-1);
  const graphQuery = {
    ...(appliedNodeQuery ? { q: appliedNodeQuery } : {}),
    ...(nodeKind ? { kind: nodeKind } : {}),
    ...(targetsOnly ? { targets_only: true } : {}),
    ...(graphCursor ? { cursor: graphCursor } : {}),
    limit: 30,
  };
  const graphNodes = useLoad(
    () => api.call('graph.search', graphQuery, pageOf(nodeSummarySchema)),
    JSON.stringify(graphQuery),
    { enabled: mode === 'graph' }
  );
  const nodeItems = graphNodes.data?.items ?? [];
  const activeNodeId = selectedNodeId ?? nodeItems[0]?.id ?? null;

  const neighbors = useLoad(
    () =>
      activeNodeId
        ? api.call('graph.neighbors', { id: activeNodeId }, neighborsSchema)
        : Promise.resolve(null),
    activeNodeId ?? '',
    { enabled: mode === 'graph' && activeNodeId !== null }
  );

  function submitTriage(event: FormEvent, nextStatus: 'open' | 'accepted'): void {
    event.preventDefault();
    if (!chainDetail.data || !triageReason.trim()) return;
    const id = chainDetail.data.id;
    const reason = triageReason.trim();
    triageAction.run(async () => {
      await api.call('chains.triage', { id, status: nextStatus, reason }, chainDetailSchema);
      setTriageReason('');
      chains.reload();
      chainDetail.reload();
      return nextStatus === 'accepted' ? 'Chain marked as accepted risk.' : 'Chain reopened.';
    });
  }

  function walkToNode(id: string, textLabel: string): void {
    setSelectedNodeId(id);
    setShowAllEdges(false);
    setTrail((prev) => {
      const existing = prev.findIndex((p) => p.id === id);
      if (existing !== -1) return prev.slice(0, existing + 1);
      return [...prev.slice(-5), { id, label: textLabel }];
    });
    markAction.reset();
  }

  function applyMark(target: boolean | null): void {
    if (!neighbors.data) return;
    if (target !== null && !markReason.trim()) return;
    const id = neighbors.data.node.id;
    const reason = markReason.trim();
    markAction.run(async () => {
      const res = await api.call(
        'graph.mark_target',
        { id, target, ...(target !== null ? { reason } : {}) },
        markResultSchema
      );
      setMarkReason('');
      graphNodes.reload();
      neighbors.reload();
      chains.reload();
      return `Saved target mark (${res.recomputed.length} branch recomputed).`;
    });
  }

  const criticalChains = chainItems.filter((c) => c.severity === 'critical').length;
  const confirmedChains = chainItems.filter((c) => c.live_state === 'confirmed').length;
  const chainCount = kpi(chains.data !== null, chainItems.length);
  const criticalCount = kpi(
    chains.data !== null,
    criticalChains,
    criticalChains > 0 ? 'stop' : 'neutral'
  );
  const confirmedCount = kpi(
    chains.data !== null,
    confirmedChains,
    confirmedChains > 0 ? 'stop' : 'neutral'
  );

  const detailCtem =
    chainDetail.data?.findings
      .map((f) => ctemByFinding.get(f.id))
      .find((entry): entry is CtemPriorityItem => entry !== undefined) ?? null;

  const activeChainSteps = useMemo(
    () => (chainDetail.data ? parseChainSteps(chainDetail.data) : []),
    [chainDetail.data]
  );
  const activeStepNodeIds = useMemo(
    () => (chainDetail.data ? extractStepNodeIds(chainDetail.data.steps.text) : undefined),
    [chainDetail.data]
  );
  const chainVisualGraph = useMemo(
    () => buildChainVisualGraph(chainItems, chainDetail.data, activeChainSteps, activeStepNodeIds),
    [chainItems, chainDetail.data, activeChainSteps, activeStepNodeIds]
  );
  const neighborVisualGraph = useMemo(
    () =>
      neighbors.data ? buildNeighborhoodVisualGraph(neighbors.data) : { nodes: [], edges: [] },
    [neighbors.data]
  );

  return (
    <div className="parity-page">
      <PrintBriefingHeader
        title="Attack paths & graph topology"
        subtitle={`${chainCount.value} chains shown, ${criticalCount.value} critical, ${confirmedCount.value} live confirmed`}
      />
      <ScreenHeader title="Attack paths">
        <Link
          to="/threat-model"
          className="press inline-flex items-center gap-1.5"
          data-variant="secondary"
        >
          MITRE &amp; CTEM hub
          <ArrowSquareOut size={15} aria-hidden="true" />
        </Link>
        <Button
          onClick={() => {
            chains.reload();
            ctemLoad.reload();
            crownJewels.reload();
            if (mode === 'chains') chainDetail.reload();
            if (mode === 'graph') {
              graphNodes.reload();
              neighbors.reload();
            }
          }}
          busy={chains.loading || graphNodes.loading}
        >
          <ArrowClockwise size={16} aria-hidden="true" />
          Refresh
        </Button>
      </ScreenHeader>

      <KpiStrip
        label="Attack path summary"
        items={[
          { term: 'Chains shown', ...chainCount },
          { term: 'Critical', ...criticalCount },
          { term: 'Live confirmed', ...confirmedCount },
          {
            term: 'Findings reaching crown jewels',
            ...scoredKpi(crownJewels.data?.counts, 'findings_reaching_crown_jewels'),
          },
          {
            term: 'Findings past SLA',
            ...scoredKpi(crownJewels.data?.counts, 'sla_breached_findings'),
          },
          { term: 'Mode', value: mode === 'chains' ? 'Attack paths' : 'Graph explorer' },
        ]}
      />
      {crownJewels.error ? (
        <ErrorNotice
          code={crownJewels.error}
          surface="page"
          capability={PARITY_V2_CAPABILITIES.ctemCrownJewelsSummary}
          analytics={analytics}
          internalMessage="Crown-jewel and SLA counts could not be loaded. Select Refresh to try again."
        />
      ) : null}

      <ChokepointsPanel />

      <div className="parity-segments" role="group" aria-label="Attack paths mode">
        <button type="button" aria-pressed={mode === 'chains'} onClick={() => setMode('chains')}>
          Attack paths &amp; combinations
        </button>
        <button type="button" aria-pressed={mode === 'graph'} onClick={() => setMode('graph')}>
          Graph explorer
        </button>
      </div>

      <AttackPathsVisualGraph
        graph={mode === 'chains' ? chainVisualGraph : neighborVisualGraph}
        loaded={
          mode === 'chains'
            ? chains.data !== null || chainDetail.data !== null
            : neighbors.data !== null || (graphNodes.data !== null && activeNodeId === null)
        }
        mode={mode}
        onSelectChain={(chainId) => {
          setSelectedChainId(chainId);
          setMode('chains');
          triageAction.reset();
        }}
        onInspectInGraph={(nodeId, nodeLabel) => {
          setMode('graph');
          walkToNode(nodeId, nodeLabel);
        }}
      />

      {mode === 'chains' ? (
        <div className="parity-split">
          <section className="parity-panel" aria-label="Attack paths list">
            <div className="parity-filters">
              <div className="parity-field">
                <Field label="Status" htmlFor={statusId}>
                  <select
                    id={statusId}
                    className={INPUT}
                    value={status}
                    onChange={(e) => {
                      setStatus(e.target.value as (typeof CHAIN_STATUSES)[number]);
                      setChainCursors([]);
                      setSelectedChainId(null);
                    }}
                  >
                    {CHAIN_STATUSES.map((s) => (
                      <option key={s} value={s}>
                        {label(s)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field">
                <Field label="Kind" htmlFor={kindId}>
                  <select
                    id={kindId}
                    className={INPUT}
                    value={kind}
                    onChange={(e) => {
                      setKind(e.target.value);
                      setChainCursors([]);
                    }}
                  >
                    <option value="">All kinds</option>
                    {CHAIN_KINDS.map((k) => (
                      <option key={k} value={k}>
                        {label(k)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field">
                <Field label="Severity" htmlFor={sevId}>
                  <select
                    id={sevId}
                    className={INPUT}
                    value={severity}
                    onChange={(e) => {
                      setSeverity(e.target.value);
                      setChainCursors([]);
                    }}
                  >
                    <option value="">All severities</option>
                    {SEVERITIES.map((s) => (
                      <option key={s} value={s}>
                        {label(s)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <div className="parity-field">
                <Field label="Live catalog" htmlFor={liveId}>
                  <select
                    id={liveId}
                    className={INPUT}
                    value={liveState}
                    onChange={(e) => {
                      setLiveState(e.target.value);
                      setChainCursors([]);
                    }}
                  >
                    <option value="">All states</option>
                    {CHAIN_LIVE_STATES.map((l) => (
                      <option key={l} value={l}>
                        {label(l)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
            </div>

            <TableFrame label="Attack paths">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Attack path
                  </th>
                  <th scope="col" className={TH}>
                    Score
                  </th>
                  <th scope="col" className={TH}>
                    Severity
                  </th>
                  <th scope="col" className={TH}>
                    Live
                  </th>
                </tr>
              </thead>
              <tbody className="ph-no-capture">
                <TableState
                  columns={4}
                  loading={chains.loading && chains.data === null}
                  error={
                    chains.error ? (
                      <ErrorNotice
                        code={chains.error}
                        surface="page"
                        capability="chains.list"
                        analytics={analytics}
                      />
                    ) : null
                  }
                  empty={!chains.loading && chainItems.length === 0}
                  emptyText="No attack paths match these filters. Run a code scan on a watched repository to compute paths."
                />
                {chainItems.map((chain) => {
                  const selectChain = () => {
                    setSelectedChainId(chain.id);
                    triageAction.reset();
                  };
                  return (
                    <tr
                      key={chain.id}
                      className="parity-row-clickable"
                      tabIndex={0}
                      aria-selected={activeChainId === chain.id}
                      onClick={selectChain}
                      onKeyDown={(e) => onSelectableRowKeyDown(e, selectChain)}
                    >
                      <DataCell label="Path" className={TD}>
                        <div className="font-medium text-ink [overflow-wrap:anywhere]">
                          <Text value={chain.title} />
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-1 font-mono text-xs text-muted [overflow-wrap:anywhere]">
                          <span>
                            <Text value={chain.entry.label} />
                          </span>
                          <ArrowRight size={12} aria-hidden="true" />
                          <span>
                            <Text value={chain.target.label} />
                          </span>
                        </div>
                        <div className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                          {chain.repo}@{chain.branch}
                        </div>
                      </DataCell>
                      <DataCell label="Score" className={TD + ' font-mono text-xs'}>
                        {chain.score.toFixed(1)}
                      </DataCell>
                      <DataCell label="Severity" className={TD}>
                        <Mark value={chain.severity} />
                      </DataCell>
                      <DataCell label="Live" className={TD}>
                        <StatusPill tone={liveTone(chain.live_state)}>
                          {label(chain.live_state)}
                        </StatusPill>
                      </DataCell>
                    </tr>
                  );
                })}
              </tbody>
            </TableFrame>

            <Pager
              canPrevious={chainCursors.length > 0}
              canNext={chains.data?.next_cursor !== null && chains.data?.next_cursor !== undefined}
              busy={chains.loading}
              onPrevious={() => setChainCursors((prev) => prev.slice(0, -1))}
              onNext={() => {
                const next = chains.data?.next_cursor;
                if (next) setChainCursors((prev) => [...prev, next]);
              }}
            />
          </section>

          <aside className="parity-panel" aria-label="Selected attack path details">
            <h2>Path inspector</h2>
            {!activeChainId ? (
              <p className="text-sm text-muted">
                Select a chain to view its stepped diagram, live verification and triage options.
              </p>
            ) : chainDetail.loading && !chainDetail.data ? (
              <p className="text-sm text-muted" role="status">
                Loading chain details...
              </p>
            ) : chainDetail.error ? (
              <ErrorNotice
                code={chainDetail.error}
                surface="page"
                capability="chains.get"
                analytics={analytics}
              />
            ) : chainDetail.data ? (
              <div className="flex flex-col gap-4 ph-no-capture">
                <div className="flex flex-wrap items-center gap-2">
                  <Mark value={chainDetail.data.severity} />
                  <StatusPill tone="signal">Score {chainDetail.data.score.toFixed(1)}</StatusPill>
                  <StatusPill>{label(chainDetail.data.status)}</StatusPill>
                  <StatusPill tone={liveTone(chainDetail.data.live_state)}>
                    Live: {label(chainDetail.data.live_state)}
                  </StatusPill>
                  {detailCtem ? (
                    <>
                      <StatusPill tone={detailCtem.composite_score >= 80 ? 'stop' : 'warn'}>
                        CTEM {detailCtem.composite_score.toFixed(1)}
                      </StatusPill>
                      <StatusPill>Blast radius: {detailCtem.blast_radius_nodes} nodes</StatusPill>
                      {detailCtem.reachable_crown_jewels > 0 ? (
                        <StatusPill tone="stop">
                          {detailCtem.reachable_crown_jewels} crown jewels
                        </StatusPill>
                      ) : null}
                      {detailCtem.sla_breached ? (
                        <StatusPill tone="stop" dot>
                          SLA breached
                        </StatusPill>
                      ) : null}
                    </>
                  ) : null}
                </div>
                {ctemLoad.error ? (
                  <ErrorNotice
                    code={ctemLoad.error}
                    surface="page"
                    capability={PARITY_V2_CAPABILITIES.ctemPrioritiesList}
                    analytics={analytics}
                    internalMessage="CTEM scores for this path could not be loaded. Select Refresh to try again."
                  />
                ) : null}
                <h3 className="text-base font-medium text-ink [overflow-wrap:anywhere]">
                  <Text value={chainDetail.data.title} />
                </h3>
                <p className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                  {chainDetail.data.repo}@{chainDetail.data.branch} &middot; {chainDetail.data.rule}
                </p>

                {chainDetail.data.live_reason ? (
                  <p className="text-xs text-muted">
                    Live catalog note: <Text value={chainDetail.data.live_reason} />
                  </p>
                ) : null}

                <div>
                  <p className="tag-type text-muted">Stepped attack path</p>
                  <SteppedAttackPath steps={parseChainSteps(chainDetail.data)} />
                </div>

                {chainDetail.data.findings.length > 0 ? (
                  <div>
                    <p className="tag-type mb-2 text-muted">
                      Linked findings ({chainDetail.data.findings.length})
                    </p>
                    <ul className="flex flex-col gap-1.5 text-sm">
                      {chainDetail.data.findings.map((f) => (
                        <li key={f.id} className="flex items-center justify-between gap-2">
                          <Link
                            to={'/findings/' + f.id}
                            className="inline-flex items-center gap-1 text-accent hover:underline"
                          >
                            <Text value={f.title} />
                            <ArrowSquareOut size={13} aria-hidden="true" />
                          </Link>
                          <Mark value={f.severity} />
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                <div className="flex flex-wrap gap-2">
                  <Button
                    onClick={() => {
                      const entry = chainDetail.data?.entry;
                      if (!entry) return;
                      setMode('graph');
                      walkToNode(entry.id, entry.label.text);
                    }}
                  >
                    <Graph size={15} aria-hidden="true" />
                    Inspect entry in graph
                  </Button>
                  <Button
                    onClick={() => {
                      const target = chainDetail.data?.target;
                      if (!target) return;
                      setMode('graph');
                      walkToNode(target.id, target.label.text);
                    }}
                  >
                    <Target size={15} aria-hidden="true" />
                    Inspect target in graph
                  </Button>
                </div>

                {chainDetail.data.triage_reason ? (
                  <p className="text-xs text-muted">
                    Triage note ({formatTime(chainDetail.data.triaged_at)}):{' '}
                    <Text value={chainDetail.data.triage_reason} />
                  </p>
                ) : null}

                {chainDetail.data.status === 'open' || chainDetail.data.status === 'accepted' ? (
                  <form
                    className="flex flex-col gap-2 border-t border-line pt-3"
                    onSubmit={(e) =>
                      submitTriage(e, chainDetail.data?.status === 'open' ? 'accepted' : 'open')
                    }
                  >
                    <Field label="Triage rationale" htmlFor={triageReasonId}>
                      <input
                        id={triageReasonId}
                        className={INPUT + ' ph-no-capture'}
                        required
                        placeholder={
                          chainDetail.data.status === 'open'
                            ? 'Why this path is accepted risk'
                            : 'Why this path should reopen'
                        }
                        value={triageReason}
                        onChange={(e) => setTriageReason(e.target.value)}
                      />
                    </Field>
                    <div className="flex items-center gap-2">
                      <Button
                        type="submit"
                        variant="primary"
                        busy={triageAction.busy}
                        disabled={!triageReason.trim()}
                      >
                        <CheckCircle size={15} aria-hidden="true" />
                        {chainDetail.data.status === 'open' ? 'Accept risk' : 'Reopen path'}
                      </Button>
                    </div>
                    {triageAction.feedback}
                  </form>
                ) : null}
              </div>
            ) : null}
          </aside>
        </div>
      ) : (
        <div className="parity-split">
          <section className="parity-panel" aria-label="Graph nodes search">
            <form
              className="parity-filters"
              onSubmit={(e) => {
                e.preventDefault();
                setGraphCursors([]);
                setAppliedNodeQuery(nodeQuery.trim());
              }}
            >
              <div className="parity-field-wide">
                <Field label="Search nodes" htmlFor={nodeSearchId}>
                  <input
                    id={nodeSearchId}
                    className={INPUT + ' ph-no-capture'}
                    placeholder="e.g. billing_accounts, service_role, verify-share"
                    value={nodeQuery}
                    onChange={(e) => setNodeQuery(e.target.value)}
                  />
                </Field>
              </div>
              <div className="parity-field">
                <Field label="Node kind" htmlFor={nodeKindId}>
                  <select
                    id={nodeKindId}
                    className={INPUT}
                    value={nodeKind}
                    onChange={(e) => {
                      setNodeKind(e.target.value);
                      setGraphCursors([]);
                    }}
                  >
                    <option value="">All kinds</option>
                    {NODE_KINDS.map((k) => (
                      <option key={k} value={k}>
                        {nodeKindLabel(k)}
                      </option>
                    ))}
                  </select>
                </Field>
              </div>
              <label className="inline-flex min-h-9 cursor-pointer items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={targetsOnly}
                  onChange={(e) => {
                    setTargetsOnly(e.target.checked);
                    setGraphCursors([]);
                  }}
                />
                <span>Targets only</span>
              </label>
              <Button type="submit" variant="primary">
                Search
              </Button>
            </form>

            <TableFrame label="Graph nodes">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Node
                  </th>
                  <th scope="col" className={TH}>
                    Kind
                  </th>
                  <th scope="col" className={TH}>
                    Edges
                  </th>
                  <th scope="col" className={TH}>
                    Target
                  </th>
                </tr>
              </thead>
              <tbody className="ph-no-capture">
                <TableState
                  columns={4}
                  loading={graphNodes.loading && graphNodes.data === null}
                  error={
                    graphNodes.error ? (
                      <ErrorNotice
                        code={graphNodes.error}
                        surface="page"
                        capability="graph.search"
                        analytics={analytics}
                      />
                    ) : null
                  }
                  empty={!graphNodes.loading && nodeItems.length === 0}
                  emptyText="No graph nodes match these filters."
                />
                {nodeItems.map((n) => (
                  <tr
                    key={n.id}
                    className="parity-row-clickable"
                    tabIndex={0}
                    aria-selected={activeNodeId === n.id}
                    onClick={() => walkToNode(n.id, n.label.text)}
                    onKeyDown={(e) =>
                      onSelectableRowKeyDown(e, () => walkToNode(n.id, n.label.text))
                    }
                  >
                    <DataCell label="Node" className={TD}>
                      <div className="font-mono text-xs font-medium text-ink [overflow-wrap:anywhere]">
                        <Text value={n.label} />
                      </div>
                      <div className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                        {n.repo}@{n.branch}
                      </div>
                    </DataCell>
                    <DataCell label="Kind" className={TD}>
                      <StatusPill>{nodeKindLabel(n.kind)}</StatusPill>
                    </DataCell>
                    <DataCell label="Edges" className={TD + ' font-mono text-xs'}>
                      {n.edges_in} in / {n.edges_out} out
                    </DataCell>
                    <DataCell label="Target" className={TD}>
                      {n.target ? (
                        <StatusPill tone="stop">Value {n.target.value}</StatusPill>
                      ) : (
                        <span className="text-xs text-muted">-</span>
                      )}
                    </DataCell>
                  </tr>
                ))}
              </tbody>
            </TableFrame>

            <Pager
              canPrevious={graphCursors.length > 0}
              canNext={
                graphNodes.data?.next_cursor !== null && graphNodes.data?.next_cursor !== undefined
              }
              busy={graphNodes.loading}
              onPrevious={() => setGraphCursors((prev) => prev.slice(0, -1))}
              onNext={() => {
                const next = graphNodes.data?.next_cursor;
                if (next) setGraphCursors((prev) => [...prev, next]);
              }}
            />
          </section>

          <aside className="parity-panel" aria-label="Graph neighbor explorer">
            <h2>Node neighborhood</h2>
            {trail.length > 1 ? (
              <nav
                aria-label="Graph trail"
                className="ph-no-capture flex flex-wrap items-center gap-1 text-xs"
              >
                {trail.map((crumb, idx) => (
                  <span key={crumb.id} className="inline-flex items-center gap-1">
                    {idx > 0 ? <span className="text-muted">-&gt;</span> : null}
                    <button
                      type="button"
                      className="font-mono text-accent hover:underline"
                      onClick={() => walkToNode(crumb.id, crumb.label)}
                    >
                      {crumb.label}
                    </button>
                  </span>
                ))}
              </nav>
            ) : null}

            {!activeNodeId ? (
              <p className="text-sm text-muted">
                Select any node to walk its incoming and outgoing edges interactively.
              </p>
            ) : neighbors.loading && !neighbors.data ? (
              <p className="text-sm text-muted" role="status">
                Loading neighborhood...
              </p>
            ) : neighbors.error ? (
              <ErrorNotice
                code={neighbors.error}
                surface="page"
                capability="graph.neighbors"
                analytics={analytics}
              />
            ) : neighbors.data ? (
              <div className="flex flex-col gap-4 ph-no-capture">
                <div className="flex flex-wrap items-center gap-2">
                  <StatusPill>{nodeKindLabel(neighbors.data.node.kind)}</StatusPill>
                  {neighbors.data.node.target ? (
                    <StatusPill tone="stop">Target ({neighbors.data.node.target.value})</StatusPill>
                  ) : null}
                </div>
                <div>
                  <h3 className="font-mono text-sm font-medium text-ink [overflow-wrap:anywhere]">
                    <Text value={neighbors.data.node.label} />
                  </h3>
                  <p className="font-mono text-xs text-muted [overflow-wrap:anywhere]">
                    <Text value={neighbors.data.node.natural_key} />
                  </p>
                  {neighbors.data.node.target ? (
                    <p className="mt-1 text-xs text-muted">
                      Target reason: <Text value={neighbors.data.node.target.reason} />
                    </p>
                  ) : null}
                </div>

                {(() => {
                  const totalEdges = neighbors.data.edges.length;
                  const visibleEdges = showAllEdges
                    ? neighbors.data.edges
                    : neighbors.data.edges.slice(0, 40);
                  const countText =
                    visibleEdges.length < totalEdges
                      ? `${visibleEdges.length} of ${totalEdges}`
                      : String(totalEdges);
                  return (
                    <div>
                      <p className="tag-type mb-2 text-muted">
                        Connected edges ({countText}
                        {neighbors.data.edges_truncated ? '+' : ''})
                      </p>
                      {totalEdges === 0 ? (
                        <p className="text-xs text-muted">No edges recorded on this node.</p>
                      ) : (
                        <>
                          <ul className="divide-y divide-line rounded-[var(--radius-control)] border border-line text-xs">
                            {visibleEdges.map((edge) => (
                              <li
                                key={edge.id + edge.direction}
                                className="flex flex-wrap items-center justify-between gap-2 px-3 py-2"
                              >
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <StatusPill
                                    tone={edge.direction === 'out' ? 'signal' : 'neutral'}
                                  >
                                    {edge.direction === 'out' ? 'OUT' : 'IN'}
                                  </StatusPill>
                                  <span className="font-mono text-muted">
                                    {edgeVerb(edge.kind)}
                                  </span>
                                  <button
                                    type="button"
                                    className="font-mono font-medium text-accent hover:underline"
                                    onClick={() => walkToNode(edge.node.id, edge.node.label.text)}
                                  >
                                    <Text value={edge.node.label} />
                                  </button>
                                </div>
                                <span className="font-mono text-muted">
                                  {nodeKindLabel(edge.node.kind)} &middot;{' '}
                                  {edge.strength.toFixed(1)}
                                </span>
                              </li>
                            ))}
                          </ul>
                          {!showAllEdges && totalEdges > visibleEdges.length ? (
                            <div className="mt-2">
                              <Button onClick={() => setShowAllEdges(true)}>
                                Show all {totalEdges} loaded edges
                              </Button>
                            </div>
                          ) : null}
                          {neighbors.data.edges_truncated ? (
                            <p className="mt-1.5 text-xs text-muted">
                              Additional edges exist beyond the neighborhood query cap.
                            </p>
                          ) : null}
                        </>
                      )}
                    </div>
                  );
                })()}

                {neighbors.data.chains.length > 0 ? (
                  <div>
                    <p className="tag-type mb-2 text-muted">
                      Open chains through this node ({neighbors.data.chains.length})
                    </p>
                    <ul className="flex flex-col gap-1.5 text-xs">
                      {neighbors.data.chains.map((c) => (
                        <li key={c.id} className="flex items-center justify-between gap-2">
                          <button
                            type="button"
                            className="text-left font-medium text-accent hover:underline"
                            onClick={() => {
                              setSelectedChainId(c.id);
                              setMode('chains');
                            }}
                          >
                            <Text value={c.title} />
                          </button>
                          <Mark value={c.severity} />
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}

                {isAdmin ? (
                  <div className="flex flex-col gap-2 border-t border-line pt-3">
                    <p className="tag-type text-muted">Admin target override</p>
                    <Field label="Reason" htmlFor={markReasonId}>
                      <input
                        id={markReasonId}
                        className={INPUT + ' ph-no-capture'}
                        placeholder="Why this node is or is not a high-value target"
                        value={markReason}
                        onChange={(e) => setMarkReason(e.target.value)}
                      />
                    </Field>
                    <div className="flex flex-wrap gap-2">
                      <Button
                        variant="primary"
                        busy={markAction.busy}
                        disabled={!markReason.trim()}
                        onClick={() => applyMark(true)}
                      >
                        Mark as target
                      </Button>
                      <Button
                        busy={markAction.busy}
                        disabled={!markReason.trim()}
                        onClick={() => applyMark(false)}
                      >
                        Exclude as target
                      </Button>
                      {neighbors.data.node.mark ? (
                        <Button busy={markAction.busy} onClick={() => applyMark(null)}>
                          Clear override
                        </Button>
                      ) : null}
                    </div>
                    {markAction.feedback}
                  </div>
                ) : null}
              </div>
            ) : null}
          </aside>
        </div>
      )}
    </div>
  );
}
