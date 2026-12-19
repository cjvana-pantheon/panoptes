// Attack paths and toxic combinations over one repository and branch's graph (model.ts). Pure: the
// worker's tests and the stored-graph recompute (chains.ts) call the same function.
//
// - Findings sit on nodes (findingNode); an open advisory finding that is exploited (CISA KEV) or
//   malicious (a MAL- id) lets a compromised dependency replace its package, and an open secret
//   finding whose line names a workflow secret lets anyone who reads the repository read that
//   secret's value. Those edges are derived here, from the findings.
// - A path is a chain of edges from an entry point (an anonymous visitor, a signed-in user, a
//   share-link holder, a contributor's pull request) to a target, at most PATH_EDGES_MAX edges long,
//   through steps of at least FOLLOW_MIN strength; up to PATHS_PER_NODE shortest per entry point and
//   node, and PATHS_MAX in all by score (the rest are counted).
// - A path's score is its weakest step's strength times its target's value; a step whose evidence
//   line carries a reviewed mark is lowered to STRENGTH.marked, and the chain says why.
// - Combinations are the rules of COMBINATION_RULES, each read directly over the nodes and edges.

import {
  COMBINATION_RULES,
  type ChainFinding,
  type ChainGraphInput,
  type ChainRecord,
  type ChainSeverity,
  type ChainStep,
  type CombinationRule,
  type ComputedChains,
  type EntryPoint,
  FOLLOW_MIN,
  type GraphEdgeInput,
  type GraphNodeInput,
  STRENGTH,
  type TargetValue,
} from './model.js';

/** The longest path, in edges. */
export const PATH_EDGES_MAX = 5;
/** How many shortest paths are kept per entry point and node. */
export const PATHS_PER_NODE = 3;
/** How many paths one graph keeps, by score. */
export const PATHS_MAX = 300;

/** The entry points a path search starts from. */
const PATH_ENTRIES: readonly EntryPoint[] = [
  'anonymous',
  'signed_in',
  'share_link',
  'pull_request',
];

/** Finding statuses under which a finding still counts for a combination. */
const LIVE_STATUSES = new Set(['open', 'triaged', 'awaiting_promotion']);
/** Finding statuses shown on the nodes they sit on (a false positive or a fixed one is not). */
const SHOWN_STATUSES = new Set([...LIVE_STATUSES, 'accepted_risk']);

/** A path a secret value there is a test value: a test, fixture or example file or folder. */
const TEST_VALUE_PATH =
  /(?:^|\/)(?:tests?|__tests__|spec|specs|fixtures?|__fixtures__|testdata|mocks?|__mocks__|examples?)\/|\.(?:test|spec)\.[a-z]+$|_test\.[a-z]+$|(?:^|\/)[^/]*\.(?:example|sample)(?:\.[a-z]+)?$/i;

/** Edges the path search does not walk: what a finding says, and the derived entry edges. */
const NOT_WALKED = new Set(['finding_on', 'may_replace', 'can_read_value', 'used_by']);

type Edge = GraphEdgeInput & { id?: string };

const edgeKey = (edge: { kind: string; from: string; to: string }): string =>
  `${edge.kind}|${edge.from}|${edge.to}`;

/** A chain's severity from its score. */
export function severityOf(score: number): ChainSeverity {
  if (score >= 8) return 'critical';
  if (score >= 6) return 'high';
  if (score >= 3) return 'medium';
  return 'low';
}

function text(value: unknown): string {
  return typeof value === 'string' ? value : '';
}

/** The node a finding sits on, by its rule and what its evidence names; undefined for none. */
export function findingNode(
  finding: ChainFinding,
  nodes: ReadonlyMap<string, GraphNodeInput>
): string | undefined {
  const evidence = finding.evidence;
  const rule = finding.rule_id;
  const has = (natural: string): string | undefined => (nodes.has(natural) ? natural : undefined);
  const object = text(evidence.object);
  if (rule.startsWith('panoptes:supabase-')) {
    if (rule === 'panoptes:supabase-verify-jwt-off' || rule === 'panoptes:supabase-secret-compare')
      return has(`edge_function:${text(evidence.function)}`);
    if (object.startsWith('table:')) return has(object) ?? has(`view:${object.slice(6)}`);
    if (object.startsWith('function:')) return has(object);
    if (rule === 'panoptes:supabase-definer-search-path') return has(`function:${object}`);
    return has(`table:${object}`) ?? has(`view:${object}`);
  }
  const path = text(finding.location?.path ?? evidence.path);
  if (path.startsWith('.github/workflows/')) return has(`workflow:${path}`);
  if (finding.source === 'intel') {
    return has(`package:${text(evidence.ecosystem)}:${text(evidence.package)}`);
  }
  if (rule.startsWith('gitleaks:')) {
    const variable = text(evidence.variable);
    return variable === '' ? undefined : has(`secret:${variable}`);
  }
  return undefined;
}

/** Whether an advisory finding is exploited (KEV) or a malicious package (a MAL- id). */
function exploitedOrMalicious(finding: ChainFinding): boolean {
  if (finding.evidence.kev === true) return true;
  const aliases: unknown[] = Array.isArray(finding.evidence.aliases)
    ? finding.evidence.aliases
    : [];
  return [finding.rule_id, ...aliases].some(
    (id) => typeof id === 'string' && id.startsWith('MAL-')
  );
}

export function computeChains(input: ChainGraphInput): ComputedChains {
  const nodes = new Map<string, GraphNodeInput>(input.nodes.map((node) => [node.natural, node]));
  // Admin marks override the rule.
  const targetOf = (natural: string): TargetValue | undefined => {
    const mark = input.marks?.get(natural);
    if (mark !== undefined) {
      if (!mark.target) return undefined;
      return {
        value: nodes.get(natural)?.target?.value ?? 8,
        reason: `is marked a target by an admin: ${mark.reason}`,
      };
    }
    return nodes.get(natural)?.target;
  };

  // Findings on nodes, and the edges they imply.
  const derivedNodes: GraphNodeInput[] = [];
  const derivedEdges: GraphEdgeInput[] = [];
  const findingsOn = new Map<string, string[]>();
  for (const finding of input.findings) {
    if (!SHOWN_STATUSES.has(finding.status)) continue;
    const on = findingNode(finding, nodes);
    if (on === undefined) continue;
    const natural = `finding:${finding.id}`;
    derivedNodes.push({
      natural,
      kind: 'finding',
      label: finding.title,
      attrs: {
        finding_id: finding.id,
        rule_id: finding.rule_id,
        status: finding.status,
        severity: finding.severity,
      },
    });
    derivedEdges.push({
      kind: 'finding_on',
      from: natural,
      to: on,
      strength: STRENGTH.stated,
      inferred: false,
      evidence: { note: `Finding ${finding.rule_id} (${finding.status}).` },
      attrs: { finding_id: finding.id },
    });
    findingsOn.set(on, [...(findingsOn.get(on) ?? []), finding.id]);
    if (!LIVE_STATUSES.has(finding.status)) continue;
    if (finding.source === 'intel' && exploitedOrMalicious(finding)) {
      derivedEdges.push({
        kind: 'may_replace',
        from: 'entry:compromised_dependency',
        to: on,
        strength: STRENGTH.stated,
        inferred: false,
        evidence: {
          note: `Advisory ${finding.rule_id} is ${finding.evidence.kev === true ? 'exploited (CISA KEV)' : 'a malicious package'}.`,
        },
        attrs: { finding_id: finding.id, advisory: finding.rule_id },
      });
    }
    if (finding.rule_id.startsWith('gitleaks:') && on.startsWith('secret:')) {
      const location = finding.location ?? {};
      const where = text(location.path ?? finding.evidence.path);
      // A value in a test, fixture or example, or one the scanner itself rated low, is most likely
      // not the workflow's value: the combination is kept, lowered, and says why.
      const lowReason = TEST_VALUE_PATH.test(where)
        ? 'the value is in a test, fixture or example path, so it is likely not the real secret'
        : finding.severity === 'low' || finding.severity === 'info'
          ? 'the scanner rated this value low'
          : undefined;
      derivedEdges.push({
        kind: 'can_read_value',
        from: 'entry:repository_reader',
        to: on,
        strength: STRENGTH.stated,
        inferred: false,
        evidence: {
          path: text(location.path),
          ...(typeof location.start_line === 'number' ? { line: location.start_line } : {}),
          note: 'A secret value with this name is in the tree.',
        },
        attrs: {
          finding_id: finding.id,
          ...(lowReason === undefined ? {} : { low_reason: lowReason }),
        },
      });
    }
  }

  const edges: Edge[] = [...input.edges, ...derivedEdges];
  const byKey = new Map<string, Edge>(edges.map((edge) => [edgeKey(edge), edge]));
  const outgoing = new Map<string, Edge[]>();
  const incoming = new Map<string, Edge[]>();
  for (const edge of edges) {
    outgoing.set(edge.from, [...(outgoing.get(edge.from) ?? []), edge]);
    incoming.set(edge.to, [...(incoming.get(edge.to) ?? []), edge]);
  }
  const label = (natural: string): string => nodes.get(natural)?.label ?? natural;
  const strengthOf = (edge: Edge): number =>
    edge.mark === undefined ? edge.strength : Math.min(edge.strength, STRENGTH.marked);

  const stepText = (edge: Edge): string => {
    const from = label(edge.from);
    const to = label(edge.to);
    const toKind = nodes.get(edge.to)?.kind;
    const fromKind = nodes.get(edge.from)?.kind;
    const granted = edge.attrs.granted === 'default' ? 'granted by default privileges' : 'granted';
    switch (edge.kind) {
      case 'acts_as':
        return toKind === 'role' && fromKind === 'edge_function'
          ? `${from} holds the service role key.`
          : `${from} uses the ${to} role.`;
      case 'may_call':
        return edge.attrs.verify_jwt === false
          ? `${from} may call edge function ${to}: the gateway checks no JWT${edge.attrs.auth_call === true ? ', and its code checks the caller' : ' and its code shows no authentication call'}.`
          : `${from} may call edge function ${to}: the gateway checks a JWT.`;
      case 'may_execute':
        return `${from} may execute ${to}: ${granted}.`;
      case 'may_read':
      case 'may_write': {
        const verb = edge.kind === 'may_read' ? 'read' : 'write';
        if (fromKind === 'role') {
          const via =
            edge.attrs.via === 'no_rls'
              ? 'row-level security off'
              : edge.attrs.via === 'policy_always_true'
                ? `policy ${text(edge.attrs.policy)} is always true`
                : edge.attrs.via === 'policy_restricted'
                  ? `policy ${text(edge.attrs.policy)} is always true, narrowed by restrictive policy ${text(edge.attrs.restrictive)}`
                  : `policy ${text(edge.attrs.policy)}`;
          return `${from} may ${verb} ${to}: ${granted}, ${via}.`;
        }
        if (fromKind === 'view') return `View ${from} reads ${to} as its ${text(edge.attrs.as)}.`;
        if (fromKind === 'edge_function')
          return edge.attrs.as === 'service_role'
            ? `${from} ${verb}s ${to} through the service role.`
            : `${from} ${verb}s ${to} as its caller.`;
        if (fromKind === 'entry') return `${from} may read ${to}.`;
        return `${from} ${verb}s ${to} as its ${edge.attrs.as === 'owner' ? 'owner' : 'caller'}.`;
      }
      case 'calls':
        return `${from} calls ${to}.`;
      case 'can_trigger':
        return `${from} triggers ${to} (${text(edge.attrs.trigger)}).`;
      case 'holds':
        return `${from} holds the secret ${to}.`;
      case 'deploys':
        return `${from} deploys to production.`;
      case 'used_by':
        return `${from} ships in ${to}.`;
      case 'can_visit':
        return `${from} reaches ${to}.`;
      case 'may_replace':
        return `A compromised release of ${to} would run where it ships (${text(edge.attrs.advisory)}).`;
      case 'can_read_value':
        return `The value of ${to} is in the tree (${edge.evidence.path ?? ''}${edge.evidence.line === undefined ? '' : `:${edge.evidence.line}`}).`;
      case 'finding_on':
        return `${from} sits on ${to}.`;
    }
  };

  // A step through an object a DO block the migration reader could not follow may have changed.
  const unresolvedNote = (edge: Edge): string => {
    const where = new Set<string>();
    for (const natural of [edge.from, edge.to]) {
      const marks = nodes.get(natural)?.attrs.unresolved_migration;
      if (Array.isArray(marks))
        for (const mark of marks) if (typeof mark === 'string') where.add(mark);
    }
    return where.size === 0
      ? ''
      : ` Caution: a migration the reader could not follow may have changed this step (${[...where].join(', ')}).`;
  };

  const build = (
    kind: 'path' | 'combination',
    rule: CombinationRule | 'path',
    chainEdges: Edge[],
    target: TargetValue,
    extraSteps: ChainStep[] = []
  ): ChainRecord => {
    const first = chainEdges[0];
    const last = chainEdges.at(-1);
    const naturals = [first?.from ?? '', ...chainEdges.map((edge) => edge.to)];
    const steps: ChainStep[] = chainEdges.map((edge) => ({
      text: `${stepText(edge)}${unresolvedNote(edge)}`,
      kind: edge.kind,
      from: edge.from,
      to: edge.to,
      evidence: edge.evidence,
      edge_id: edge.id ?? null,
      strength: strengthOf(edge),
      lowered: edge.mark ?? null,
      finding_ids: findingsOn.get(edge.to) ?? [],
      ...(typeof edge.attrs.via === 'string' ? { via: edge.attrs.via } : {}),
    }));
    const targetNatural = last?.to ?? '';
    steps.push(...extraSteps);
    steps.push({
      text: `${label(targetNatural)} ${target.reason}.`,
      kind: 'target',
      from: null,
      to: targetNatural,
      evidence: null,
      edge_id: null,
      strength: null,
      lowered: null,
      finding_ids: [],
    });
    const weakest = Math.min(
      ...chainEdges.map(strengthOf),
      ...extraSteps.map((s) => s.strength ?? 1)
    );
    const score = Math.round(weakest * target.value * 100) / 100;
    const lowered = chainEdges.filter((edge) => edge.mark !== undefined).map((edge) => edge.mark);
    const entryNatural = first?.from ?? '';
    const entryLabel = label(entryNatural);
    return {
      key: `${kind}|${rule}|${naturals.join('>')}`,
      kind,
      rule,
      entry: entryNatural,
      target: targetNatural,
      nodes: naturals,
      edges: chainEdges.map(edgeKey),
      steps,
      score,
      severity: severityOf(score),
      title:
        rule === 'path'
          ? `${entryLabel} reaches ${label(targetNatural)} in ${chainEdges.length} steps`
          : `${COMBINATION_RULES[rule]}: ${label(targetNatural)}`,
      lowered: lowered.length === 0 ? null : [...new Set(lowered)].join('; '),
    };
  };

  // Paths.
  const paths: ChainRecord[] = [];
  for (const point of PATH_ENTRIES) {
    const start = `entry:${point}`;
    if (!nodes.has(start)) continue;
    const kept = new Map<string, number>();
    let frontier: { at: string; edges: Edge[] }[] = [{ at: start, edges: [] }];
    for (let depth = 0; depth < PATH_EDGES_MAX && frontier.length > 0; depth += 1) {
      const next: { at: string; edges: Edge[] }[] = [];
      for (const walk of frontier) {
        const visited = new Set([start, ...walk.edges.map((edge) => edge.to)]);
        for (const edge of outgoing.get(walk.at) ?? []) {
          if (NOT_WALKED.has(edge.kind) || edge.strength < FOLLOW_MIN || visited.has(edge.to))
            continue;
          const count = kept.get(edge.to) ?? 0;
          if (count >= PATHS_PER_NODE) continue;
          kept.set(edge.to, count + 1);
          const extended = { at: edge.to, edges: [...walk.edges, edge] };
          const target = targetOf(edge.to);
          if (target !== undefined) paths.push(build('path', 'path', extended.edges, target));
          next.push(extended);
        }
      }
      frontier = next;
    }
  }
  paths.sort(
    (a, b) => b.score - a.score || a.edges.length - b.edges.length || a.key.localeCompare(b.key)
  );
  const keptPaths = paths.slice(0, PATHS_MAX);

  // Combinations.
  const combinations: ChainRecord[] = [];
  const edgeOf = (kind: string, from: string, to: string): Edge | undefined =>
    byKey.get(`${kind}|${from}|${to}`);
  const add = (
    rule: CombinationRule,
    chainEdges: (Edge | undefined)[],
    target: TargetValue | undefined,
    extra: ChainStep[] = []
  ): void => {
    if (target === undefined || chainEdges.some((edge) => edge === undefined)) return;
    combinations.push(
      build(
        'combination',
        rule,
        chainEdges.filter((edge): edge is Edge => edge !== undefined),
        target,
        extra
      )
    );
  };

  for (const fn of nodes.values()) {
    if (fn.kind !== 'db_function' || fn.attrs.definer !== true || fn.attrs.caller_check === true)
      continue;
    const execute = edgeOf('may_execute', 'role:anon', fn.natural);
    if (execute === undefined) continue;
    for (const write of outgoing.get(fn.natural) ?? []) {
      if (write.kind !== 'may_write') continue;
      add(
        'anon-definer-writes-target',
        [edgeOf('acts_as', 'entry:anonymous', 'role:anon'), execute, write],
        targetOf(write.to)
      );
    }
  }

  for (const fn of nodes.values()) {
    if (fn.kind !== 'edge_function' || fn.attrs.verify_jwt !== false || fn.attrs.auth_call === true)
      continue;
    const call = edgeOf('may_call', 'entry:anonymous', fn.natural);
    const role = edgeOf('acts_as', fn.natural, 'role:service_role');
    if (call === undefined || role === undefined) continue;
    const reached = (outgoing.get(fn.natural) ?? []).filter(
      (edge) =>
        (edge.kind === 'may_write' || edge.kind === 'may_read') &&
        edge.attrs.as === 'service_role' &&
        targetOf(edge.to) !== undefined
    );
    if (reached.length === 0)
      add('jwt-off-service-role-target', [call, role], targetOf('role:service_role'));
    for (const edge of reached) add('jwt-off-service-role-target', [call, edge], targetOf(edge.to));
  }

  for (const table of nodes.values()) {
    if (table.kind !== 'table' || targetOf(table.natural) === undefined) continue;
    for (const [role, entry] of [
      ['role:anon', 'entry:anonymous'],
      ['role:authenticated', 'entry:signed_in'],
    ] as const) {
      const open = (incoming.get(table.natural) ?? []).find(
        (edge) =>
          edge.from === role &&
          (edge.attrs.via === 'no_rls' || edge.attrs.via === 'policy_always_true')
      );
      if (open === undefined) continue;
      add('target-table-exposed', [edgeOf('acts_as', entry, role), open], targetOf(table.natural));
      break;
    }
  }

  for (const trigger of outgoing.get('entry:pull_request') ?? []) {
    if (trigger.kind !== 'can_trigger') continue;
    for (const hold of outgoing.get(trigger.to) ?? []) {
      if (hold.kind !== 'holds') continue;
      const secret = nodes.get(hold.to);
      if (!['deploy', 'provider', 'signing'].includes(text(secret?.attrs.class))) continue;
      add('contributor-workflow-secret', [trigger, hold], targetOf(hold.to));
    }
  }

  for (const replace of outgoing.get('entry:compromised_dependency') ?? []) {
    if (replace.kind !== 'may_replace') continue;
    for (const use of outgoing.get(replace.to) ?? []) {
      if (use.kind !== 'used_by') continue;
      const handles = nodes.get(use.to)?.attrs.handles;
      const sensitive = Array.isArray(handles)
        ? handles.filter((h): h is string => h === 'sign_in' || h === 'payment')
        : [];
      if (sensitive.length === 0) continue;
      add('exploited-dependency-sensitive-app', [replace, use], {
        value: 8,
        reason: `handles ${sensitive.map((h) => (h === 'sign_in' ? 'sign-in' : 'payment')).join(' and ')}`,
      });
    }
  }

  for (const read of outgoing.get('entry:repository_reader') ?? []) {
    if (read.kind !== 'can_read_value') continue;
    const holders = (incoming.get(read.to) ?? []).filter((edge) => edge.kind === 'holds');
    if (holders.length === 0) continue;
    const extra: ChainStep[] = holders.slice(0, 5).map((hold) => ({
      text: stepText(hold),
      kind: hold.kind,
      from: hold.from,
      to: hold.to,
      evidence: hold.evidence,
      edge_id: hold.id ?? null,
      strength: strengthOf(hold),
      lowered: hold.mark ?? null,
      finding_ids: [],
    }));
    // A test value, or one the scanner rated low, lowers the step like a reviewed mark does.
    const lowReason = text(read.attrs.low_reason);
    add(
      'tree-secret-is-workflow-secret',
      [lowReason === '' ? read : { ...read, mark: lowReason }],
      targetOf(read.to) ?? { value: 7, reason: 'is a workflow secret' },
      extra
    );
  }

  // One record per key: the same combination read twice (two writes of one table) is one.
  const unique = new Map<string, ChainRecord>();
  for (const chain of [...keptPaths, ...combinations])
    if (!unique.has(chain.key)) unique.set(chain.key, chain);
  return {
    chains: [...unique.values()],
    derived: { nodes: derivedNodes, edges: derivedEdges },
    counts: {
      paths: keptPaths.length,
      combinations: combinations.length,
      paths_not_kept: paths.length - keptPaths.length,
    },
  };
}

/** Maximum directed hops considered when computing downstream blast radius. */
export const BLAST_RADIUS_MAX_HOPS = 6;

export interface BlastRadiusInput {
  readonly nodes: readonly GraphNodeInput[];
  readonly edges: readonly (GraphEdgeInput & { id?: string })[];
  readonly findings: readonly ChainFinding[];
  /** Natural keys explicitly identified as crown jewels (admin marks, DSPM, cloud resources). */
  readonly crownJewels?: ReadonlySet<string>;
  /** Admin target marks overriding default rule-based targets, by natural key. */
  readonly marks?: ReadonlyMap<string, { target: boolean; reason: string }>;
}

export interface FindingBlastRadius {
  readonly finding_id: string;
  readonly start_node: string | null;
  readonly blast_radius_nodes: number;
  readonly reachable_crown_jewels: number;
  readonly crown_jewel_names: readonly string[];
  readonly internet_exposed: boolean;
}

/**
 * Pure deterministic blast-radius computation for findings positioned on a graph.
 * Walks forward directed reachability (up to BLAST_RADIUS_MAX_HOPS) to count impacted
 * downstream nodes and reachable crown jewels, and walks reverse edges to determine whether
 * an unauthenticated/public entry point (`entry:anonymous` or `entry:share_link`) reaches
 * the finding's node.
 */
export function computeBlastRadius(input: BlastRadiusInput): Map<string, FindingBlastRadius> {
  const nodes = new Map<string, GraphNodeInput>(input.nodes.map((node) => [node.natural, node]));
  const outgoing = new Map<string, GraphEdgeInput[]>();
  const incoming = new Map<string, GraphEdgeInput[]>();
  for (const edge of input.edges) {
    if (edge.kind === 'finding_on') continue;
    const out = outgoing.get(edge.from) ?? [];
    out.push(edge);
    outgoing.set(edge.from, out);
    const inc = incoming.get(edge.to) ?? [];
    inc.push(edge);
    incoming.set(edge.to, inc);
  }

  const isCrownJewel = (natural: string): boolean => {
    if (input.crownJewels?.has(natural)) return true;
    const mark = input.marks?.get(natural);
    if (mark !== undefined) return mark.target;
    const node = nodes.get(natural);
    return node?.target !== undefined && node.target.value >= 7;
  };

  // Precompute nodes reachable from public entry points via active edges.
  const internetReachable = new Set<string>();
  const publicStarts = ['entry:anonymous', 'entry:share_link'].filter((k) => nodes.has(k));
  const pubQueue: { at: string; depth: number }[] = publicStarts.map((at) => ({ at, depth: 0 }));
  for (const s of publicStarts) internetReachable.add(s);
  let head = 0;
  while (head < pubQueue.length) {
    const current = pubQueue[head];
    head += 1;
    if (current === undefined || current.depth >= BLAST_RADIUS_MAX_HOPS) continue;
    for (const edge of outgoing.get(current.at) ?? []) {
      if (edge.strength < FOLLOW_MIN || NOT_WALKED.has(edge.kind)) continue;
      if (internetReachable.has(edge.to)) continue;
      internetReachable.add(edge.to);
      pubQueue.push({ at: edge.to, depth: current.depth + 1 });
    }
  }

  const result = new Map<string, FindingBlastRadius>();
  for (const finding of input.findings) {
    const start = findingNode(finding, nodes) ?? null;
    if (start === null) {
      result.set(finding.id, {
        finding_id: finding.id,
        start_node: null,
        blast_radius_nodes: 0,
        reachable_crown_jewels: 0,
        crown_jewel_names: [],
        internet_exposed: false,
      });
      continue;
    }

    const visited = new Set<string>([start]);
    const jewels = new Set<string>();
    if (isCrownJewel(start)) jewels.add(start);
    const queue: { at: string; depth: number }[] = [{ at: start, depth: 0 }];
    let idx = 0;
    while (idx < queue.length) {
      const current = queue[idx];
      idx += 1;
      if (current === undefined || current.depth >= BLAST_RADIUS_MAX_HOPS) continue;
      for (const edge of outgoing.get(current.at) ?? []) {
        if (
          edge.kind === 'finding_on' ||
          edge.kind === 'may_replace' ||
          edge.kind === 'can_read_value'
        )
          continue;
        if (edge.strength < FOLLOW_MIN && edge.kind !== 'used_by') continue;
        if (visited.has(edge.to)) continue;
        visited.add(edge.to);
        if (isCrownJewel(edge.to)) jewels.add(edge.to);
        queue.push({ at: edge.to, depth: current.depth + 1 });
      }
      // Secrets held by workflows impact every workflow holding them and its downstream targets.
      if (current.at.startsWith('secret:')) {
        for (const edge of incoming.get(current.at) ?? []) {
          if (edge.kind !== 'holds' || visited.has(edge.from)) continue;
          visited.add(edge.from);
          if (isCrownJewel(edge.from)) jewels.add(edge.from);
          queue.push({ at: edge.from, depth: current.depth + 1 });
        }
      }
    }

    const crownJewelNames = [...jewels]
      .map((nat) => nodes.get(nat)?.label ?? nat)
      .sort((a, b) => a.localeCompare(b))
      .slice(0, 10);

    result.set(finding.id, {
      finding_id: finding.id,
      start_node: start,
      blast_radius_nodes: Math.max(0, visited.size - 1),
      reachable_crown_jewels: jewels.size,
      crown_jewel_names: crownJewelNames,
      internet_exposed: internetReachable.has(start),
    });
  }

  return result;
}
