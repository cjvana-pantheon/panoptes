// The security rundown: open findings, cases, alerts and high-impact attack paths in one ranked
// list. It reads only what the desk already stores. Every reason it gives is a closed code with
// numbers computed here; stored text and graph labels reach the output only as untrusted text.
import {
  FINDING_SOURCES,
  PROVIDER_FRESH_MS,
  SEVERITIES,
  deploymentStatusSchema,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { actingAccountId } from './call-events.js';
import { alertsSearch } from './cases.js';
import {
  clockPolicySchema,
  dualClockSummarySchema,
  evaluateRundownDualClocks,
  loadEffectiveClockRules,
  policyDivergenceSchema,
} from './clock-policy.js';
import {
  CURSOR_TIME_FORMAT,
  actorAllows,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
} from './define.js';
import { GRAPH_EDGE_KINDS } from './graph/model.js';
import { repoScopeSql } from './repo-scope.js';
import { repoNameSchema } from './repos.js';
import { receiptContext, ticketContext } from './ticket-receipt.js';

const HOUR_MS = 3_600_000;
const DAY_MS = 24 * HOUR_MS;
const MAX_PATH_STEPS = 8;

export const RUNDOWN_KINDS = ['finding', 'alert', 'case', 'chain'] as const;
export const RUNDOWN_SEGMENTS = ['act_now', 'this_week', 'watching'] as const;
export const RUNDOWN_DUE_FILTERS = ['all', 'overdue', 'week', 'future', 'none'] as const;
export const rundownOwnerFilterSchema = z.union([
  z.enum(['all', 'mine', 'unassigned']),
  z.guid().toLowerCase(),
]);
export type RundownOwnerFilter = z.output<typeof rundownOwnerFilterSchema>;
export type RundownDueFilter = (typeof RUNDOWN_DUE_FILTERS)[number];

/** Why an item sits where it does. The site and other clients may word a code themselves. */
export const RUNDOWN_REASONS = [
  'overdue',
  'untriaged',
  'exploited',
  'attack_path',
  'live_confirmed',
  'exploit_available',
  'exposed_domain',
  'overly_permissive',
  'sensitive_data',
  'critical',
  'high',
  'due_soon',
  'no_owner',
  'inactive_owner',
  'due_later',
  'investigating',
  'no_deadline',
] as const;
type Reason = (typeof RUNDOWN_REASONS)[number];

export const rundownPathStepSchema = z.object({
  kind: z.string(),
  label: untrustedTextSchema,
  via: z.string().nullable(),
});
export type RundownPathStep = z.infer<typeof rundownPathStepSchema>;

const item = z.object({
  kind: z.enum(RUNDOWN_KINDS),
  id: z.guid(),
  rank: z.int(),
  segment: z.enum(RUNDOWN_SEGMENTS),
  /** Plain-English reason explaining why this item is placed in its segment, with exact due date. */
  segment_reason: z.string(),
  title: untrustedTextSchema,
  /** One short line per reason, built from fixed words and computed numbers only. */
  why: z.array(z.string()).min(1),
  reasons: z.array(z.enum(RUNDOWN_REASONS)).min(1),
  severity: z.enum(SEVERITIES),
  /** A finding, case or chain status, or an alert state. */
  status: z.enum(['open', 'triaged', 'awaiting_promotion', 'new', 'investigating']),
  /** Where a finding came from. Null for a case, alert or chain. */
  source: z.enum(FINDING_SOURCES).nullable(),
  ...ticketContext,
  /** Registered asset key for findings (e.g. repo:<repo> or pull:<repo>#<n>), or null. */
  asset_key: untrustedTextSchema.nullable(),
  /** Resolved repository name (from asset, PR asset, intake receipt, chain, or location). */
  repo: untrustedTextSchema.nullable(),
  /** Resolved branch name or pull request label (e.g. main or PR #42), or null. */
  branch_or_pr: untrustedTextSchema.nullable(),
  /** Source file path from finding location metadata, or null. */
  source_path: untrustedTextSchema.nullable(),
  owner_account_id: z.guid().nullable(),
  owner_name: untrustedTextSchema.nullable(),
  owner_inactive: z.boolean(),
  mine: z.boolean(),
  due_at: z.date().nullable(),
  overdue: z.boolean(),
  opened_at: z.date(),
  /** Reconciled work queue deadline (workflow_policy) vs compliance framework SLA (compliance_sla_rules). */
  dual_clocks: dualClockSummarySchema,
  /** Ordered attack path steps from entry point to target, or null when no open chain links it. */
  path: z.array(rundownPathStepSchema).min(1).nullable(),
  /** Open chain id backing path (equal to id when kind is chain), or null. */
  chain_id: z.guid().nullable(),
  /** True when linked to a known exploited advisory (CISA KEV or intel_items.exploited). */
  exploited: z.boolean(),
  /** True when a public exploit is recorded for the linked advisory. */
  exploit_available: z.boolean(),
  /** True when exposed via watched domain, overly permissive CIEM entry or exposed sensitive data. */
  exposed: z.boolean(),
  /** Deployment correlation status for findings against deployed_commits; unknown for non-findings. */
  deployment_status: deploymentStatusSchema,
});
const totals = z.object({
  open: z.int(),
  act_now: z.int(),
  this_week: z.int(),
  watching: z.int(),
  overdue: z.int(),
  unassigned: z.int(),
});
const coverage = z.object({
  workspaces: z.int(),
  feeds: z.int(),
  feeds_fresh: z.int(),
});
const output = pageSchema(item).extend({
  at: z.date(),
  totals,
  coverage,
  can_triage: z.boolean(),
  clock_policy: clockPolicySchema,
  policy_divergences: z.array(policyDivergenceSchema),
});
export type Rundown = z.infer<typeof output>;

// The instant of the first page, then the ordering fields of the last row returned.
const after = cursorSchema(
  z.tuple([
    cursorTimePart,
    z.enum(['0', '1', '2']),
    z.enum(['0', '1']),
    z.enum(['0', '1', '2', '3']),
    z.enum(['1', '2', '3', '4', '5']),
    z.union([cursorTimePart, z.literal('undated')]),
    cursorTimePart,
    z.enum(RUNDOWN_KINDS),
    cursorUuidPart,
  ])
);
type Cursor = z.infer<typeof after>;

export interface RundownFilters {
  readonly owner?: RundownOwnerFilter | undefined;
  readonly due?: RundownDueFilter | undefined;
  readonly repo?: string | undefined;
  readonly me?: string | null | undefined;
}

const row = z.object({
  kind: z.enum(RUNDOWN_KINDS),
  id: z.guid(),
  rank: z.int(),
  seg: z.int().min(0).max(2),
  late: z.int().min(0).max(1),
  boost: z.int().min(0).max(3),
  sev: z.int().min(1).max(5),
  title: z.string(),
  severity: z.enum(SEVERITIES),
  status: item.shape.status,
  source: z.enum(FINDING_SOURCES).nullable(),
  owner_account_id: z.guid().nullable(),
  holder_id: z.guid().nullable(),
  owner_name: z.string().nullable(),
  due_at: z.date().nullable(),
  overdue: z.boolean(),
  opened_at: z.date(),
  reopened_at: z.date().nullable(),
  verified_absent_at: z.date().nullable(),
  last_seen_at: z.date().nullable(),
  chain_id: z.guid().nullable(),
  chain_severity: z.enum(SEVERITIES).nullable(),
  live_confirmed: z.boolean(),
  exploited: z.boolean(),
  exploit_available: z.boolean(),
  exposed_domain: z.boolean(),
  overly_permissive: z.boolean(),
  sensitive_data: z.boolean(),
  deployment_status: deploymentStatusSchema,
  asset_key: z.string().nullable(),
  repo_name: z.string().nullable(),
  repository: z.string().nullable(),
  workspace: z.string().nullable(),
  source_path: z.string().nullable(),
  direct_branch_or_pr: z.string().nullable(),
  receipt_branch: z.string().nullable(),
  chain_branch: z.string().nullable(),
  seen_on: z.record(z.string(), z.unknown()).nullable(),
  due_pointer: z.string(),
  opened_pointer: z.string(),
});
type Row = z.infer<typeof row>;

const EDGE_KIND_SET = new Set<string>(GRAPH_EDGE_KINDS);
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const storedStepSchema = z.object({
  kind: z.string().optional(),
  from: z.string().nullable().optional(),
  to: z.string().optional(),
  from_id: z.string().nullable().optional(),
  to_id: z.string().nullable().optional(),
});

const chainPathRowSchema = z.object({
  id: z.guid(),
  kind: z.string(),
  entry_node: z.guid(),
  target_node: z.guid(),
  steps: z.array(z.unknown()),
});

const nodeLookupSchema = z.object({
  id: z.guid(),
  kind: z.string(),
  label: z.string(),
});

function parseNatural(natural: string | null | undefined): { kind: string; label: string } | null {
  if (!natural) return null;
  const idx = natural.indexOf(':');
  if (idx <= 0) return { kind: 'node', label: natural };
  return { kind: natural.slice(0, idx), label: natural.slice(idx + 1) || natural };
}

function safeVia(kind: string | undefined): string | null {
  if (!kind) return null;
  return EDGE_KIND_SET.has(kind) ? kind : null;
}

function latestBranchFromSeenOn(seenOn: Record<string, unknown> | null): string | null {
  if (!seenOn) return null;
  let bestBranch: string | null = null;
  let bestStamp = '';
  for (const [branch, stamp] of Object.entries(seenOn)) {
    const cleanBranch = branch.trim();
    if (!cleanBranch || cleanBranch.length > 256) continue;
    const stampStr = typeof stamp === 'string' ? stamp : '';
    if (
      bestBranch === null ||
      stampStr > bestStamp ||
      (stampStr === bestStamp && cleanBranch < bestBranch)
    ) {
      bestBranch = cleanBranch;
      bestStamp = stampStr;
    }
  }
  return bestBranch;
}

function resolveBranchOrPr(entry: Row): string | null {
  if (entry.direct_branch_or_pr) return entry.direct_branch_or_pr;
  if (entry.chain_branch) return entry.chain_branch;
  if (entry.receipt_branch) return entry.receipt_branch;
  return latestBranchFromSeenOn(entry.seen_on);
}

/** Loads stepped attack paths for all chain ids referenced on the current page. */
async function loadPaths(
  db: TransactionSql,
  chainIds: readonly string[]
): Promise<Map<string, RundownPathStep[]>> {
  const paths = new Map<string, RundownPathStep[]>();
  if (chainIds.length === 0) return paths;
  const chainRows = (
    await db`
      select c.id, c.kind, c.entry_node, c.target_node, c.steps
      from chains c
      where c.id = any(${[...chainIds]}::uuid[])`
  ).map((raw) => chainPathRowSchema.parse(raw));
  if (chainRows.length === 0) return paths;

  const nodeIds = new Set<string>();
  for (const chain of chainRows) {
    nodeIds.add(chain.entry_node);
    nodeIds.add(chain.target_node);
    for (const rawStep of chain.steps) {
      const step = storedStepSchema.safeParse(rawStep);
      if (!step.success) continue;
      if (step.data.from_id && UUID_PATTERN.test(step.data.from_id)) nodeIds.add(step.data.from_id);
      if (step.data.to_id && UUID_PATTERN.test(step.data.to_id)) nodeIds.add(step.data.to_id);
    }
  }
  const nodesById = new Map<string, { kind: string; label: string }>();
  if (nodeIds.size > 0) {
    const nodeRows = await db`
      select id, kind, label from graph_nodes where id = any(${[...nodeIds]}::uuid[])`;
    for (const raw of nodeRows) {
      const parsed = nodeLookupSchema.parse(raw);
      nodesById.set(parsed.id, { kind: parsed.kind, label: parsed.label });
    }
  }

  for (const chain of chainRows) {
    const edgeSteps = chain.steps
      .map((raw) => storedStepSchema.safeParse(raw))
      .filter((parsed) => parsed.success && parsed.data.kind !== 'target')
      .map((parsed) => parsed.data);

    const out: RundownPathStep[] = [];
    const seenIds = new Set<string>();
    const first = edgeSteps[0];
    const entryNode =
      (first?.from_id ? nodesById.get(first.from_id) : undefined) ??
      nodesById.get(chain.entry_node) ??
      parseNatural(first?.from);
    if (entryNode) {
      out.push({ kind: entryNode.kind, label: untrusted(entryNode.label), via: null });
      seenIds.add(first?.from_id ?? chain.entry_node);
    }

    for (let i = 0; i < edgeSteps.length && out.length < MAX_PATH_STEPS; i += 1) {
      const step = edgeSteps[i];
      if (!step) continue;
      const destId = step.to_id ?? (i === edgeSteps.length - 1 ? chain.target_node : null);
      if (destId && seenIds.has(destId)) continue;
      const destNode =
        (destId ? nodesById.get(destId) : undefined) ??
        parseNatural(step.to) ??
        (i === edgeSteps.length - 1 ? nodesById.get(chain.target_node) : undefined);
      if (!destNode) continue;
      if (destId) seenIds.add(destId);
      out.push({
        kind: destNode.kind,
        label: untrusted(destNode.label),
        via: safeVia(step.kind),
      });
    }

    if (out.length <= 1) {
      const targetNode = nodesById.get(chain.target_node);
      if (targetNode && !seenIds.has(chain.target_node)) {
        out.push({
          kind: targetNode.kind,
          label: untrusted(targetNode.label),
          via: chain.kind === 'combination' ? 'combination' : 'path',
        });
      }
    }
    if (out.length > 0) paths.set(chain.id, out);
  }
  return paths;
}

function span(ms: number): string {
  if (ms < HOUR_MS) return 'less than 1 hour';
  if (ms < DAY_MS) {
    const hours = Math.floor(ms / HOUR_MS);
    return hours === 1 ? '1 hour' : hours + ' hours';
  }
  const days = Math.floor(ms / DAY_MS);
  return days === 1 ? '1 day' : days + ' days';
}
const SEVERITY_LINE = { critical: 'Critical severity', high: 'High severity' } as const;

function utcDateText(value: Date): string {
  return value.toISOString().slice(0, 10);
}

function dueContextLabel(due: Date, at: Date): string {
  const iso = utcDateText(due);
  const left = due.getTime() - at.getTime();
  if (left < 0) return `overdue since ${iso}`;
  if (left <= 7 * DAY_MS) return `due ${iso}`;
  const monthsDiff =
    (due.getUTCFullYear() - at.getUTCFullYear()) * 12 + (due.getUTCMonth() - at.getUTCMonth());
  if (monthsDiff === 1) return `due next month: ${iso}`;
  return `due ${iso}`;
}

/** Plain-English explanation of why this item sits in its segment, always including exact due date when present. */
export function explainSegment(
  entry: Pick<
    Row,
    | 'kind'
    | 'status'
    | 'severity'
    | 'due_at'
    | 'chain_id'
    | 'chain_severity'
    | 'exploited'
    | 'exploit_available'
    | 'exposed_domain'
    | 'overly_permissive'
    | 'sensitive_data'
  >,
  segment: (typeof RUNDOWN_SEGMENTS)[number],
  at: Date
): string {
  const due = entry.due_at;
  const left = due === null ? null : due.getTime() - at.getTime();
  const dueClause = due === null ? '' : ` (${dueContextLabel(due, at)})`;

  if (segment === 'act_now') {
    const triggers: string[] = [];
    if (left !== null && left < 0) triggers.push('Overdue');
    if (entry.exploited) triggers.push('Known exploited (KEV)');
    if (
      entry.chain_id !== null &&
      (entry.severity === 'critical' ||
        entry.severity === 'high' ||
        entry.chain_severity === 'critical' ||
        entry.chain_severity === 'high')
    ) {
      triggers.push(
        entry.kind === 'chain'
          ? 'High-impact open attack path'
          : 'Connected to high-impact attack path'
      );
    }
    if (entry.severity === 'critical') triggers.push('Critical severity');
    if (entry.kind === 'alert' && entry.status === 'new') {
      triggers.push('New alert awaiting triage');
    }
    const reasonText = triggers.length > 0 ? triggers.join('; ') : 'Immediate action required';
    return `In Act Now: ${reasonText}${dueClause}`;
  }

  if (segment === 'this_week') {
    const triggers: string[] = [];
    if (left !== null && left >= 0 && left <= 7 * DAY_MS) {
      triggers.push('Due within 7 days');
    }
    if (entry.severity === 'high') {
      if (entry.kind === 'finding' && entry.status === 'open') {
        triggers.push('High-severity finding awaiting triage');
      } else if (entry.kind === 'finding' && entry.status === 'awaiting_promotion') {
        triggers.push('High-severity finding fixed pending verification');
      } else if (entry.kind === 'finding') {
        triggers.push('High-severity finding');
      } else if (entry.kind === 'case') {
        triggers.push('High-severity case');
      } else {
        triggers.push('High severity');
      }
    }
    if (entry.exploit_available) triggers.push('Public exploit available');
    if (entry.chain_id !== null) triggers.push('Connected to an open attack path');
    if (
      (entry.exposed_domain || entry.overly_permissive || entry.sensitive_data) &&
      entry.severity === 'medium'
    ) {
      triggers.push('Exposed medium-severity finding');
    }
    const reasonText = triggers.length > 0 ? triggers.join('; ') : 'Prioritized for this week';
    return `In This Week: ${reasonText}${dueClause}`;
  }

  if (due !== null) {
    return `In Watching: Scheduled follow-up (${dueContextLabel(due, at)})`;
  }
  if (entry.kind === 'alert') {
    return 'In Watching: Alert under investigation (no deadline)';
  }
  return 'In Watching: Monitoring backlog (no deadline)';
}

/** The reasons for an item, most pressing first, each with its line. */
function explain(
  entry: Pick<
    Row,
    | 'kind'
    | 'status'
    | 'severity'
    | 'due_at'
    | 'owner_account_id'
    | 'holder_id'
    | 'chain_id'
    | 'live_confirmed'
    | 'exploited'
    | 'exploit_available'
    | 'exposed_domain'
    | 'overly_permissive'
    | 'sensitive_data'
  >,
  at: Date
): { reasons: Reason[]; why: string[] } {
  const found: [Reason, string][] = [];
  const due = entry.due_at;
  const left = due === null ? null : due.getTime() - at.getTime();
  if (left !== null && left < 0) found.push(['overdue', 'Overdue by ' + span(-left)]);
  if (entry.kind === 'alert' && entry.status === 'new')
    found.push(['untriaged', 'New alert, not triaged']);
  if (entry.exploited) found.push(['exploited', 'Known exploited (KEV)']);
  if (entry.chain_id !== null)
    found.push([
      'attack_path',
      entry.kind === 'chain' ? 'Open attack path' : 'Connected to an open attack path',
    ]);
  if (entry.live_confirmed) found.push(['live_confirmed', 'Confirmed in live catalog']);
  if (!entry.exploited && entry.exploit_available)
    found.push(['exploit_available', 'Public exploit available']);
  if (entry.exposed_domain) found.push(['exposed_domain', 'On a watched external domain']);
  if (entry.overly_permissive) found.push(['overly_permissive', 'Overly permissive access']);
  if (entry.sensitive_data) found.push(['sensitive_data', 'Touches exposed sensitive data']);
  if (entry.severity === 'critical' || entry.severity === 'high')
    found.push([entry.severity, SEVERITY_LINE[entry.severity]]);
  if (left !== null && left >= 0 && left <= 7 * DAY_MS)
    found.push(['due_soon', 'Due in ' + span(left)]);
  const pressing = found.length > 0;
  // Only findings and cases have an owner. A suspended owner holds the work until someone claims it.
  if ((entry.kind === 'finding' || entry.kind === 'case') && entry.holder_id === null)
    found.push(
      entry.owner_account_id === null
        ? ['no_owner', 'No owner']
        : ['inactive_owner', 'Owner is inactive']
    );
  if (!pressing) {
    if (left !== null) found.push(['due_later', 'Due in ' + span(left)]);
    else if (entry.kind === 'alert') found.push(['investigating', 'Under investigation']);
    else found.push(['no_deadline', 'No deadline']);
  }
  return { reasons: found.map(([code]) => code), why: found.map(([, line]) => line) };
}

// Open findings and cases come from the ticket view. An alert is listed while it is new or under
// investigation, unless an open case holds it: then the case stands for it. Open high/critical
// attack-path chains surface directly unless an active finding already carries them. All exposure
// and advisory lookups are pre-aggregated in materialized CTEs and hash-joined once per call so
// page rows and totals execute in a single pass without correlated table scans.
export const rundownQuery = (
  db: TransactionSql,
  at: Date,
  alerts: boolean,
  limit: number,
  cursor?: Cursor,
  filters: RundownFilters = {}
) => {
  const repoFilter = filters.repo;
  const ownerFilter = filters.owner ?? 'all';
  const dueFilter = filters.due ?? 'all';
  const me = filters.me ?? null;

  const ownerPredicate =
    ownerFilter === 'all'
      ? db``
      : ownerFilter === 'mine'
        ? me !== null
          ? db`and kind in ('finding', 'case') and holder_id = ${me}::uuid`
          : db`and false`
        : ownerFilter === 'unassigned'
          ? db`and kind in ('finding', 'case') and holder_id is null`
          : db`and kind in ('finding', 'case') and holder_id = ${ownerFilter}::uuid`;

  const duePredicate =
    dueFilter === 'all'
      ? db``
      : dueFilter === 'overdue'
        ? db`and due_at is not null and due_at < ${at}`
        : dueFilter === 'week'
          ? db`and due_at is not null and due_at >= ${at} and due_at <= ${at}::timestamptz + interval '7 days'`
          : dueFilter === 'future'
            ? db`and due_at is not null and due_at > ${at}::timestamptz + interval '7 days'`
            : db`and due_at is null`;

  return db`
with active_findings as materialized (
  select f.id, f.asset_id, f.source, f.rule_id, f.evidence, f.location, f.seen_on,
    f.reopened_at, f.verified_absent_at, f.last_seen_at,
    a.kind as asset_kind, a.key as asset_key, r.id as repo_id,
    case
      when coalesce(parent.key, a.key) like 'repo:%' then substr(coalesce(parent.key, a.key), 6)
      when a.key ~ '^pull:[^#]+#[0-9]+$' then regexp_replace(a.key, '^pull:([^#]+)#[0-9]+$', '\\1')
      when jsonb_typeof(f.location -> 'repository') = 'string'
        and length(btrim(f.location ->> 'repository')) between 1 and 295
        then btrim(f.location ->> 'repository')
      when jsonb_typeof(f.location -> 'repo') = 'string'
        and length(btrim(f.location ->> 'repo')) between 1 and 295
        then btrim(f.location ->> 'repo')
    end as repo_name,
    case
      when jsonb_typeof(f.location -> 'workspace') = 'string'
        and length(btrim(f.location ->> 'workspace')) between 1 and 300
        then btrim(f.location ->> 'workspace')
    end as loc_workspace,
    case
      when jsonb_typeof(f.location -> 'path') = 'string'
        and length(btrim(f.location ->> 'path')) between 1 and 1024
        then btrim(f.location ->> 'path')
      when jsonb_typeof(f.location -> 'file') = 'string'
        and length(btrim(f.location ->> 'file')) between 1 and 1024
        then btrim(f.location ->> 'file')
    end as source_path,
    case
      when a.key ~ '^pull:[^#]+#[0-9]+$'
        then 'PR #' || regexp_replace(a.key, '^pull:[^#]+#([0-9]+)$', '\\1')
      when jsonb_typeof(f.location -> 'branch') = 'string'
        and length(btrim(f.location ->> 'branch')) between 1 and 256
        then btrim(f.location ->> 'branch')
    end as direct_branch_or_pr
  from findings f
    left join assets a on a.id = f.asset_id
    left join assets parent on parent.id = a.parent_id and parent.kind = 'repo'
    left join repos r on coalesce(parent.key, a.key) = 'repo:' || r.name
  where f.status in ('open', 'triaged', 'awaiting_promotion')
    ${
      repoFilter !== undefined
        ? db`and (
            ${repoScopeSql(db, repoFilter, true, { asset: 'a', parent: 'parent' })}
            or (jsonb_typeof(f.location -> 'repository') = 'string' and btrim(f.location ->> 'repository') = ${repoFilter})
            or (jsonb_typeof(f.location -> 'repo') = 'string' and btrim(f.location ->> 'repo') = ${repoFilter})
            or exists (
              select 1 from intake_entries ie join intake_reports ir on ir.id = ie.report_id
              where ie.finding_id = f.id and ir.repository = ${repoFilter}
            )
          )`
        : db``
    }
), repo_deployments as materialized (
  select
    dc.repo_name,
    max(dc.commit_sha) filter (where dc.environment = 'production') as prod_sha,
    max(dc.commit_sha) filter (where dc.environment = 'staging') as staging_sha,
    coalesce(r.sync_state -> 'main' ->> 'commit', r.sync_state -> 'master' ->> 'commit') as main_sha
  from deployed_commits dc
    left join repos r on r.name = dc.repo_name
  group by dc.repo_name, r.sync_state
), open_chains as materialized (
  select c.id, c.entry_node, c.target_node, c.steps, c.score, c.severity, c.title, c.rule,
    c.repo, c.branch, c.first_seen_at, (c.live_state = 'confirmed') as live_confirmed
  from chains c
  where c.status = 'open' and c.live_state <> 'contradicted'
), chain_nodes as materialized (
  select oc.id as chain_id, oc.entry_node as node_id from open_chains oc
  union
  select oc.id as chain_id, oc.target_node as node_id from open_chains oc
  union
  select oc.id as chain_id, (s ->> 'to_id')::uuid as node_id
  from open_chains oc
    cross join lateral jsonb_array_elements(oc.steps) s
  where (s ->> 'to_id') ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
), chain_finding_links as materialized (
  select oc.id as chain_id, fid.id::uuid as finding_id
  from open_chains oc
    cross join lateral jsonb_array_elements(oc.steps) s
    cross join lateral jsonb_array_elements_text(
      case when jsonb_typeof(s -> 'finding_ids') = 'array' then s -> 'finding_ids' else '[]'::jsonb end
    ) fid(id)
  where fid.id ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
  union
  select cn.chain_id, (fn.attrs ->> 'finding_id')::uuid as finding_id
  from graph_nodes fn
    join graph_edges fe on fe.from_node = fn.id and fe.kind = 'finding_on' and fe.gone_at is null
    join chain_nodes cn on cn.node_id = fe.to_node
  where fn.kind = 'finding' and fn.gone_at is null
    and (fn.attrs ->> 'finding_id') ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
), active_linked_chains as materialized (
  select distinct cfl.chain_id
  from chain_finding_links cfl
    join active_findings af on af.id = cfl.finding_id
), best_finding_chain as materialized (
  select distinct on (cfl.finding_id)
    cfl.finding_id,
    oc.id as chain_id,
    oc.severity as chain_severity,
    oc.live_confirmed
  from chain_finding_links cfl
    join open_chains oc on oc.id = cfl.chain_id
  order by cfl.finding_id, (oc.severity in ('critical', 'high')) desc, oc.live_confirmed desc, oc.score desc, oc.id
), open_intel_matches as materialized (
  select m.finding_id, m.intel_item_id, ii.exploited, ii.exploit_available, ii.identifiers
  from intel_matches m
    join active_findings af on af.id = m.finding_id
    join intel_items ii on ii.id = m.intel_item_id
  where m.state = 'open' and m.finding_id is not null
), intel_item_signals as materialized (
  select
    o.intel_item_id,
    bool_or(s.kev) as kev,
    bool_or(cardinality(s.exploit_sources) > 0) as has_exploit
  from (select distinct intel_item_id, identifiers from open_intel_matches) o
    cross join lateral jsonb_array_elements_text(o.identifiers) ident(cve)
    join intel_signals s on s.cve = ident.cve
  group by o.intel_item_id
), finding_intel as materialized (
  select
    o.finding_id,
    coalesce(bool_or(o.exploited or coalesce(sig.kev, false)), false) as exploited,
    coalesce(bool_or(o.exploit_available or coalesce(sig.has_exploit, false)), false) as exploit_available
  from open_intel_matches o
    left join intel_item_signals sig on sig.intel_item_id = o.intel_item_id
  group by o.finding_id
), watched_domain_keys as materialized (
  select 'domain:' || d.name as asset_key from domains d
  union
  select 'site:' || d.name as asset_key from domains d
), finding_resource_keys as materialized (
  select af.id as finding_id, af.repo_id, ev.res_key
  from active_findings af
    cross join lateral (
      values (af.evidence ->> 'object'), (af.evidence ->> 'table'),
             (af.evidence ->> 'bucket'), (af.evidence ->> 'function'),
             (af.evidence ->> 'resource')
    ) ev(res_key)
  where af.repo_id is not null and ev.res_key is not null
), ciem_overly as materialized (
  select ce.repo_id, ce.resource_name, ce.source_path
  from ciem_access_entries ce
  where ce.overly_permissive and ce.repo_id is not null
), ciem_repos as materialized (
  select distinct repo_id from ciem_overly
), ciem_resources as materialized (
  select distinct repo_id, resource_name from ciem_overly
), ciem_paths as materialized (
  select distinct repo_id, source_path from ciem_overly where source_path is not null
), finding_ciem_match as materialized (
  select af.id as finding_id
  from active_findings af
    join ciem_repos cr on cr.repo_id = af.repo_id
  where af.rule_id like 'ciem:%'
  union
  select af.id as finding_id
  from active_findings af
    join ciem_paths cp on cp.repo_id = af.repo_id and cp.source_path = af.location ->> 'path'
  where af.repo_id is not null and af.location ->> 'path' is not null
  union
  select frk.finding_id
  from finding_resource_keys frk
    join ciem_resources cr on cr.repo_id = frk.repo_id and cr.resource_name = frk.res_key
), dspm_exposed as materialized (
  select dc.asset_id, dc.repo_id, dc.resource_key, dc.source_path
  from data_classifications dc
  where dc.exposure = 'public'
     or (dc.data_class in ('pii', 'financial', 'credentials')
         and dc.exposure in ('public', 'authenticated'))
), dspm_assets as materialized (
  select distinct asset_id from dspm_exposed where asset_id is not null
), dspm_repos as materialized (
  select distinct repo_id from dspm_exposed where repo_id is not null
), dspm_resources as materialized (
  select distinct repo_id, resource_key from dspm_exposed where repo_id is not null
), dspm_paths as materialized (
  select distinct repo_id, source_path from dspm_exposed
  where repo_id is not null and source_path is not null
), finding_dspm_match as materialized (
  select af.id as finding_id
  from active_findings af
    join dspm_assets da on da.asset_id = af.asset_id
  union
  select af.id as finding_id
  from active_findings af
    join dspm_repos dr on dr.repo_id = af.repo_id
  where af.rule_id like 'dspm:%'
  union
  select af.id as finding_id
  from active_findings af
    join dspm_paths dp on dp.repo_id = af.repo_id and dp.source_path = af.location ->> 'path'
  where af.repo_id is not null and af.location ->> 'path' is not null
  union
  select frk.finding_id
  from finding_resource_keys frk
    join dspm_resources dr on dr.repo_id = frk.repo_id and dr.resource_key = frk.res_key
), items as (
  select t.kind, t.id, t.title, t.severity, t.status, t.opened_at, t.due_at, t.owner_account_id,
    holder.id as holder_id, holder.display_name as owner_name, af.source,
    af.reopened_at, af.verified_absent_at, af.last_seen_at,
    af.asset_key, af.repo_name, af.loc_workspace, af.source_path, af.direct_branch_or_pr,
    af.seen_on,
    chain_match.chain_id,
    chain_match.chain_severity,
    coalesce(chain_match.live_confirmed, false) as live_confirmed,
    coalesce(t.kind = 'finding' and (coalesce(intel_sig.exploited, false) or coalesce(af.evidence ->> 'kev' = 'true', false)), false) as exploited,
    coalesce(t.kind = 'finding' and coalesce(intel_sig.exploit_available, false), false) as exploit_available,
    coalesce(t.kind = 'finding' and af.asset_kind is not null and (
      af.asset_kind in ('domain', 'site') or wdk.asset_key is not null
    ), false) as exposed_domain,
    (t.kind = 'finding' and ciem_match.finding_id is not null) as overly_permissive,
    (t.kind = 'finding' and dspm_match.finding_id is not null) as sensitive_data,
    case
      when t.kind <> 'finding' or rd.repo_name is null then 'unknown'
      when (
        coalesce(af.seen_on, '{}'::jsonb) ?| array['main', 'master', 'production']::text[]
        or af.location ->> 'branch' in ('main', 'master', 'production')
      ) and rd.prod_sha is not null then
        case
          when rd.main_sha is not null and rd.main_sha <> rd.prod_sha then 'ahead_of_prod'
          else 'live_in_prod'
        end
      when af.evidence ->> 'commit' is not null and af.evidence ->> 'commit' = rd.prod_sha then 'live_in_prod'
      when (
        coalesce(af.seen_on, '{}'::jsonb) ?| array['staging', 'stage']::text[]
        or af.location ->> 'branch' in ('staging', 'stage')
        or (af.evidence ->> 'commit' is not null and af.evidence ->> 'commit' = rd.staging_sha)
      ) then 'staging_only'
      else 'unknown'
    end as deployment_status,
    null::text as chain_repo,
    null::text as chain_branch
  from workflow_tickets t
    left join accounts holder on holder.id = t.owner_account_id and holder.disabled_at is null
    left join active_findings af on t.kind = 'finding' and af.id = t.id
    left join repo_deployments rd on t.kind = 'finding' and rd.repo_name = af.repo_name
    left join watched_domain_keys wdk on t.kind = 'finding' and wdk.asset_key = af.asset_key
    left join finding_intel intel_sig on t.kind = 'finding' and intel_sig.finding_id = af.id
    left join best_finding_chain chain_match on t.kind = 'finding' and chain_match.finding_id = af.id
    left join finding_ciem_match ciem_match on t.kind = 'finding' and ciem_match.finding_id = af.id
    left join finding_dspm_match dspm_match on t.kind = 'finding' and dspm_match.finding_id = af.id
  where t.active
    ${repoFilter !== undefined ? db`and t.kind = 'finding' and af.id is not null` : db``}
  union all
  select 'alert', al.id, d.title, al.severity, al.state, al.at, null::timestamptz, null::uuid,
    null::uuid, null::text, null::text,
    null::timestamptz, null::timestamptz, null::timestamptz,
    null::text, null::text, null::text, null::text, null::text,
    null::jsonb,
    null::uuid, null::text, false, false, false, false, false, false, 'unknown'::text,
    null::text, null::text
  from alerts al join detections d on d.id = al.detection_id
  where ${alerts && repoFilter === undefined} and al.state in ('new', 'investigating')
    and not exists (select 1 from cases c where c.id = al.case_id and c.status = 'open')
  union all
  select 'chain', oc.id, coalesce(nullif(oc.title, ''), oc.rule), oc.severity, 'open'::text,
    oc.first_seen_at, null::timestamptz, null::uuid, null::uuid, null::text, null::text,
    null::timestamptz, null::timestamptz, null::timestamptz,
    null::text, nullif(oc.repo, ''), null::text, null::text, null::text,
    null::jsonb,
    oc.id, oc.severity, oc.live_confirmed, false, false, false, false, false, 'unknown'::text,
    nullif(oc.repo, ''), nullif(oc.branch, '')
  from open_chains oc
    left join active_linked_chains alc on alc.chain_id = oc.id
  where oc.severity in ('critical', 'high')
    and alc.chain_id is null
    ${repoFilter !== undefined ? db`and oc.repo = ${repoFilter}` : db``}
), placed as materialized (
  select items.*, coalesce(due_at < ${at}, false) as overdue,
    case
      when due_at < ${at}
        or severity = 'critical'
        or (kind = 'alert' and status = 'new')
        or exploited
        or (
          chain_id is not null
          and (
            severity in ('critical', 'high')
            or chain_severity in ('critical', 'high')
          )
        )
      then 0
      when due_at <= ${at}::timestamptz + interval '7 days'
        or severity = 'high'
        or exploit_available
        or chain_id is not null
        or ((exposed_domain or overly_permissive or sensitive_data) and severity = 'medium')
      then 1
      else 2 end as seg,
    case when due_at < ${at} then 0 else 1 end as late,
    case
      when exploited then 0
      when chain_id is not null then 1
      when exploit_available or exposed_domain or overly_permissive or sensitive_data then 2
      else 3 end as boost,
    array_position(array['critical', 'high', 'medium', 'low', 'info'], severity) as sev
  from items
  where true
    ${ownerPredicate}
    ${duePredicate}
), ranked as (
  select placed.*,
    row_number() over (order by seg, late, boost, sev, due_at nulls last, opened_at, kind, id)::int as rank
  from placed
), summary as (
  select
    count(*)::int as total_open,
    count(*) filter (where seg = 0)::int as total_act_now,
    count(*) filter (where seg = 1)::int as total_this_week,
    count(*) filter (where seg = 2)::int as total_watching,
    count(*) filter (where overdue)::int as total_overdue,
    count(*) filter (where kind in ('finding', 'case') and holder_id is null)::int as total_unassigned
  from placed
), page as (
  select * from ranked
  ${
    cursor
      ? db`where (seg, late, boost, sev, coalesce(due_at, 'infinity'), opened_at, kind, id) >
        (${Number(cursor[1])}::int, ${Number(cursor[2])}::int, ${Number(cursor[3])}::int,
         ${Number(cursor[4])}::int,
         ${cursor[5] === 'undated' ? 'infinity' : cursor[5]}::timestamptz,
         ${cursor[6]}::timestamptz, ${cursor[7]}::text, ${cursor[8]}::uuid)`
      : db``
  }
  order by rank limit ${limit + 1}
), page_enriched as (
  select t.*,
    coalesce(receipt.repository, t.chain_repo, t.repo_name) as repository,
    coalesce(receipt.workspace, t.loc_workspace) as workspace,
    receipt.branch as receipt_branch,
    coalesce(to_char(t.due_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}), 'undated') as due_pointer,
    to_char(t.opened_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as opened_pointer
  from page t
  left join lateral (
    select r.repository, r.workspace, r.branch
    from intake_entries e join intake_reports r on r.id = e.report_id
    where t.kind = 'finding' and e.finding_id = t.id
    order by r.created_at desc, r.id desc limit 1
  ) as receipt on true
)
select
  s.total_open, s.total_act_now, s.total_this_week, s.total_watching, s.total_overdue,
  s.total_unassigned,
  p.*
from summary s
left join page_enriched p on true
order by p.rank nulls last`;
};

/**
 * One page of the rundown as of `at`, with the totals of the whole list at the same instant.
 * `alerts` is whether the caller may read alerts: without it no alert is listed or counted.
 */
export async function readRundown(
  db: TransactionSql,
  options: {
    at: Date;
    me: string | null;
    alerts: boolean;
    canTriage?: boolean;
    limit: number;
    cursor?: Cursor;
    owner?: RundownOwnerFilter;
    due?: RundownDueFilter;
    repo?: string;
  }
): Promise<Rundown> {
  const { at, me, alerts, canTriage = false, limit, cursor, owner, due, repo } = options;
  // Avoid LLVM JIT compilation overhead on multi-CTE queries with jsonb set-returning functions.
  await db`set local jit = off`;
  const [combined, clockRules] = await Promise.all([
    rundownQuery(db, at, alerts, limit, cursor, { owner, due, repo, me }),
    loadEffectiveClockRules(db, null),
  ]);
  const first = combined[0];
  const parsedTotals =
    first === undefined
      ? null
      : z
          .object({
            total_open: z.int(),
            total_act_now: z.int(),
            total_this_week: z.int(),
            total_watching: z.int(),
            total_overdue: z.int(),
            total_unassigned: z.int(),
          })
          .parse(first);
  const count = {
    open: parsedTotals?.total_open ?? 0,
    act_now: parsedTotals?.total_act_now ?? 0,
    this_week: parsedTotals?.total_this_week ?? 0,
    watching: parsedTotals?.total_watching ?? 0,
    overdue: parsedTotals?.total_overdue ?? 0,
    unassigned: parsedTotals?.total_unassigned ?? 0,
  };
  const rows = combined.filter((raw) => raw.id !== null && raw.id !== undefined);
  const freshSince = new Date(at.getTime() - PROVIDER_FRESH_MS);
  const [reach] = await db`select
    (select count(distinct (repository,workspace))::int from intake_reports) as workspaces,
    (select count(*)::int from provider_feeds where current_scope and configured) as feeds,
    (select count(*)::int from provider_feeds where current_scope and configured
      and last_error is null and last_ok_at>=${freshSince} and collected_through>=${freshSince})
      as feeds_fresh`;

  const chainIds = new Set<string>();
  for (const raw of rows.slice(0, limit)) {
    const cid = z.object({ chain_id: z.guid().nullable() }).parse(raw).chain_id;
    if (cid !== null) chainIds.add(cid);
  }
  const pathsByChain = await loadPaths(db, [...chainIds]);

  const instant = at.toISOString().replace('Z', '000Z');
  const page = pageFrom(
    rows,
    limit,
    (raw) => {
      const entry = row.parse(raw);
      const exposed = entry.exposed_domain || entry.overly_permissive || entry.sensitive_data;
      const segment = RUNDOWN_SEGMENTS[entry.seg] ?? 'watching';
      const resolvedRepo = entry.repository ?? entry.repo_name;
      const resolvedBranch = resolveBranchOrPr(entry);
      const dualClocks = evaluateRundownDualClocks(
        {
          kind: entry.kind,
          severity: entry.severity,
          status: entry.status,
          opened_at: entry.opened_at,
          due_at: entry.due_at,
          reopened_at: entry.reopened_at,
          verified_absent_at: entry.verified_absent_at,
          last_seen_at: entry.last_seen_at,
          asset_key: entry.asset_key,
        },
        clockRules.workflowDays,
        clockRules.slaBySeverity,
        at
      );
      return {
        kind: entry.kind,
        id: entry.id,
        rank: entry.rank,
        segment,
        segment_reason: explainSegment(entry, segment, at),
        title: untrusted(entry.title),
        ...explain(entry, at),
        severity: entry.severity,
        status: entry.status,
        source: entry.source,
        ...receiptContext(raw),
        asset_key: entry.asset_key === null ? null : untrusted(entry.asset_key),
        repo: resolvedRepo === null ? null : untrusted(resolvedRepo),
        branch_or_pr: resolvedBranch === null ? null : untrusted(resolvedBranch),
        source_path: entry.source_path === null ? null : untrusted(entry.source_path),
        owner_account_id: entry.owner_account_id,
        owner_name: entry.owner_name === null ? null : untrusted(entry.owner_name),
        owner_inactive: entry.owner_account_id !== null && entry.holder_id === null,
        mine: me !== null && entry.holder_id === me,
        due_at: entry.due_at,
        overdue: entry.overdue,
        opened_at: entry.opened_at,
        dual_clocks: dualClocks,
        path: entry.chain_id === null ? null : (pathsByChain.get(entry.chain_id) ?? null),
        chain_id: entry.chain_id,
        exploited: entry.exploited,
        exploit_available: entry.exploit_available,
        exposed,
        deployment_status: entry.deployment_status,
      };
    },
    (raw) => {
      const entry = row.parse(raw);
      return [
        instant,
        String(entry.seg),
        String(entry.late),
        String(entry.boost),
        String(entry.sev),
        entry.due_pointer,
        entry.opened_pointer,
        entry.kind,
        entry.id,
      ];
    }
  );
  return {
    ...page,
    at,
    totals: totals.parse(count),
    coverage: coverage.parse(reach),
    can_triage: canTriage,
    clock_policy: clockRules.clockPolicy,
    policy_divergences: clockRules.policyDivergences,
  };
}

export const rundownList = defineCapability({
  name: 'rundown.list',
  title: 'List the security rundown',
  description:
    'Ranks open findings, open cases, alerts that are new or under investigation, and high-impact open attack-path chains in one list. Act now holds critical severity, anything past its deadline, untriaged alerts, known exploited (KEV) advisories, and high-impact attack paths (high or critical finding or chain severity). This week holds high severity, deadlines within seven days, public exploits, other attack paths, and exposed medium issues. Watching holds the rest. Enriches every item with repo, branch_or_pr, workspace, source_path, asset_key, explicit segment_reason, and dual_clocks reconciling workflow_policy work queue deadlines against compliance_sla_rules remediation and retest SLAs (highlighting earliest_applicable_due_at and policy_divergence_warning). Supports optional owner (all, mine, unassigned, or account UUID), due (all, overdue, week, future, none), and exact literal repo filters. Totals cover the filtered list at the instant in at. A cursor keeps the instant of its first page, so segments do not move between pages. Reasons are closed codes with one line each. Titles, names, locations and path labels are untrusted.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    limit: pageLimitSchema,
    cursor: after.optional(),
    owner: rundownOwnerFilterSchema.optional(),
    due: z.enum(RUNDOWN_DUE_FILTERS).optional(),
    repo: repoNameSchema.optional(),
  }),
  output,
  async handler({ db, now, actor }, input) {
    const cursor = input.cursor;
    // Later pages rank against the first page's instant.
    const at = cursor ? new Date(cursor[0].slice(0, 23) + 'Z') : now();
    return readRundown(db, {
      at,
      me: actingAccountId(actor),
      // The rundown shows an alert only to a caller who could list it through alerts.search.
      alerts: actorAllows(actor, alertsSearch.scope),
      canTriage: actorAllows(actor, 'triage'),
      limit: input.limit,
      ...(cursor ? { cursor } : {}),
      ...(input.owner ? { owner: input.owner } : {}),
      ...(input.due ? { due: input.due } : {}),
      ...(input.repo ? { repo: input.repo } : {}),
    });
  },
});
