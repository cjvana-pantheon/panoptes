// Chokepoint & Fix-Impact Ranking capability (`posture.fix_impact`).
// Runs a pure deterministic weighted set-cover solver over active findings, open attack chains,
// graph finding-to-node links, assets, and critical services (zero LLM calls, zero DB writes).

import {
  type ChokepointChainInput,
  type ChokepointFindingInput,
  FINDING_SOURCES,
  FINDING_STATUSES,
  FIX_ACTION_KINDS,
  FIX_EFFORT_TIERS,
  SEVERITIES,
  computeFixImpactPlan,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { defineCapability } from './define.js';
import { ACTIVE_FINDING_STATUSES, repoScopeSql } from './repo-scope.js';
import { repoNameSchema } from './repos.js';

const MAX_FINDINGS = 5_000;
const MAX_CHAINS = 2_000;
const MAX_FINDING_EDGES = 10_000;

export const fixImpactActionOutputSchema = z.object({
  rank: z.int().min(1),
  action_id: z.string(),
  kind: z.enum(FIX_ACTION_KINDS),
  title: untrustedTextSchema,
  effort_tier: z.enum(FIX_EFFORT_TIERS),
  findings_resolved: z.int().min(1),
  attack_paths_broken: z.int().min(0),
  kev_findings: z.int().min(0),
  max_severity: z.enum(SEVERITIES),
  repos_affected: z.array(untrustedTextSchema),
  finding_ids: z.array(z.guid()),
  attack_path_ids: z.array(z.guid()),
  rule_ids: z.array(z.string()),
  filter_query: untrustedTextSchema.nullable(),
  marginal_weighted_risk: z.number().min(0),
  marginal_risk_reduction_pct: z.number().min(0).max(100),
  cumulative_risk_reduction_pct: z.number().min(0).max(100),
  recipe_id: z.string().nullable(),
  fix_hint: untrustedTextSchema,
});

export const postureFixImpactOutputSchema = z.object({
  total_active_findings: z.int().min(0),
  total_attack_paths: z.int().min(0),
  total_weighted_risk: z.number().min(0),
  headline: z.string(),
  top_actions: z.array(fixImpactActionOutputSchema),
  coverage_note: z.string(),
});

const findingRowSchema = z.object({
  id: z.guid(),
  rule_id: z.string(),
  source: z.enum(FINDING_SOURCES),
  severity: z.enum(SEVERITIES),
  status: z.enum(FINDING_STATUSES),
  title: z.string(),
  remediation: z.string().nullable(),
  location: z.record(z.string(), z.unknown()).nullable(),
  evidence: z.record(z.string(), z.unknown()).nullable(),
  asset_key: z.string(),
  asset_kind: z.string(),
  parent_key: z.string().nullable(),
  ctem_score: z.string().nullable(),
  ctem_sla_breached: z.boolean().nullable(),
  ctem_crown_jewels: z.int().nullable(),
});

const chainRowSchema = z.object({
  id: z.guid(),
  repo: z.string(),
  status: z.string(),
  severity: z.enum(SEVERITIES),
  score: z.string(),
  entry_node: z.guid(),
  target_node: z.guid(),
  entry_natural_key: z.string(),
  target_natural_key: z.string(),
  target_has_rule: z.boolean(),
  target_mark: z.boolean().nullable(),
  steps: z.unknown(),
});

const findingEdgeRowSchema = z.object({
  finding_id: z.guid(),
  node_id: z.guid(),
  node_natural_key: z.string(),
});

const stepExtractSchema = z.object({
  from: z.string().nullable().optional(),
  to: z.string().nullable().optional(),
  from_id: z.guid().nullable().optional(),
  to_id: z.guid().nullable().optional(),
  finding_ids: z.array(z.guid()).optional(),
});

function resolveRepoFromAsset(assetKey: string, parentKey: string | null): string | null {
  if (parentKey && parentKey.startsWith('repo:') && parentKey.length > 5) {
    return parentKey.slice(5);
  }
  if (assetKey.startsWith('repo:') && assetKey.length > 5) {
    return assetKey.slice(5);
  }
  if (assetKey.startsWith('pull:')) {
    const hash = assetKey.indexOf('#');
    if (hash > 5) return assetKey.slice(5, hash);
  }
  return null;
}

function parseChainStepLinks(steps: unknown): {
  readonly findingIds: string[];
  readonly nodeIds: string[];
} {
  if (!Array.isArray(steps)) return { findingIds: [], nodeIds: [] };
  const findingIds = new Set<string>();
  const nodeIds = new Set<string>();
  for (const raw of steps) {
    const parsed = stepExtractSchema.safeParse(raw);
    if (!parsed.success) continue;
    const step = parsed.data;
    if (step.finding_ids) {
      for (const fid of step.finding_ids) findingIds.add(fid);
    }
    if (step.from) nodeIds.add(step.from);
    if (step.to) nodeIds.add(step.to);
    if (step.from_id) nodeIds.add(step.from_id);
    if (step.to_id) nodeIds.add(step.to_id);
  }
  return { findingIds: [...findingIds], nodeIds: [...nodeIds] };
}

export const postureFixImpact = defineCapability({
  name: 'posture.fix_impact',
  title: 'Rank highest-impact remediation chokepoints',
  description:
    'Deterministically clusters active findings (open, triaged, awaiting_promotion) into concrete ' +
    'remediation actions (dependency upgrades, route auth guards, secret rotations, cloud posture ' +
    'hardening, and code rule remediations), weights each finding by composite risk, severity, ' +
    'CISA KEV boost, and attack-path chokepoint multiplicity, and runs a greedy marginal-gain ' +
    'weighted set-cover solver that never double-counts already-broken attack paths. Zero LLM ' +
    'calls. Repository names, action titles, filter queries, and fix hints are returned as ' +
    'untrusted text.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
    limit: z.int().min(1).max(25).default(10),
  }),
  output: postureFixImpactOutputSchema,
  async handler(ctx, input) {
    const { db } = ctx;
    const activeStatuses = [...ACTIVE_FINDING_STATUSES];

    ctx.assertActive?.();
    const rawFindingRows = await db`
      select f.id, f.rule_id, f.source, f.severity, f.status, f.title, f.remediation,
             f.location, f.evidence,
             a.key as asset_key, a.kind as asset_kind, parent.key as parent_key,
             c.composite_score::text as ctem_score,
             c.sla_breached as ctem_sla_breached,
             c.reachable_crown_jewels as ctem_crown_jewels
      from findings f
      join assets a on a.id = f.asset_id
      left join assets parent on parent.id = a.parent_id and parent.kind = 'repo'
      left join ctem_risk_scores c on c.finding_id = f.id
      where f.status = any(${activeStatuses}::text[])
        and a.retired_at is null
        ${input.repo === undefined ? db`` : db`and ${repoScopeSql(db, input.repo, true)}`}
      order by array_position(${SEVERITIES}::text[], f.severity) desc, f.last_seen_at desc, f.id asc
      limit ${MAX_FINDINGS + 1}`;

    const findingsTruncated = rawFindingRows.length > MAX_FINDINGS;
    const findingRows = rawFindingRows
      .slice(0, MAX_FINDINGS)
      .map((row) => findingRowSchema.parse(row));

    ctx.assertActive?.();
    const rawChainRows = await db`
      select c.id, c.repo, c.status, c.severity, c.score::text as score,
             c.entry_node, c.target_node,
             en.natural_key as entry_natural_key,
             tn.natural_key as target_natural_key,
             (tn.attrs ? 'target') as target_has_rule,
             m.target as target_mark,
             c.steps
      from chains c
      join graph_nodes en on en.id = c.entry_node
      join graph_nodes tn on tn.id = c.target_node
      left join graph_target_marks m on m.natural_key = tn.natural_key
      where c.status = 'open'
        ${input.repo === undefined ? db`` : db`and c.repo = ${input.repo}`}
      order by c.score desc, c.id asc
      limit ${MAX_CHAINS + 1}`;

    const chainsTruncated = rawChainRows.length > MAX_CHAINS;
    const chainRows = rawChainRows.slice(0, MAX_CHAINS).map((row) => chainRowSchema.parse(row));

    ctx.assertActive?.();
    const rawEdgeRows = await db`
      select e.attrs ->> 'finding_id' as finding_id,
             e.to_node as node_id,
             n.natural_key as node_natural_key
      from graph_edges e
      join graph_nodes n on n.id = e.to_node
      where e.kind = 'finding_on'
        and e.gone_at is null
        and n.gone_at is null
        and e.attrs ? 'finding_id'
        ${input.repo === undefined ? db`` : db`and e.repo = ${input.repo}`}
      limit ${MAX_FINDING_EDGES}`;

    const graphNodesByFinding = new Map<string, Set<string>>();
    for (const raw of rawEdgeRows) {
      const parsed = findingEdgeRowSchema.safeParse(raw);
      if (!parsed.success) continue;
      const set = graphNodesByFinding.get(parsed.data.finding_id) ?? new Set<string>();
      set.add(parsed.data.node_id);
      set.add(parsed.data.node_natural_key);
      graphNodesByFinding.set(parsed.data.finding_id, set);
    }

    ctx.assertActive?.();
    const criticalServiceRows = await db<{ repository: string }[]>`
      select distinct sw.repository
      from service_workspaces sw
      join services s on s.id = sw.service_id
      where s.archived_at is null
        and sw.removed_at is null
        and s.criticality = 'critical'`;
    const criticalRepos = new Set(criticalServiceRows.map((row) => row.repository));

    const findingsInput: ChokepointFindingInput[] = findingRows.map((row) => {
      const repo = resolveRepoFromAsset(row.asset_key, row.parent_key);
      const ctemScore = row.ctem_score !== null ? Number(row.ctem_score) : null;
      const graphNodes = graphNodesByFinding.get(row.id);
      return {
        id: row.id,
        rule_id: row.rule_id,
        source: row.source,
        severity: row.severity,
        status: row.status,
        title: row.title,
        asset_key: row.asset_key,
        asset_kind: row.asset_kind,
        repo,
        remediation: row.remediation,
        location: row.location,
        evidence: row.evidence,
        composite_risk_score: ctemScore !== null && Number.isFinite(ctemScore) ? ctemScore : null,
        sla_breached: row.ctem_sla_breached === true,
        crown_jewel:
          (row.ctem_crown_jewels !== null && row.ctem_crown_jewels > 0) ||
          (repo !== null && criticalRepos.has(repo)),
        ...(graphNodes !== undefined ? { graph_node_ids: [...graphNodes] } : {}),
      };
    });

    const chainsInput: ChokepointChainInput[] = chainRows.map((row) => {
      const stepLinks = parseChainStepLinks(row.steps);
      const score = Number(row.score);
      const isCrownJewel =
        row.target_mark === false
          ? false
          : row.target_mark === true ||
            row.target_has_rule ||
            (Number.isFinite(score) && score >= 6);
      return {
        id: row.id,
        repo: row.repo,
        status: row.status,
        severity: row.severity,
        score: Number.isFinite(score) ? score : 5,
        crown_jewel: isCrownJewel,
        finding_ids: stepLinks.findingIds,
        node_ids: [
          row.entry_node,
          row.target_node,
          row.entry_natural_key,
          row.target_natural_key,
          ...stepLinks.nodeIds,
        ],
      };
    });

    const truncationParts: string[] = [];
    if (findingsTruncated) truncationParts.push(`Evaluated top ${MAX_FINDINGS} active findings.`);
    if (chainsTruncated) truncationParts.push(`Evaluated top ${MAX_CHAINS} open attack paths.`);
    const truncatedNote = truncationParts.length > 0 ? truncationParts.join(' ') : null;

    const plan = computeFixImpactPlan({
      findings: findingsInput,
      chains: chainsInput,
      limit: input.limit,
      truncated_note: truncatedNote,
    });

    return {
      total_active_findings: plan.total_active_findings,
      total_attack_paths: plan.total_attack_paths,
      total_weighted_risk: plan.total_weighted_risk,
      headline: plan.headline,
      top_actions: plan.top_actions.map((action) => ({
        rank: action.rank,
        action_id: action.action_id,
        kind: action.kind,
        title: untrusted(action.title),
        effort_tier: action.effort_tier,
        findings_resolved: action.findings_resolved,
        attack_paths_broken: action.attack_paths_broken,
        kev_findings: action.kev_findings,
        max_severity: action.max_severity,
        repos_affected: action.repos_affected.map((repo) => untrusted(repo)),
        finding_ids: [...action.finding_ids],
        attack_path_ids: [...action.attack_path_ids],
        rule_ids: [...action.rule_ids],
        filter_query: action.filter_query === null ? null : untrusted(action.filter_query),
        marginal_weighted_risk: action.marginal_weighted_risk,
        marginal_risk_reduction_pct: action.marginal_risk_reduction_pct,
        cumulative_risk_reduction_pct: action.cumulative_risk_reduction_pct,
        recipe_id: action.recipe_id,
        fix_hint: untrusted(action.fix_hint),
      })),
      coverage_note: plan.coverage_note,
    };
  },
});

export const chokepointsCapabilities = [postureFixImpact] as const;
